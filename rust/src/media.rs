//! Media receive & transmit pipelines:
//! - Video: stream-wire VideoLimits + RS-FEC Receiver + IDR recovery state machine
//! - Audio: stream-wire AudioLimits + 4+2 RS-FEC Receiver + 48 kHz stereo Opus decoder (with PLC)
//! - Microphone: 48 kHz mono VoIP Opus encoder -> channel 8 QUIC datagrams

use crate::opus_ffi::{OpusMonoMicEncoder, OpusStereoDecoder};
use crate::protocol::{NegotiatedVideoProfile, encode_mic_datagram};
use std::time::{Duration, Instant};
use stream_wire::{
    audio::{self, Playout},
    media::{AudioLimits, Packet, VideoLimits},
    video::receive::{Receiver as VideoReceiver, Status as VideoStatus},
};

const IDR_RETRY_COOLDOWN: Duration = Duration::from_millis(500);

pub struct DecodedVideoFrame {
    pub frame_id: u32,
    pub is_key: bool,
    pub codec: u16,
    pub dynamic_range: u8,
    pub width: u16,
    pub height: u16,
    pub annex_b: Vec<u8>,
}

pub struct VideoStep {
    pub frames: Vec<DecodedVideoFrame>,
    pub fec_recovered: usize,
    pub request_idr: bool,
}

pub struct VideoPipeline {
    limits: VideoLimits,
    receiver: VideoReceiver,
    profile: NegotiatedVideoProfile,
    highest_complete: u32,
    last_idr_request: Option<Instant>,
    awaiting_idr: bool,
}

impl VideoPipeline {
    pub fn new(
        wire_id: u32,
        media_epoch: u32,
        datagram_limit: u16,
        shard_limit: u16,
        max_au_bytes: usize,
        profile: NegotiatedVideoProfile,
        allow_parity: bool,
    ) -> Result<Self, String> {
        let limits = VideoLimits::new(wire_id, media_epoch, datagram_limit, shard_limit, allow_parity)
            .ok_or_else(|| "invalid VideoLimits parameters".to_owned())?;
        let receiver = VideoReceiver::new(
            max_au_bytes,
            profile.generation,
            profile.max_fec_pct.min(40),
        )
        .map_err(|s| format!("VideoReceiver::new failed: {s:?}"))?;
        Ok(Self {
            limits,
            receiver,
            profile,
            highest_complete: 0,
            last_idr_request: None,
            awaiting_idr: true,
        })
    }

    pub fn profile(&self) -> NegotiatedVideoProfile {
        self.profile
    }

    pub fn highest_complete_frame_id(&self) -> u32 {
        self.highest_complete
    }

    pub fn push_datagram(&mut self, datagram: &[u8]) -> Result<VideoStep, String> {
        let mut step = VideoStep {
            frames: Vec::new(),
            fec_recovered: 0,
            request_idr: false,
        };
        let Ok(packet) = Packet::decode(datagram) else {
            return Ok(step);
        };
        let Ok(Some((shard, payload))) = self.limits.shard(packet) else {
            return Ok(step);
        };
        let output = self.receiver.push(shard, payload);
        step.fec_recovered = output.recovered;
        match output.status {
            VideoStatus::Ready => {
                for frame in output.frames.into_iter().flatten() {
                    let id = frame.id();
                    let is_key = frame.is_key();
                    if self.awaiting_idr && !is_key {
                        // Drop inter-frames while awaiting a clean IDR keyframe and keep retrying
                        // at IDR_RETRY_COOLDOWN until a keyframe arrives.
                        step.request_idr |= self.should_send_idr();
                        continue;
                    }
                    if self.highest_complete != 0 && id > self.highest_complete + 1 && !is_key {
                        // Frame ID gap detected; enter awaiting_idr and ask host for an IDR.
                        self.awaiting_idr = true;
                        step.request_idr |= self.should_send_idr();
                        continue;
                    }
                    let mut buf = vec![0u8; frame.access_unit_bytes()];
                    frame.copy_to(&mut buf);
                    if is_key {
                        self.awaiting_idr = false;
                        self.last_idr_request = None;
                    }
                    self.highest_complete = self.highest_complete.max(id);
                    step.frames.push(DecodedVideoFrame {
                        frame_id: id,
                        is_key,
                        codec: self.profile.codec,
                        dynamic_range: self.profile.dynamic_range,
                        width: self.profile.width,
                        height: self.profile.height,
                        annex_b: buf,
                    });
                }
            }
            VideoStatus::RequestIdr => {
                self.awaiting_idr = true;
                step.request_idr = self.should_send_idr();
            }
            VideoStatus::Accepted | VideoStatus::Dropped => {}
            VideoStatus::Protocol | VideoStatus::Resource => {
                // Recoverable frame-level anomaly: reset receiver and request IDR.
                self.receiver.reset();
                self.awaiting_idr = true;
                step.request_idr = self.should_send_idr();
            }
        }
        Ok(step)
    }

    pub fn should_send_idr(&mut self) -> bool {
        let now = Instant::now();
        if self
            .last_idr_request
            .is_some_and(|t| now.duration_since(t) < IDR_RETRY_COOLDOWN)
        {
            return false;
        }
        self.last_idr_request = Some(now);
        true
    }

    pub fn force_reset_for_idr(&mut self) {
        self.receiver.reset();
        self.awaiting_idr = true;
        self.last_idr_request = None;
    }
}

pub struct DecodedAudioBlock {
    pub sample_index: u64,
    /// 960 stereo frames = 1920 interleaved i16 samples (20 ms @ 48 kHz).
    pub pcm: Vec<i16>,
    pub recovered_shards: usize,
    pub concealed_packets: usize,
    pub decoder_reset: bool,
}

struct OpusPlayoutSink<'a> {
    decoder: &'a mut OpusStereoDecoder,
    emitted: &'a mut Vec<DecodedAudioBlock>,
    reset_happened: bool,
}

impl Playout for OpusPlayoutSink<'_> {
    fn emit(
        &mut self,
        sample: u64,
        packets: audio::Packets<'_>,
        recovered: u8,
    ) -> Result<(), audio::Status> {
        let mut pcm = vec![0i16; 960 * 2];
        let mut concealed = 0usize;
        for (idx, pkt) in packets.into_iter().enumerate() {
            if pkt.is_none() {
                concealed += 1;
            }
            let chunk: &mut [i16; 480] = (&mut pcm[idx * 480..(idx + 1) * 480])
                .try_into()
                .unwrap();
            self.decoder
                .decode_5ms(pkt, chunk)
                .map_err(|_| audio::Status::Codec)?;
        }
        self.emitted.push(DecodedAudioBlock {
            sample_index: sample,
            pcm,
            recovered_shards: usize::from(recovered),
            concealed_packets: concealed,
            decoder_reset: std::mem::take(&mut self.reset_happened),
        });
        Ok(())
    }

    fn reset_decoder(&mut self) -> Result<(), audio::Status> {
        self.decoder.reset().map_err(|_| audio::Status::Codec)?;
        self.reset_happened = true;
        Ok(())
    }
}

pub struct AudioPipeline {
    limits: AudioLimits,
    receiver: audio::Receiver,
    decoder: OpusStereoDecoder,
}

impl AudioPipeline {
    pub fn new(wire_id: u32, datagram_limit: u16) -> Result<Self, String> {
        let capacity = usize::from(datagram_limit)
            .checked_sub(stream_wire::HEADER_LEN + stream_wire::shard::AudioHeader::LEN)
            .ok_or_else(|| "datagram too small for audio".to_owned())?
            / 16
            * 16;
        let max_packet = capacity.saturating_sub(2).min(1150) as u16;
        let limits = AudioLimits::new(wire_id, datagram_limit, max_packet)
            .ok_or_else(|| "invalid AudioLimits parameters".to_owned())?;
        let receiver = audio::Receiver::new(usize::from(max_packet))
            .ok_or_else(|| "invalid audio::Receiver parameters".to_owned())?;
        let decoder = OpusStereoDecoder::new_48k_stereo()?;
        Ok(Self {
            limits,
            receiver,
            decoder,
        })
    }

    pub fn push_datagram(&mut self, datagram: &[u8]) -> Vec<DecodedAudioBlock> {
        let mut blocks = Vec::new();
        let Ok(packet) = Packet::decode(datagram) else {
            return blocks;
        };
        let Ok(Some((shard, coding))) = self.limits.shard(packet) else {
            return blocks;
        };
        let mut sink = OpusPlayoutSink {
            decoder: &mut self.decoder,
            emitted: &mut blocks,
            reset_happened: false,
        };
        let outcome = self.receiver.push(shard, coding, &mut sink);
        if outcome.decoder_reset != 0 {
            if let Some(last) = blocks.last_mut() {
                last.decoder_reset = true;
            }
        }
        blocks
    }
}

pub struct MicPipeline {
    encoder: OpusMonoMicEncoder,
    sequence: u32,
}

impl MicPipeline {
    pub fn new(bitrate_bps: i32) -> Result<Self, String> {
        Ok(Self {
            encoder: OpusMonoMicEncoder::new_48k_mono_voip(bitrate_bps)?,
            sequence: 0,
        })
    }

    pub fn set_bitrate(&mut self, bitrate_bps: i32) -> Result<(), String> {
        self.encoder.set_bitrate(bitrate_bps)
    }

    pub fn reset_sequence(&mut self) {
        self.sequence = 0;
    }

    /// Encode 960 mono 48 kHz i16 samples into a ready-to-send Channel 8 QUIC datagram.
    pub fn encode_datagram(&mut self, wire_id: u32, pcm: &[i16; 960]) -> Result<Vec<u8>, String> {
        let mut opus_buf = [0u8; 1500];
        let len = self.encoder.encode_20ms(pcm, &mut opus_buf)?;
        self.sequence = self.sequence.wrapping_add(1);
        if self.sequence == 0 {
            self.sequence = 1;
        }
        encode_mic_datagram(wire_id, self.sequence, &opus_buf[..len])
            .map_err(|e| e.to_string())
    }
}

pub fn make_video_limits_check(dgram_max: usize, proposal_dgram: u16, proposal_shard: u16) -> (u16, u16) {
    let live = dgram_max.min(usize::from(u16::MAX)) as u16;
    let datagram = proposal_dgram.min(live).max(552);
    let max_from_dgram = ((datagram.saturating_sub(40)) / 16) * 16;
    let shard = proposal_shard.min(max_from_dgram).max(512);
    (datagram, shard)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opus_ffi::TestOpusStereoEncoder;
    use stream_wire::{
        DatagramHeader,
        fec::add_parity_row,
        shard::AudioHeader,
        video::VideoPacketizer,
    };

    #[test]
    fn video_pipeline_recovers_missing_shard_via_rs_fec() {
        let profile = NegotiatedVideoProfile {
            codec: 1,
            profile_idc: 100,
            bit_depth: 8,
            chroma: 0,
            dynamic_range: 0,
            width: 1920,
            height: 1080,
            fps_num: 60,
            fps_den: 1,
            bitrate_kbps: 15000,
            initial_fec_pct: 20,
            generation: 1,
            min_fec_pct: 0,
            max_fec_pct: 20,
        };
        let mut pipe = VideoPipeline::new(42, 1, 1200, 1152, 8 * 1024 * 1024, profile, true).unwrap();
        let mut packetizer = VideoPacketizer::new(42, 1, 1, 1152)
            .unwrap()
            .with_fec(20)
            .unwrap();

        let mut expected = vec![0xabu8; 6000];
        expected[..5].copy_from_slice(&[0, 0, 0, 1, 0x65]);
        let packets: Vec<_> = packetizer.packetize(expected.clone(), true).unwrap().collect();
        assert!(packets.len() >= 7);

        let mut received_frames = Vec::new();
        let mut recovered = 0;
        for (idx, pkt) in packets.into_iter().enumerate() {
            // Drop shard #1 to force RS erasure recovery!
            if idx == 1 {
                continue;
            }
            let step = pipe.push_datagram(&pkt).unwrap();
            recovered += step.fec_recovered;
            received_frames.extend(step.frames);
        }
        assert_eq!(received_frames.len(), 1);
        assert_eq!(recovered, 1);
        assert!(received_frames[0].is_key);
        assert_eq!(received_frames[0].annex_b, expected);
    }

    #[test]
    fn audio_pipeline_recovers_two_lost_shards_in_4_plus_2_block() {
        let mut enc = TestOpusStereoEncoder::new();
        let mut pipe = AudioPipeline::new(7, 1200).unwrap();

        let pcm: [i16; 1920] = std::array::from_fn(|i| {
            let s = i / 2;
            let f = if i % 2 == 0 { 440.0 } else { 660.0 };
            (4000.0 * (std::f64::consts::TAU * f * s as f64 / 48000.0).sin()) as i16
        });

        let mut encoded = [[0u8; 1150]; 4];
        let mut lengths = [0usize; 4];
        for i in 0..4 {
            let slice: &[i16; 480] = pcm[i * 480..(i + 1) * 480].try_into().unwrap();
            lengths[i] = enc.encode_5ms(slice, &mut encoded[i]);
        }
        let size = (2 + lengths.iter().max().unwrap()).next_multiple_of(16);
        let header_len = stream_wire::HEADER_LEN + AudioHeader::LEN;
        let mut packets: [Vec<u8>; 6] = std::array::from_fn(|i| {
            let is_parity = i >= 4;
            let mut p = vec![0u8; header_len + size];
            let h = DatagramHeader {
                channel: if is_parity { 4 } else { 3 },
                flags: 0,
                session_wire_id: 7,
                media_epoch: 0,
                sequence: if is_parity { (i - 4) as u32 } else { i as u32 },
            };
            p[..16].copy_from_slice(&h.encode());
            let ah = AudioHeader {
                block: 0,
                row: i as u16,
                size: size as u16,
                sample: 0,
            };
            p[16..36].copy_from_slice(&ah.encode());
            if !is_parity {
                p[36..38].copy_from_slice(&(lengths[i] as u16).to_be_bytes());
                p[38..38 + lengths[i]].copy_from_slice(&encoded[i][..lengths[i]]);
            }
            p
        });
        let (data, parity) = packets.split_at_mut(4);
        for (j, prow) in parity.iter_mut().enumerate() {
            for (i, drow) in data.iter().enumerate() {
                add_parity_row(&mut prow[header_len..], &drow[header_len..], 2, j, i);
            }
        }

        // Drop BOTH shard 0 and shard 2 — two parity shards must recover them cleanly!
        let mut out = Vec::new();
        for (i, pkt) in packets.into_iter().enumerate() {
            if i == 0 || i == 2 {
                continue;
            }
            out.extend(pipe.push_datagram(&pkt));
        }
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].pcm.len(), 1920);
        assert_eq!(out[0].recovered_shards, 2);
        assert_eq!(out[0].concealed_packets, 0);
    }

    #[test]
    fn mic_pipeline_encodes_valid_channel_8_datagram() {
        let mut mic = MicPipeline::new(64_000).unwrap();
        let pcm: [i16; 960] = std::array::from_fn(|i| {
            (5000.0 * (std::f64::consts::TAU * 300.0 * i as f64 / 48000.0).sin()) as i16
        });
        let dgram = mic.encode_datagram(123, &pcm).unwrap();
        let hdr = DatagramHeader::decode(&dgram).unwrap();
        assert_eq!(hdr.channel, 8);
        assert_eq!(hdr.session_wire_id, 123);
        assert_eq!(hdr.sequence, 1);
        assert!(dgram.len() > 16 && dgram.len() <= 1516);
    }
}
