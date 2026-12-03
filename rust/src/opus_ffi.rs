//! Minimal safe Rust wrappers over static libopus.a for:
//! - 48 kHz Stereo multistream decoder (1 coupled stream, 5 ms = 240 frames/packet, PLC + reset)
//! - 48 kHz Mono VoIP encoder (20 ms = 960 samples/packet, DTX, in-band FEC)

use std::ffi::c_int;
use std::ptr;

#[repr(C)]
struct OpusMSDecoder {
    _private: [u8; 0],
}

#[repr(C)]
struct OpusEncoder {
    _private: [u8; 0],
}

const OPUS_OK: c_int = 0;
const OPUS_SET_BITRATE_REQUEST: c_int = 4002;
const OPUS_SET_COMPLEXITY_REQUEST: c_int = 4010;
const OPUS_SET_INBAND_FEC_REQUEST: c_int = 4012;
const OPUS_SET_PACKET_LOSS_PERC_REQUEST: c_int = 4014;
const OPUS_SET_DTX_REQUEST: c_int = 4016;
const OPUS_SET_SIGNAL_REQUEST: c_int = 4024;
const OPUS_RESET_STATE: c_int = 4028;

const OPUS_APPLICATION_VOIP: c_int = 2048;
const OPUS_SIGNAL_VOICE: c_int = 3001;

#[cfg(test)]
const OPUS_APPLICATION_RESTRICTED_LOWDELAY: c_int = 2051;
#[cfg(test)]
const OPUS_SET_VBR_REQUEST: c_int = 4006;

unsafe extern "C" {
    fn opus_multistream_decoder_create(
        fs: i32,
        channels: c_int,
        streams: c_int,
        coupled_streams: c_int,
        mapping: *const u8,
        error: *mut c_int,
    ) -> *mut OpusMSDecoder;
    fn opus_multistream_decode(
        st: *mut OpusMSDecoder,
        data: *const u8,
        len: i32,
        pcm: *mut i16,
        frame_size: c_int,
        decode_fec: c_int,
    ) -> c_int;
    fn opus_multistream_decoder_ctl(st: *mut OpusMSDecoder, request: c_int, ...) -> c_int;
    fn opus_multistream_decoder_destroy(st: *mut OpusMSDecoder);

    fn opus_encoder_create(
        fs: i32,
        channels: c_int,
        application: c_int,
        error: *mut c_int,
    ) -> *mut OpusEncoder;
    fn opus_encode(
        st: *mut OpusEncoder,
        pcm: *const i16,
        frame_size: c_int,
        data: *mut u8,
        max_data_bytes: i32,
    ) -> i32;
    fn opus_encoder_ctl(st: *mut OpusEncoder, request: c_int, ...) -> c_int;
    fn opus_encoder_destroy(st: *mut OpusEncoder);

    #[cfg(test)]
    fn opus_multistream_encoder_create(
        fs: i32,
        channels: c_int,
        streams: c_int,
        coupled_streams: c_int,
        mapping: *const u8,
        application: c_int,
        error: *mut c_int,
    ) -> *mut OpusEncoder;
    #[cfg(test)]
    fn opus_multistream_encode(
        st: *mut OpusEncoder,
        pcm: *const i16,
        frame_size: c_int,
        data: *mut u8,
        max_data_bytes: i32,
    ) -> i32;
    #[cfg(test)]
    fn opus_multistream_encoder_ctl(st: *mut OpusEncoder, request: c_int, ...) -> c_int;
    #[cfg(test)]
    fn opus_multistream_encoder_destroy(st: *mut OpusEncoder);
}

pub struct OpusStereoDecoder {
    raw: *mut OpusMSDecoder,
}

unsafe impl Send for OpusStereoDecoder {}

impl OpusStereoDecoder {
    pub fn new_48k_stereo() -> Result<Self, String> {
        let mapping = [0u8, 1u8];
        let mut err: c_int = 0;
        let raw = unsafe {
            opus_multistream_decoder_create(48_000, 2, 1, 1, mapping.as_ptr(), &mut err)
        };
        if raw.is_null() || err != OPUS_OK {
            return Err(format!("opus_multistream_decoder_create failed: {err}"));
        }
        Ok(Self { raw })
    }

    /// Decode one 5 ms packet (240 stereo frames = 480 i16 samples).
    /// Passing `None` invokes Opus Packet Loss Concealment (PLC).
    pub fn decode_5ms(&mut self, packet: Option<&[u8]>, out_pcm: &mut [i16; 480]) -> Result<(), String> {
        let (ptr, len) = match packet {
            Some(bytes) => (bytes.as_ptr(), i32::try_from(bytes.len()).map_err(|_| "opus len overflow")?),
            None => (ptr::null(), 0),
        };
        let frames = unsafe {
            opus_multistream_decode(self.raw, ptr, len, out_pcm.as_mut_ptr(), 240, 0)
        };
        if frames != 240 {
            return Err(format!("opus_multistream_decode returned {frames}, expected 240"));
        }
        Ok(())
    }

    pub fn reset(&mut self) -> Result<(), String> {
        let rc = unsafe { opus_multistream_decoder_ctl(self.raw, OPUS_RESET_STATE) };
        if rc != OPUS_OK {
            return Err(format!("OPUS_RESET_STATE failed: {rc}"));
        }
        Ok(())
    }
}

impl Drop for OpusStereoDecoder {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { opus_multistream_decoder_destroy(self.raw) };
        }
    }
}

pub struct OpusMonoMicEncoder {
    raw: *mut OpusEncoder,
}

unsafe impl Send for OpusMonoMicEncoder {}

impl OpusMonoMicEncoder {
    pub fn new_48k_mono_voip(bitrate_bps: i32) -> Result<Self, String> {
        let mut err: c_int = 0;
        let raw = unsafe { opus_encoder_create(48_000, 1, OPUS_APPLICATION_VOIP, &mut err) };
        if raw.is_null() || err != OPUS_OK {
            return Err(format!("opus_encoder_create failed: {err}"));
        }
        let mut enc = Self { raw };
        enc.ctl_int(OPUS_SET_SIGNAL_REQUEST, OPUS_SIGNAL_VOICE)?;
        enc.ctl_int(OPUS_SET_COMPLEXITY_REQUEST, 6)?;
        enc.ctl_int(OPUS_SET_DTX_REQUEST, 1)?;
        enc.ctl_int(OPUS_SET_INBAND_FEC_REQUEST, 1)?;
        enc.ctl_int(OPUS_SET_PACKET_LOSS_PERC_REQUEST, 1)?;
        enc.set_bitrate(bitrate_bps)?;
        Ok(enc)
    }

    fn ctl_int(&mut self, request: c_int, value: i32) -> Result<(), String> {
        let rc = unsafe { opus_encoder_ctl(self.raw, request, value as c_int) };
        if rc != OPUS_OK {
            return Err(format!("opus_encoder_ctl({request}) failed: {rc}"));
        }
        Ok(())
    }

    pub fn set_bitrate(&mut self, bitrate_bps: i32) -> Result<(), String> {
        let clamped = bitrate_bps.clamp(16_000, 128_000);
        self.ctl_int(OPUS_SET_BITRATE_REQUEST, clamped)
    }

    /// Encode 20 ms mono 48 kHz PCM (960 samples) into Opus bytes (max 1500 bytes).
    pub fn encode_20ms(&mut self, pcm: &[i16; 960], out: &mut [u8; 1500]) -> Result<usize, String> {
        let n = unsafe {
            opus_encode(
                self.raw,
                pcm.as_ptr(),
                960,
                out.as_mut_ptr(),
                out.len() as i32,
            )
        };
        if n <= 0 {
            return Err(format!("opus_encode failed: {n}"));
        }
        Ok(n as usize)
    }
}

impl Drop for OpusMonoMicEncoder {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { opus_encoder_destroy(self.raw) };
        }
    }
}

/// Test-only stereo encoder matching stream-host/src/audio/encoder.rs (48kHz stereo LowDelay CBR 96kbps).
#[cfg(test)]
pub struct TestOpusStereoEncoder {
    raw: *mut OpusEncoder,
}

#[cfg(test)]
unsafe impl Send for TestOpusStereoEncoder {}

#[cfg(test)]
impl TestOpusStereoEncoder {
    pub fn new() -> Self {
        let mapping = [0u8, 1u8];
        let mut err: c_int = 0;
        let raw = unsafe {
            opus_multistream_encoder_create(
                48_000,
                2,
                1,
                1,
                mapping.as_ptr(),
                OPUS_APPLICATION_RESTRICTED_LOWDELAY,
                &mut err,
            )
        };
        assert!(!raw.is_null() && err == OPUS_OK);
        unsafe {
            assert_eq!(opus_multistream_encoder_ctl(raw, OPUS_SET_BITRATE_REQUEST, 96_000 as c_int), OPUS_OK);
            assert_eq!(opus_multistream_encoder_ctl(raw, OPUS_SET_VBR_REQUEST, 0 as c_int), OPUS_OK);
        }
        Self { raw }
    }

    pub fn encode_5ms(&mut self, pcm: &[i16; 480], out: &mut [u8; 1150]) -> usize {
        let n = unsafe {
            opus_multistream_encode(self.raw, pcm.as_ptr(), 240, out.as_mut_ptr(), out.len() as i32)
        };
        assert!(n > 0);
        n as usize
    }
}

#[cfg(test)]
impl Drop for TestOpusStereoEncoder {
    fn drop(&mut self) {
        unsafe { opus_multistream_encoder_destroy(self.raw) };
    }
}
