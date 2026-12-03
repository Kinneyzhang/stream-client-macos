//! Protocol-accurate in-process mock `stream-host` over QUIC (sunshine-pair/1 & sunshine-stream/1)
//! plus comprehensive end-to-end integration tests verifying every wire detail.

use crate::media::{DecodedAudioBlock, DecodedVideoFrame};
use crate::opus_ffi::TestOpusStereoEncoder;
use crate::protocol::{
    ALPN_PAIR, ALPN_STREAM, CAP_AUDIO, CAP_FRAME_SCOPED_SHARDS, CAP_KEYBOARD, CAP_MICROPHONE,
    CAP_POINTER, CAP_REALTIME_INPUT, CAP_SCROLL, CAP_VIDEO_RS_FEC, CODEC_H264, CODEC_HEVC,
    CREDENTIAL_SCHEME_P256, CursorUpdateMsg, EXPORTER_LABEL, EXT_CURSOR, EXT_VIRTUAL_DISPLAY,
    FLAG_NOTIFICATION, FLAG_REQUEST, FLAG_RESPONSE_ERR, FLAG_RESPONSE_OK, KIND_CANCEL_REPLACEMENT,
    KIND_CLIENT_PROOF, KIND_COMMIT_REPLACEMENT, KIND_CURSOR_UPDATE, KIND_DISPLAY_LIST,
    KIND_DISPLAY_LIST_EXTENDED, KIND_HELLO, KIND_HOST_INFO, KIND_PAIR, KIND_PING,
    KIND_PREPARE_REPLACEMENT, KIND_READY, KIND_REQUEST_IDR, KIND_START, KIND_STOP,
    NegotiatedVideoProfile, PAIR_PREFACE, STATUS_CONFLICT, STATUS_NOT_FOUND, STATUS_OK,
    STATUS_UNSUPPORTED, TlvReader, VideoRequestConfig, format_uuid, pairing_proof_transcript,
    put_repeated, put_scalar, sha256, streaming_proof_transcript, verify_p256_low_s,
    wrap_envelope,
};
use crate::session::{
    ConnectParams, RouteSpec, SessionObserver, SignFn, StreamSession, pair_with_host,
    verify_host_route,
};
use crate::tls::{VolatileTicketStore, spki_sha256_from_cert_der};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature as P256Signature, SigningKey, signature::Signer};
use p256::pkcs8::EncodePublicKey;
use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
use quinn::{Endpoint, ServerConfig, TransportConfig, VarInt};
use rand::rngs::OsRng;
use rustls::crypto::ring::default_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use stream_wire::fec::add_parity_row;
use stream_wire::hello::{CONTROL_PREFACE, HostHello, STREAMING_MINOR, decode_hello_request};
use stream_wire::input::{Edge, Motion, decode_motion, decode_reliable};
use stream_wire::media::MICROPHONE_CHANNEL;
use stream_wire::reliable::{Envelope, Lane};
use stream_wire::shard::AudioHeader;
use stream_wire::video::VideoPacketizer;
use stream_wire::{DatagramHeader, HEADER_LEN};
use tokio::sync::Notify;

#[derive(Clone)]
struct EnrolledClient {
    spki: Vec<u8>,
    epoch: u64,
    generation: u64,
    permissions: u64,
}

#[derive(Default)]
struct MockHostState {
    host_id: [u8; 16],
    host_pin: [u8; 32],
    invite_token: [u8; 16],
    invite_secret: [u8; 32],
    invite_used: bool,
    clients: HashMap<[u8; 16], EnrolledClient>,
    received_edges: Vec<(u32, Edge)>,
    received_motions: Vec<(u32, Motion)>,
    received_mic_packets: Vec<Vec<u8>>,
    idr_requests: usize,
    pings_echoed: usize,
    zero_rtt_admissions: usize,
    input_lanes_opened: Vec<u32>,
}

struct MockHost {
    addr: SocketAddr,
    host_id: [u8; 16],
    host_pin: [u8; 32],
    pairing_uri: String,
    display_sdr_id: [u8; 16],
    display_hdr_id: [u8; 16],
    display_virtual_id: [u8; 16],
    state: Arc<Mutex<MockHostState>>,
    endpoint: Endpoint,
    _task: tokio::task::JoinHandle<()>,
}

impl MockHost {
    async fn start() -> Self {
        let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = cert_params.self_signed(&key_pair).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let host_pin = spki_sha256_from_cert_der(cert_der.as_ref()).unwrap();

        let provider = Arc::new(default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        tls.alpn_protocols = vec![ALPN_STREAM.to_vec(), ALPN_PAIR.to_vec()];
        tls.max_early_data_size = u32::MAX;

        let quic_tls = QuicServerConfig::try_from(tls).unwrap();
        let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_tls));
        let mut transport = TransportConfig::default();
        transport.max_concurrent_bidi_streams(VarInt::from_u32(1));
        transport.max_concurrent_uni_streams(VarInt::from_u32(8));
        transport.datagram_receive_buffer_size(Some(256 * 1024));
        transport.datagram_send_buffer_size(256 * 1024);
        transport.initial_mtu(1350);
        server_cfg.transport_config(Arc::new(transport));

        let endpoint = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();

        let host_id = [0xA1; 16];
        let token = [0xB2; 16];
        let secret = [0xC3; 32];
        let display_sdr_id = [0x10; 16];
        let display_hdr_id = [0x20; 16];
        let display_virtual_id = [0x30; 16];

        let mut frag_raw = Vec::with_capacity(97);
        frag_raw.push(1);
        frag_raw.extend_from_slice(&host_id);
        frag_raw.extend_from_slice(&token);
        frag_raw.extend_from_slice(&secret);
        frag_raw.extend_from_slice(&host_pin);
        let pairing_uri = format!(
            "sunshine://pair/v1/{}?port={}&host={}#{}",
            format_uuid(&host_id),
            addr.port(),
            URL_SAFE_NO_PAD.encode("127.0.0.1"),
            URL_SAFE_NO_PAD.encode(&frag_raw),
        );

        let state = Arc::new(Mutex::new(MockHostState {
            host_id,
            host_pin,
            invite_token: token,
            invite_secret: secret,
            ..Default::default()
        }));

        let ep = endpoint.clone();
        let st = state.clone();
        let task = tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                let st = st.clone();
                tokio::spawn(async move {
                    let connecting = match incoming.accept() {
                        Ok(c) => c,
                        Err(_) => return,
                    };
                    // Accept 0-RTT if offered, otherwise standard 1-RTT!
                    match connecting.into_0rtt() {
                        Ok((conn, zero_rtt_accepted)) => {
                            if let Err(e) = handle_connection(
                                conn,
                                Some(zero_rtt_accepted),
                                st,
                                addr.port(),
                                display_sdr_id,
                                display_hdr_id,
                                display_virtual_id,
                            )
                            .await
                            {
                                eprintln!("mock_host 0rtt conn err: {e}");
                            }
                        }
                        Err(connecting) => {
                            if let Ok(conn) = connecting.await {
                                if let Err(e) = handle_connection(
                                    conn,
                                    None,
                                    st,
                                    addr.port(),
                                    display_sdr_id,
                                    display_hdr_id,
                                    display_virtual_id,
                                )
                                .await
                                {
                                    eprintln!("mock_host 1rtt conn err: {e}");
                                }
                            }
                        }
                    }
                });
            }
        });

        Self {
            addr,
            host_id,
            host_pin,
            pairing_uri,
            display_sdr_id,
            display_hdr_id,
            display_virtual_id,
            state,
            endpoint,
            _task: task,
        }
    }
}

impl Drop for MockHost {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"shutdown");
    }
}

async fn read_env(recv: &mut quinn::RecvStream) -> Result<(Envelope, Vec<u8>), String> {
    let mut hdr = [0u8; 24];
    recv.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
    let env = Envelope::decode(&hdr).ok_or("bad env")?;
    let mut body = vec![0u8; env.payload_len as usize];
    if !body.is_empty() {
        recv.read_exact(&mut body).await.map_err(|e| e.to_string())?;
    }
    Ok((env, body))
}

async fn handle_connection(
    conn: quinn::Connection,
    zero_rtt: Option<quinn::ZeroRttAccepted>,
    state: Arc<Mutex<MockHostState>>,
    port: u16,
    display_sdr: [u8; 16],
    display_hdr: [u8; 16],
    display_virt: [u8; 16],
) -> Result<(), String> {
    let hd = conn
        .handshake_data()
        .and_then(|d| d.downcast::<HandshakeData>().ok())
        .ok_or("missing handshake data")?;
    let alpn = hd.protocol.unwrap_or_default();

    if alpn.as_slice() == ALPN_PAIR {
        return handle_pairing(conn, state).await;
    }
    if alpn.as_slice() != ALPN_STREAM {
        return Err("unknown ALPN".into());
    }

    handle_streaming(
        conn,
        zero_rtt,
        state,
        port,
        display_sdr,
        display_hdr,
        display_virt,
    )
    .await
}

async fn handle_pairing(
    conn: quinn::Connection,
    state: Arc<Mutex<MockHostState>>,
) -> Result<(), String> {
    // Allow route-verification-only connections that close without opening stream 0.
    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
        return Ok(());
    };
    let wire = recv.read_to_end(1024).await.map_err(|e| e.to_string())?;
    if !wire.starts_with(&PAIR_PREFACE) {
        conn.close(0x1001u32.into(), b"bad preface");
        return Ok(());
    }
    let after = &wire[16..];
    let proof_env = Envelope::decode(after).ok_or("bad proof env")?;
    let proof_end = 24 + proof_env.payload_len as usize;
    let proof_body = &after[24..proof_end];
    let pair_rec = &after[proof_end..];
    let pair_env = Envelope::decode(pair_rec).ok_or("bad pair env")?;
    let pair_body = &pair_rec[24..24 + pair_env.payload_len as usize];

    let mut pr = TlvReader(proof_body);
    assert_eq!(pr.expect_scalar::<1>(1).unwrap(), [1]);
    let [scheme] = pr.expect_scalar::<1>(2).unwrap();
    let spki = pr.expect_value(3, 0).unwrap().to_vec();
    let admission_hash = pr.expect_scalar::<32>(4).unwrap();
    let sig = pr.expect_value(5, 0).unwrap();
    pr.finish().unwrap();

    assert_eq!(sha256(pair_rec), admission_hash);

    let mut exporter = [0u8; 32];
    conn.export_keying_material(&mut exporter, EXPORTER_LABEL, &[])
        .unwrap();

    let (host_id, host_pin) = {
        let st = state.lock().unwrap();
        (st.host_id, st.host_pin)
    };
    let transcript = pairing_proof_transcript(
        &exporter,
        &host_id,
        &host_pin,
        scheme,
        &spki,
        &admission_hash,
    );
    verify_p256_low_s(&spki, &transcript, sig).map_err(|e| e.to_string())?;

    let mut rr = TlvReader(pair_body);
    let req_host = rr.expect_scalar::<16>(1).unwrap();
    let req_token = rr.expect_scalar::<16>(2).unwrap();
    let req_secret = rr.expect_scalar::<32>(3).unwrap();
    let _name = std::str::from_utf8(rr.expect_value(4, 0).unwrap()).unwrap();
    rr.finish().unwrap();

    let resp = {
        let mut st = state.lock().unwrap();
        if req_host != st.host_id
            || req_token != st.invite_token
            || req_secret != st.invite_secret
            || st.invite_used
        {
            let mut out = wrap_envelope(KIND_CLIENT_PROOF, FLAG_RESPONSE_OK, 0, 1, &[]);
            out.extend(wrap_envelope(KIND_PAIR, FLAG_RESPONSE_ERR, 4, 2, &[]));
            out
        } else {
            st.invite_used = true;
            let principal_id = [0xEE; 16];
            let perms = 0x19u64;
            st.clients.insert(
                principal_id,
                EnrolledClient {
                    spki,
                    epoch: 1,
                    generation: 1,
                    permissions: perms,
                },
            );
            let mut payload = Vec::new();
            put_scalar(&mut payload, 1, &principal_id);
            put_scalar(&mut payload, 2, &st.host_id);
            put_scalar(&mut payload, 3, &perms.to_be_bytes());
            put_scalar(&mut payload, 4, &1u64.to_be_bytes());
            put_scalar(&mut payload, 5, &1u64.to_be_bytes());
            put_scalar(&mut payload, 6, &[1]);
            let mut out = wrap_envelope(KIND_CLIENT_PROOF, FLAG_RESPONSE_OK, 0, 1, &[]);
            out.extend(wrap_envelope(KIND_PAIR, FLAG_RESPONSE_OK, 0, 2, &payload));
            out
        }
    };

    send.write_all(&resp).await.map_err(|e| e.to_string())?;
    send.finish().map_err(|e| e.to_string())?;
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    Ok(())
}

async fn handle_streaming(
    conn: quinn::Connection,
    zero_rtt: Option<quinn::ZeroRttAccepted>,
    state: Arc<Mutex<MockHostState>>,
    port: u16,
    display_sdr: [u8; 16],
    display_hdr: [u8; 16],
    display_virt: [u8; 16],
) -> Result<(), String> {
    let (mut send, mut recv) = conn.accept_bi().await.map_err(|e| e.to_string())?;

    let mut preface = [0u8; 16];
    recv.read_exact(&mut preface).await.map_err(|e| e.to_string())?;
    if preface != *CONTROL_PREFACE {
        conn.close(0x1001u32.into(), b"bad control preface");
        return Ok(());
    }

    let (host_id, host_pin) = {
        let st = state.lock().unwrap();
        (st.host_id, st.host_pin)
    };
    let host_caps = CAP_REALTIME_INPUT
        | CAP_AUDIO
        | CAP_MICROPHONE
        | CAP_KEYBOARD
        | CAP_SCROLL
        | CAP_POINTER
        | CAP_VIDEO_RS_FEC
        | CAP_FRAME_SCOPED_SHARDS;

    let (e1, p1) = read_env(&mut recv).await?;
    let host_hello_bytes = HostHello {
        capabilities: host_caps,
        host_id,
        max_control_payload: 65536,
        max_bulk_payload: 16_777_216,
    }
    .encode_cold_success()
    .unwrap();

    // If 0-RTT accepted and HELLO arrived first, mirror real stream-host:
    // immediately send provisional 98B SERVER_HELLO BEFORE CLIENT_PROOF arrives!
    let provisional_sent = if zero_rtt.is_some() && e1.kind == KIND_HELLO {
        send.write_all(&host_hello_bytes[24..])
            .await
            .map_err(|e| e.to_string())?;
        state.lock().unwrap().zero_rtt_admissions += 1;
        true
    } else {
        false
    };

    if let Some(zrtt) = zero_rtt {
        let _ = zrtt.await;
    }

    let (e2, p2) = read_env(&mut recv).await?;

    let ((proof_body, hello_record), hello_parsed) = match (e1.kind, e2.kind) {
        (KIND_CLIENT_PROOF, KIND_HELLO) => {
            let mut rec = e2.encode().to_vec();
            rec.extend_from_slice(&p2);
            let caps = decode_hello_request(&rec)
                .map_err(|e| format!("{e:?}"))?
                .capabilities;
            ((p1, rec), caps)
        }
        (KIND_HELLO, KIND_CLIENT_PROOF) => {
            let mut rec = e1.encode().to_vec();
            rec.extend_from_slice(&p1);
            let caps = decode_hello_request(&rec)
                .map_err(|e| format!("{e:?}"))?
                .capabilities;
            ((p2, rec), caps)
        }
        _ => {
            conn.close(0x1001u32.into(), b"bad admission order");
            return Ok(());
        }
    };

    let mut pr = TlvReader(&proof_body);
    assert_eq!(pr.expect_scalar::<1>(1).unwrap(), [1]);
    let principal_id = pr.expect_scalar::<16>(2).unwrap();
    let epoch = u64::from_be_bytes(pr.expect_scalar::<8>(3).unwrap());
    let obs_gen = u64::from_be_bytes(pr.expect_scalar::<8>(4).unwrap());
    let adm_hash = pr.expect_scalar::<32>(5).unwrap();
    let sig = pr.expect_value(6, 0).unwrap();
    pr.finish().unwrap();

    let hello_hash = sha256(&hello_record);
    assert_eq!(adm_hash, hello_hash);

    let client = state
        .lock()
        .unwrap()
        .clients
        .get(&principal_id)
        .cloned()
        .ok_or("unknown principal")?;
    assert_eq!(epoch, client.epoch);

    let mut exporter = [0u8; 32];
    conn.export_keying_material(&mut exporter, EXPORTER_LABEL, &[])
        .unwrap();
    let transcript = streaming_proof_transcript(
        &exporter,
        STREAMING_MINOR,
        &host_id,
        &host_pin,
        &principal_id,
        epoch,
        obs_gen,
        CREDENTIAL_SCHEME_P256,
        &client.spki,
        &hello_hash,
    );
    verify_p256_low_s(&client.spki, &transcript, sig).map_err(|e| e.to_string())?;

    if provisional_sent {
        // Only send the remaining 24-byte CLIENT_PROOF ACK!
        send.write_all(&host_hello_bytes[..24])
            .await
            .map_err(|e| e.to_string())?;
    } else {
        send.write_all(&host_hello_bytes)
            .await
            .map_err(|e| e.to_string())?;
    }

    let negotiated = hello_parsed & host_caps;
    let active_wire = Arc::new(AtomicU32::new(0));
    let next_wire = Arc::new(AtomicU32::new(100));
    let mut active_session: Option<[u8; 16]> = None;
    let mut pending_rep: Option<([u8; 16], [u8; 16], u32, u16, u16, u8, u16)> = None;
    let mut media_task: Option<tokio::task::JoinHandle<()>> = None;

    // Spawn uni input stream acceptor
    let input_conn = conn.clone();
    let input_state = state.clone();
    let _uni_task = tokio::spawn(async move {
        while let Ok(mut uni) = input_conn.accept_uni().await {
            let st = input_state.clone();
            tokio::spawn(async move {
                let mut lane_buf = [0u8; 16];
                if uni.read_exact(&mut lane_buf).await.is_err() {
                    return;
                }
                let Some(lane) = Lane::decode(&lane_buf) else {
                    return;
                };
                if lane.kind != 0x11 {
                    return;
                }
                st.lock().unwrap().input_lanes_opened.push(lane.wire_id);
                loop {
                    let mut env_buf = [0u8; 24];
                    if uni.read_exact(&mut env_buf).await.is_err() {
                        break;
                    }
                    let Some(env) = Envelope::decode(&env_buf) else {
                        break;
                    };
                    let mut frame = Vec::with_capacity(24 + env.payload_len as usize);
                    frame.extend_from_slice(&env_buf);
                    frame.resize(24 + env.payload_len as usize, 0);
                    if uni.read_exact(&mut frame[24..]).await.is_err() {
                        break;
                    }
                    if let Some(edge) = decode_reliable(&frame) {
                        st.lock().unwrap().received_edges.push(edge);
                    }
                }
            });
        }
    });

    // Spawn datagram receiver for ch 5 motion & ch 8 microphone
    let dg_conn = conn.clone();
    let dg_state = state.clone();
    let dg_wire = active_wire.clone();
    let _dg_task = tokio::spawn(async move {
        while let Ok(pkt) = dg_conn.read_datagram().await {
            let wire = dg_wire.load(Ordering::Acquire);
            if wire == 0 {
                continue;
            }
            if pkt.first() == Some(&5) {
                if let Some(m) = decode_motion(wire, &pkt) {
                    dg_state.lock().unwrap().received_motions.push(m);
                }
            } else if pkt.first() == Some(&MICROPHONE_CHANNEL) {
                if let Ok(h) = DatagramHeader::decode(&pkt) {
                    if h.session_wire_id == wire && h.sequence != 0 {
                        dg_state
                            .lock()
                            .unwrap()
                            .received_mic_packets
                            .push(pkt[HEADER_LEN..].to_vec());
                    }
                }
            }
        }
    });

    let build_proposal = |sess_id: [u8; 16], wire: u32, w: u16, h: u16, range: u8, codec: u16| -> Vec<u8> {
        let mut video = Vec::new();
        put_scalar(&mut video, 1, &codec.to_be_bytes());
        put_scalar(&mut video, 2, &(if codec == CODEC_HEVC { if range == 1 { 2u16 } else { 1u16 } } else { 100u16 }).to_be_bytes());
        put_scalar(&mut video, 3, &[if range == 1 { 10 } else { 8 }]);
        put_scalar(&mut video, 4, &[0]);
        put_scalar(&mut video, 5, &[range]);
        put_scalar(&mut video, 6, &w.to_be_bytes());
        put_scalar(&mut video, 7, &h.to_be_bytes());
        put_scalar(&mut video, 8, &60u32.to_be_bytes());
        put_scalar(&mut video, 9, &1u32.to_be_bytes());
        put_scalar(&mut video, 10, &15000u32.to_be_bytes());
        put_scalar(&mut video, 11, &[20u8]);
        put_scalar(&mut video, 12, &1u32.to_be_bytes());
        put_scalar(&mut video, 13, &[0u8]);
        put_scalar(&mut video, 14, &[20u8]);

        let mut body = Vec::new();
        put_scalar(&mut body, 1, &sess_id);
        put_scalar(&mut body, 2, &wire.to_be_bytes());
        put_scalar(&mut body, 3, &1u32.to_be_bytes());
        put_scalar(&mut body, 4, &1192u16.to_be_bytes());
        put_scalar(&mut body, 5, &1152u16.to_be_bytes());
        put_scalar(&mut body, 6, &video);
        body
    };

    let parse_start = |payload: &[u8]| -> ([u8; 16], u16, u16, u8, u16) {
        let mut r = TlvReader(payload);
        let did = r.expect_scalar::<16>(1).unwrap();
        let _rev = u64::from_be_bytes(r.expect_scalar::<8>(2).unwrap());
        let w = u16::from_be_bytes(r.expect_scalar::<2>(3).unwrap());
        let h = u16::from_be_bytes(r.expect_scalar::<2>(4).unwrap());
        let _fn = r.expect_scalar::<4>(5).unwrap();
        let _fd = r.expect_scalar::<4>(6).unwrap();
        let _br = r.expect_scalar::<4>(7).unwrap();
        let mut first_codec = CODEC_H264;
        let mut got = false;
        while r.peek_id() == Some(8) {
            let c = u16::from_be_bytes(r.expect_value(8, 1).unwrap().try_into().unwrap());
            if !got {
                first_codec = c;
                got = true;
            }
        }
        let [range] = r.expect_scalar::<1>(9).unwrap();
        let [_chroma] = r.expect_scalar::<1>(10).unwrap();
        r.finish().unwrap();
        (did, w, h, range, if range == 1 { CODEC_HEVC } else { first_codec })
    };

    let spawn_media = |conn: quinn::Connection, wire: u32, shard: u16| -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut packetizer = VideoPacketizer::new(wire, 1, 1, shard)
                .unwrap()
                .with_fec(20)
                .unwrap();
            let mut audio_enc = TestOpusStereoEncoder::new();
            let mut audio_data_seq = 0u32;
            let mut audio_par_seq = 0u32;

            for frame_idx in 0..4u32 {
                let is_key = frame_idx == 0;
                let mut au = vec![0x5Au8; 3200];
                au[..5].copy_from_slice(&[0, 0, 0, 1, if is_key { 0x65 } else { 0x41 }]);
                let pkts: Vec<_> = packetizer.packetize(au, is_key).unwrap().collect();
                for (i, p) in pkts.into_iter().enumerate() {
                    // Inject 1 lost shard on frame 0 to test real over-QUIC RS FEC recovery!
                    if frame_idx == 0 && i == 1 {
                        continue;
                    }
                    let _ = conn.send_datagram(p.into());
                }

                // Also send one 4+2 RS-FEC audio block (dropping 2 shards to test RS recovery!).
                let pcm: [i16; 1920] = std::array::from_fn(|k| {
                    let s = (frame_idx as usize) * 960 + k / 2;
                    (3000.0 * (std::f64::consts::TAU * 440.0 * s as f64 / 48000.0).sin()) as i16
                });
                let mut enc_pkts = [[0u8; 1150]; 4];
                let mut lens = [0usize; 4];
                for j in 0..4 {
                    let sl: &[i16; 480] = pcm[j * 480..(j + 1) * 480].try_into().unwrap();
                    lens[j] = audio_enc.encode_5ms(sl, &mut enc_pkts[j]);
                }
                let size = (2 + lens.iter().max().unwrap()).next_multiple_of(16);
                let sample = u64::from(frame_idx) * 960;
                let header_len = 36;
                let mut ap: [Vec<u8>; 6] = std::array::from_fn(|j| {
                    let par = j >= 4;
                    let seq = if par {
                        let s = audio_par_seq;
                        audio_par_seq += 1;
                        s
                    } else {
                        let s = audio_data_seq;
                        audio_data_seq += 1;
                        s
                    };
                    let mut p = vec![0u8; header_len + size];
                    p[..16].copy_from_slice(
                        &DatagramHeader {
                            channel: if par { 4 } else { 3 },
                            flags: 0,
                            session_wire_id: wire,
                            media_epoch: 0,
                            sequence: seq,
                        }
                        .encode(),
                    );
                    p[16..36].copy_from_slice(
                        &AudioHeader {
                            block: frame_idx,
                            row: j as u16,
                            size: size as u16,
                            sample,
                        }
                        .encode(),
                    );
                    if !par {
                        p[36..38].copy_from_slice(&(lens[j] as u16).to_be_bytes());
                        p[38..38 + lens[j]].copy_from_slice(&enc_pkts[j][..lens[j]]);
                    }
                    p
                });
                let (d, pr) = ap.split_at_mut(4);
                for (j, prow) in pr.iter_mut().enumerate() {
                    for (i, drow) in d.iter().enumerate() {
                        add_parity_row(&mut prow[header_len..], &drow[header_len..], 2, j, i);
                    }
                }
                for (j, p) in ap.into_iter().enumerate() {
                    if frame_idx == 0 && (j == 0 || j == 3) {
                        continue; // drop 2 shards on block 0!
                    }
                    let _ = conn.send_datagram(p.into());
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
    };

    // Main control loop
    while let Ok((env, payload)) = read_env(&mut recv).await {
        if env.flags == FLAG_RESPONSE_OK && env.kind == KIND_PING {
            state.lock().unwrap().pings_echoed += 1;
            continue;
        }
        let reply = match env.kind {
            KIND_HOST_INFO => {
                let mut body = Vec::new();
                put_scalar(&mut body, 1, &host_id);
                put_scalar(&mut body, 2, b"Mock Linux stream-host");
                put_scalar(&mut body, 3, b"0.1.0");
                put_scalar(&mut body, 4, &port.to_be_bytes());
                put_scalar(&mut body, 5, &negotiated.to_be_bytes());
                put_scalar(&mut body, 6, &1u32.to_be_bytes());
                put_scalar(&mut body, 7, &1u32.to_be_bytes());
                put_scalar(&mut body, 8, &client.permissions.to_be_bytes());
                put_scalar(&mut body, 9, &client.generation.to_be_bytes());
                put_scalar(&mut body, 10, &[1]);
                wrap_envelope(KIND_HOST_INFO, FLAG_RESPONSE_OK, STATUS_OK, env.correlation, &body)
            }
            KIND_DISPLAY_LIST | KIND_DISPLAY_LIST_EXTENDED => {
                let ext = if env.kind == KIND_DISPLAY_LIST_EXTENDED {
                    let mut r = TlvReader(&payload);
                    let offered = u64::from_be_bytes(r.expect_scalar::<8>(1).unwrap());
                    r.finish().unwrap();
                    offered & (EXT_CURSOR | EXT_VIRTUAL_DISPLAY)
                } else {
                    0
                };
                let mut body = Vec::new();
                put_scalar(&mut body, 1, &1u64.to_be_bytes());
                let make_disp = |id: [u8; 16], name: &str, w: u32, h: u32, hz: u32, flags: u32| {
                    let mut d = Vec::new();
                    put_scalar(&mut d, 1, &id);
                    put_scalar(&mut d, 2, name.as_bytes());
                    put_scalar(&mut d, 3, &w.to_be_bytes());
                    put_scalar(&mut d, 4, &h.to_be_bytes());
                    put_scalar(&mut d, 5, &hz.to_be_bytes());
                    put_scalar(&mut d, 6, &1u32.to_be_bytes());
                    put_scalar(&mut d, 7, &0i32.to_be_bytes());
                    put_scalar(&mut d, 8, &0i32.to_be_bytes());
                    put_scalar(&mut d, 9, &flags.to_be_bytes());
                    d
                };
                put_repeated(&mut body, 2, &make_disp(display_sdr, "DP-1", 1920, 1080, 60, 1 | 4));
                put_repeated(&mut body, 2, &make_disp(display_hdr, "DP-2 HDR", 3840, 2160, 120, 2 | 4));
                if ext & EXT_VIRTUAL_DISPLAY != 0 {
                    put_repeated(
                        &mut body,
                        2,
                        &make_disp(display_virt, "Artemis virtual display", 0, 0, 0, 8),
                    );
                }
                if env.kind == KIND_DISPLAY_LIST_EXTENDED {
                    put_scalar(&mut body, 3, &ext.to_be_bytes());
                }
                wrap_envelope(env.kind, FLAG_RESPONSE_OK, STATUS_OK, env.correlation, &body)
            }
            KIND_START => {
                let (_did, w, h, range, codec) = parse_start(&payload);
                let wire = next_wire.fetch_add(1, Ordering::Relaxed);
                let sess_id = [wire as u8; 16];
                active_session = Some(sess_id);
                active_wire.store(wire, Ordering::Release);
                let body = build_proposal(sess_id, wire, w, h, range, codec);
                wrap_envelope(KIND_START, FLAG_RESPONSE_OK, STATUS_OK, env.correlation, &body)
            }
            KIND_READY => {
                let mut r = TlvReader(&payload);
                let _sid = r.expect_scalar::<16>(1).unwrap();
                let wire = u32::from_be_bytes(r.expect_scalar::<4>(2).unwrap());
                let _ep = r.expect_scalar::<4>(3).unwrap();
                let _dg = r.expect_scalar::<2>(4).unwrap();
                let shard = u16::from_be_bytes(r.expect_scalar::<2>(5).unwrap());
                let _au = r.expect_scalar::<4>(6).unwrap();
                r.finish().unwrap();

                let ack = wrap_envelope(KIND_READY, FLAG_RESPONSE_OK, STATUS_OK, env.correlation, &[]);
                send.write_all(&ack).await.map_err(|e| e.to_string())?;

                // Send a host->client CURSOR_UPDATE (with 2x2 BGRA shape) + host->client PING!
                let mut cur = Vec::new();
                cur.extend_from_slice(&wire.to_be_bytes());
                cur.extend_from_slice(&1920u32.to_be_bytes());
                cur.extend_from_slice(&1080u32.to_be_bytes());
                cur.extend_from_slice(&640i32.to_be_bytes());
                cur.extend_from_slice(&360i32.to_be_bytes());
                cur.extend_from_slice(&24u16.to_be_bytes());
                cur.extend_from_slice(&24u16.to_be_bytes());
                cur.extend_from_slice(&2i32.to_be_bytes());
                cur.extend_from_slice(&2i32.to_be_bytes());
                cur.extend_from_slice(&2u16.to_be_bytes());
                cur.extend_from_slice(&2u16.to_be_bytes());
                cur.extend_from_slice(&[255u8; 16]);
                let cur_frame = wrap_envelope(KIND_CURSOR_UPDATE, FLAG_NOTIFICATION, 0, 0, &cur);
                let _ = send.write_all(&cur_frame).await;

                let mut ping_p = Vec::new();
                put_scalar(&mut ping_p, 1, b"ping-token");
                let ping_frame = wrap_envelope(KIND_PING, FLAG_REQUEST, 0, 99, &ping_p);
                let _ = send.write_all(&ping_frame).await;

                if let Some(t) = media_task.take() {
                    t.abort();
                }
                media_task = Some(spawn_media(conn.clone(), wire, shard));
                continue;
            }
            KIND_PREPARE_REPLACEMENT => {
                let mut r = TlvReader(&payload);
                let pred_sid = r.expect_scalar::<16>(1).unwrap();
                let _pred_wire = u32::from_be_bytes(r.expect_scalar::<4>(2).unwrap());
                let succ_start = r.expect_value(3, 0).unwrap();
                r.finish().unwrap();
                if active_session != Some(pred_sid) {
                    wrap_envelope(KIND_PREPARE_REPLACEMENT, FLAG_RESPONSE_ERR, STATUS_CONFLICT, env.correlation, &[])
                } else {
                    let (_did, w, h, range, codec) = parse_start(succ_start);
                    let wire = next_wire.fetch_add(1, Ordering::Relaxed);
                    let succ_sid = [wire as u8; 16];
                    let rep_id = [0x99; 16];
                    pending_rep = Some((rep_id, succ_sid, wire, w, h, range, codec));
                    let prop = build_proposal(succ_sid, wire, w, h, range, codec);
                    let mut body = Vec::new();
                    put_scalar(&mut body, 1, &rep_id);
                    put_scalar(&mut body, 2, &prop);
                    put_scalar(&mut body, 3, &15_000u32.to_be_bytes());
                    wrap_envelope(KIND_PREPARE_REPLACEMENT, FLAG_RESPONSE_OK, STATUS_OK, env.correlation, &body)
                }
            }
            KIND_COMMIT_REPLACEMENT => {
                let mut r = TlvReader(&payload);
                let rep_id = r.expect_scalar::<16>(1).unwrap();
                let pred_sid = r.expect_scalar::<16>(2).unwrap();
                let succ_ready = r.expect_value(3, 0).unwrap();
                r.finish().unwrap();
                if let Some((expected_rep, succ_sid, succ_wire, _, _, _, _)) = pending_rep.take() {
                    if expected_rep == rep_id && active_session == Some(pred_sid) {
                        let mut rr = TlvReader(succ_ready);
                        let _ = rr.expect_scalar::<16>(1).unwrap();
                        let _ = rr.expect_scalar::<4>(2).unwrap();
                        let _ = rr.expect_scalar::<4>(3).unwrap();
                        let _ = rr.expect_scalar::<2>(4).unwrap();
                        let shard = u16::from_be_bytes(rr.expect_scalar::<2>(5).unwrap());
                        let _ = rr.expect_scalar::<4>(6).unwrap();
                        rr.finish().unwrap();

                        active_session = Some(succ_sid);
                        active_wire.store(succ_wire, Ordering::Release);
                        let ack = wrap_envelope(KIND_COMMIT_REPLACEMENT, FLAG_RESPONSE_OK, STATUS_OK, env.correlation, &[]);
                        send.write_all(&ack).await.map_err(|e| e.to_string())?;
                        if let Some(t) = media_task.take() {
                            t.abort();
                        }
                        media_task = Some(spawn_media(conn.clone(), succ_wire, shard));
                        continue;
                    }
                }
                wrap_envelope(KIND_COMMIT_REPLACEMENT, FLAG_RESPONSE_ERR, STATUS_CONFLICT, env.correlation, &[])
            }
            KIND_CANCEL_REPLACEMENT => {
                pending_rep = None;
                wrap_envelope(KIND_CANCEL_REPLACEMENT, FLAG_RESPONSE_OK, STATUS_OK, env.correlation, &[])
            }
            KIND_REQUEST_IDR => {
                state.lock().unwrap().idr_requests += 1;
                let mut body = Vec::new();
                put_scalar(&mut body, 1, &[1u8]);
                wrap_envelope(KIND_REQUEST_IDR, FLAG_RESPONSE_OK, STATUS_OK, env.correlation, &body)
            }
            KIND_STOP => {
                let mut r = TlvReader(&payload);
                let sid = r.expect_scalar::<16>(1).unwrap();
                r.finish().unwrap();
                if active_session == Some(sid) {
                    active_session = None;
                    active_wire.store(0, Ordering::Release);
                    if let Some(t) = media_task.take() {
                        t.abort();
                    }
                    wrap_envelope(KIND_STOP, FLAG_RESPONSE_OK, STATUS_OK, env.correlation, &[])
                } else {
                    wrap_envelope(KIND_STOP, FLAG_RESPONSE_ERR, STATUS_NOT_FOUND, env.correlation, &[])
                }
            }
            _ => wrap_envelope(env.kind, FLAG_RESPONSE_ERR, STATUS_UNSUPPORTED, env.correlation, &[]),
        };
        send.write_all(&reply).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

struct TestObserver {
    frames: AtomicUsize,
    audio_blocks: AtomicUsize,
    cursors: AtomicUsize,
    profiles: Mutex<Vec<(u32, NegotiatedVideoProfile)>>,
    notify_frame: Notify,
    notify_audio: Notify,
    notify_cursor: Notify,
}

impl TestObserver {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            frames: AtomicUsize::new(0),
            audio_blocks: AtomicUsize::new(0),
            cursors: AtomicUsize::new(0),
            profiles: Mutex::new(Vec::new()),
            notify_frame: Notify::new(),
            notify_audio: Notify::new(),
            notify_cursor: Notify::new(),
        })
    }
}

impl SessionObserver for TestObserver {
    fn on_state(&self, _state: u32, _code: u64, _detail: &str) {}
    fn on_video_profile(&self, wire_id: u32, profile: NegotiatedVideoProfile) {
        self.profiles.lock().unwrap().push((wire_id, profile));
    }
    fn on_video_frame(&self, _frame: &DecodedVideoFrame) {
        self.frames.fetch_add(1, Ordering::Relaxed);
        self.notify_frame.notify_waiters();
    }
    fn on_audio_pcm(&self, _block: &DecodedAudioBlock) {
        self.audio_blocks.fetch_add(1, Ordering::Relaxed);
        self.notify_audio.notify_waiters();
    }
    fn on_cursor(&self, _cursor: &CursorUpdateMsg) {
        self.cursors.fetch_add(1, Ordering::Relaxed);
        self.notify_cursor.notify_waiters();
    }
    fn on_route_ready(&self, _route_index: i32, _host: &str, _port: u16) {}
}

fn make_test_signer() -> (Vec<u8>, SignFn) {
    let sk = Arc::new(SigningKey::random(&mut OsRng));
    let spki = sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
    let signer: SignFn = Arc::new(move |msg: &[u8]| {
        let sig: P256Signature = sk.sign(msg);
        Ok(sig.to_der().as_bytes().to_vec())
    });
    (spki, signer)
}

#[tokio::test]
async fn end_to_end_pair_stream_fec_switch_input_mic_migration_and_0rtt() {
    let host = MockHost::start().await;
    VolatileTicketStore::global().clear_host(&host.host_id);
    let (spki, signer) = make_test_signer();

    // 1. Pairing succeeds with valid invitation and low-S P-256 signature.
    let pair_res = pair_with_host(
        &host.pairing_uri,
        None,
        None,
        "MacBook Pro",
        &spki,
        signer.clone(),
    )
    .await
    .expect("pairing must succeed");
    assert_eq!(pair_res.host_id, host.host_id);
    assert_eq!(pair_res.credential_epoch, 1);
    assert_eq!(pair_res.permissions, 0x19);

    // 2. Route verification succeeds for valid pin and rejects wrong pin.
    verify_host_route("127.0.0.1", host.addr.port(), host.host_pin)
        .await
        .expect("valid pin route verify");
    let mut bad_pin = host.host_pin;
    bad_pin[0] ^= 0xff;
    assert!(
        verify_host_route("127.0.0.1", host.addr.port(), bad_pin)
            .await
            .is_err()
    );

    // 3. Connect with Happy-Eyeballs route racing (route 0 unreachable, route 1 valid!).
    let obs = TestObserver::new();
    let params = ConnectParams {
        routes: vec![
            RouteSpec {
                host: "127.0.0.1".into(),
                port: 1, // unreachable
            },
            RouteSpec {
                host: "127.0.0.1".into(),
                port: host.addr.port(),
            },
        ],
        host_id: host.host_id,
        host_pin: host.host_pin,
        principal_id: pair_res.principal_id,
        credential_epoch: pair_res.credential_epoch,
        observed_auth_generation: pair_res.auth_generation,
        client_spki: spki.clone(),
        enable_0rtt: true,
        enable_audio: true,
        enable_mic: true,
        enable_input: true,
        software_version: "StreamClient-macOS/0.1.0".into(),
        signer: signer.clone(),
    };
    let session = StreamSession::connect(params.clone(), obs.clone())
        .await
        .expect("raced streaming connect");
    assert_eq!(session.active_route_index(), 1);

    // 4. Fetch HOST_INFO and DISPLAY_LIST_EXTENDED (with cursor & virtual display).
    let info = session.fetch_host_info().await.unwrap();
    assert_eq!(info.name, "Mock Linux stream-host");
    let catalog = session.fetch_displays().await.unwrap();
    assert_eq!(catalog.displays.len(), 3);
    assert!(catalog.displays.iter().any(|d| d.display_id == host.display_virtual_id && (d.flags & 8) != 0));
    assert_eq!(catalog.selected_extensions, EXT_CURSOR | EXT_VIRTUAL_DISPLAY);

    // 5. START + READY on SDR physical display.
    let (_prop, profile) = session
        .start_stream(
            host.display_sdr_id,
            catalog.catalog_revision,
            VideoRequestConfig {
                width: 1920,
                height: 1080,
                fps_num: 60,
                fps_den: 1,
                bitrate_kbps: 15_000,
                prefer_hevc: true,
                hdr10: false,
            },
        )
        .await
        .expect("start SDR stream");
    assert_eq!(profile.codec, CODEC_HEVC);

    // Wait for FEC-recovered video frames, FEC-recovered audio blocks, and cursor update!
    tokio::time::timeout(Duration::from_secs(3), async {
        while obs.frames.load(Ordering::Relaxed) < 4
            || obs.audio_blocks.load(Ordering::Relaxed) < 4
            || obs.cursors.load(Ordering::Relaxed) < 1
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("receive video, audio, and cursor");

    let stats = session.stats();
    assert!(stats.video_fec_recovered >= 1, "expected video RS FEC recovery");
    assert!(stats.audio_fec_recovered >= 2, "expected audio 4+2 RS FEC recovery");

    // 6. Send keyboard, pointer move, button, scroll, and microphone PCM.
    assert!(session.send_key(7, 0xe0, true, 0));
    assert!(session.send_key(7, 0x04, true, 1));
    assert!(session.send_pointer_move(32768, 16384));
    assert!(session.send_pointer_button(32768, 16384, 3, true));
    assert!(session.send_scroll(Some((32768, 16384)), 120, 0));
    let mic_pcm: [i16; 960] = std::array::from_fn(|i| ((i as i16).wrapping_mul(17)) % 2000);
    assert!(session.send_mic_pcm(mic_pcm));

    // 7. Live UDP rebind / QUIC path migration mid-stream!
    session.force_rebind_for_migration().expect("UDP rebind");
    session.request_idr().await.expect("RPC after migration");

    // 8. Seamless display switch to HDR10 display (PREPARE -> COMMIT_REPLACEMENT)!
    let (_prop2, hdr_profile) = session
        .switch_display(
            host.display_hdr_id,
            catalog.catalog_revision,
            VideoRequestConfig {
                width: 3840,
                height: 2160,
                fps_num: 120,
                fps_den: 1,
                bitrate_kbps: 40_000,
                prefer_hevc: true,
                hdr10: true,
            },
        )
        .await
        .expect("seamless HDR display switch");
    assert_eq!(hdr_profile.codec, CODEC_HEVC);
    assert_eq!(hdr_profile.bit_depth, 10);
    assert_eq!(hdr_profile.dynamic_range, 1);

    // Wait for frames & new input lane on switched display
    tokio::time::timeout(Duration::from_secs(3), async {
        while obs.frames.load(Ordering::Relaxed) < 8 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("receive frames after seamless switch");

    // Verify host received PING echo, IDR, inputs, mic, and 2 input lanes!
    tokio::time::sleep(Duration::from_millis(100)).await;
    {
        let st = host.state.lock().unwrap();
        assert!(st.pings_echoed >= 1, "host PING should be echoed");
        assert!(st.idr_requests >= 1, "IDR request should arrive");
        assert!(st.received_edges.len() >= 4, "reliable input edges should arrive");
        assert!(!st.received_motions.is_empty(), "channel 5 pointer motion should arrive");
        assert!(!st.received_mic_packets.is_empty(), "channel 8 mic Opus should arrive");
        assert!(st.input_lanes_opened.len() >= 2, "new uni input lane should open after switch");
    }

    // 9. Clean STOP & disconnect, then reconnect with 0-RTT ticket resumption!
    session.stop_stream().await.expect("stop stream");
    session.disconnect();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let params_0rtt = ConnectParams {
        routes: vec![RouteSpec {
            host: "127.0.0.1".into(),
            port: host.addr.port(),
        }],
        ..params
    };
    let obs2 = TestObserver::new();
    let session2 = StreamSession::connect(params_0rtt, obs2)
        .await
        .expect("0-RTT resumed connect");
    assert!(session2.is_resumed_0rtt(), "expected 0-RTT session resumption");
    assert!(
        host.state.lock().unwrap().zero_rtt_admissions >= 1,
        "mock host should have served HELLO_FIRST provisional 0-RTT path"
    );
    session2.disconnect();
}
