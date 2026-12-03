//! Async QUIC transport, pairing, route verification, Happy-Eyeballs route racing,
//! 0-RTT & cold streaming admission, control RPC multiplexing, seamless display
//! replacement, reliable/realtime input dispatch, microphone uplink, and UDP rebind migration.

use crate::media::{AudioPipeline, DecodedAudioBlock, DecodedVideoFrame, MicPipeline, VideoPipeline, make_video_limits_check};
use crate::protocol::{
    ALPN_PAIR, ALPN_STREAM, CAP_AUDIO, CAP_FRAME_SCOPED_SHARDS, CAP_KEYBOARD, CAP_MICROPHONE,
    CAP_POINTER, CAP_REALTIME_INPUT, CAP_SCROLL, CAP_VIDEO_RS_FEC, CREDENTIAL_SCHEME_P256,
    CursorUpdateMsg, DEFAULT_MAX_VIDEO_AU_BYTES, DisplayListResponse, EXPORTER_LABEL, EXT_CURSOR,
    EXT_VIRTUAL_DISPLAY, FLAG_NOTIFICATION, FLAG_REQUEST, FLAG_RESPONSE_ERR, FLAG_RESPONSE_OK,
    HostInfo, KIND_CANCEL_REPLACEMENT, KIND_COMMIT_REPLACEMENT,
    KIND_CURSOR_UPDATE, KIND_DISPLAY_LIST, KIND_DISPLAY_LIST_EXTENDED, KIND_HOST_INFO, KIND_PING,
    KIND_PREPARE_REPLACEMENT, KIND_READY, KIND_REQUEST_IDR, KIND_START, KIND_STOP,
    NegotiatedVideoProfile, PairingResult, ProtocolError, STATUS_OK, STATUS_UNSUPPORTED,
    StartProposal, VideoRequestConfig, decode_admission_pair, decode_cursor_update,
    decode_display_list, decode_host_info, decode_pairing_response, decode_prepare_replacement,
    decode_start_proposal, encode_cancel_replacement_payload, encode_cold_admission_wire,
    encode_commit_replacement_payload, encode_display_list_extended_payload, encode_early_hello,
    encode_motion_pointer, encode_pair_client_proof, encode_pair_request, encode_pairing_wire,
    encode_prepare_replacement_payload, encode_ready_payload, encode_reliable_button,
    encode_reliable_input_lane_preface, encode_reliable_key, encode_reliable_scroll,
    encode_request_idr_payload, encode_start_payload, encode_stop_payload,
    encode_streaming_client_proof, normalize_p256_der_signature, pairing_proof_transcript,
    parse_pairing_uri, sha256, streaming_proof_transcript, validate_p256_spki, verify_p256_low_s,
    wrap_envelope,
};
use crate::tls::{
    ConnectionTicketAdapter, TicketKey, VolatileTicketStore, build_pair_client_config,
    build_stream_client_config,
};
use quinn::crypto::rustls::HandshakeData;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use stream_wire::hello::{CONTROL_PREFACE, STREAMING_MINOR};
use stream_wire::reliable::Envelope;
use tokio::net::lookup_host;
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(8);
const ROUTE_STAGGER: Duration = Duration::from_millis(150);

pub type SignFn = Arc<dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync>;

#[derive(Clone, Debug)]
pub struct RouteSpec {
    pub host: String,
    pub port: u16,
}

#[derive(Clone)]
pub struct ConnectParams {
    pub routes: Vec<RouteSpec>,
    pub host_id: [u8; 16],
    pub host_pin: [u8; 32],
    pub principal_id: [u8; 16],
    pub credential_epoch: u64,
    pub observed_auth_generation: u64,
    pub client_spki: Vec<u8>,
    pub enable_0rtt: bool,
    pub enable_audio: bool,
    pub enable_mic: bool,
    pub enable_input: bool,
    pub software_version: String,
    pub signer: SignFn,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SessionStats {
    pub rtt_ms: f64,
    pub dgram_max_size: u16,
    pub video_frames_received: u64,
    pub video_fec_recovered: u64,
    pub video_idr_requests: u64,
    pub audio_blocks_emitted: u64,
    pub audio_fec_recovered: u64,
    pub audio_concealed: u64,
    pub mic_packets_sent: u64,
    pub is_resumed_0rtt: bool,
    pub active_route_index: i32,
    pub negotiated_caps: u64,
    pub selected_extensions: u64,
    pub permissions: u64,
}

pub trait SessionObserver: Send + Sync + 'static {
    fn on_state(&self, state: u32, code: u64, detail: &str);
    fn on_video_profile(&self, wire_id: u32, profile: NegotiatedVideoProfile);
    fn on_video_frame(&self, frame: &DecodedVideoFrame);
    fn on_audio_pcm(&self, block: &DecodedAudioBlock);
    fn on_cursor(&self, cursor: &CursorUpdateMsg);
    fn on_route_ready(&self, route_index: i32, host: &str, port: u16);
}

fn bind_udp_for(peer: SocketAddr, bound_if: Option<u32>) -> Result<UdpSocket, String> {
    let bind_addr = if peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("UDP bind {bind_addr}: {e}"))?;
    sock.set_nonblocking(true)
        .map_err(|e| format!("UDP nonblocking: {e}"))?;
    #[cfg(target_os = "macos")]
    if let Some(if_index) = bound_if {
        use std::os::fd::AsRawFd;
        const IP_BOUND_IF: libc::c_int = 25;
        const IPV6_BOUND_IF: libc::c_int = 125;
        let (level, opt) = if peer.is_ipv4() {
            (libc::IPPROTO_IP, IP_BOUND_IF)
        } else {
            (libc::IPPROTO_IPV6, IPV6_BOUND_IF)
        };
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                level,
                opt,
                (&if_index as *const u32).cast::<libc::c_void>(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(format!(
                "setsockopt BOUND_IF({if_index}) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = bound_if;
    Ok(sock)
}

fn probe_routed_local_ip(peer: SocketAddr, bound_if: Option<u32>) -> Result<IpAddr, String> {
    let sock = bind_udp_for(peer, bound_if)?;
    sock.connect(peer)
        .map_err(|e| format!("UDP route probe {peer}: {e}"))?;
    sock.local_addr()
        .map(|a| a.ip())
        .map_err(|e| format!("UDP local_addr: {e}"))
}

/// On macOS, proxy TUN adapters (SingBox/Clash/Surge) often hijack `0.0.0.0/1` + `128.0.0.0/1`
/// through `utun*` and apply `protocol: quic -> block` rules. When a non-loopback, non-CGNAT
/// peer routes onto a `utun*` interface, return the active physical `en*` interface index so we
/// can bind directly via `IP_BOUND_IF` (and fall back to unbound if the host is truly VPN-only).
#[cfg(target_os = "macos")]
fn preferred_tun_bypass_if(peer: SocketAddr) -> Option<u32> {
    if peer.ip().is_loopback() {
        return None;
    }
    if let IpAddr::V4(v4) = peer.ip() {
        // Never bypass Tailscale / CGNAT (100.64.0.0/10) or RFC1918 TUN subnets explicitly routed.
        let o = v4.octets();
        if o[0] == 100 && (64..=127).contains(&o[1]) {
            return None;
        }
    }
    let routed_ip = probe_routed_local_ip(peer, None).ok()?;
    let want_v4 = peer.is_ipv4();

    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return None;
    }

    let mut routed_on_utun = false;
    let mut physical_candidates: Vec<(String, u32)> = Vec::new();
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let sa_family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
        let ip_opt: Option<IpAddr> = match sa_family {
            libc::AF_INET => {
                let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                Some(IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(
                    sin.sin_addr.s_addr,
                ))))
            }
            libc::AF_INET6 => {
                let sin6 = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                Some(IpAddr::V6(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
            }
            _ => None,
        };
        let Some(ip) = ip_opt else { continue };
        if ip == routed_ip && name.starts_with("utun") {
            routed_on_utun = true;
        }
        let flags = ifa.ifa_flags as i32;
        let up_running = (flags & (libc::IFF_UP | libc::IFF_RUNNING)) == (libc::IFF_UP | libc::IFF_RUNNING);
        if up_running && name.starts_with("en") && ip.is_ipv4() == want_v4 {
            let usable = match ip {
                IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_loopback() && !v4.is_unspecified(),
                IpAddr::V6(v6) => !v6.is_unicast_link_local() && !v6.is_loopback() && !v6.is_unspecified(),
            };
            if usable {
                let idx = unsafe { libc::if_nametoindex(ifa.ifa_name) };
                if idx != 0 && !physical_candidates.iter().any(|(_, i)| *i == idx) {
                    physical_candidates.push((name, idx));
                }
            }
        }
    }
    unsafe { libc::freeifaddrs(ifap) };

    if !routed_on_utun {
        return None;
    }
    physical_candidates.sort_by(|a, b| a.0.cmp(&b.0));
    physical_candidates.first().map(|(_, idx)| *idx)
}

#[cfg(not(target_os = "macos"))]
fn preferred_tun_bypass_if(_peer: SocketAddr) -> Option<u32> {
    None
}

async fn resolve_route(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let addrs: Vec<SocketAddr> = lookup_host((host, port))
        .await
        .map_err(|e| format!("DNS resolve {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no addresses resolved for {host}:{port}"));
    }
    Ok(addrs)
}

fn verify_alpn(conn: &Connection, expected: &[u8]) -> Result<(), String> {
    let hd = conn
        .handshake_data()
        .and_then(|d| d.downcast::<HandshakeData>().ok())
        .ok_or_else(|| "missing TLS handshake data".to_owned())?;
    if hd.protocol.as_deref() != Some(expected) {
        return Err(format!("unexpected ALPN: {:?}", hd.protocol));
    }
    Ok(())
}

fn export_auth_key(conn: &Connection) -> Result<[u8; 32], String> {
    let mut exporter = [0u8; 32];
    conn.export_keying_material(&mut exporter, EXPORTER_LABEL, &[])
        .map_err(|_| "TLS export_keying_material failed".to_owned())?;
    Ok(exporter)
}

fn sign_and_verify_low_s(
    signer: &SignFn,
    client_spki: &[u8],
    transcript: &[u8],
) -> Result<Vec<u8>, String> {
    let raw_sig = signer(transcript)?;
    let der = normalize_p256_der_signature(&raw_sig).map_err(|e| e.to_string())?;
    verify_p256_low_s(client_spki, transcript, &der).map_err(|e| e.to_string())?;
    Ok(der)
}

async fn read_envelope(recv: &mut RecvStream) -> Result<(Envelope, Vec<u8>), String> {
    let mut hdr = [0u8; Envelope::SIZE];
    recv.read_exact(&mut hdr)
        .await
        .map_err(|e| format!("control read header: {e}"))?;
    let env = Envelope::decode(&hdr).ok_or_else(|| "invalid SQM1 envelope header".to_owned())?;
    if env.payload_len as usize > crate::protocol::MAX_CONTROL_PAYLOAD {
        return Err(format!("oversized control payload: {}", env.payload_len));
    }
    let mut payload = vec![0u8; env.payload_len as usize];
    if !payload.is_empty() {
        recv.read_exact(&mut payload)
            .await
            .map_err(|e| format!("control read payload: {e}"))?;
    }
    Ok((env, payload))
}

/// Complete one-shot sunshine-pair/1 pairing handshake against a host.
pub async fn pair_with_host(
    uri: &str,
    host_override: Option<&str>,
    port_override: Option<u16>,
    client_name: &str,
    client_spki: &[u8],
    signer: SignFn,
) -> Result<PairingResult, String> {
    let inv = parse_pairing_uri(uri).map_err(|e| e.to_string())?;
    validate_p256_spki(client_spki).map_err(|e| e.to_string())?;

    let host = host_override
        .filter(|s| !s.trim().is_empty())
        .or(inv.host_hint.as_deref())
        .ok_or_else(|| "host address is required (missing in URI and override)".to_owned())?;
    let port = port_override.filter(|&p| p != 0).unwrap_or(inv.port);

    let addrs = resolve_route(host, port).await?;
    let peer = addrs[0];
    let preferred_if = preferred_tun_bypass_if(peer);
    let mut attempts: Vec<Option<u32>> = Vec::with_capacity(2);
    if let Some(idx) = preferred_if {
        attempts.push(Some(idx));
    }
    attempts.push(None);

    let mut conn_opt = None;
    let mut last_err = String::from("pairing QUIC handshake timed out");
    for bound_if in attempts {
        let sock = bind_udp_for(peer, bound_if)?;
        let mut endpoint = Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            sock,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| format!("quinn endpoint: {e}"))?;
        endpoint.set_default_client_config(build_pair_client_config(inv.host_pin)?);

        match timeout(
            HANDSHAKE_TIMEOUT,
            endpoint.connect(peer, host).map_err(|e| e.to_string())?,
        )
        .await
        {
            Ok(Ok(conn)) => {
                conn_opt = Some(conn);
                break;
            }
            Ok(Err(e)) => last_err = format!("pairing QUIC connect failed: {e}"),
            Err(_) => last_err = "pairing QUIC handshake timed out".to_owned(),
        }
    }
    let conn = conn_opt.ok_or(last_err)?;

    verify_alpn(&conn, ALPN_PAIR)?;
    let mut exporter = export_auth_key(&conn)?;

    let pair_req = encode_pair_request(&inv.host_id, &inv.token, &inv.secret, client_name)
        .map_err(|e| e.to_string())?;
    let admission_hash = sha256(&pair_req);
    let transcript = pairing_proof_transcript(
        &exporter,
        &inv.host_id,
        &inv.host_pin,
        CREDENTIAL_SCHEME_P256,
        client_spki,
        &admission_hash,
    );
    exporter.fill(0);

    let signature = sign_and_verify_low_s(&signer, client_spki, &transcript)?;
    let proof_rec = encode_pair_client_proof(
        CREDENTIAL_SCHEME_P256,
        client_spki,
        &admission_hash,
        &signature,
    );
    let wire = encode_pairing_wire(&proof_rec, &pair_req);

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("open pairing stream 0: {e}"))?;
    send.write_all(&wire)
        .await
        .map_err(|e| format!("write pairing wire: {e}"))?;
    send.finish()
        .map_err(|e| format!("finish pairing stream 0: {e}"))?;

    let response = timeout(
        Duration::from_secs(5),
        recv.read_to_end(1024),
    )
    .await
    .map_err(|_| "pairing response timed out".to_owned())?
    .map_err(|e| format!("read pairing response: {e}"))?;

    conn.close(0u32.into(), b"paired");
    decode_pairing_response(&response, &inv.host_id).map_err(|e| e.to_string())
}

/// Authenticate an added or edited route against an existing host pin using sunshine-pair/1 TLS only.
pub async fn verify_host_route(host: &str, port: u16, host_pin: [u8; 32]) -> Result<(), String> {
    if port == 0 {
        return Err("port must be 1..=65535".to_owned());
    }
    let addrs = resolve_route(host, port).await?;
    let peer = addrs[0];
    let preferred_if = preferred_tun_bypass_if(peer);
    let mut attempts: Vec<Option<u32>> = Vec::with_capacity(2);
    if let Some(idx) = preferred_if {
        attempts.push(Some(idx));
    }
    attempts.push(None);

    let mut conn_opt = None;
    let mut last_err = String::from("route verification timed out");
    for bound_if in attempts {
        let sock = bind_udp_for(peer, bound_if)?;
        let mut endpoint = Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            sock,
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|e| format!("quinn endpoint: {e}"))?;
        endpoint.set_default_client_config(build_pair_client_config(host_pin)?);

        match timeout(
            HANDSHAKE_TIMEOUT,
            endpoint.connect(peer, host).map_err(|e| e.to_string())?,
        )
        .await
        {
            Ok(Ok(conn)) => {
                conn_opt = Some(conn);
                break;
            }
            Ok(Err(e)) => last_err = format!("route verification failed: {e}"),
            Err(_) => last_err = "route verification timed out".to_owned(),
        }
    }
    let conn = conn_opt.ok_or(last_err)?;
    verify_alpn(&conn, ALPN_PAIR)?;
    conn.close(0u32.into(), b"verified");
    Ok(())
}

struct AdmittedConnection {
    route_index: usize,
    route: RouteSpec,
    peer_addr: SocketAddr,
    local_ip: IpAddr,
    endpoint: Endpoint,
    conn: Connection,
    control_send: SendStream,
    control_recv: RecvStream,
    negotiated_caps: u64,
    is_resumed_0rtt: bool,
}

async fn connect_single_route(
    route_index: usize,
    route: RouteSpec,
    params: ConnectParams,
    allow_0rtt: bool,
    client_caps: u64,
) -> Result<AdmittedConnection, String> {
    let addrs = resolve_route(&route.host, route.port).await?;
    let peer = addrs[0];
    let bound_if = preferred_tun_bypass_if(peer);
    let local_ip = probe_routed_local_ip(peer, bound_if).unwrap_or(if peer.is_ipv4() {
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
    });
    let sock = bind_udp_for(peer, bound_if)?;
    let endpoint = Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        sock,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| format!("quinn endpoint: {e}"))?;

    let ticket_key = TicketKey {
        host_id: params.host_id,
        host_pin: params.host_pin,
        principal_id: params.principal_id,
        credential_epoch: params.credential_epoch,
        spki_digest: sha256(&params.client_spki),
    };
    let ticket_adapter =
        ConnectionTicketAdapter::new(ticket_key, VolatileTicketStore::global().clone(), allow_0rtt);
    let can_try_0rtt = allow_0rtt && ticket_adapter.has_offered_ticket();
    // Always keep TLS early_data enabled when 0-RTT is configured so cold connections
    // store 0-RTT-capable tickets & QUIC transport parameters for the next reconnect.
    let cfg = build_stream_client_config(params.host_pin, ticket_adapter.clone(), params.enable_0rtt)?;

    let early_hello_with_preface = encode_early_hello(client_caps, &params.software_version)
        .map_err(|e| e.to_string())?;
    let hello_only = early_hello_with_preface
        .strip_prefix(CONTROL_PREFACE)
        .ok_or_else(|| "missing CONTROL_PREFACE".to_owned())?;
    let hello_hash = sha256(hello_only);

    let connecting = endpoint
        .connect_with(cfg, peer, &route.host)
        .map_err(|e| format!("quinn connect_with: {e}"))?;

    let (conn, send, mut recv, is_resumed_0rtt) = if can_try_0rtt {
        match connecting.into_0rtt() {
            Ok((conn, zero_rtt_accepted)) => {
                // Send CONTROL_PREFACE || CLIENT_HELLO in 0-RTT (without FIN!).
                let (mut send, recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| format!("open 0-RTT stream 0: {e}"))?;
                send.write_all(&early_hello_with_preface)
                    .await
                    .map_err(|e| format!("write 0-RTT early hello: {e}"))?;

                let accepted = timeout(HANDSHAKE_TIMEOUT, zero_rtt_accepted)
                    .await
                    .map_err(|_| "0-RTT handshake timed out".to_owned())?;
                verify_alpn(&conn, ALPN_STREAM)?;

                let mut exporter = export_auth_key(&conn)?;
                let transcript = streaming_proof_transcript(
                    &exporter,
                    STREAMING_MINOR,
                    &params.host_id,
                    &params.host_pin,
                    &params.principal_id,
                    params.credential_epoch,
                    params.observed_auth_generation,
                    CREDENTIAL_SCHEME_P256,
                    &params.client_spki,
                    &hello_hash,
                );
                exporter.fill(0);
                let sig = sign_and_verify_low_s(&params.signer, &params.client_spki, &transcript)?;
                let proof = encode_streaming_client_proof(
                    &params.principal_id,
                    params.credential_epoch,
                    params.observed_auth_generation,
                    &hello_hash,
                    &sig,
                );
                // Write CLIENT_PROOF in 1-RTT after early hello!
                send.write_all(&proof)
                    .await
                    .map_err(|e| format!("write 1-RTT proof after early hello: {e}"))?;
                (conn, send, recv, accepted)
            }
            Err(connecting) => {
                let conn = timeout(HANDSHAKE_TIMEOUT, connecting)
                    .await
                    .map_err(|_| "streaming QUIC handshake timed out".to_owned())?
                    .map_err(|e| format!("streaming QUIC connect failed: {e}"))?;
                verify_alpn(&conn, ALPN_STREAM)?;
                let (send, recv) = write_cold_admission(
                    &conn,
                    &params,
                    &hello_hash,
                    &early_hello_with_preface,
                )
                .await?;
                (conn, send, recv, false)
            }
        }
    } else {
        let conn = timeout(HANDSHAKE_TIMEOUT, connecting)
            .await
            .map_err(|_| "streaming QUIC handshake timed out".to_owned())?
            .map_err(|e| format!("streaming QUIC connect failed: {e}"))?;
        verify_alpn(&conn, ALPN_STREAM)?;
        let (send, recv) = write_cold_admission(
            &conn,
            &params,
            &hello_hash,
            &early_hello_with_preface,
        )
        .await?;
        (conn, send, recv, false)
    };

    // Read both admission responses (PROOF_FIRST or HELLO_FIRST).
    let (e1, p1) = timeout(Duration::from_secs(5), read_envelope(&mut recv))
        .await
        .map_err(|_| "admission response 1 timed out".to_owned())??;
    let (e2, p2) = timeout(Duration::from_secs(5), read_envelope(&mut recv))
        .await
        .map_err(|_| "admission response 2 timed out".to_owned())??;
    let hello = decode_admission_pair(e1, &p1, e2, &p2, &params.host_id)
        .map_err(|e| e.to_string())?;

    // Admission succeeded! Allow deferred session tickets to commit into volatile memory.
    ticket_adapter.mark_admitted();
    let negotiated_caps = client_caps & hello.host_capabilities;

    Ok(AdmittedConnection {
        route_index,
        route,
        peer_addr: peer,
        local_ip,
        endpoint,
        conn,
        control_send: send,
        control_recv: recv,
        negotiated_caps,
        is_resumed_0rtt: is_resumed_0rtt || hello.was_hello_first_0rtt,
    })
}

async fn write_cold_admission(
    conn: &Connection,
    params: &ConnectParams,
    hello_hash: &[u8; 32],
    early_hello_with_preface: &[u8],
) -> Result<(SendStream, RecvStream), String> {
    let mut exporter = export_auth_key(conn)?;
    let transcript = streaming_proof_transcript(
        &exporter,
        STREAMING_MINOR,
        &params.host_id,
        &params.host_pin,
        &params.principal_id,
        params.credential_epoch,
        params.observed_auth_generation,
        CREDENTIAL_SCHEME_P256,
        &params.client_spki,
        hello_hash,
    );
    exporter.fill(0);
    let sig = sign_and_verify_low_s(&params.signer, &params.client_spki, &transcript)?;
    let proof = encode_streaming_client_proof(
        &params.principal_id,
        params.credential_epoch,
        params.observed_auth_generation,
        hello_hash,
        &sig,
    );
    let wire = encode_cold_admission_wire(&proof, early_hello_with_preface)
        .map_err(|e| e.to_string())?;
    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("open stream 0: {e}"))?;
    send.write_all(&wire)
        .await
        .map_err(|e| format!("write cold admission: {e}"))?;
    Ok((send, recv))
}

/// Happy-Eyeballs route racing across up to 8 routes (max 2 concurrent slots, 150 ms stagger).
async fn race_routes(params: ConnectParams, client_caps: u64) -> Result<AdmittedConnection, String> {
    if params.routes.is_empty() {
        return Err("no routes configured for host".to_owned());
    }
    if params.routes.len() == 1 {
        return connect_single_route(
            0,
            params.routes[0].clone(),
            params.clone(),
            params.enable_0rtt,
            client_caps,
        )
        .await;
    }

    let (tx, mut rx) = mpsc::channel::<(usize, Result<AdmittedConnection, String>)>(params.routes.len());
    let mut handles: Vec<JoinHandle<()>> = Vec::new();
    let total = params.routes.len().min(8);

    let spawn_attempt = |idx: usize,
                         allow_0rtt: bool,
                         tx: mpsc::Sender<(usize, Result<AdmittedConnection, String>)>,
                         params: ConnectParams| {
        let route = params.routes[idx].clone();
        tokio::spawn(async move {
            let res = connect_single_route(idx, route, params, allow_0rtt, client_caps).await;
            let _ = tx.send((idx, res)).await;
        })
    };

    // Slot 0 starts immediately (with 0-RTT if enabled).
    handles.push(spawn_attempt(0, params.enable_0rtt, tx.clone(), params.clone()));
    let mut next_idx = 1usize;
    let mut inflight = 1usize;
    let mut last_err = String::from("all routes failed");

    // Wait up to ROUTE_STAGGER before launching slot 1 (1-RTT only per Android design).
    let stagger_deadline = tokio::time::sleep(ROUTE_STAGGER);
    tokio::pin!(stagger_deadline);
    let mut stagger_fired = false;

    loop {
        if inflight == 0 && next_idx >= total {
            return Err(last_err);
        }
        tokio::select! {
            _ = &mut stagger_deadline, if !stagger_fired && next_idx < total => {
                stagger_fired = true;
                handles.push(spawn_attempt(next_idx, false, tx.clone(), params.clone()));
                next_idx += 1;
                inflight += 1;
            }
            Some((_idx, res)) = rx.recv() => {
                inflight -= 1;
                match res {
                    Ok(admitted) => {
                        for h in handles {
                            h.abort();
                        }
                        return Ok(admitted);
                    }
                    Err(e) => {
                        last_err = e;
                        if next_idx < total && inflight < 2 {
                            handles.push(spawn_attempt(next_idx, false, tx.clone(), params.clone()));
                            next_idx += 1;
                            inflight += 1;
                        }
                    }
                }
            }
        }
    }
}

struct ActiveMedia {
    session_id: [u8; 16],
    wire_id: u32,
    video: VideoPipeline,
    audio: Option<AudioPipeline>,
}

struct MediaState {
    active: Option<ActiveMedia>,
    prepared: Option<ActiveMedia>,
    retired_wires: HashSet<u32>,
}

enum InputCommand {
    OpenLane { wire_id: u32 },
    CloseLane,
    Reliable(Vec<u8>),
    Motion { seq: u32, x: u16, y: u16 },
    MicPcm([i16; 960]),
    SetMicBitrate(i32),
}

struct StatsCounters {
    video_frames: AtomicU64,
    video_fec: AtomicU64,
    video_idr: AtomicU64,
    audio_blocks: AtomicU64,
    audio_fec: AtomicU64,
    audio_concealed: AtomicU64,
    mic_sent: AtomicU64,
    selected_extensions: AtomicU64,
    permissions: AtomicU64,
    dgram_max: AtomicU32,
}

impl Default for StatsCounters {
    fn default() -> Self {
        Self {
            video_frames: AtomicU64::new(0),
            video_fec: AtomicU64::new(0),
            video_idr: AtomicU64::new(0),
            audio_blocks: AtomicU64::new(0),
            audio_fec: AtomicU64::new(0),
            audio_concealed: AtomicU64::new(0),
            mic_sent: AtomicU64::new(0),
            selected_extensions: AtomicU64::new(0),
            permissions: AtomicU64::new(0),
            dgram_max: AtomicU32::new(0),
        }
    }
}

pub struct StreamSession {
    endpoint: Endpoint,
    conn: Connection,
    peer_addr: SocketAddr,
    local_ip: StdMutex<IpAddr>,
    route_index: i32,
    is_resumed_0rtt: bool,
    negotiated_caps: u64,
    control_send: Arc<Mutex<SendStream>>,
    pending_rpcs: Arc<Mutex<HashMap<u64, oneshot::Sender<(Envelope, Vec<u8>)>>>>,
    next_corr: AtomicU64,
    media: Arc<StdMutex<MediaState>>,
    input_tx: mpsc::Sender<InputCommand>,
    input_seq: AtomicU32,
    idr_tx: mpsc::UnboundedSender<()>,
    stats: Arc<StatsCounters>,
    observer: Arc<dyn SessionObserver>,
    closed: Arc<AtomicBool>,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
}

impl StreamSession {
    pub async fn connect(
        params: ConnectParams,
        observer: Arc<dyn SessionObserver>,
    ) -> Result<Arc<Self>, String> {
        validate_p256_spki(&params.client_spki).map_err(|e| e.to_string())?;
        observer.on_state(1 /* CONNECTING */, 0, "connecting");

        let mut client_caps = CAP_FRAME_SCOPED_SHARDS | CAP_VIDEO_RS_FEC;
        if params.enable_audio {
            client_caps |= CAP_AUDIO;
        }
        if params.enable_input {
            client_caps |= CAP_REALTIME_INPUT | CAP_KEYBOARD | CAP_POINTER | CAP_SCROLL;
        }
        if params.enable_mic && params.enable_input {
            client_caps |= CAP_MICROPHONE;
        }

        let admitted = race_routes(params, client_caps).await?;
        let dgram_max = admitted.conn.max_datagram_size().unwrap_or(1200) as u32;

        observer.on_route_ready(
            admitted.route_index as i32,
            &admitted.route.host,
            admitted.route.port,
        );
        observer.on_state(2 /* ADMITTED */, 0, "admitted");

        let control_send = Arc::new(Mutex::new(admitted.control_send));
        let pending_rpcs: Arc<Mutex<HashMap<u64, oneshot::Sender<(Envelope, Vec<u8>)>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let media = Arc::new(StdMutex::new(MediaState {
            active: None,
            prepared: None,
            retired_wires: HashSet::new(),
        }));
        let stats = Arc::new(StatsCounters::default());
        stats.dgram_max.store(dgram_max, Ordering::Relaxed);
        let closed = Arc::new(AtomicBool::new(false));
        let (input_tx, input_rx) = mpsc::channel::<InputCommand>(256);
        let (idr_tx, idr_rx) = mpsc::unbounded_channel::<()>();

        let session = Arc::new(Self {
            endpoint: admitted.endpoint,
            conn: admitted.conn,
            peer_addr: admitted.peer_addr,
            local_ip: StdMutex::new(admitted.local_ip),
            route_index: admitted.route_index as i32,
            is_resumed_0rtt: admitted.is_resumed_0rtt,
            negotiated_caps: admitted.negotiated_caps,
            control_send: control_send.clone(),
            pending_rpcs: pending_rpcs.clone(),
            next_corr: AtomicU64::new(3),
            media: media.clone(),
            input_tx,
            input_seq: AtomicU32::new(0),
            idr_tx,
            stats: stats.clone(),
            observer: observer.clone(),
            closed: closed.clone(),
            tasks: StdMutex::new(Vec::new()),
        });

        let mut tasks = Vec::new();
        tasks.push(spawn_control_reader(
            admitted.control_recv,
            control_send,
            pending_rpcs,
            observer.clone(),
            closed.clone(),
        ));
        tasks.push(spawn_datagram_reader(
            session.conn.clone(),
            media,
            session.idr_tx.clone(),
            stats.clone(),
            observer.clone(),
            closed.clone(),
        ));
        tasks.push(spawn_input_mic_writer(
            session.conn.clone(),
            input_rx,
            stats.clone(),
        ));
        tasks.push(spawn_idr_worker(Arc::downgrade(&session), idr_rx));
        *session.tasks.lock().unwrap() = tasks;

        Ok(session)
    }

    pub fn negotiated_caps(&self) -> u64 {
        self.negotiated_caps
    }

    pub fn is_resumed_0rtt(&self) -> bool {
        self.is_resumed_0rtt
    }

    pub fn active_route_index(&self) -> i32 {
        self.route_index
    }

    fn next_input_seq(&self) -> u32 {
        loop {
            let cur = self.input_seq.load(Ordering::Relaxed);
            let next = cur.wrapping_add(1);
            let next = if next == 0 { 1 } else { next };
            if self
                .input_seq
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return next;
            }
        }
    }

    async fn rpc(&self, kind: u16, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        let corr = self.next_corr.fetch_add(1, Ordering::Relaxed);
        let frame = wrap_envelope(kind, FLAG_REQUEST, STATUS_OK, corr, payload);
        let (tx, rx) = oneshot::channel();
        self.pending_rpcs.lock().await.insert(corr, tx);
        {
            let mut send = self.control_send.lock().await;
            if send.write_all(&frame).await.is_err() {
                self.pending_rpcs.lock().await.remove(&corr);
                return Err(ProtocolError::InvalidFraming("control stream write failed"));
            }
        }
        let (env, body) = timeout(CONTROL_TIMEOUT, rx)
            .await
            .map_err(|_| ProtocolError::InvalidFraming("control RPC timed out"))?
            .map_err(|_| ProtocolError::InvalidFraming("control stream closed"))?;

        if env.kind != kind || env.correlation != corr {
            return Err(ProtocolError::InvalidFraming("mismatched RPC response"));
        }
        if env.flags == FLAG_RESPONSE_ERR {
            return Err(ProtocolError::ControlStatus(env.status));
        }
        if env.flags != FLAG_RESPONSE_OK || env.status != STATUS_OK {
            return Err(ProtocolError::InvalidFraming("unexpected RPC response flags/status"));
        }
        Ok(body)
    }

    pub async fn fetch_host_info(&self) -> Result<HostInfo, String> {
        let body = self.rpc(KIND_HOST_INFO, &[]).await.map_err(|e| e.to_string())?;
        let info = decode_host_info(&body).map_err(|e| e.to_string())?;
        self.stats.permissions.store(info.permissions, Ordering::Relaxed);
        Ok(info)
    }

    pub async fn fetch_displays(&self) -> Result<DisplayListResponse, String> {
        let offered = EXT_CURSOR | EXT_VIRTUAL_DISPLAY;
        let ext_payload = encode_display_list_extended_payload(offered);
        match self.rpc(KIND_DISPLAY_LIST_EXTENDED, &ext_payload).await {
            Ok(body) => {
                let list = decode_display_list(&body, true).map_err(|e| e.to_string())?;
                self.stats
                    .selected_extensions
                    .store(list.selected_extensions, Ordering::Relaxed);
                Ok(list)
            }
            Err(ProtocolError::ControlStatus(STATUS_UNSUPPORTED)) => {
                let body = self
                    .rpc(KIND_DISPLAY_LIST, &[])
                    .await
                    .map_err(|e| e.to_string())?;
                decode_display_list(&body, false).map_err(|e| e.to_string())
            }
            Err(e) => Err(e.to_string()),
        }
    }

    fn build_media(&self, proposal: &StartProposal) -> Result<(ActiveMedia, u16, u16), String> {
        let live_dgram = self.conn.max_datagram_size().unwrap_or(1200);
        self.stats
            .dgram_max
            .store(live_dgram.min(u16::MAX as usize) as u32, Ordering::Relaxed);
        let (datagram, shard) =
            make_video_limits_check(live_dgram, proposal.max_complete_datagram, proposal.max_video_shard);
        let allow_parity = self.negotiated_caps & CAP_VIDEO_RS_FEC != 0;
        let video = VideoPipeline::new(
            proposal.wire_id,
            proposal.media_epoch,
            datagram,
            shard,
            DEFAULT_MAX_VIDEO_AU_BYTES as usize,
            proposal.profile,
            allow_parity,
        )?;
        let audio = if self.negotiated_caps & CAP_AUDIO != 0 {
            Some(AudioPipeline::new(proposal.wire_id, datagram)?)
        } else {
            None
        };
        Ok((
            ActiveMedia {
                session_id: proposal.session_id,
                wire_id: proposal.wire_id,
                video,
                audio,
            },
            datagram,
            shard,
        ))
    }

    pub async fn start_stream(
        &self,
        display_id: [u8; 16],
        catalog_revision: u64,
        cfg: VideoRequestConfig,
    ) -> Result<(StartProposal, NegotiatedVideoProfile), String> {
        let start_payload = encode_start_payload(&display_id, catalog_revision, cfg)
            .map_err(|e| e.to_string())?;
        let proposal_bytes = self
            .rpc(KIND_START, &start_payload)
            .await
            .map_err(|e| e.to_string())?;
        let proposal = decode_start_proposal(&proposal_bytes).map_err(|e| e.to_string())?;

        let (active_media, datagram, shard) = self.build_media(&proposal)?;
        self.observer.on_video_profile(proposal.wire_id, proposal.profile);
        {
            let mut m = self.media.lock().unwrap();
            m.active = Some(active_media);
        }

        let ready_payload =
            encode_ready_payload(&proposal, datagram, shard, DEFAULT_MAX_VIDEO_AU_BYTES);
        if let Err(e) = self.rpc(KIND_READY, &ready_payload).await {
            let mut m = self.media.lock().unwrap();
            m.active = None;
            return Err(e.to_string());
        }

        // Open reliable input uni stream ONLY after READY succeeds!
        if self.negotiated_caps & CAP_REALTIME_INPUT != 0 {
            let _ = self
                .input_tx
                .send(InputCommand::OpenLane {
                    wire_id: proposal.wire_id,
                })
                .await;
        }
        self.observer.on_state(3 /* STREAMING */, 0, "streaming");
        Ok((proposal, proposal.profile))
    }

    pub async fn switch_display(
        &self,
        display_id: [u8; 16],
        catalog_revision: u64,
        cfg: VideoRequestConfig,
    ) -> Result<(StartProposal, NegotiatedVideoProfile), String> {
        let (pred_session, pred_wire) = {
            let m = self.media.lock().unwrap();
            let active = m
                .active
                .as_ref()
                .ok_or_else(|| "no active stream to switch".to_owned())?;
            (active.session_id, active.wire_id)
        };
        self.observer.on_state(4 /* SWITCHING */, 0, "switching display");

        let start_payload = encode_start_payload(&display_id, catalog_revision, cfg)
            .map_err(|e| e.to_string())?;
        let prep_payload = encode_prepare_replacement_payload(&pred_session, pred_wire, &start_payload);
        let prep_bytes = match self.rpc(KIND_PREPARE_REPLACEMENT, &prep_payload).await {
            Ok(b) => b,
            Err(e) => {
                self.observer.on_state(3 /* STREAMING */, 0, "switch failed");
                return Err(e.to_string());
            }
        };
        let prepared = decode_prepare_replacement(&prep_bytes).map_err(|e| e.to_string())?;
        let (next_media, datagram, shard) = match self.build_media(&prepared.successor) {
            Ok(v) => v,
            Err(e) => {
                let cancel = encode_cancel_replacement_payload(
                    &prepared.replacement_id,
                    &pred_session,
                    &prepared.successor.session_id,
                );
                let _ = self.rpc(KIND_CANCEL_REPLACEMENT, &cancel).await;
                self.observer.on_state(3, 0, "switch canceled");
                return Err(e);
            }
        };

        let ready_payload = encode_ready_payload(
            &prepared.successor,
            datagram,
            shard,
            DEFAULT_MAX_VIDEO_AU_BYTES,
        );
        let commit_payload = encode_commit_replacement_payload(
            &prepared.replacement_id,
            &pred_session,
            &ready_payload,
        );

        // Install dormant successor BEFORE sending COMMIT_REPLACEMENT so the first
        // successor IDR datagrams racing ahead of the control ACK are never lost.
        {
            let mut m = self.media.lock().unwrap();
            m.prepared = Some(next_media);
        }

        // Retire old input lane gracefully before committing new generation.
        let _ = self.input_tx.send(InputCommand::CloseLane).await;

        if let Err(e) = self.rpc(KIND_COMMIT_REPLACEMENT, &commit_payload).await {
            {
                let mut m = self.media.lock().unwrap();
                m.prepared = None;
            }
            let cancel = encode_cancel_replacement_payload(
                &prepared.replacement_id,
                &pred_session,
                &prepared.successor.session_id,
            );
            let _ = self.rpc(KIND_CANCEL_REPLACEMENT, &cancel).await;
            if self.negotiated_caps & CAP_REALTIME_INPUT != 0 {
                let _ = self
                    .input_tx
                    .send(InputCommand::OpenLane { wire_id: pred_wire })
                    .await;
            }
            self.observer.on_state(3, 0, "switch commit failed");
            return Err(e.to_string());
        }

        // Atomically promote prepared successor and tombstone predecessor wire_id.
        self.observer
            .on_video_profile(prepared.successor.wire_id, prepared.successor.profile);
        {
            let mut m = self.media.lock().unwrap();
            m.retired_wires.insert(pred_wire);
            if let Some(promoted) = m.prepared.take() {
                m.active = Some(promoted);
            }
        }

        if self.negotiated_caps & CAP_REALTIME_INPUT != 0 {
            let _ = self
                .input_tx
                .send(InputCommand::OpenLane {
                    wire_id: prepared.successor.wire_id,
                })
                .await;
        }
        self.observer.on_state(3 /* STREAMING */, 0, "streaming");
        Ok((prepared.successor, prepared.successor.profile))
    }

    pub async fn stop_stream(&self) -> Result<(), String> {
        let session_id = {
            let mut m = self.media.lock().unwrap();
            let Some(active) = m.active.take() else {
                return Ok(());
            };
            m.retired_wires.insert(active.wire_id);
            active.session_id
        };
        let _ = self.input_tx.send(InputCommand::CloseLane).await;
        let stop_payload = encode_stop_payload(&session_id);
        self.rpc(KIND_STOP, &stop_payload)
            .await
            .map_err(|e| e.to_string())?;
        self.observer.on_state(2 /* ADMITTED */, 0, "stopped");
        Ok(())
    }

    pub async fn request_idr(&self) -> Result<(), String> {
        let (session_id, highest_complete) = {
            let m = self.media.lock().unwrap();
            let Some(active) = m.active.as_ref() else {
                return Ok(());
            };
            (active.session_id, active.video.highest_complete_frame_id())
        };
        let payload = encode_request_idr_payload(&session_id, highest_complete, 1);
        self.rpc(KIND_REQUEST_IDR, &payload)
            .await
            .map_err(|e| e.to_string())?;
        self.stats.video_idr.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn trigger_idr(&self) -> bool {
        if let Ok(mut m) = self.media.lock() {
            if let Some(active) = m.active.as_mut() {
                active.video.force_reset_for_idr();
            }
        }
        self.idr_tx.send(()).is_ok()
    }

    pub fn send_key(&self, usage_page: u16, usage: u16, pressed: bool, modifiers: u8) -> bool {
        if self.negotiated_caps & CAP_KEYBOARD == 0 {
            return false;
        }
        let seq = self.next_input_seq();
        let Ok(frame) = encode_reliable_key(seq, usage_page, usage, pressed, modifiers) else {
            return false;
        };
        self.input_tx.try_send(InputCommand::Reliable(frame)).is_ok()
    }

    pub fn send_pointer_move(&self, x: u16, y: u16) -> bool {
        if self.negotiated_caps & CAP_POINTER == 0 {
            return false;
        }
        let seq = self.next_input_seq();
        self.input_tx
            .try_send(InputCommand::Motion { seq, x, y })
            .is_ok()
    }

    pub fn send_pointer_button(&self, x: u16, y: u16, button: u8, pressed: bool) -> bool {
        if self.negotiated_caps & CAP_POINTER == 0 {
            return false;
        }
        let seq = self.next_input_seq();
        let Ok(frame) = encode_reliable_button(seq, x, y, button, pressed) else {
            return false;
        };
        self.input_tx.try_send(InputCommand::Reliable(frame)).is_ok()
    }

    pub fn send_scroll(&self, at: Option<(u16, u16)>, vertical: i16, horizontal: i16) -> bool {
        if self.negotiated_caps & CAP_SCROLL == 0 {
            return false;
        }
        let seq = self.next_input_seq();
        let Ok(frame) = encode_reliable_scroll(seq, at, vertical, horizontal) else {
            return false;
        };
        self.input_tx.try_send(InputCommand::Reliable(frame)).is_ok()
    }

    pub fn send_mic_pcm(&self, pcm: [i16; 960]) -> bool {
        if self.negotiated_caps & CAP_MICROPHONE == 0 {
            return false;
        }
        self.input_tx.try_send(InputCommand::MicPcm(pcm)).is_ok()
    }

    pub fn set_mic_bitrate(&self, bitrate_bps: i32) -> bool {
        self.input_tx
            .try_send(InputCommand::SetMicBitrate(bitrate_bps))
            .is_ok()
    }

    /// Rebind the QUIC endpoint's UDP socket when macOS NWPathMonitor detects a route change.
    pub fn follow_route(&self) -> Result<bool, String> {
        let bound_if = preferred_tun_bypass_if(self.peer_addr);
        let next_ip = probe_routed_local_ip(self.peer_addr, bound_if)?;
        let mut current_ip = self.local_ip.lock().unwrap();
        if next_ip == *current_ip {
            return Ok(false);
        }
        let sock = bind_udp_for(self.peer_addr, bound_if)?;
        self.endpoint
            .rebind(sock)
            .map_err(|e| format!("QUIC endpoint rebind failed: {e}"))?;
        *current_ip = next_ip;
        Ok(true)
    }

    /// Force an immediate UDP socket rebind even if the local IP is identical (e.g., loopback test).
    pub fn force_rebind_for_migration(&self) -> Result<(), String> {
        let bound_if = preferred_tun_bypass_if(self.peer_addr);
        let sock = bind_udp_for(self.peer_addr, bound_if)?;
        self.endpoint
            .rebind(sock)
            .map_err(|e| format!("QUIC endpoint rebind failed: {e}"))
    }

    pub fn stats(&self) -> SessionStats {
        let dgram = self
            .conn
            .max_datagram_size()
            .unwrap_or_else(|| self.stats.dgram_max.load(Ordering::Relaxed) as usize)
            .min(u16::MAX as usize) as u16;
        SessionStats {
            rtt_ms: self.conn.rtt().as_secs_f64() * 1000.0,
            dgram_max_size: dgram,
            video_frames_received: self.stats.video_frames.load(Ordering::Relaxed),
            video_fec_recovered: self.stats.video_fec.load(Ordering::Relaxed),
            video_idr_requests: self.stats.video_idr.load(Ordering::Relaxed),
            audio_blocks_emitted: self.stats.audio_blocks.load(Ordering::Relaxed),
            audio_fec_recovered: self.stats.audio_fec.load(Ordering::Relaxed),
            audio_concealed: self.stats.audio_concealed.load(Ordering::Relaxed),
            mic_packets_sent: self.stats.mic_sent.load(Ordering::Relaxed),
            is_resumed_0rtt: self.is_resumed_0rtt,
            active_route_index: self.route_index,
            negotiated_caps: self.negotiated_caps,
            selected_extensions: self.stats.selected_extensions.load(Ordering::Relaxed),
            permissions: self.stats.permissions.load(Ordering::Relaxed),
        }
    }

    pub fn disconnect(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.conn.close(0u32.into(), b"client closed");
        let tasks = std::mem::take(&mut *self.tasks.lock().unwrap());
        for t in tasks {
            t.abort();
        }
        self.observer.on_state(0 /* DISCONNECTED */, 0, "disconnected");
    }
}

impl Drop for StreamSession {
    fn drop(&mut self) {
        self.disconnect();
    }
}

fn spawn_control_reader(
    mut recv: RecvStream,
    control_send: Arc<Mutex<SendStream>>,
    pending_rpcs: Arc<Mutex<HashMap<u64, oneshot::Sender<(Envelope, Vec<u8>)>>>>,
    observer: Arc<dyn SessionObserver>,
    closed: Arc<AtomicBool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let (env, payload) = match read_envelope(&mut recv).await {
                Ok(v) => v,
                Err(e) => {
                    pending_rpcs.lock().await.clear();
                    if !closed.swap(true, Ordering::AcqRel) {
                        observer.on_state(5 /* ERROR */, 0, &e);
                    }
                    break;
                }
            };
            if env.flags == FLAG_NOTIFICATION && env.kind == KIND_CURSOR_UPDATE {
                if let Ok(cursor) = decode_cursor_update(&payload) {
                    observer.on_cursor(&cursor);
                }
            } else if env.flags == FLAG_REQUEST && env.kind == KIND_PING {
                // Host->Client PING: echo payload verbatim.
                let reply = wrap_envelope(KIND_PING, FLAG_RESPONSE_OK, STATUS_OK, env.correlation, &payload);
                let mut send = control_send.lock().await;
                let _ = send.write_all(&reply).await;
            } else if matches!(env.flags, FLAG_RESPONSE_OK | FLAG_RESPONSE_ERR) {
                if let Some(tx) = pending_rpcs.lock().await.remove(&env.correlation) {
                    let _ = tx.send((env, payload));
                }
            }
        }
    })
}

fn spawn_datagram_reader(
    conn: Connection,
    media: Arc<StdMutex<MediaState>>,
    idr_tx: mpsc::UnboundedSender<()>,
    stats: Arc<StatsCounters>,
    observer: Arc<dyn SessionObserver>,
    closed: Arc<AtomicBool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let dgram = match conn.read_datagram().await {
                Ok(b) => b,
                Err(_) => {
                    if !closed.load(Ordering::Acquire) {
                        observer.on_state(0, 0, "datagram stream ended");
                    }
                    break;
                }
            };
            let Some(&channel) = dgram.first() else {
                continue;
            };
            let pkt_wire = dgram
                .get(4..8)
                .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
                .unwrap_or(0);
            match channel {
                1 | 2 => {
                    let step = {
                        let mut m = media.lock().unwrap();
                        let target = if m.prepared.as_ref().is_some_and(|p| p.wire_id == pkt_wire) {
                            m.prepared.as_mut()
                        } else if m.active.as_ref().is_some_and(|a| a.wire_id == pkt_wire) {
                            m.active.as_mut()
                        } else {
                            None
                        };
                        let Some(target) = target else {
                            continue;
                        };
                        target.video.push_datagram(&dgram)
                    };
                    if let Ok(step) = step {
                        if step.fec_recovered > 0 {
                            stats
                                .video_fec
                                .fetch_add(step.fec_recovered as u64, Ordering::Relaxed);
                        }
                        for frame in &step.frames {
                            stats.video_frames.fetch_add(1, Ordering::Relaxed);
                            observer.on_video_frame(frame);
                        }
                        if step.request_idr {
                            let _ = idr_tx.send(());
                        }
                    }
                }
                3 | 4 => {
                    let blocks = {
                        let mut m = media.lock().unwrap();
                        let target = if m.prepared.as_ref().is_some_and(|p| p.wire_id == pkt_wire) {
                            m.prepared.as_mut()
                        } else if m.active.as_ref().is_some_and(|a| a.wire_id == pkt_wire) {
                            m.active.as_mut()
                        } else {
                            None
                        };
                        let Some(target) = target else {
                            continue;
                        };
                        let Some(audio) = target.audio.as_mut() else {
                            continue;
                        };
                        audio.push_datagram(&dgram)
                    };
                    for block in &blocks {
                        stats.audio_blocks.fetch_add(1, Ordering::Relaxed);
                        stats
                            .audio_fec
                            .fetch_add(block.recovered_shards as u64, Ordering::Relaxed);
                        stats
                            .audio_concealed
                            .fetch_add(block.concealed_packets as u64, Ordering::Relaxed);
                        observer.on_audio_pcm(block);
                    }
                }
                _ => {}
            }
        }
    })
}

fn spawn_input_mic_writer(
    conn: Connection,
    mut rx: mpsc::Receiver<InputCommand>,
    stats: Arc<StatsCounters>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut active_wire: Option<u32> = None;
        let mut uni_stream: Option<SendStream> = None;
        let mut mic: Option<MicPipeline> = None;
        let mut mic_bitrate: i32 = 64_000;

        while let Some(cmd) = rx.recv().await {
            match cmd {
                InputCommand::OpenLane { wire_id } => {
                    if let Some(mut old) = uni_stream.take() {
                        let _ = old.finish();
                    }
                    active_wire = Some(wire_id);
                    if let Some(m) = mic.as_mut() {
                        m.reset_sequence();
                    }
                    if let Ok(mut s) = conn.open_uni().await {
                        let _ = s.set_priority(100);
                        let preface = encode_reliable_input_lane_preface(wire_id);
                        if s.write_all(&preface).await.is_ok() {
                            uni_stream = Some(s);
                        }
                    }
                }
                InputCommand::CloseLane => {
                    active_wire = None;
                    if let Some(mut old) = uni_stream.take() {
                        let _ = old.finish();
                    }
                }
                InputCommand::Reliable(frame) => {
                    if let Some(s) = uni_stream.as_mut() {
                        if s.write_all(&frame).await.is_err() {
                            uni_stream = None;
                        }
                    }
                }
                InputCommand::Motion { seq, x, y } => {
                    if let Some(wire_id) = active_wire {
                        if let Ok(pkt) = encode_motion_pointer(wire_id, seq, x, y) {
                            let _ = conn.send_datagram(pkt.to_vec().into());
                        }
                    }
                }
                InputCommand::MicPcm(pcm) => {
                    if let Some(wire_id) = active_wire {
                        if mic.is_none() {
                            mic = MicPipeline::new(mic_bitrate).ok();
                        }
                        if let Some(m) = mic.as_mut() {
                            if let Ok(dgram) = m.encode_datagram(wire_id, &pcm) {
                                if conn.send_datagram(dgram.into()).is_ok() {
                                    stats.mic_sent.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
                InputCommand::SetMicBitrate(bps) => {
                    mic_bitrate = bps.clamp(16_000, 128_000);
                    if let Some(m) = mic.as_mut() {
                        let _ = m.set_bitrate(mic_bitrate);
                    }
                }
            }
        }
    })
}

fn spawn_idr_worker(
    session: std::sync::Weak<StreamSession>,
    mut rx: mpsc::UnboundedReceiver<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while rx.recv().await.is_some() {
            // Drain coalesced duplicate triggers.
            while rx.try_recv().is_ok() {}
            let Some(sess) = session.upgrade() else {
                break;
            };
            let _ = sess.request_idr().await;
        }
    })
}
