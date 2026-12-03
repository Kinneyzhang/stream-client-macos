//! C ABI bridge matching rust/include/stream_client_core.h.

use crate::media::{DecodedAudioBlock, DecodedVideoFrame};
use crate::protocol::{
    CursorUpdateMsg, NegotiatedVideoProfile, VideoRequestConfig, normalize_p256_der_signature,
    parse_pairing_uri, sha256,
};
use crate::session::{
    ConnectParams, RouteSpec, SessionObserver, SignFn, StreamSession, pair_with_host,
    verify_host_route,
};
use crate::tls::VolatileTicketStore;
use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::{Arc, Mutex, OnceLock};

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("stream-client-core")
            .build()
            .expect("tokio runtime")
    })
}

#[repr(C)]
pub struct ScPairingInfo {
    pub host_id: [u8; 16],
    pub host_uuid: [c_char; 37],
    pub host_hint: [c_char; 256],
    pub has_host_hint: bool,
    pub port: u16,
    pub token: [u8; 16],
    pub secret: [u8; 32],
    pub host_pin: [u8; 32],
}

#[repr(C)]
pub struct ScPairingResult {
    pub principal_id: [u8; 16],
    pub host_id: [u8; 16],
    pub permissions: u64,
    pub credential_epoch: u64,
    pub auth_generation: u64,
    pub instance_visibility: u8,
}

#[repr(C)]
pub struct ScRoute {
    pub host: *const c_char,
    pub port: u16,
}

#[repr(C)]
pub struct ScHostInfo {
    pub host_id: [u8; 16],
    pub name: [c_char; 256],
    pub version: [c_char; 64],
    pub port: u16,
    pub negotiated_caps: u64,
    pub max_sessions: u32,
    pub available_sessions: u32,
    pub permissions: u64,
    pub auth_generation: u64,
    pub visibility: u8,
}

#[repr(C)]
pub struct ScDisplayInfo {
    pub display_id: [u8; 16],
    pub name: [c_char; 257],
    pub width: u32,
    pub height: u32,
    pub refresh_num: u32,
    pub refresh_den: u32,
    pub origin_x: i32,
    pub origin_y: i32,
    pub flags: u32,
}

#[repr(C)]
pub struct ScVideoConfig {
    pub width: u16,
    pub height: u16,
    pub fps_num: u32,
    pub fps_den: u32,
    pub bitrate_kbps: u32,
    pub prefer_hevc: bool,
    pub hdr10: bool,
}

#[repr(C)]
pub struct ScVideoProfile {
    pub codec: u16,
    pub profile_idc: u16,
    pub bit_depth: u8,
    pub chroma: u8,
    pub dynamic_range: u8,
    pub width: u16,
    pub height: u16,
    pub fps_num: u32,
    pub fps_den: u32,
    pub bitrate_kbps: u32,
    pub initial_fec_pct: u8,
    pub min_fec_pct: u8,
    pub max_fec_pct: u8,
    pub generation: u32,
    pub wire_id: u32,
}

#[repr(C)]
pub struct ScVideoFrame {
    pub frame_id: u32,
    pub is_key: bool,
    pub codec: u16,
    pub dynamic_range: u8,
    pub width: u16,
    pub height: u16,
    pub data: *const u8,
    pub len: usize,
}

#[repr(C)]
pub struct ScAudioBlock {
    pub sample_index: u64,
    pub pcm: *const i16,
    pub frame_count: usize,
    pub recovered_shards: usize,
    pub concealed_packets: usize,
    pub decoder_reset: bool,
}

#[repr(C)]
pub struct ScCursorUpdate {
    pub wire_id: u32,
    pub source_width: u32,
    pub source_height: u32,
    pub x: i32,
    pub y: i32,
    pub has_shape: bool,
    pub width: u16,
    pub height: u16,
    pub hot_x: i32,
    pub hot_y: i32,
    pub bitmap_width: u16,
    pub bitmap_height: u16,
    pub bgra: *const u8,
    pub bgra_len: usize,
}

#[repr(C)]
pub struct ScStats {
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

pub type ScSignCallback = unsafe extern "C" fn(
    ctx: *mut c_void,
    transcript: *const u8,
    transcript_len: usize,
    sig_out: *mut u8,
    sig_cap: usize,
    sig_len_out: *mut usize,
) -> bool;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ScEventCallbacks {
    pub on_state: Option<unsafe extern "C" fn(*mut c_void, u32, u64, *const c_char)>,
    pub on_video_profile: Option<unsafe extern "C" fn(*mut c_void, *const ScVideoProfile)>,
    pub on_video_frame: Option<unsafe extern "C" fn(*mut c_void, *const ScVideoFrame)>,
    pub on_audio_pcm: Option<unsafe extern "C" fn(*mut c_void, *const ScAudioBlock)>,
    pub on_cursor: Option<unsafe extern "C" fn(*mut c_void, *const ScCursorUpdate)>,
    pub on_route_ready: Option<unsafe extern "C" fn(*mut c_void, i32, *const c_char, u16)>,
}

struct FfiObserver {
    callbacks: ScEventCallbacks,
    ctx: usize,
}

unsafe impl Send for FfiObserver {}
unsafe impl Sync for FfiObserver {}

impl SessionObserver for FfiObserver {
    fn on_state(&self, state: u32, code: u64, detail: &str) {
        if let Some(cb) = self.callbacks.on_state {
            let cstr = CString::new(detail.replace('\0', " ")).unwrap_or_default();
            unsafe { cb(self.ctx as *mut c_void, state, code, cstr.as_ptr()) };
        }
    }

    fn on_video_profile(&self, wire_id: u32, profile: NegotiatedVideoProfile) {
        if let Some(cb) = self.callbacks.on_video_profile {
            let p = to_sc_profile(wire_id, profile);
            unsafe { cb(self.ctx as *mut c_void, &p) };
        }
    }

    fn on_video_frame(&self, frame: &DecodedVideoFrame) {
        if let Some(cb) = self.callbacks.on_video_frame {
            let f = ScVideoFrame {
                frame_id: frame.frame_id,
                is_key: frame.is_key,
                codec: frame.codec,
                dynamic_range: frame.dynamic_range,
                width: frame.width,
                height: frame.height,
                data: frame.annex_b.as_ptr(),
                len: frame.annex_b.len(),
            };
            unsafe { cb(self.ctx as *mut c_void, &f) };
        }
    }

    fn on_audio_pcm(&self, block: &DecodedAudioBlock) {
        if let Some(cb) = self.callbacks.on_audio_pcm {
            let b = ScAudioBlock {
                sample_index: block.sample_index,
                pcm: block.pcm.as_ptr(),
                frame_count: block.pcm.len() / 2,
                recovered_shards: block.recovered_shards,
                concealed_packets: block.concealed_packets,
                decoder_reset: block.decoder_reset,
            };
            unsafe { cb(self.ctx as *mut c_void, &b) };
        }
    }

    fn on_cursor(&self, cursor: &CursorUpdateMsg) {
        if let Some(cb) = self.callbacks.on_cursor {
            let (has_shape, w, h, hx, hy, bw, bh, bgra_ptr, bgra_len) = match &cursor.shape {
                Some(s) => (
                    true,
                    s.width,
                    s.height,
                    s.hot_x,
                    s.hot_y,
                    s.bitmap_width,
                    s.bitmap_height,
                    s.bgra.as_ptr(),
                    s.bgra.len(),
                ),
                None => (false, 0, 0, 0, 0, 0, 0, ptr::null(), 0),
            };
            let u = ScCursorUpdate {
                wire_id: cursor.wire_id,
                source_width: cursor.source_width,
                source_height: cursor.source_height,
                x: cursor.x,
                y: cursor.y,
                has_shape,
                width: w,
                height: h,
                hot_x: hx,
                hot_y: hy,
                bitmap_width: bw,
                bitmap_height: bh,
                bgra: bgra_ptr,
                bgra_len,
            };
            unsafe { cb(self.ctx as *mut c_void, &u) };
        }
    }

    fn on_route_ready(&self, route_index: i32, host: &str, port: u16) {
        if let Some(cb) = self.callbacks.on_route_ready {
            let cstr = CString::new(host.replace('\0', "")).unwrap_or_default();
            unsafe { cb(self.ctx as *mut c_void, route_index, cstr.as_ptr(), port) };
        }
    }
}

pub struct ScClient {
    observer: Arc<FfiObserver>,
    session: Mutex<Option<Arc<StreamSession>>>,
}

fn write_err(err_buf: *mut c_char, err_cap: usize, msg: &str) {
    if err_buf.is_null() || err_cap == 0 {
        return;
    }
    let bytes = msg.as_bytes();
    let n = bytes.len().min(err_cap - 1);
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), err_buf.cast::<u8>(), n);
        *err_buf.add(n) = 0;
    }
}

fn copy_cstr<const N: usize>(dst: &mut [c_char; N], src: &str) {
    dst.fill(0);
    let bytes = src.as_bytes();
    let n = bytes.len().min(N - 1);
    for (i, &b) in bytes[..n].iter().enumerate() {
        dst[i] = b as c_char;
    }
}

fn to_sc_profile(wire_id: u32, p: NegotiatedVideoProfile) -> ScVideoProfile {
    ScVideoProfile {
        codec: p.codec,
        profile_idc: p.profile_idc,
        bit_depth: p.bit_depth,
        chroma: p.chroma,
        dynamic_range: p.dynamic_range,
        width: p.width,
        height: p.height,
        fps_num: p.fps_num,
        fps_den: p.fps_den,
        bitrate_kbps: p.bitrate_kbps,
        initial_fec_pct: p.initial_fec_pct,
        min_fec_pct: p.min_fec_pct,
        max_fec_pct: p.max_fec_pct,
        generation: p.generation,
        wire_id,
    }
}

fn make_sign_fn(sign_ctx: *mut c_void, sign_cb: ScSignCallback) -> SignFn {
    let ctx_addr = sign_ctx as usize;
    Arc::new(move |transcript: &[u8]| {
        let mut buf = [0u8; 128];
        let mut out_len: usize = 0;
        let ok = unsafe {
            sign_cb(
                ctx_addr as *mut c_void,
                transcript.as_ptr(),
                transcript.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut out_len,
            )
        };
        if !ok || out_len == 0 || out_len > buf.len() {
            return Err("client sign callback failed".to_owned());
        }
        Ok(buf[..out_len].to_vec())
    })
}

fn read_cstr<'a>(p: *const c_char) -> Result<&'a str, String> {
    if p.is_null() {
        return Err("null C string".to_owned());
    }
    unsafe { CStr::from_ptr(p) }
        .to_str()
        .map_err(|_| "invalid UTF-8 string".to_owned())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_sha256(data: *const u8, len: usize, out: *mut u8) {
    if out.is_null() || (data.is_null() && len != 0) {
        return;
    }
    let slice = if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    };
    let digest = sha256(slice);
    unsafe { ptr::copy_nonoverlapping(digest.as_ptr(), out, 32) };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_normalize_p256_der_signature(
    sig_in: *const u8,
    sig_in_len: usize,
    sig_out: *mut u8,
    sig_out_cap: usize,
    sig_out_len: *mut usize,
) -> bool {
    if sig_in.is_null() || sig_out.is_null() || sig_out_len.is_null() {
        return false;
    }
    let input = unsafe { slice::from_raw_parts(sig_in, sig_in_len) };
    let Ok(norm) = normalize_p256_der_signature(input) else {
        return false;
    };
    if norm.len() > sig_out_cap {
        return false;
    }
    unsafe {
        ptr::copy_nonoverlapping(norm.as_ptr(), sig_out, norm.len());
        *sig_out_len = norm.len();
    }
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_parse_pairing_uri(
    uri: *const c_char,
    out_info: *mut ScPairingInfo,
    err_buf: *mut c_char,
    err_cap: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        if out_info.is_null() {
            write_err(err_buf, err_cap, "null out_info");
            return false;
        }
        let uri_str = match read_cstr(uri) {
            Ok(s) => s,
            Err(e) => {
                write_err(err_buf, err_cap, &e);
                return false;
            }
        };
        let inv = match parse_pairing_uri(uri_str) {
            Ok(v) => v,
            Err(e) => {
                write_err(err_buf, err_cap, &e.to_string());
                return false;
            }
        };
        let mut info = ScPairingInfo {
            host_id: inv.host_id,
            host_uuid: [0; 37],
            host_hint: [0; 256],
            has_host_hint: inv.host_hint.is_some(),
            port: inv.port,
            token: inv.token,
            secret: *inv.secret,
            host_pin: inv.host_pin,
        };
        copy_cstr(&mut info.host_uuid, &inv.host_uuid);
        if let Some(hint) = &inv.host_hint {
            copy_cstr(&mut info.host_hint, hint);
        }
        unsafe { out_info.write(info) };
        true
    }))
    .unwrap_or(false)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_pair(
    uri: *const c_char,
    host_override: *const c_char,
    port_override: u16,
    client_name: *const c_char,
    client_spki: *const u8,
    client_spki_len: usize,
    sign_ctx: *mut c_void,
    sign_cb: Option<ScSignCallback>,
    out_result: *mut ScPairingResult,
    err_buf: *mut c_char,
    err_cap: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(sign_cb) = sign_cb else {
            write_err(err_buf, err_cap, "null sign_cb");
            return false;
        };
        if out_result.is_null() || client_spki.is_null() {
            write_err(err_buf, err_cap, "null output or SPKI");
            return false;
        }
        let uri_str = match read_cstr(uri) {
            Ok(s) => s,
            Err(e) => {
                write_err(err_buf, err_cap, &e);
                return false;
            }
        };
        let host_ov = if host_override.is_null() {
            None
        } else {
            read_cstr(host_override).ok().filter(|s| !s.is_empty())
        };
        let name = match read_cstr(client_name) {
            Ok(s) => s,
            Err(e) => {
                write_err(err_buf, err_cap, &e);
                return false;
            }
        };
        let spki = unsafe { slice::from_raw_parts(client_spki, client_spki_len) };
        let signer = make_sign_fn(sign_ctx, sign_cb);
        let res = runtime().block_on(pair_with_host(
            uri_str,
            host_ov,
            (port_override != 0).then_some(port_override),
            name,
            spki,
            signer,
        ));
        match res {
            Ok(r) => {
                unsafe {
                    out_result.write(ScPairingResult {
                        principal_id: r.principal_id,
                        host_id: r.host_id,
                        permissions: r.permissions,
                        credential_epoch: r.credential_epoch,
                        auth_generation: r.auth_generation,
                        instance_visibility: r.instance_visibility,
                    });
                }
                true
            }
            Err(e) => {
                write_err(err_buf, err_cap, &e);
                false
            }
        }
    }))
    .unwrap_or(false)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_verify_route(
    host: *const c_char,
    port: u16,
    host_pin: *const u8,
    err_buf: *mut c_char,
    err_cap: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        if host_pin.is_null() {
            write_err(err_buf, err_cap, "null host_pin");
            return false;
        }
        let host_str = match read_cstr(host) {
            Ok(s) => s,
            Err(e) => {
                write_err(err_buf, err_cap, &e);
                return false;
            }
        };
        let mut pin = [0u8; 32];
        unsafe { ptr::copy_nonoverlapping(host_pin, pin.as_mut_ptr(), 32) };
        match runtime().block_on(verify_host_route(host_str, port, pin)) {
            Ok(()) => true,
            Err(e) => {
                write_err(err_buf, err_cap, &e);
                false
            }
        }
    }))
    .unwrap_or(false)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_new(
    callbacks: ScEventCallbacks,
    ctx: *mut c_void,
) -> *mut ScClient {
    let client = ScClient {
        observer: Arc::new(FfiObserver {
            callbacks,
            ctx: ctx as usize,
        }),
        session: Mutex::new(None),
    };
    Box::into_raw(Box::new(client))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_free(client: *mut ScClient) {
    if client.is_null() {
        return;
    }
    let client = unsafe { Box::from_raw(client) };
    if let Some(sess) = client.session.lock().unwrap().take() {
        sess.disconnect();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_connect(
    client: *mut ScClient,
    routes: *const ScRoute,
    route_count: usize,
    host_id: *const u8,
    host_pin: *const u8,
    principal_id: *const u8,
    credential_epoch: u64,
    observed_auth_generation: u64,
    client_spki: *const u8,
    client_spki_len: usize,
    enable_0rtt: bool,
    enable_audio: bool,
    enable_mic: bool,
    enable_input: bool,
    software_version: *const c_char,
    sign_ctx: *mut c_void,
    sign_cb: Option<ScSignCallback>,
    err_buf: *mut c_char,
    err_cap: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(c) = (unsafe { client.as_ref() }) else {
            write_err(err_buf, err_cap, "null client");
            return false;
        };
        let Some(sign_cb) = sign_cb else {
            write_err(err_buf, err_cap, "null sign_cb");
            return false;
        };
        if routes.is_null()
            || route_count == 0
            || host_id.is_null()
            || host_pin.is_null()
            || principal_id.is_null()
            || client_spki.is_null()
        {
            write_err(err_buf, err_cap, "null connect parameter");
            return false;
        }
        let mut route_specs = Vec::with_capacity(route_count);
        for r in unsafe { slice::from_raw_parts(routes, route_count) } {
            let Ok(h) = read_cstr(r.host) else {
                write_err(err_buf, err_cap, "invalid route host");
                return false;
            };
            route_specs.push(RouteSpec {
                host: h.to_owned(),
                port: r.port,
            });
        }
        let version = match read_cstr(software_version) {
            Ok(v) => v.to_owned(),
            Err(e) => {
                write_err(err_buf, err_cap, &e);
                return false;
            }
        };
        let mut hid = [0u8; 16];
        let mut pin = [0u8; 32];
        let mut pid = [0u8; 16];
        unsafe {
            ptr::copy_nonoverlapping(host_id, hid.as_mut_ptr(), 16);
            ptr::copy_nonoverlapping(host_pin, pin.as_mut_ptr(), 32);
            ptr::copy_nonoverlapping(principal_id, pid.as_mut_ptr(), 16);
        }
        let spki = unsafe { slice::from_raw_parts(client_spki, client_spki_len) }.to_vec();
        let params = ConnectParams {
            routes: route_specs,
            host_id: hid,
            host_pin: pin,
            principal_id: pid,
            credential_epoch,
            observed_auth_generation,
            client_spki: spki,
            enable_0rtt,
            enable_audio,
            enable_mic,
            enable_input,
            software_version: version,
            signer: make_sign_fn(sign_ctx, sign_cb),
        };
        if let Some(old) = c.session.lock().unwrap().take() {
            old.disconnect();
        }
        match runtime().block_on(StreamSession::connect(params, c.observer.clone())) {
            Ok(sess) => {
                *c.session.lock().unwrap() = Some(sess);
                true
            }
            Err(e) => {
                write_err(err_buf, err_cap, &e);
                false
            }
        }
    }))
    .unwrap_or(false)
}

fn current_session(client: *mut ScClient) -> Option<Arc<StreamSession>> {
    unsafe { client.as_ref() }?.session.lock().unwrap().clone()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_fetch_host_info(
    client: *mut ScClient,
    out_info: *mut ScHostInfo,
    err_buf: *mut c_char,
    err_cap: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(sess) = current_session(client) else {
            write_err(err_buf, err_cap, "not connected");
            return false;
        };
        if out_info.is_null() {
            write_err(err_buf, err_cap, "null out_info");
            return false;
        }
        match runtime().block_on(sess.fetch_host_info()) {
            Ok(info) => {
                let mut out = ScHostInfo {
                    host_id: info.host_id,
                    name: [0; 256],
                    version: [0; 64],
                    port: info.port,
                    negotiated_caps: info.negotiated_caps,
                    max_sessions: info.max_sessions,
                    available_sessions: info.available_sessions,
                    permissions: info.permissions,
                    auth_generation: info.auth_generation,
                    visibility: info.visibility,
                };
                copy_cstr(&mut out.name, &info.name);
                copy_cstr(&mut out.version, &info.version);
                unsafe { out_info.write(out) };
                true
            }
            Err(e) => {
                write_err(err_buf, err_cap, &e);
                false
            }
        }
    }))
    .unwrap_or(false)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_fetch_displays(
    client: *mut ScClient,
    out_catalog_revision: *mut u64,
    out_selected_extensions: *mut u64,
    out_displays: *mut ScDisplayInfo,
    max_displays: usize,
    out_count: *mut usize,
    err_buf: *mut c_char,
    err_cap: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(sess) = current_session(client) else {
            write_err(err_buf, err_cap, "not connected");
            return false;
        };
        if out_catalog_revision.is_null()
            || out_selected_extensions.is_null()
            || out_count.is_null()
            || (max_displays > 0 && out_displays.is_null())
        {
            write_err(err_buf, err_cap, "null output parameter");
            return false;
        }
        match runtime().block_on(sess.fetch_displays()) {
            Ok(resp) => {
                let n = resp.displays.len().min(max_displays);
                let out_slice = if n == 0 {
                    &mut []
                } else {
                    unsafe { slice::from_raw_parts_mut(out_displays, n) }
                };
                for (dst, src) in out_slice.iter_mut().zip(resp.displays.iter().take(n)) {
                    let mut rec = ScDisplayInfo {
                        display_id: src.display_id,
                        name: [0; 257],
                        width: src.width,
                        height: src.height,
                        refresh_num: src.refresh_num,
                        refresh_den: src.refresh_den,
                        origin_x: src.origin_x,
                        origin_y: src.origin_y,
                        flags: src.flags,
                    };
                    copy_cstr(&mut rec.name, &src.name);
                    *dst = rec;
                }
                unsafe {
                    *out_catalog_revision = resp.catalog_revision;
                    *out_selected_extensions = resp.selected_extensions;
                    *out_count = n;
                }
                true
            }
            Err(e) => {
                write_err(err_buf, err_cap, &e);
                false
            }
        }
    }))
    .unwrap_or(false)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_start_stream(
    client: *mut ScClient,
    display_id: *const u8,
    catalog_revision: u64,
    config: *const ScVideoConfig,
    out_profile: *mut ScVideoProfile,
    err_buf: *mut c_char,
    err_cap: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(sess) = current_session(client) else {
            write_err(err_buf, err_cap, "not connected");
            return false;
        };
        if display_id.is_null() || config.is_null() {
            write_err(err_buf, err_cap, "null display_id or config");
            return false;
        }
        let mut did = [0u8; 16];
        unsafe { ptr::copy_nonoverlapping(display_id, did.as_mut_ptr(), 16) };
        let cfg = unsafe { &*config };
        let req = VideoRequestConfig {
            width: cfg.width,
            height: cfg.height,
            fps_num: cfg.fps_num,
            fps_den: cfg.fps_den,
            bitrate_kbps: cfg.bitrate_kbps,
            prefer_hevc: cfg.prefer_hevc,
            hdr10: cfg.hdr10,
        };
        match runtime().block_on(sess.start_stream(did, catalog_revision, req)) {
            Ok((prop, profile)) => {
                if !out_profile.is_null() {
                    unsafe { out_profile.write(to_sc_profile(prop.wire_id, profile)) };
                }
                true
            }
            Err(e) => {
                write_err(err_buf, err_cap, &e);
                false
            }
        }
    }))
    .unwrap_or(false)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_switch_display(
    client: *mut ScClient,
    display_id: *const u8,
    catalog_revision: u64,
    config: *const ScVideoConfig,
    out_profile: *mut ScVideoProfile,
    err_buf: *mut c_char,
    err_cap: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(sess) = current_session(client) else {
            write_err(err_buf, err_cap, "not connected");
            return false;
        };
        if display_id.is_null() || config.is_null() {
            write_err(err_buf, err_cap, "null display_id or config");
            return false;
        }
        let mut did = [0u8; 16];
        unsafe { ptr::copy_nonoverlapping(display_id, did.as_mut_ptr(), 16) };
        let cfg = unsafe { &*config };
        let req = VideoRequestConfig {
            width: cfg.width,
            height: cfg.height,
            fps_num: cfg.fps_num,
            fps_den: cfg.fps_den,
            bitrate_kbps: cfg.bitrate_kbps,
            prefer_hevc: cfg.prefer_hevc,
            hdr10: cfg.hdr10,
        };
        match runtime().block_on(sess.switch_display(did, catalog_revision, req)) {
            Ok((prop, profile)) => {
                if !out_profile.is_null() {
                    unsafe { out_profile.write(to_sc_profile(prop.wire_id, profile)) };
                }
                true
            }
            Err(e) => {
                write_err(err_buf, err_cap, &e);
                false
            }
        }
    }))
    .unwrap_or(false)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_stop_stream(
    client: *mut ScClient,
    err_buf: *mut c_char,
    err_cap: usize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(sess) = current_session(client) else {
            return true;
        };
        match runtime().block_on(sess.stop_stream()) {
            Ok(()) => true,
            Err(e) => {
                write_err(err_buf, err_cap, &e);
                false
            }
        }
    }))
    .unwrap_or(false)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_request_idr(client: *mut ScClient) -> bool {
    let Some(sess) = current_session(client) else {
        return false;
    };
    sess.trigger_idr()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_send_key(
    client: *mut ScClient,
    usage_page: u16,
    usage: u16,
    pressed: bool,
    modifiers: u8,
) -> bool {
    let Some(sess) = current_session(client) else {
        return false;
    };
    sess.send_key(usage_page, usage, pressed, modifiers)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_send_pointer_move(
    client: *mut ScClient,
    x: u16,
    y: u16,
) -> bool {
    let Some(sess) = current_session(client) else {
        return false;
    };
    sess.send_pointer_move(x, y)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_send_pointer_button(
    client: *mut ScClient,
    x: u16,
    y: u16,
    button: u8,
    pressed: bool,
) -> bool {
    let Some(sess) = current_session(client) else {
        return false;
    };
    sess.send_pointer_button(x, y, button, pressed)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_send_scroll(
    client: *mut ScClient,
    has_pos: bool,
    x: u16,
    y: u16,
    vertical: i16,
    horizontal: i16,
) -> bool {
    let Some(sess) = current_session(client) else {
        return false;
    };
    sess.send_scroll(has_pos.then_some((x, y)), vertical, horizontal)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_send_mic_pcm(
    client: *mut ScClient,
    pcm: *const i16,
    sample_count: usize,
) -> bool {
    if pcm.is_null() || sample_count != 960 {
        return false;
    }
    let Some(sess) = current_session(client) else {
        return false;
    };
    let slice = unsafe { slice::from_raw_parts(pcm, 960) };
    let arr: [i16; 960] = slice.try_into().unwrap();
    sess.send_mic_pcm(arr)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_set_mic_bitrate(
    client: *mut ScClient,
    bitrate_bps: i32,
) -> bool {
    let Some(sess) = current_session(client) else {
        return false;
    };
    sess.set_mic_bitrate(bitrate_bps)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_follow_route(client: *mut ScClient) -> bool {
    let Some(sess) = current_session(client) else {
        return false;
    };
    sess.follow_route().unwrap_or(false)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_get_stats(
    client: *mut ScClient,
    out_stats: *mut ScStats,
) -> bool {
    if out_stats.is_null() {
        return false;
    }
    let Some(sess) = current_session(client) else {
        return false;
    };
    let s = sess.stats();
    unsafe {
        out_stats.write(ScStats {
            rtt_ms: s.rtt_ms,
            dgram_max_size: s.dgram_max_size,
            video_frames_received: s.video_frames_received,
            video_fec_recovered: s.video_fec_recovered,
            video_idr_requests: s.video_idr_requests,
            audio_blocks_emitted: s.audio_blocks_emitted,
            audio_fec_recovered: s.audio_fec_recovered,
            audio_concealed: s.audio_concealed,
            mic_packets_sent: s.mic_packets_sent,
            is_resumed_0rtt: s.is_resumed_0rtt,
            active_route_index: s.active_route_index,
            negotiated_caps: s.negotiated_caps,
            selected_extensions: s.selected_extensions,
            permissions: s.permissions,
        });
    }
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_client_disconnect(client: *mut ScClient) {
    if let Some(c) = unsafe { client.as_ref() } {
        if let Some(sess) = c.session.lock().unwrap().take() {
            sess.disconnect();
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sc_clear_ticket_cache(host_id: *const u8) {
    if host_id.is_null() {
        return;
    }
    let mut hid = [0u8; 16];
    unsafe { ptr::copy_nonoverlapping(host_id, hid.as_mut_ptr(), 16) };
    VolatileTicketStore::global().clear_host(&hid);
}
