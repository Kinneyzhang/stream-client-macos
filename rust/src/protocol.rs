//! Protocol v1 binary framing, TLV codecs, pairing URI parsing, ECDSA P-256 Low-S
//! proof transcripts, control messages, cursor updates, and input/mic encoders.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature as P256Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};
use stream_wire::{
    DatagramHeader, HEADER_LEN,
    hello::{CAPABILITY_MASK, CONTROL_PREFACE, ClientHello, STREAMING_MINOR},
    input::MOTION_CHANNEL,
    media::{MAX_MICROPHONE_PAYLOAD, MICROPHONE_CHANNEL},
    reliable::{Envelope, Lane},
};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const ALPN_PAIR: &[u8] = b"sunshine-pair/1";
pub const ALPN_STREAM: &[u8] = b"sunshine-stream/1";
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-Sunshine-Client-Auth-v1";

pub const PAIR_PREFACE: [u8; Lane::SIZE] = Lane {
    kind: 0x01,
    wire_id: 0,
}
.encode();

pub const RELIABLE_INPUT_LANE_KIND: u8 = 0x11;

pub const CREDENTIAL_SCHEME_P256: u8 = 1;

pub const CAP_REALTIME_INPUT: u64 = 1 << 1;
pub const CAP_AUDIO: u64 = 1 << 6;
pub const CAP_MICROPHONE: u64 = 1 << 7;
pub const CAP_KEYBOARD: u64 = 1 << 8;
pub const CAP_SCROLL: u64 = 1 << 9;
pub const CAP_POINTER: u64 = 1 << 10;
pub const CAP_VIDEO_RS_FEC: u64 = stream_wire::video::CAP_VIDEO_RS_FEC;
pub const CAP_FRAME_SCOPED_SHARDS: u64 = stream_wire::video::CAP_FRAME_SCOPED_VIDEO_SHARDS;

pub const EXT_CURSOR: u64 = 1 << 13;
pub const EXT_VIRTUAL_DISPLAY: u64 = 1 << 14;

pub const KIND_HELLO: u16 = 0x0001;
pub const KIND_PING: u16 = 0x0002;
pub const KIND_CLIENT_PROOF: u16 = 0x0004;
pub const KIND_PAIR: u16 = 0x0100;
pub const KIND_HOST_INFO: u16 = 0x0200;
pub const KIND_DISPLAY_LIST: u16 = 0x0203;
pub const KIND_DISPLAY_LIST_EXTENDED: u16 = 0x0204;
pub const KIND_START: u16 = 0x0320;
pub const KIND_READY: u16 = 0x0321;
pub const KIND_STOP: u16 = 0x0322;
pub const KIND_PREPARE_REPLACEMENT: u16 = 0x0324;
pub const KIND_COMMIT_REPLACEMENT: u16 = 0x0325;
pub const KIND_CANCEL_REPLACEMENT: u16 = 0x0326;
pub const KIND_REQUEST_IDR: u16 = 0x0332;
pub const KIND_CURSOR_UPDATE: u16 = 0x0334;
pub const KIND_RELIABLE_INPUT: u16 = 0x0400;

pub const FLAG_REQUEST: u16 = 0;
pub const FLAG_RESPONSE_OK: u16 = 1;
pub const FLAG_RESPONSE_ERR: u16 = 3;
pub const FLAG_NOTIFICATION: u16 = 4;

pub const STATUS_OK: u32 = 0;
pub const STATUS_INVALID: u32 = 1;
pub const STATUS_UNSUPPORTED: u32 = 2;
pub const STATUS_INVALID_STATE: u32 = 3;
pub const STATUS_AUTH_OR_TOKEN_FAILED: u32 = 4;
pub const STATUS_PERMISSION_DENIED: u32 = 5;
pub const STATUS_NOT_FOUND: u32 = 6;
pub const STATUS_CONFLICT: u32 = 7;
pub const STATUS_RESOURCE_EXHAUSTED: u32 = 8;
pub const STATUS_UNSUPPORTED_CONFIG: u32 = 10;
pub const STATUS_INTERNAL: u32 = 12;

pub const CODEC_H264: u16 = 1;
pub const CODEC_HEVC: u16 = 2;

pub const RANGE_SDR: u8 = 0;
pub const RANGE_HDR10: u8 = 1;
pub const CHROMA_YUV420: u8 = 0;

pub const DEFAULT_MAX_VIDEO_AU_BYTES: u32 = 8 * 1024 * 1024;
pub const MIN_COMPLETE_DATAGRAM: u16 = 552;
pub const MAX_PAIRING_URI_LEN: usize = 541;
pub const MAX_CONTROL_PAYLOAD: usize = 65_536;

/// Canonical 27-byte DER SubjectPublicKeyInfo prefix for uncompressed ECDSA P-256.
pub const EC_P256_SPKI_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid pairing URI: {0}")]
    InvalidPairingUri(&'static str),
    #[error("invalid credential or signature: {0}")]
    InvalidCrypto(&'static str),
    #[error("invalid wire framing: {0}")]
    InvalidFraming(&'static str),
    #[error("control request failed with status {0}")]
    ControlStatus(u32),
    #[error("pairing failed with status {0}")]
    PairingStatus(u32),
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

pub fn format_uuid(id: &[u8; 16]) -> String {
    let hex = format!("{:032x}", u128::from_be_bytes(*id));
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

pub fn parse_lowercase_uuid(s: &str) -> Result<[u8; 16], ProtocolError> {
    let b = s.as_bytes();
    if b.len() != 36 || b[8] != b'-' || b[13] != b'-' || b[18] != b'-' || b[23] != b'-' {
        return Err(ProtocolError::InvalidPairingUri("malformed host UUID"));
    }
    let mut out = [0u8; 16];
    let mut hi: Option<u8> = None;
    let mut idx = 0usize;
    for (i, &c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            continue;
        }
        let nibble = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => {
                return Err(ProtocolError::InvalidPairingUri(
                    "UUID must be lowercase hexadecimal",
                ));
            }
        };
        if let Some(h) = hi.take() {
            out[idx] = (h << 4) | nibble;
            idx += 1;
        } else {
            hi = Some(nibble);
        }
    }
    Ok(out)
}

#[derive(Clone)]
pub struct PairingInvitation {
    pub host_id: [u8; 16],
    pub host_uuid: String,
    pub host_hint: Option<String>,
    pub port: u16,
    pub token: [u8; 16],
    pub secret: Zeroizing<[u8; 32]>,
    pub host_pin: [u8; 32],
}

impl Drop for PairingInvitation {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

pub fn parse_pairing_uri(uri: &str) -> Result<PairingInvitation, ProtocolError> {
    let uri = uri.trim();
    if uri.is_empty() || uri.len() > MAX_PAIRING_URI_LEN || !uri.is_ascii() {
        return Err(ProtocolError::InvalidPairingUri("invalid URI length or encoding"));
    }
    let rest = uri
        .strip_prefix("sunshine://pair/v1/")
        .ok_or(ProtocolError::InvalidPairingUri("expected sunshine://pair/v1/ prefix"))?;
    let (before_frag, frag) = rest
        .split_once('#')
        .ok_or(ProtocolError::InvalidPairingUri("missing #fragment"))?;
    if frag.len() != 130 {
        return Err(ProtocolError::InvalidPairingUri("fragment must be 130 base64url chars"));
    }
    let (uuid_str, query) = before_frag
        .split_once('?')
        .ok_or(ProtocolError::InvalidPairingUri("missing ?query"))?;
    let host_id = parse_lowercase_uuid(uuid_str)?;

    let mut port: Option<u16> = None;
    let mut host_hint: Option<String> = None;
    for pair in query.split('&') {
        let (k, v) = pair
            .split_once('=')
            .ok_or(ProtocolError::InvalidPairingUri("malformed query parameter"))?;
        match k {
            "port" => {
                if port.is_some() {
                    return Err(ProtocolError::InvalidPairingUri("duplicate port parameter"));
                }
                let p: u16 = v
                    .parse()
                    .map_err(|_| ProtocolError::InvalidPairingUri("invalid port number"))?;
                if p == 0 {
                    return Err(ProtocolError::InvalidPairingUri("port must be 1..=65535"));
                }
                port = Some(p);
            }
            "host" => {
                if host_hint.is_some() {
                    return Err(ProtocolError::InvalidPairingUri("duplicate host parameter"));
                }
                let decoded = URL_SAFE_NO_PAD
                    .decode(v)
                    .map_err(|_| ProtocolError::InvalidPairingUri("invalid base64url host hint"))?;
                let hint = String::from_utf8(decoded)
                    .map_err(|_| ProtocolError::InvalidPairingUri("host hint is not UTF-8"))?;
                if hint.is_empty() || hint.len() > 253 || hint.chars().any(char::is_control) {
                    return Err(ProtocolError::InvalidPairingUri("invalid host hint content"));
                }
                host_hint = Some(hint);
            }
            _ => {
                return Err(ProtocolError::InvalidPairingUri("unsupported query parameter"));
            }
        }
    }
    let port = port.ok_or(ProtocolError::InvalidPairingUri("missing port parameter"))?;

    let raw = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(frag)
            .map_err(|_| ProtocolError::InvalidPairingUri("invalid base64url fragment"))?,
    );
    if raw.len() != 97 {
        return Err(ProtocolError::InvalidPairingUri("fragment must decode to 97 bytes"));
    }
    if raw[0] != 1 {
        return Err(ProtocolError::InvalidPairingUri("unsupported invitation version"));
    }
    let frag_host_id: [u8; 16] = raw[1..17].try_into().unwrap();
    if !bool::from(frag_host_id.ct_eq(&host_id)) {
        return Err(ProtocolError::InvalidPairingUri("host ID mismatch between path and fragment"));
    }
    let token: [u8; 16] = raw[17..33].try_into().unwrap();
    let secret: [u8; 32] = raw[33..65].try_into().unwrap();
    let host_pin: [u8; 32] = raw[65..97].try_into().unwrap();

    Ok(PairingInvitation {
        host_id,
        host_uuid: uuid_str.to_owned(),
        host_hint,
        port,
        token,
        secret: Zeroizing::new(secret),
        host_pin,
    })
}

/// Validates an exact 91-byte uncompressed P-256 DER SPKI and verifies the point lies on the curve.
pub fn validate_p256_spki(spki: &[u8]) -> Result<VerifyingKey, ProtocolError> {
    if spki.len() != 91 || !spki.starts_with(&EC_P256_SPKI_PREFIX) {
        return Err(ProtocolError::InvalidCrypto(
            "P-256 SPKI must be canonical 91-byte uncompressed DER",
        ));
    }
    VerifyingKey::from_public_key_der(spki)
        .map_err(|_| ProtocolError::InvalidCrypto("invalid P-256 public key point"))
}

/// Parses an ASN.1 DER ECDSA P-256 signature, forces low-S normalization (s <= n/2),
/// and re-encodes minimal canonical DER (8..=72 bytes) as required by stream-host.
pub fn normalize_p256_der_signature(der: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if !(8..=72).contains(&der.len()) {
        return Err(ProtocolError::InvalidCrypto("DER signature length out of bounds"));
    }
    let sig = P256Signature::from_der(der)
        .map_err(|_| ProtocolError::InvalidCrypto("malformed DER ECDSA signature"))?;
    let normalized = sig.normalize_s().unwrap_or(sig);
    let out = normalized.to_der().as_bytes().to_vec();
    if !(8..=72).contains(&out.len()) {
        return Err(ProtocolError::InvalidCrypto("normalized DER signature out of bounds"));
    }
    Ok(out)
}

/// Verifies a low-S canonical DER signature against the P-256 SPKI and message bytes.
pub fn verify_p256_low_s(spki: &[u8], message: &[u8], signature_der: &[u8]) -> Result<(), ProtocolError> {
    use p256::ecdsa::signature::Verifier;
    let vk = validate_p256_spki(spki)?;
    if !(8..=72).contains(&signature_der.len()) {
        return Err(ProtocolError::InvalidCrypto("invalid signature length"));
    }
    let sig = P256Signature::from_der(signature_der)
        .map_err(|_| ProtocolError::InvalidCrypto("malformed DER signature"))?;
    if sig.normalize_s().is_some() || sig.to_der().as_bytes() != signature_der {
        return Err(ProtocolError::InvalidCrypto("signature is not canonical low-S DER"));
    }
    vk.verify(message, &sig)
        .map_err(|_| ProtocolError::InvalidCrypto("ECDSA signature verification failed"))
}

// --- TLV Codec Helpers ---

pub fn put_tlv(out: &mut Vec<u8>, id: u16, flags: u16, value: &[u8]) {
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

pub fn put_scalar(out: &mut Vec<u8>, id: u16, value: &[u8]) {
    put_tlv(out, id, 0, value);
}

pub fn put_repeated(out: &mut Vec<u8>, id: u16, value: &[u8]) {
    put_tlv(out, id, 1, value);
}

pub fn wrap_envelope(kind: u16, flags: u16, status: u32, correlation: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(Envelope::SIZE + payload.len());
    out.extend_from_slice(
        &Envelope {
            kind,
            flags,
            payload_len: payload.len() as u32,
            status,
            correlation,
        }
        .encode(),
    );
    out.extend_from_slice(payload);
    out
}

pub struct TlvReader<'a>(pub &'a [u8]);

impl<'a> TlvReader<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn peek_id(&self) -> Option<u16> {
        let h = self.0.get(..2)?;
        Some(u16::from_be_bytes([h[0], h[1]]))
    }

    pub fn next_field(&mut self) -> Result<(u16, u16, &'a [u8]), ProtocolError> {
        if self.0.len() < 8 {
            return Err(ProtocolError::InvalidFraming("truncated TLV header"));
        }
        let id = u16::from_be_bytes([self.0[0], self.0[1]]);
        let flags = u16::from_be_bytes([self.0[2], self.0[3]]);
        let len = u32::from_be_bytes([self.0[4], self.0[5], self.0[6], self.0[7]]) as usize;
        let rest = &self.0[8..];
        if rest.len() < len {
            return Err(ProtocolError::InvalidFraming("truncated TLV value"));
        }
        let (val, tail) = rest.split_at(len);
        self.0 = tail;
        Ok((id, flags, val))
    }

    pub fn expect_value(&mut self, expected_id: u16, expected_flags: u16) -> Result<&'a [u8], ProtocolError> {
        let (id, flags, val) = self.next_field()?;
        if id != expected_id || flags != expected_flags {
            return Err(ProtocolError::InvalidFraming("unexpected TLV id or flags"));
        }
        Ok(val)
    }

    pub fn expect_scalar<const N: usize>(&mut self, expected_id: u16) -> Result<[u8; N], ProtocolError> {
        let v = self.expect_value(expected_id, 0)?;
        v.try_into()
            .map_err(|_| ProtocolError::InvalidFraming("unexpected TLV scalar length"))
    }

    pub fn finish(self) -> Result<(), ProtocolError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ProtocolError::InvalidFraming("trailing TLV bytes"))
        }
    }
}

// --- Pairing Handshake Encoding & Decoding ---

/// Exact 190-byte Pairing Proof Transcript (verified against stream-host/src/pairing.rs:56-63).
pub fn pairing_proof_transcript(
    exporter: &[u8; 32],
    host_id: &[u8; 16],
    host_pin: &[u8; 32],
    scheme: u8,
    client_spki: &[u8],
    admission_hash: &[u8; 32],
) -> [u8; 190] {
    let mut out = [0u8; 190];
    let mut pos = 0;
    let spki_hash = sha256(client_spki);
    let parts: [&[u8]; 8] = [
        b"Sunshine-Pairing-Proof-v1\x01",
        exporter,
        b"\x0fsunshine-pair/1\x01\x00\x01",
        host_id,
        host_pin,
        &[scheme],
        &spki_hash,
        admission_hash,
    ];
    for p in parts {
        out[pos..pos + p.len()].copy_from_slice(p);
        pos += p.len();
    }
    debug_assert_eq!(pos, 190);
    out
}

pub fn encode_pair_request(
    host_id: &[u8; 16],
    token: &[u8; 16],
    secret: &[u8; 32],
    client_name: &str,
) -> Result<Vec<u8>, ProtocolError> {
    let name = client_name.as_bytes();
    if !(1..=64).contains(&name.len()) || name.contains(&0) {
        return Err(ProtocolError::InvalidParameter("client name must be 1..=64 UTF-8 bytes without NUL"));
    }
    let mut payload = Vec::with_capacity(4 * 8 + 16 + 16 + 32 + name.len());
    put_scalar(&mut payload, 1, host_id);
    put_scalar(&mut payload, 2, token);
    put_scalar(&mut payload, 3, secret);
    put_scalar(&mut payload, 4, name);
    Ok(wrap_envelope(KIND_PAIR, FLAG_REQUEST, STATUS_OK, 2, &payload))
}

pub fn encode_pair_client_proof(
    scheme: u8,
    client_spki: &[u8],
    admission_hash: &[u8; 32],
    signature_der: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(5 * 8 + 2 + client_spki.len() + 32 + signature_der.len());
    put_scalar(&mut payload, 1, &[1u8]);
    put_scalar(&mut payload, 2, &[scheme]);
    put_scalar(&mut payload, 3, client_spki);
    put_scalar(&mut payload, 4, admission_hash);
    put_scalar(&mut payload, 5, signature_der);
    wrap_envelope(KIND_CLIENT_PROOF, FLAG_REQUEST, STATUS_OK, 1, &payload)
}

pub fn encode_pairing_wire(proof_record: &[u8], pair_request_record: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PAIR_PREFACE.len() + proof_record.len() + pair_request_record.len());
    out.extend_from_slice(&PAIR_PREFACE);
    out.extend_from_slice(proof_record);
    out.extend_from_slice(pair_request_record);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingResult {
    pub principal_id: [u8; 16],
    pub host_id: [u8; 16],
    pub permissions: u64,
    pub credential_epoch: u64,
    pub auth_generation: u64,
    pub instance_visibility: u8,
}

pub fn decode_pairing_response(bytes: &[u8], expected_host_id: &[u8; 16]) -> Result<PairingResult, ProtocolError> {
    if bytes.len() < 48 {
        return Err(ProtocolError::InvalidFraming("pairing response shorter than 48 bytes"));
    }
    let proof_ack = Envelope::decode(&bytes[..24])
        .ok_or(ProtocolError::InvalidFraming("malformed proof ACK envelope"))?;
    if proof_ack.kind != KIND_CLIENT_PROOF
        || proof_ack.flags != FLAG_RESPONSE_OK
        || proof_ack.payload_len != 0
        || proof_ack.status != STATUS_OK
        || proof_ack.correlation != 1
    {
        return Err(ProtocolError::InvalidFraming("unexpected pairing proof ACK"));
    }

    let pair_env = Envelope::decode(&bytes[24..48])
        .ok_or(ProtocolError::InvalidFraming("malformed PAIR_RESPONSE envelope"))?;
    if pair_env.kind != KIND_PAIR || pair_env.correlation != 2 {
        return Err(ProtocolError::InvalidFraming("unexpected PAIR_RESPONSE header"));
    }
    let payload = &bytes[48..];
    if payload.len() != pair_env.payload_len as usize {
        return Err(ProtocolError::InvalidFraming("PAIR_RESPONSE length mismatch"));
    }
    if pair_env.flags == FLAG_RESPONSE_ERR {
        return Err(ProtocolError::PairingStatus(pair_env.status));
    }
    if pair_env.flags != FLAG_RESPONSE_OK || pair_env.status != STATUS_OK {
        return Err(ProtocolError::InvalidFraming("invalid PAIR_RESPONSE flags or status"));
    }

    let mut r = TlvReader(payload);
    let principal_id = r.expect_scalar::<16>(1)?;
    let host_id = r.expect_scalar::<16>(2)?;
    let permissions = u64::from_be_bytes(r.expect_scalar::<8>(3)?);
    let credential_epoch = u64::from_be_bytes(r.expect_scalar::<8>(4)?);
    let auth_generation = u64::from_be_bytes(r.expect_scalar::<8>(5)?);
    let [instance_visibility] = r.expect_scalar::<1>(6)?;
    r.finish()?;

    if host_id != *expected_host_id {
        return Err(ProtocolError::InvalidFraming("PAIR_RESPONSE host_id mismatch"));
    }
    if credential_epoch == 0 || auth_generation == 0 {
        return Err(ProtocolError::InvalidFraming("zero epoch or generation in PAIR_RESPONSE"));
    }
    Ok(PairingResult {
        principal_id,
        host_id,
        permissions,
        credential_epoch,
        auth_generation,
        instance_visibility,
    })
}

// --- Streaming Admission Encoding & Decoding ---

/// Exact 226-byte Streaming Proof Transcript (verified against stream-host/src/proof.rs:157-168).
#[allow(clippy::too_many_arguments)]
pub fn streaming_proof_transcript(
    exporter: &[u8; 32],
    minor: u16,
    host_id: &[u8; 16],
    host_pin: &[u8; 32],
    principal_id: &[u8; 16],
    epoch: u64,
    observed_generation: u64,
    scheme: u8,
    client_spki: &[u8],
    hello_hash: &[u8; 32],
) -> [u8; 226] {
    let mut out = [0u8; 226];
    let mut pos = 0;
    let minor_be = minor.to_be_bytes();
    let epoch_be = epoch.to_be_bytes();
    let gen_be = observed_generation.to_be_bytes();
    let spki_hash = sha256(client_spki);
    let parts: [&[u8]; 12] = [
        b"Sunshine-Streaming-Proof-v1\x01",
        exporter,
        b"\x11sunshine-stream/1\x01",
        &minor_be,
        host_id,
        host_pin,
        principal_id,
        &epoch_be,
        &gen_be,
        &[scheme],
        &spki_hash,
        hello_hash,
    ];
    for p in parts {
        out[pos..pos + p.len()].copy_from_slice(p);
        pos += p.len();
    }
    debug_assert_eq!(pos, 226);
    out
}

/// Encodes `(CONTROL_PREFACE || CLIENT_HELLO)` using stream-wire as single source of truth.
pub fn encode_early_hello(capabilities: u64, software_version: &str) -> Result<Vec<u8>, ProtocolError> {
    let hello = ClientHello {
        minor: STREAMING_MINOR,
        capabilities: capabilities & CAPABILITY_MASK,
        software_version,
    };
    hello
        .encode_early_hello()
        .map_err(|_| ProtocolError::InvalidParameter("invalid CLIENT_HELLO parameters"))
}

pub fn encode_streaming_client_proof(
    principal_id: &[u8; 16],
    epoch: u64,
    observed_generation: u64,
    hello_hash: &[u8; 32],
    signature_der: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(6 * 8 + 1 + 16 + 8 + 8 + 32 + signature_der.len());
    put_scalar(&mut payload, 1, &[1u8]);
    put_scalar(&mut payload, 2, principal_id);
    put_scalar(&mut payload, 3, &epoch.to_be_bytes());
    put_scalar(&mut payload, 4, &observed_generation.to_be_bytes());
    put_scalar(&mut payload, 5, hello_hash);
    put_scalar(&mut payload, 6, signature_der);
    wrap_envelope(KIND_CLIENT_PROOF, FLAG_REQUEST, STATUS_OK, 1, &payload)
}

pub fn encode_cold_admission_wire(proof_record: &[u8], early_hello_with_preface: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let hello_only = early_hello_with_preface
        .strip_prefix(CONTROL_PREFACE)
        .ok_or(ProtocolError::InvalidFraming("early hello missing CONTROL_PREFACE"))?;
    let mut out = Vec::with_capacity(CONTROL_PREFACE.len() + proof_record.len() + hello_only.len());
    out.extend_from_slice(CONTROL_PREFACE);
    out.extend_from_slice(proof_record);
    out.extend_from_slice(hello_only);
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostHelloResponse {
    pub minor: u16,
    pub host_capabilities: u64,
    pub host_id: [u8; 16],
    pub max_control_payload: u32,
    pub max_bulk_payload: u32,
    pub was_hello_first_0rtt: bool,
}

/// Decodes the two admission response envelopes in either PROOF_FIRST (1-RTT) or HELLO_FIRST (0-RTT) order.
pub fn decode_admission_pair(
    first_env: Envelope,
    first_payload: &[u8],
    second_env: Envelope,
    second_payload: &[u8],
    expected_host_id: &[u8; 16],
) -> Result<HostHelloResponse, ProtocolError> {
    let (proof_env, proof_body, hello_env, hello_body, hello_first) = match (first_env.kind, second_env.kind) {
        (KIND_CLIENT_PROOF, KIND_HELLO) => (first_env, first_payload, second_env, second_payload, false),
        (KIND_HELLO, KIND_CLIENT_PROOF) => (second_env, second_payload, first_env, first_payload, true),
        _ => return Err(ProtocolError::InvalidFraming("unexpected admission response sequence")),
    };

    if proof_env.flags != FLAG_RESPONSE_OK
        || proof_env.status != STATUS_OK
        || proof_env.correlation != 1
        || !proof_body.is_empty()
    {
        return Err(ProtocolError::InvalidFraming("invalid streaming CLIENT_PROOF ACK"));
    }
    if hello_env.flags != FLAG_RESPONSE_OK
        || hello_env.status != STATUS_OK
        || hello_env.correlation != 2
    {
        return Err(ProtocolError::InvalidFraming("invalid SERVER_HELLO envelope"));
    }

    let mut r = TlvReader(hello_body);
    let minor = u16::from_be_bytes(r.expect_scalar::<2>(1)?);
    let host_capabilities = u64::from_be_bytes(r.expect_scalar::<8>(2)?);
    let host_id = r.expect_scalar::<16>(3)?;
    let max_control_payload = u32::from_be_bytes(r.expect_scalar::<4>(4)?);
    let max_bulk_payload = u32::from_be_bytes(r.expect_scalar::<4>(5)?);
    r.finish()?;

    if minor != STREAMING_MINOR {
        return Err(ProtocolError::InvalidFraming("incompatible SERVER_HELLO minor version"));
    }
    if host_id != *expected_host_id {
        return Err(ProtocolError::InvalidFraming("SERVER_HELLO host_id mismatch"));
    }
    Ok(HostHelloResponse {
        minor,
        host_capabilities,
        host_id,
        max_control_payload,
        max_bulk_payload,
        was_hello_first_0rtt: hello_first,
    })
}

// --- Post-Admission Control Messages ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInfo {
    pub host_id: [u8; 16],
    pub name: String,
    pub version: String,
    pub port: u16,
    pub negotiated_caps: u64,
    pub max_sessions: u32,
    pub available_sessions: u32,
    pub permissions: u64,
    pub auth_generation: u64,
    pub visibility: u8,
}

pub fn decode_host_info(payload: &[u8]) -> Result<HostInfo, ProtocolError> {
    let mut r = TlvReader(payload);
    let host_id = r.expect_scalar::<16>(1)?;
    let name = std::str::from_utf8(r.expect_value(2, 0)?)
        .map_err(|_| ProtocolError::InvalidFraming("invalid host name UTF-8"))?
        .to_owned();
    let version = std::str::from_utf8(r.expect_value(3, 0)?)
        .map_err(|_| ProtocolError::InvalidFraming("invalid host version UTF-8"))?
        .to_owned();
    let port = u16::from_be_bytes(r.expect_scalar::<2>(4)?);
    let negotiated_caps = u64::from_be_bytes(r.expect_scalar::<8>(5)?);
    let max_sessions = u32::from_be_bytes(r.expect_scalar::<4>(6)?);
    let available_sessions = u32::from_be_bytes(r.expect_scalar::<4>(7)?);
    let permissions = u64::from_be_bytes(r.expect_scalar::<8>(8)?);
    let auth_generation = u64::from_be_bytes(r.expect_scalar::<8>(9)?);
    let [visibility] = r.expect_scalar::<1>(10)?;
    r.finish()?;
    Ok(HostInfo {
        host_id,
        name,
        version,
        port,
        negotiated_caps,
        max_sessions,
        available_sessions,
        permissions,
        auth_generation,
        visibility,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayRecord {
    pub display_id: [u8; 16],
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub refresh_num: u32,
    pub refresh_den: u32,
    pub origin_x: i32,
    pub origin_y: i32,
    pub flags: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayListResponse {
    pub catalog_revision: u64,
    pub displays: Vec<DisplayRecord>,
    pub selected_extensions: u64,
}

pub fn encode_display_list_extended_payload(offered_extensions: u64) -> Vec<u8> {
    let mut p = Vec::with_capacity(16);
    put_scalar(&mut p, 1, &offered_extensions.to_be_bytes());
    p
}

pub fn decode_display_list(payload: &[u8], extended: bool) -> Result<DisplayListResponse, ProtocolError> {
    let mut r = TlvReader(payload);
    let catalog_revision = u64::from_be_bytes(r.expect_scalar::<8>(1)?);
    let mut displays = Vec::new();
    while r.peek_id() == Some(2) {
        let raw = r.expect_value(2, 1)?;
        let mut dr = TlvReader(raw);
        let display_id = dr.expect_scalar::<16>(1)?;
        let name = std::str::from_utf8(dr.expect_value(2, 0)?)
            .map_err(|_| ProtocolError::InvalidFraming("invalid display name UTF-8"))?
            .to_owned();
        let width = u32::from_be_bytes(dr.expect_scalar::<4>(3)?);
        let height = u32::from_be_bytes(dr.expect_scalar::<4>(4)?);
        let refresh_num = u32::from_be_bytes(dr.expect_scalar::<4>(5)?);
        let refresh_den = u32::from_be_bytes(dr.expect_scalar::<4>(6)?);
        let origin_x = i32::from_be_bytes(dr.expect_scalar::<4>(7)?);
        let origin_y = i32::from_be_bytes(dr.expect_scalar::<4>(8)?);
        let flags = u32::from_be_bytes(dr.expect_scalar::<4>(9)?);
        dr.finish()?;
        displays.push(DisplayRecord {
            display_id,
            name,
            width,
            height,
            refresh_num,
            refresh_den,
            origin_x,
            origin_y,
            flags,
        });
    }
    let selected_extensions = if extended {
        u64::from_be_bytes(r.expect_scalar::<8>(3)?)
    } else {
        0
    };
    r.finish()?;
    Ok(DisplayListResponse {
        catalog_revision,
        displays,
        selected_extensions,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoRequestConfig {
    pub width: u16,
    pub height: u16,
    pub fps_num: u32,
    pub fps_den: u32,
    pub bitrate_kbps: u32,
    pub prefer_hevc: bool,
    pub hdr10: bool,
}

fn gcd(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

pub fn encode_start_payload(
    display_id: &[u8; 16],
    catalog_revision: u64,
    cfg: VideoRequestConfig,
) -> Result<Vec<u8>, ProtocolError> {
    if !(320..=16384).contains(&cfg.width) || !(240..=16384).contains(&cfg.height) {
        return Err(ProtocolError::InvalidParameter("resolution must be 320..=16384 x 240..=16384"));
    }
    if cfg.fps_num == 0 || cfg.fps_den == 0 || cfg.bitrate_kbps == 0 || catalog_revision == 0 {
        return Err(ProtocolError::InvalidParameter("invalid fps, bitrate, or catalog_revision"));
    }
    let d = gcd(cfg.fps_num, cfg.fps_den);
    let fps_num = cfg.fps_num / d;
    let fps_den = cfg.fps_den / d;

    let mut p = Vec::with_capacity(140);
    put_scalar(&mut p, 1, display_id);
    put_scalar(&mut p, 2, &catalog_revision.to_be_bytes());
    put_scalar(&mut p, 3, &cfg.width.to_be_bytes());
    put_scalar(&mut p, 4, &cfg.height.to_be_bytes());
    put_scalar(&mut p, 5, &fps_num.to_be_bytes());
    put_scalar(&mut p, 6, &fps_den.to_be_bytes());
    put_scalar(&mut p, 7, &cfg.bitrate_kbps.to_be_bytes());
    if cfg.hdr10 {
        put_repeated(&mut p, 8, &CODEC_HEVC.to_be_bytes());
    } else if cfg.prefer_hevc {
        put_repeated(&mut p, 8, &CODEC_HEVC.to_be_bytes());
        put_repeated(&mut p, 8, &CODEC_H264.to_be_bytes());
    } else {
        put_repeated(&mut p, 8, &CODEC_H264.to_be_bytes());
        put_repeated(&mut p, 8, &CODEC_HEVC.to_be_bytes());
    }
    put_scalar(&mut p, 9, &[if cfg.hdr10 { RANGE_HDR10 } else { RANGE_SDR }]);
    put_scalar(&mut p, 10, &[CHROMA_YUV420]);
    Ok(p)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegotiatedVideoProfile {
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
    pub generation: u32,
    pub min_fec_pct: u8,
    pub max_fec_pct: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartProposal {
    pub session_id: [u8; 16],
    pub wire_id: u32,
    pub media_epoch: u32,
    pub max_complete_datagram: u16,
    pub max_video_shard: u16,
    pub profile: NegotiatedVideoProfile,
}

pub fn decode_start_proposal(payload: &[u8]) -> Result<StartProposal, ProtocolError> {
    let mut r = TlvReader(payload);
    let session_id = r.expect_scalar::<16>(1)?;
    let wire_id = u32::from_be_bytes(r.expect_scalar::<4>(2)?);
    let media_epoch = u32::from_be_bytes(r.expect_scalar::<4>(3)?);
    let max_complete_datagram = u16::from_be_bytes(r.expect_scalar::<2>(4)?);
    let max_video_shard = u16::from_be_bytes(r.expect_scalar::<2>(5)?);
    let video_raw = r.expect_value(6, 0)?;
    r.finish()?;

    let mut vr = TlvReader(video_raw);
    let codec = u16::from_be_bytes(vr.expect_scalar::<2>(1)?);
    let profile_idc = u16::from_be_bytes(vr.expect_scalar::<2>(2)?);
    let [bit_depth] = vr.expect_scalar::<1>(3)?;
    let [chroma] = vr.expect_scalar::<1>(4)?;
    let [dynamic_range] = vr.expect_scalar::<1>(5)?;
    let width = u16::from_be_bytes(vr.expect_scalar::<2>(6)?);
    let height = u16::from_be_bytes(vr.expect_scalar::<2>(7)?);
    let fps_num = u32::from_be_bytes(vr.expect_scalar::<4>(8)?);
    let fps_den = u32::from_be_bytes(vr.expect_scalar::<4>(9)?);
    let bitrate_kbps = u32::from_be_bytes(vr.expect_scalar::<4>(10)?);
    let [initial_fec_pct] = vr.expect_scalar::<1>(11)?;
    let generation = u32::from_be_bytes(vr.expect_scalar::<4>(12)?);
    let [min_fec_pct] = vr.expect_scalar::<1>(13)?;
    let [max_fec_pct] = vr.expect_scalar::<1>(14)?;
    vr.finish()?;

    if wire_id == 0 || media_epoch == 0 || max_complete_datagram < MIN_COMPLETE_DATAGRAM {
        return Err(ProtocolError::InvalidFraming("invalid proposal wire/epoch/datagram"));
    }
    Ok(StartProposal {
        session_id,
        wire_id,
        media_epoch,
        max_complete_datagram,
        max_video_shard,
        profile: NegotiatedVideoProfile {
            codec,
            profile_idc,
            bit_depth,
            chroma,
            dynamic_range,
            width,
            height,
            fps_num,
            fps_den,
            bitrate_kbps,
            initial_fec_pct,
            generation,
            min_fec_pct,
            max_fec_pct,
        },
    })
}

pub fn encode_ready_payload(
    proposal: &StartProposal,
    datagram_limit: u16,
    shard_limit: u16,
    max_au_bytes: u32,
) -> Vec<u8> {
    let mut p = Vec::with_capacity(6 * 8 + 16 + 4 + 4 + 2 + 2 + 4);
    put_scalar(&mut p, 1, &proposal.session_id);
    put_scalar(&mut p, 2, &proposal.wire_id.to_be_bytes());
    put_scalar(&mut p, 3, &proposal.media_epoch.to_be_bytes());
    put_scalar(&mut p, 4, &datagram_limit.to_be_bytes());
    put_scalar(&mut p, 5, &shard_limit.to_be_bytes());
    put_scalar(&mut p, 6, &max_au_bytes.to_be_bytes());
    p
}

pub fn encode_stop_payload(session_id: &[u8; 16]) -> Vec<u8> {
    let mut p = Vec::with_capacity(24);
    put_scalar(&mut p, 1, session_id);
    p
}

pub fn encode_prepare_replacement_payload(
    predecessor_session_id: &[u8; 16],
    predecessor_wire_id: u32,
    successor_start_payload: &[u8],
) -> Vec<u8> {
    let mut p = Vec::with_capacity(3 * 8 + 16 + 4 + successor_start_payload.len());
    put_scalar(&mut p, 1, predecessor_session_id);
    put_scalar(&mut p, 2, &predecessor_wire_id.to_be_bytes());
    put_scalar(&mut p, 3, successor_start_payload);
    p
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreparedReplacement {
    pub replacement_id: [u8; 16],
    pub successor: StartProposal,
    pub lifetime_ms: u32,
}

pub fn decode_prepare_replacement(payload: &[u8]) -> Result<PreparedReplacement, ProtocolError> {
    let mut r = TlvReader(payload);
    let replacement_id = r.expect_scalar::<16>(1)?;
    let proposal_raw = r.expect_value(2, 0)?;
    let lifetime_ms = u32::from_be_bytes(r.expect_scalar::<4>(3)?);
    r.finish()?;
    let successor = decode_start_proposal(proposal_raw)?;
    Ok(PreparedReplacement {
        replacement_id,
        successor,
        lifetime_ms,
    })
}

pub fn encode_commit_replacement_payload(
    replacement_id: &[u8; 16],
    predecessor_session_id: &[u8; 16],
    successor_ready_payload: &[u8],
) -> Vec<u8> {
    let mut p = Vec::with_capacity(3 * 8 + 32 + successor_ready_payload.len());
    put_scalar(&mut p, 1, replacement_id);
    put_scalar(&mut p, 2, predecessor_session_id);
    put_scalar(&mut p, 3, successor_ready_payload);
    p
}

pub fn encode_cancel_replacement_payload(
    replacement_id: &[u8; 16],
    predecessor_session_id: &[u8; 16],
    successor_session_id: &[u8; 16],
) -> Vec<u8> {
    let mut p = Vec::with_capacity(3 * 8 + 48);
    put_scalar(&mut p, 1, replacement_id);
    put_scalar(&mut p, 2, predecessor_session_id);
    put_scalar(&mut p, 3, successor_session_id);
    p
}

pub fn encode_request_idr_payload(
    session_id: &[u8; 16],
    highest_complete_frame_id: u32,
    repair_type: u8,
) -> Vec<u8> {
    let mut p = Vec::with_capacity(3 * 8 + 16 + 4 + 1);
    put_scalar(&mut p, 1, session_id);
    put_scalar(&mut p, 2, &highest_complete_frame_id.min(i32::MAX as u32).to_be_bytes());
    put_scalar(&mut p, 3, &[repair_type]);
    p
}

// --- Cursor Notification (0x0334) ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorShapeData {
    pub width: u16,
    pub height: u16,
    pub hot_x: i32,
    pub hot_y: i32,
    pub bitmap_width: u16,
    pub bitmap_height: u16,
    pub bgra: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorUpdateMsg {
    pub wire_id: u32,
    pub source_width: u32,
    pub source_height: u32,
    pub x: i32,
    pub y: i32,
    pub shape: Option<CursorShapeData>,
}

pub fn decode_cursor_update(payload: &[u8]) -> Result<CursorUpdateMsg, ProtocolError> {
    if payload.len() < 20 {
        return Err(ProtocolError::InvalidFraming("cursor update shorter than 20 bytes"));
    }
    let wire_id = u32::from_be_bytes(payload[0..4].try_into().unwrap());
    let source_width = u32::from_be_bytes(payload[4..8].try_into().unwrap());
    let source_height = u32::from_be_bytes(payload[8..12].try_into().unwrap());
    let x = i32::from_be_bytes(payload[12..16].try_into().unwrap());
    let y = i32::from_be_bytes(payload[16..20].try_into().unwrap());

    let shape = if payload.len() == 20 {
        None
    } else {
        if payload.len() < 36 {
            return Err(ProtocolError::InvalidFraming("truncated cursor shape header"));
        }
        let width = u16::from_be_bytes(payload[20..22].try_into().unwrap());
        let height = u16::from_be_bytes(payload[22..24].try_into().unwrap());
        let hot_x = i32::from_be_bytes(payload[24..28].try_into().unwrap());
        let hot_y = i32::from_be_bytes(payload[28..32].try_into().unwrap());
        let bitmap_width = u16::from_be_bytes(payload[32..34].try_into().unwrap());
        let bitmap_height = u16::from_be_bytes(payload[34..36].try_into().unwrap());
        let expected_bgra = usize::from(bitmap_width) * usize::from(bitmap_height) * 4;
        if payload.len() != 36 + expected_bgra {
            return Err(ProtocolError::InvalidFraming("cursor bitmap size mismatch"));
        }
        Some(CursorShapeData {
            width,
            height,
            hot_x,
            hot_y,
            bitmap_width,
            bitmap_height,
            bgra: payload[36..].to_vec(),
        })
    };

    Ok(CursorUpdateMsg {
        wire_id,
        source_width,
        source_height,
        x,
        y,
        shape,
    })
}

// --- Input & Microphone Encoders ---

pub fn encode_reliable_input_lane_preface(wire_id: u32) -> [u8; Lane::SIZE] {
    Lane {
        kind: RELIABLE_INPUT_LANE_KIND,
        wire_id,
    }
    .encode()
}

fn wrap_reliable_input(seq: u32, subtype: u16, body: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(30 + body.len());
    put_scalar(&mut payload, 1, &seq.to_be_bytes());
    put_scalar(&mut payload, 2, &subtype.to_be_bytes());
    put_scalar(&mut payload, 3, body);
    wrap_envelope(KIND_RELIABLE_INPUT, FLAG_NOTIFICATION, STATUS_OK, 0, &payload)
}

pub fn encode_reliable_key(
    seq: u32,
    usage_page: u16,
    usage: u16,
    pressed: bool,
    modifiers: u8,
) -> Result<Vec<u8>, ProtocolError> {
    if seq == 0 || usage_page == 0 || usage == 0 {
        return Err(ProtocolError::InvalidParameter("invalid key input parameters"));
    }
    let mut mods = modifiers;
    if usage_page == 7 && (0xe0..=0xe7).contains(&usage) {
        let bit = 1u8 << (usage - 0xe0);
        if pressed {
            mods |= bit;
        } else {
            mods &= !bit;
        }
    }
    let mut body = [0u8; 8];
    body[0..2].copy_from_slice(&usage_page.to_be_bytes());
    body[2..4].copy_from_slice(&usage.to_be_bytes());
    body[4] = u8::from(pressed);
    body[5] = mods;
    Ok(wrap_reliable_input(seq, 0x0101, &body))
}

pub fn encode_reliable_button(
    seq: u32,
    x: u16,
    y: u16,
    button: u8,
    pressed: bool,
) -> Result<Vec<u8>, ProtocolError> {
    if seq == 0 || !(1..=5).contains(&button) {
        return Err(ProtocolError::InvalidParameter("invalid pointer button"));
    }
    let mut body = [0u8; 6];
    body[0..2].copy_from_slice(&x.to_be_bytes());
    body[2..4].copy_from_slice(&y.to_be_bytes());
    body[4] = button;
    body[5] = u8::from(pressed);
    Ok(wrap_reliable_input(seq, 0x0106, &body))
}

pub fn encode_reliable_scroll(
    seq: u32,
    at: Option<(u16, u16)>,
    vertical: i16,
    horizontal: i16,
) -> Result<Vec<u8>, ProtocolError> {
    if seq == 0 || (vertical == 0 && horizontal == 0) {
        return Err(ProtocolError::InvalidParameter("scroll requires non-zero delta"));
    }
    if let Some((x, y)) = at {
        let mut body = [0u8; 8];
        body[0..2].copy_from_slice(&x.to_be_bytes());
        body[2..4].copy_from_slice(&y.to_be_bytes());
        body[4..6].copy_from_slice(&vertical.to_be_bytes());
        body[6..8].copy_from_slice(&horizontal.to_be_bytes());
        Ok(wrap_reliable_input(seq, 0x0107, &body))
    } else {
        let mut body = [0u8; 4];
        body[0..2].copy_from_slice(&vertical.to_be_bytes());
        body[2..4].copy_from_slice(&horizontal.to_be_bytes());
        Ok(wrap_reliable_input(seq, 0x0105, &body))
    }
}

pub fn encode_motion_pointer(wire_id: u32, seq: u32, x: u16, y: u16) -> Result<[u8; 28], ProtocolError> {
    if wire_id == 0 || seq == 0 {
        return Err(ProtocolError::InvalidParameter("wire_id and seq must be non-zero"));
    }
    let mut out = [0u8; 28];
    let h = DatagramHeader {
        channel: MOTION_CHANNEL,
        flags: 0,
        session_wire_id: wire_id,
        media_epoch: 0,
        sequence: seq,
    };
    out[..HEADER_LEN].copy_from_slice(&h.encode());
    out[16..20].copy_from_slice(&seq.to_be_bytes());
    out[20..22].copy_from_slice(&2u16.to_be_bytes());
    out[22..24].copy_from_slice(&4u16.to_be_bytes());
    out[24..26].copy_from_slice(&x.to_be_bytes());
    out[26..28].copy_from_slice(&y.to_be_bytes());
    Ok(out)
}

pub fn encode_mic_datagram(wire_id: u32, seq: u32, opus_packet: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    if wire_id == 0 || seq == 0 || !(1..=MAX_MICROPHONE_PAYLOAD).contains(&opus_packet.len()) {
        return Err(ProtocolError::InvalidParameter("invalid microphone datagram parameters"));
    }
    let mut out = Vec::with_capacity(HEADER_LEN + opus_packet.len());
    let h = DatagramHeader {
        channel: MICROPHONE_CHANNEL,
        flags: 0,
        session_wire_id: wire_id,
        media_epoch: 0,
        sequence: seq,
    };
    out.extend_from_slice(&h.encode());
    out.extend_from_slice(opus_packet);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer};
    use p256::pkcs8::EncodePublicKey;
    use rand::rngs::OsRng;

    #[test]
    fn pairing_uri_roundtrip_matches_stream_host_format() {
        let host_id = [0x11u8; 16];
        let token = [0x22u8; 16];
        let secret = [0x33u8; 32];
        let pin = [0x44u8; 32];
        let mut raw = Vec::with_capacity(97);
        raw.push(1);
        raw.extend_from_slice(&host_id);
        raw.extend_from_slice(&token);
        raw.extend_from_slice(&secret);
        raw.extend_from_slice(&pin);
        let uri = format!(
            "sunshine://pair/v1/{}?port=47990&host={}#{}",
            format_uuid(&host_id),
            URL_SAFE_NO_PAD.encode("192.168.1.50"),
            URL_SAFE_NO_PAD.encode(&raw),
        );
        let parsed = parse_pairing_uri(&uri).unwrap();
        assert_eq!(parsed.host_id, host_id);
        assert_eq!(parsed.host_hint.as_deref(), Some("192.168.1.50"));
        assert_eq!(parsed.port, 47990);
        assert_eq!(parsed.token, token);
        assert_eq!(*parsed.secret, secret);
        assert_eq!(parsed.host_pin, pin);
    }

    #[test]
    fn input_encoders_validate_against_stream_wire_decoders() {
        let key = encode_reliable_key(1, 7, 0xe0, true, 0).unwrap();
        assert_eq!(
            stream_wire::input::decode_reliable(&key),
            Some((
                1,
                stream_wire::input::Edge::Key {
                    page: 7,
                    usage: 0xe0,
                    pressed: true,
                    modifiers: 1,
                }
            ))
        );
        let btn = encode_reliable_button(2, 1234, 5678, 3, true).unwrap();
        assert_eq!(
            stream_wire::input::decode_reliable(&btn),
            Some((
                2,
                stream_wire::input::Edge::Button {
                    x: 1234,
                    y: 5678,
                    button: 3,
                    pressed: true,
                }
            ))
        );
        let scr = encode_reliable_scroll(3, Some((100, 200)), 120, -60).unwrap();
        assert_eq!(
            stream_wire::input::decode_reliable(&scr),
            Some((
                3,
                stream_wire::input::Edge::Scroll {
                    at: Some((100, 200)),
                    vertical: 120,
                    horizontal: -60,
                }
            ))
        );
        let mot = encode_motion_pointer(99, 4, 30000, 40000).unwrap();
        assert_eq!(
            stream_wire::input::decode_motion(99, &mot),
            Some((
                4,
                stream_wire::input::Motion::Pointer {
                    x: 30000,
                    y: 40000,
                }
            ))
        );
    }

    #[test]
    fn p256_spki_and_low_s_normalization() {
        let sk = SigningKey::random(&mut OsRng);
        let spki = sk.verifying_key().to_public_key_der().unwrap();
        validate_p256_spki(spki.as_bytes()).unwrap();
        let transcript = pairing_proof_transcript(
            &[1; 32],
            &[2; 16],
            &[3; 32],
            CREDENTIAL_SCHEME_P256,
            spki.as_bytes(),
            &[4; 32],
        );
        assert_eq!(transcript.len(), 190);
        let sig: P256Signature = sk.sign(&transcript);
        let der = normalize_p256_der_signature(sig.to_der().as_bytes()).unwrap();
        verify_p256_low_s(spki.as_bytes(), &transcript, &der).unwrap();
    }
}
