//! rustls SPKI-pinning certificate verifier, volatile single-use 0-RTT ticket store,
//! and quinn ClientConfig builders for sunshine-pair/1 and sunshine-stream/1.

use crate::protocol::{ALPN_PAIR, ALPN_STREAM, sha256};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, MtuDiscoveryConfig, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    ClientSessionStore, ResolvesClientCert, Resumption, Tls12ClientSessionValue,
    Tls13ClientSessionValue,
};
use rustls::crypto::ring::default_provider;
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, Error as TlsError, NamedGroup, SignatureScheme};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use x509_parser::prelude::{FromDer, X509Certificate};

const MAX_CERT_DER_BYTES: usize = 64 * 1024;
const MAX_SPKI_DER_BYTES: usize = 8 * 1024;
const MAX_VOLATILE_TICKETS: usize = 32;
const TICKET_TTL: Duration = Duration::from_secs(600);

/// Extract exact raw DER SubjectPublicKeyInfo from a canonical DER X.509 leaf certificate
/// and compute SHA-256(SPKI). Rejects trailing bytes and oversized certificates.
pub fn spki_sha256_from_cert_der(cert_der: &[u8]) -> Result<[u8; 32], TlsError> {
    if cert_der.is_empty() || cert_der.len() > MAX_CERT_DER_BYTES {
        return Err(TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding));
    }
    let (rem, cert) = X509Certificate::from_der(cert_der)
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    if !rem.is_empty() {
        return Err(TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding));
    }
    let spki = cert.tbs_certificate.subject_pki.raw;
    if spki.is_empty() || spki.len() > MAX_SPKI_DER_BYTES {
        return Err(TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding));
    }
    Ok(sha256(spki))
}

#[derive(Debug)]
struct SpkiPinVerifier {
    expected_pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl SpkiPinVerifier {
    fn new(expected_pin: [u8; 32]) -> Self {
        Self {
            expected_pin,
            provider: Arc::new(default_provider()),
        }
    }
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual_pin = spki_sha256_from_cert_der(end_entity.as_ref())?;
        if bool::from(actual_pin.ct_eq(&self.expected_pin)) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Process-local volatile single-use 0-RTT ticket key (never written to disk).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TicketKey {
    pub host_id: [u8; 16],
    pub host_pin: [u8; 32],
    pub principal_id: [u8; 16],
    pub credential_epoch: u64,
    pub spki_digest: [u8; 32],
}

struct CachedTicket {
    value: Tls13ClientSessionValue,
    stored_at: Instant,
}

#[derive(Default)]
struct VolatileTicketStoreInner {
    entries: HashMap<TicketKey, CachedTicket>,
    order: VecDeque<TicketKey>,
}

pub struct VolatileTicketStore {
    inner: Mutex<VolatileTicketStoreInner>,
}

impl VolatileTicketStore {
    pub fn global() -> &'static Arc<Self> {
        static STORE: OnceLock<Arc<VolatileTicketStore>> = OnceLock::new();
        STORE.get_or_init(|| {
            Arc::new(Self {
                inner: Mutex::new(VolatileTicketStoreInner::default()),
            })
        })
    }

    pub fn take(&self, key: &TicketKey) -> Option<Tls13ClientSessionValue> {
        let mut inner = self.inner.lock().unwrap();
        let entry = inner.entries.remove(key)?;
        inner.order.retain(|k| k != key);
        if entry.stored_at.elapsed() >= TICKET_TTL {
            return None;
        }
        Some(entry.value)
    }

    pub fn insert(&self, key: TicketKey, value: Tls13ClientSessionValue) {
        let mut inner = self.inner.lock().unwrap();
        let VolatileTicketStoreInner { entries, order } = &mut *inner;
        let now = Instant::now();
        entries.retain(|_, v| now.duration_since(v.stored_at) < TICKET_TTL);
        order.retain(|k| entries.contains_key(k) && k != &key);
        while entries.len() >= MAX_VOLATILE_TICKETS {
            if let Some(oldest) = order.pop_front() {
                entries.remove(&oldest);
            } else {
                break;
            }
        }
        entries.insert(
            key,
            CachedTicket {
                value,
                stored_at: now,
            },
        );
        order.push_back(key);
    }

    pub fn clear_host(&self, host_id: &[u8; 16]) {
        let mut inner = self.inner.lock().unwrap();
        let VolatileTicketStoreInner { entries, order } = &mut *inner;
        entries.retain(|k, _| &k.host_id != host_id);
        order.retain(|k| entries.contains_key(k));
    }
}

/// Per-connection session store that serves at most one burned single-use ticket
/// and defers committing newly received tickets until streaming admission completes.
#[derive(Debug)]
pub struct ConnectionTicketAdapter {
    key: TicketKey,
    global: Arc<VolatileTicketStore>,
    state: Mutex<AdapterState>,
}

#[derive(Default)]
struct AdapterState {
    offered: Option<Tls13ClientSessionValue>,
    offered_attempted: bool,
    pending_new: Option<Tls13ClientSessionValue>,
    admitted: bool,
    kx_hint: Option<NamedGroup>,
}

impl std::fmt::Debug for VolatileTicketStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VolatileTicketStore").finish()
    }
}

impl std::fmt::Debug for AdapterState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdapterState")
            .field("has_offered", &self.offered.is_some())
            .field("offered_attempted", &self.offered_attempted)
            .field("has_pending_new", &self.pending_new.is_some())
            .field("admitted", &self.admitted)
            .finish()
    }
}

impl ConnectionTicketAdapter {
    pub fn new(key: TicketKey, global: Arc<VolatileTicketStore>, allow_0rtt: bool) -> Arc<Self> {
        let offered = if allow_0rtt { global.take(&key) } else { None };
        Arc::new(Self {
            key,
            global,
            state: Mutex::new(AdapterState {
                offered,
                ..Default::default()
            }),
        })
    }

    pub fn has_offered_ticket(&self) -> bool {
        let st = self.state.lock().unwrap();
        st.offered.is_some() || st.offered_attempted
    }

    /// Call only after full streaming admission succeeds (proof verified + SERVER_HELLO valid).
    pub fn mark_admitted(&self) {
        let mut st = self.state.lock().unwrap();
        st.admitted = true;
        if let Some(ticket) = st.pending_new.take() {
            self.global.insert(self.key, ticket);
        }
    }
}

impl ClientSessionStore for ConnectionTicketAdapter {
    fn set_kx_hint(&self, _server_name: ServerName<'static>, group: NamedGroup) {
        self.state.lock().unwrap().kx_hint = Some(group);
    }

    fn kx_hint(&self, _server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.state.lock().unwrap().kx_hint
    }

    fn set_tls12_session(&self, _server_name: ServerName<'static>, _value: Tls12ClientSessionValue) {}
    fn tls12_session(&self, _server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }
    fn remove_tls12_session(&self, _server_name: &ServerName<'_>) {}

    fn insert_tls13_ticket(&self, _server_name: ServerName<'static>, value: Tls13ClientSessionValue) {
        let mut st = self.state.lock().unwrap();
        if st.admitted {
            self.global.insert(self.key, value);
        } else {
            st.pending_new = Some(value);
        }
    }

    fn take_tls13_ticket(&self, _server_name: &ServerName<'_>) -> Option<Tls13ClientSessionValue> {
        let mut st = self.state.lock().unwrap();
        let ticket = st.offered.take();
        if ticket.is_some() {
            st.offered_attempted = true;
        }
        ticket
    }
}

fn base_transport_config(streaming: bool) -> TransportConfig {
    let mut t = TransportConfig::default();
    t.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    t.keep_alive_interval(Some(Duration::from_secs(5)));
    t.max_concurrent_bidi_streams(VarInt::from_u32(0));
    t.max_concurrent_uni_streams(VarInt::from_u32(0));
    t.initial_mtu(1200);
    t.min_mtu(1200);
    t.mtu_discovery_config(Some(MtuDiscoveryConfig::default()));
    if streaming {
        t.datagram_receive_buffer_size(Some(512 * 1024));
        t.datagram_send_buffer_size(128 * 1024);
    } else {
        t.datagram_receive_buffer_size(None);
    }
    t
}

pub fn build_pair_client_config(host_pin: [u8; 32]) -> Result<ClientConfig, String> {
    let provider = Arc::new(default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("rustls builder: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SpkiPinVerifier::new(host_pin)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_PAIR.to_vec()];
    tls.resumption = Resumption::disabled();
    tls.enable_early_data = false;

    let quic_tls = QuicClientConfig::try_from(tls).map_err(|e| format!("quic tls config: {e}"))?;
    let mut cfg = ClientConfig::new(Arc::new(quic_tls));
    cfg.transport_config(Arc::new(base_transport_config(false)));
    Ok(cfg)
}

#[derive(Debug)]
struct NoClientCertResolver;

impl ResolvesClientCert for NoClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

fn shared_no_client_auth() -> Arc<dyn ResolvesClientCert> {
    static RESOLVER: OnceLock<Arc<dyn ResolvesClientCert>> = OnceLock::new();
    RESOLVER.get_or_init(|| Arc::new(NoClientCertResolver)).clone()
}

fn shared_pin_verifier(host_pin: [u8; 32]) -> Arc<dyn ServerCertVerifier> {
    static VERIFIERS: OnceLock<Mutex<HashMap<[u8; 32], Arc<dyn ServerCertVerifier>>>> =
        OnceLock::new();
    let map = VERIFIERS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap();
    guard
        .entry(host_pin)
        .or_insert_with(|| Arc::new(SpkiPinVerifier::new(host_pin)))
        .clone()
}

pub fn build_stream_client_config(
    host_pin: [u8; 32],
    ticket_adapter: Arc<ConnectionTicketAdapter>,
    enable_0rtt: bool,
) -> Result<ClientConfig, String> {
    let provider = Arc::new(default_provider());
    // Reuse stable Arc pointers for verifier and client-cert resolver per host_pin,
    // because rustls 0.23 binds TLS 1.3 tickets to Weak::ptr_eq of both objects.
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("rustls builder: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(shared_pin_verifier(host_pin))
        .with_client_cert_resolver(shared_no_client_auth());
    // stream-host/src/tickets.rs requires ALPN to be EXCLUSIVELY sunshine-stream/1.
    tls.alpn_protocols = vec![ALPN_STREAM.to_vec()];
    tls.resumption = Resumption::store(ticket_adapter);
    tls.enable_early_data = enable_0rtt;

    let quic_tls = QuicClientConfig::try_from(tls).map_err(|e| format!("quic tls config: {e}"))?;
    let mut cfg = ClientConfig::new(Arc::new(quic_tls));
    cfg.transport_config(Arc::new(base_transport_config(true)));
    Ok(cfg)
}
