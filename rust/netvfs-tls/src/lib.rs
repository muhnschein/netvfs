// SPDX-License-Identifier: LGPL-2.1-or-later
//! TLS client side of the WebDAV and FTPS backends: rustls with ring, TLS 1.3 only, no client certificates.
//!
//! Trust: a certificate valid for the host under the system CAs needs no pin. Any other certificate
//! is the server's identity (`tls-spki-sha256`, its SubjectPublicKeyInfo): `connect` reports it,
//! C++ compares it with the account's pin (`checkServerIdentity`) before credentials go out. Later
//! handshakes of the same connection must present the same key, or a system-trusted certificate
//! when the first one was system trusted.
#![forbid(unsafe_code)]

use der::asn1::{AnyRef, GeneralizedTime, UtcTime};
use der::{Decode, Reader, SliceReader, Tag, TagNumber, Tagged};
use netvfs_vfs::{CertificateInfo, ErrorName, IdentityKind, Params, ServerIdentity, Status};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    ClientSessionStore, Resumption, Tls12ClientSessionValue, Tls13ClientSessionValue, WebPkiServerVerifier,
};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, ring};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, NamedGroup, RootCertStore, SignatureScheme,
};
use socket2::{SockRef, TcpKeepalive};
use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
pub use tokio_rustls::client::TlsStream;

/// `ServerIdentity::algorithm` of a TLS identity: the key is a DER SubjectPublicKeyInfo.
pub const ALGORITHM: &str = "tls-spki-sha256";

/// The certificate of the last handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// DER SubjectPublicKeyInfo of the leaf.
    pub spki: Vec<u8>,
    /// Chain and host name verified against the trust anchors.
    pub system_trusted: bool,
    /// What the leaf says about itself.
    pub certificate: CertificateInfo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Policy {
    Open,
    Key(Vec<u8>),
    System,
}

#[derive(Debug)]
struct State {
    policy: Policy,
    last: Option<Seen>,
}

struct Verifier {
    webpki: Option<Arc<WebPkiServerVerifier>>,
    algorithms: WebPkiSupportedAlgorithms,
    state: Mutex<State>,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier").field("anchors", &self.webpki.is_some()).finish_non_exhaustive()
    }
}

impl Verifier {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The DER SubjectPublicKeyInfo of DER X.509 certificate `cert` of any version, extensions unread.
#[must_use]
pub fn cert_spki(cert: &[u8]) -> Option<&[u8]> {
    let mut reader = SliceReader::new(cert).ok()?;
    let spki = reader
        .sequence(|cert| {
            let spki = cert.sequence(|tbs| {
                let v3 = Tag::ContextSpecific { constructed: true, number: TagNumber(0) };
                if Tag::peek(tbs)? == v3 {
                    tbs.tlv_bytes()?;
                }
                let _serial = tbs.tlv_bytes()?;
                let _signature = tbs.tlv_bytes()?;
                let _issuer = tbs.tlv_bytes()?;
                let _validity = tbs.tlv_bytes()?;
                let _subject = tbs.tlv_bytes()?;
                Tag::peek(tbs)?.assert_eq(Tag::Sequence)?;
                let spki = tbs.tlv_bytes()?;
                while !tbs.is_finished() {
                    tbs.tlv_bytes()?;
                }
                Ok::<_, der::Error>(spki)
            })?;
            cert.tlv_bytes()?;
            cert.tlv_bytes()?;
            Ok::<_, der::Error>(spki)
        })
        .ok()?;
    reader.finish().ok()?;
    Some(spki)
}

/// Longest certificate name kept, in bytes.
pub const MAX_NAME_BYTES: usize = 255;

const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

fn text_of(any: AnyRef<'_>) -> Option<String> {
    match any.tag() {
        Tag::Utf8String | Tag::PrintableString | Tag::Ia5String => {
            let text = std::str::from_utf8(any.value()).ok()?;
            if text.is_empty() || text.chars().any(char::is_control) {
                return None;
            }
            let mut kept = String::with_capacity(text.len().min(MAX_NAME_BYTES));
            for c in text.chars() {
                if kept.len().saturating_add(c.len_utf8()) > MAX_NAME_BYTES {
                    break;
                }
                kept.push(c);
            }
            Some(kept)
        }
        _ => None,
    }
}

fn common_name(subject: &[u8]) -> der::Result<Option<String>> {
    let mut rdns = SliceReader::new(subject)?;
    while !rdns.is_finished() {
        let set = AnyRef::decode(&mut rdns)?;
        let mut attributes = SliceReader::new(set.value())?;
        while !attributes.is_finished() {
            let attribute = AnyRef::decode(&mut attributes)?;
            let mut parts = SliceReader::new(attribute.value())?;
            let oid = AnyRef::decode(&mut parts)?;
            let value = AnyRef::decode(&mut parts)?;
            if oid.tag() == Tag::ObjectIdentifier
                && oid.value() == OID_COMMON_NAME
                && let Some(name) = text_of(value)
            {
                return Ok(Some(name));
            }
        }
    }
    Ok(None)
}

fn dns_name(extensions: &[u8]) -> der::Result<Option<String>> {
    let mut outer = SliceReader::new(extensions)?;
    let list = AnyRef::decode(&mut outer)?;
    let mut items = SliceReader::new(list.value())?;
    while !items.is_finished() {
        let extension = AnyRef::decode(&mut items)?;
        let mut parts = SliceReader::new(extension.value())?;
        let oid = AnyRef::decode(&mut parts)?;
        if oid.tag() != Tag::ObjectIdentifier || oid.value() != OID_SUBJECT_ALT_NAME {
            continue;
        }
        let mut value = AnyRef::decode(&mut parts)?;
        if value.tag() == Tag::Boolean {
            value = AnyRef::decode(&mut parts)?;
        }
        let mut wrapped = SliceReader::new(value.value())?;
        let names = AnyRef::decode(&mut wrapped)?;
        let mut entries = SliceReader::new(names.value())?;
        while !entries.is_finished() {
            let entry = AnyRef::decode(&mut entries)?;
            if entry.tag() == (Tag::ContextSpecific { constructed: false, number: TagNumber(2) })
                && let Some(name) = text_of(AnyRef::new(Tag::Ia5String, entry.value())?)
            {
                return Ok(Some(name));
            }
        }
    }
    Ok(None)
}

fn expiry_ms(validity: &[u8]) -> der::Result<i64> {
    let mut times = SliceReader::new(validity)?;
    let _not_before = AnyRef::decode(&mut times)?;
    let not_after = AnyRef::decode(&mut times)?;
    let since_epoch = match not_after.tag() {
        Tag::UtcTime => UtcTime::try_from(not_after)?.to_unix_duration(),
        Tag::GeneralizedTime => GeneralizedTime::try_from(not_after)?.to_unix_duration(),
        tag => return Err(tag.value_error().into()),
    };
    Ok(i64::try_from(since_epoch.as_millis()).unwrap_or(0))
}

fn tbs_info(cert: &[u8]) -> der::Result<(String, i64)> {
    let mut reader = SliceReader::new(cert)?;
    let outer = AnyRef::decode(&mut reader)?;
    let mut parts = SliceReader::new(outer.value())?;
    let tbs = AnyRef::decode(&mut parts)?;
    let mut fields = SliceReader::new(tbs.value())?;
    let v3 = Tag::ContextSpecific { constructed: true, number: TagNumber(0) };
    if Tag::peek(&fields)? == v3 {
        fields.tlv_bytes()?;
    }
    let _serial = fields.tlv_bytes()?;
    let _signature = fields.tlv_bytes()?;
    let _issuer = fields.tlv_bytes()?;
    let validity = AnyRef::decode(&mut fields)?;
    let subject = AnyRef::decode(&mut fields)?;
    let _spki = fields.tlv_bytes()?;
    let expires = expiry_ms(validity.value()).unwrap_or(0);
    let mut name = common_name(subject.value()).unwrap_or(None);
    let extensions = Tag::ContextSpecific { constructed: true, number: TagNumber(3) };
    while name.is_none() && !fields.is_finished() {
        let field = AnyRef::decode(&mut fields)?;
        if field.tag() == extensions {
            name = dns_name(field.value()).unwrap_or(None);
        }
    }
    Ok((name.unwrap_or_default(), expires))
}

/// Name, end of validity and SHA-256 of DER X.509 certificate `cert`; what cannot be read stays empty.
#[must_use]
pub fn cert_info(cert: &[u8]) -> CertificateInfo {
    let (name, expires_ms) = tbs_info(cert).unwrap_or_default();
    CertificateInfo {
        name,
        expires_ms,
        sha256: ::ring::digest::digest(&::ring::digest::SHA256, cert).as_ref().to_vec(),
    }
}

fn spki_of(cert: &CertificateDer<'_>) -> Result<Vec<u8>, rustls::Error> {
    if let Ok(parsed) = webpki::EndEntityCert::try_from(cert) {
        return Ok(parsed.subject_public_key_info().as_ref().to_vec());
    }
    cert_spki(cert)
        .map(<[u8]>::to_vec)
        .ok_or(rustls::Error::InvalidCertificate(CertificateError::BadEncoding))
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let spki = spki_of(end_entity)?;
        let system_trusted = self.webpki.as_ref().is_some_and(|v| {
            v.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now).is_ok()
        });
        let mut state = self.state();
        let allowed = match &state.policy {
            Policy::Open => true,
            Policy::Key(key) => *key == spki,
            Policy::System => system_trusted,
        };
        state.last = Some(Seen { spki, system_trusted, certificate: cert_info(end_entity) });
        drop(state);
        if allowed {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let spki = SubjectPublicKeyInfoDer::from(spki_of(cert)?);
        rustls::crypto::verify_tls13_signature_with_raw_key(message, &spki, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The trust anchors that make a certificate system trusted.
#[derive(Debug, Clone)]
pub enum Anchors {
    /// The system CA store, read once per process.
    System,
    /// These (tests).
    Custom(Arc<RootCertStore>),
}

fn system_roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    Arc::clone(ROOTS.get_or_init(|| {
        let mut store = RootCertStore::empty();
        store.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        Arc::new(store)
    }))
}

#[allow(deprecated, reason = "ring stays the provider: no C library beyond it, no post-quantum key exchange")]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

/// TLS for one server: the handshakes of one backend connection share it.
#[derive(Clone)]
pub struct Client {
    connector: TlsConnector,
    verifier: Arc<Verifier>,
    name: ServerName<'static>,
    tickets: Arc<Tickets>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("name", &self.name)
            .field("verifier", &self.verifier)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// TLS 1.3 to `host` (name or address literal), offering `alpn`.
    ///
    /// # Errors
    /// `InvalidName` for a host that is neither a DNS name nor an address; `Internal` when rustls refuses the
    /// configuration.
    pub fn new(host: &str, alpn: &[&[u8]], anchors: &Anchors) -> Result<Self, Status> {
        let name = ServerName::try_from(host.trim_start_matches('[').trim_end_matches(']'))
            .map_err(|_bad| Status::invalid_name(format!("Not a host name: {host}")))?
            .to_owned();
        let roots = match anchors {
            Anchors::System => system_roots(),
            Anchors::Custom(roots) => Arc::clone(roots),
        };
        let provider = provider();
        let webpki = if roots.is_empty() {
            None
        } else {
            Some(
                WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(&provider))
                    .build()
                    .map_err(|e| Status::internal(format!("TLS trust anchors: {e}")))?,
            )
        };
        let verifier = Arc::new(Verifier {
            webpki,
            algorithms: provider.signature_verification_algorithms,
            state: Mutex::new(State { policy: Policy::Open, last: None }),
        });
        let dyn_verifier: Arc<dyn ServerCertVerifier> = Arc::<Verifier>::clone(&verifier);
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| Status::internal(format!("TLS configuration: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(dyn_verifier)
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let tickets = Arc::new(Tickets::default());
        config.resumption = Resumption::store(Arc::<Tickets>::clone(&tickets));
        Ok(Self { connector: TlsConnector::from(Arc::new(config)), verifier, name, tickets })
    }

    /// The handshake over `tcp`, within `timeout`.
    ///
    /// # Errors
    /// `ServerIdentityChanged` for a certificate later handshakes may not present; `SecurityPolicy` when the
    /// server offers no TLS 1.3; `Timeout`; `ConnectionLost` for other failures.
    pub async fn handshake(&self, tcp: TcpStream, timeout: Duration) -> Result<TlsStream<TcpStream>, Status> {
        let shake = self.connector.connect(self.name.clone(), tcp);
        let stream = tokio::time::timeout(timeout, shake)
            .await
            .map_err(|_elapsed| Status::new(ErrorName::Timeout, "The TLS handshake timed out"))?;
        stream.map_err(|e| handshake_error(&e))
    }

    /// Session tickets held for resuming. TLS 1.3 uses each once.
    #[must_use]
    pub fn tickets(&self) -> usize {
        self.tickets.held()
    }

    /// Drops the tickets held: those of a session that came to nothing resume no other.
    pub fn forget_tickets(&self) {
        self.tickets.tls13.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }

    /// The certificate of the last handshake.
    #[must_use]
    pub fn seen(&self) -> Option<Seen> {
        self.verifier.state().last.clone()
    }

    /// What `connect` reports after the first handshake, `pinned` telling whether the account has a pin:
    /// no identity for a system-trusted certificate without a pin, else the key. Fixes what later handshakes
    /// must present. `None` as well before any handshake.
    #[must_use]
    pub fn settle(&self, pinned: bool) -> Option<ServerIdentity> {
        let mut state = self.verifier.state();
        let seen = state.last.clone()?;
        if seen.system_trusted && !pinned {
            state.policy = Policy::System;
            return None;
        }
        state.policy = Policy::Key(seen.spki.clone());
        drop(state);
        Some(identity(seen.spki, seen.certificate))
    }
}

/// Host (brackets dropped) and port of `params`; `default_port` for none.
///
/// # Errors
/// `Internal` for an empty host or one holding `@` or `/`, or a port out of range.
pub fn host_port(params: &Params, default_port: u16) -> Result<(String, u16), Status> {
    if params.host.is_empty() || params.host.contains(['@', '/']) {
        return Err(Status::internal("Invalid server name"));
    }
    let port = if params.port <= 0 {
        default_port
    } else {
        u16::try_from(params.port).map_err(|_e| Status::internal(format!("Invalid port {}", params.port)))?
    };
    Ok((params.host.trim_start_matches('[').trim_end_matches(']').to_owned(), port))
}

/// `ms` milliseconds when positive, else `default`.
#[must_use]
pub fn timeout_or(ms: i32, default: Duration) -> Duration {
    match u64::try_from(ms) {
        Ok(ms) if ms > 0 => Duration::from_millis(ms),
        _ => default,
    }
}

/// Whether credentials must not go out: `pin` set and the handshake's key (`seen`) not it, or none seen.
#[must_use]
pub fn refuses_credentials(pin: Option<&str>, seen: Option<&Seen>) -> bool {
    match (pin, seen) {
        (Some(pin), Some(seen)) => !pin_matches(pin, &seen.spki),
        (Some(_), None) => true,
        (None, _) => false,
    }
}

/// Refusal to sign in where [`refuses_credentials`].
#[must_use]
pub fn identity_changed() -> Status {
    Status::new(
        ErrorName::ServerIdentityChanged,
        "The server certificate does not match the saved one; not signing in",
    )
}

/// Whether `pin` (`tls-spki-sha256 <base64>`, as C++ `ServerIdentity::toPin` writes it) names `spki`; a pin that
/// cannot be read names nothing.
#[must_use]
pub fn pin_matches(pin: &str, spki: &[u8]) -> bool {
    let fields: Vec<&str> = pin.split_ascii_whitespace().collect();
    let [algorithm, key] = fields.as_slice() else {
        return false;
    };
    *algorithm == ALGORITHM
        && data_encoding::BASE64.decode(key.as_bytes()).is_ok_and(|k| !k.is_empty() && k == spki)
}

/// The `ServerIdentity` of a key and the certificate that carried it; fingerprint `SHA256:` + unpadded base64
/// of the SPKI's digest, as for SSH keys.
#[must_use]
pub fn identity(spki: Vec<u8>, certificate: CertificateInfo) -> ServerIdentity {
    let digest = ::ring::digest::digest(&::ring::digest::SHA256, &spki);
    ServerIdentity {
        kind: IdentityKind::Tls,
        algorithm: ALGORITHM.to_owned(),
        fingerprint: format!("SHA256:{}", data_encoding::BASE64_NOPAD.encode(digest.as_ref())),
        public_key: spki,
        certificate,
    }
}

fn handshake_error(e: &std::io::Error) -> Status {
    let tls = e.get_ref().and_then(<dyn std::error::Error + Send + Sync>::downcast_ref::<rustls::Error>);
    match tls {
        Some(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)) => {
            Status::new(
                ErrorName::ServerIdentityChanged,
                "The server presented another certificate than at the start of the connection",
            )
        }
        Some(
            rustls::Error::PeerIncompatible(_)
            | rustls::Error::AlertReceived(
                rustls::AlertDescription::ProtocolVersion | rustls::AlertDescription::HandshakeFailure,
            ),
        ) => Status::new(ErrorName::SecurityPolicy, "The server does not offer TLS 1.3")
            .with_detail(e.to_string()),
        Some(other) => {
            Status::new(ErrorName::ConnectionLost, "The TLS handshake failed").with_detail(other.to_string())
        }
        None => Status::new(ErrorName::ConnectionLost, "The TLS handshake failed").with_detail(e.to_string()),
    }
}

/// The addresses of `host`.
///
/// # Errors
/// `NetworkUnreachable` when the name does not resolve.
pub async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, Status> {
    let unresolved = |why: &str| {
        Status::new(ErrorName::NetworkUnreachable, format!("Cannot resolve the server name: {why}"))
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let addrs = netvfs_vfs::net::resolve(bare, port).await.map_err(|e| unresolved(&e.kind().to_string()))?;
    if addrs.is_empty() {
        return Err(unresolved("no address"));
    }
    Ok(addrs)
}

/// A TCP connection to the first of `addrs` that answers ([`netvfs_vfs::net::connect_tcp`]), within `timeout` in all.
///
/// # Errors
/// `Timeout` when the time is up, else `NetworkUnreachable` with the last failure.
pub async fn connect_tcp(addrs: &[SocketAddr], timeout: Duration) -> Result<TcpStream, Status> {
    let attempt = async {
        let (stream, _) =
            netvfs_vfs::net::connect_tcp(addrs).await.map_err(|e| unreachable(&e.to_string()))?;
        stream.set_nodelay(true).map_err(|e| unreachable(&e.to_string()))?;
        Ok(stream)
    };
    tokio::time::timeout(timeout, attempt)
        .await
        .map_err(|_elapsed| Status::new(ErrorName::Timeout, "The server did not answer in time"))?
}

/// Has TCP probe a quiet `tcp` every `every` (whole seconds), so that routers on the way keep it known. A peer
/// that answers nothing for four times that long ends the connection.
///
/// # Errors
/// `NetworkUnreachable` when the socket refuses.
pub fn keep_alive(tcp: &TcpStream, every: Duration) -> Result<(), Status> {
    let probes = TcpKeepalive::new().with_time(every).with_interval(every).with_retries(3);
    let socket = SockRef::from(tcp);
    socket
        .set_tcp_keepalive(&probes)
        .and_then(|()| socket.set_tcp_user_timeout(Some(every.saturating_mul(4))))
        .map_err(|e| unreachable(&e.to_string()))
}

/// `status` of a failed `connect`, with `ConnectionLost` as `NetworkUnreachable`: a connection that ended before a
/// session was set up gave no session, as SFTP reports it.
#[must_use]
pub fn connecting(status: Status) -> Status {
    if status.name != ErrorName::ConnectionLost {
        return status;
    }
    let why = if status.detail.is_empty() {
        status.message
    } else {
        format!("{}: {}", status.message, status.detail)
    };
    Status::new(ErrorName::NetworkUnreachable, "The server closed the connection").with_detail(why)
}

fn unreachable(why: &str) -> Status {
    Status::new(ErrorName::NetworkUnreachable, "Cannot reach the server").with_detail(why)
}

#[derive(Debug, Default)]
struct Tickets {
    tls13: Mutex<VecDeque<Tls13ClientSessionValue>>,
}

impl Tickets {
    const MAX: usize = 8;

    fn held(&self) -> usize {
        self.tls13.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

impl ClientSessionStore for Tickets {
    fn set_kx_hint(&self, _server: ServerName<'static>, _group: NamedGroup) {}

    fn kx_hint(&self, _server: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }

    fn set_tls12_session(&self, _server: ServerName<'static>, _value: Tls12ClientSessionValue) {}

    fn tls12_session(&self, _server: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }

    fn remove_tls12_session(&self, _server: &ServerName<'static>) {}

    fn insert_tls13_ticket(&self, _server: ServerName<'static>, value: Tls13ClientSessionValue) {
        let mut held = self.tls13.lock().unwrap_or_else(PoisonError::into_inner);
        if held.len() >= Self::MAX {
            held.pop_front();
        }
        held.push_back(value);
    }

    fn take_tls13_ticket(&self, _server: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        self.tls13.lock().unwrap_or_else(PoisonError::into_inner).pop_back()
    }
}

#[cfg(any(test, feature = "testing"))]
pub mod testing;
#[cfg(test)]
mod tests;
