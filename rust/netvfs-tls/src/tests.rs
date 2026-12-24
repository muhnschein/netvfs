// SPDX-License-Identifier: LGPL-2.1-or-later
use super::*;
use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use std::net::Ipv4Addr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const CA: &[u8] = include_bytes!("../testdata/ca.der");
const LEAF: &[u8] = include_bytes!("../testdata/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("../testdata/leaf.key.der");
const SELF: &[u8] = include_bytes!("../testdata/self.der");
const SELF_KEY: &[u8] = include_bytes!("../testdata/self.key.der");
const SAN_ONLY: &[u8] = include_bytes!("../testdata/san-only.der");
const V1: &[u8] = include_bytes!("../testdata/v1-self.der");
const V1_KEY: &[u8] = include_bytes!("../testdata/v1-self.key.der");
const CRITICAL: &[u8] = include_bytes!("../testdata/critical-self.der");
const CRITICAL_KEY: &[u8] = include_bytes!("../testdata/critical-self.key.der");
const LONG: Duration = Duration::from_secs(20);

fn anchors() -> Anchors {
    let mut store = RootCertStore::empty();
    store.add(CertificateDer::from(CA.to_vec())).unwrap();
    Anchors::Custom(Arc::new(store))
}

fn server_config(
    cert: &[u8],
    key: &[u8],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    let config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(CertifiedKey::new(
            vec![CertificateDer::from(cert.to_vec())],
            signing_key(key),
        ))));
    Arc::new(config)
}

fn signing_key(key: &[u8]) -> Arc<dyn rustls::sign::SigningKey> {
    provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())))
        .unwrap()
}

fn key_spki(key: &[u8]) -> Vec<u8> {
    signing_key(key).public_key().unwrap().to_vec()
}

async fn server(certs: Vec<(&'static [u8], &'static [u8])>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        for (cert, key) in certs {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = TlsAcceptor::from(server_config(cert, key, &[&rustls::version::TLS13]));
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut b = [0u8; 1];
                    if tls.read_exact(&mut b).await.is_ok() {
                        tls.write_all(&b).await.ok();
                        tls.shutdown().await.ok();
                    }
                }
            });
        }
    });
    addr
}

async fn shake(client: &Client, addr: SocketAddr) -> Result<TlsStream<TcpStream>, Status> {
    let tcp = connect_tcp(&[addr], LONG).await.unwrap();
    let mut tls = client.handshake(tcp, LONG).await?;
    tls.write_all(b"x").await.unwrap();
    let mut b = [0u8; 1];
    tls.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"x");
    Ok(tls)
}

fn spki(cert: &[u8]) -> Vec<u8> {
    spki_of(&CertificateDer::from(cert.to_vec())).unwrap()
}

#[test]
fn the_spki_is_the_certificates_own() {
    for cert in [LEAF, SELF, CA] {
        let key = spki(cert);
        assert_eq!(key.len(), 91);
        assert_eq!(key[..4], [0x30, 0x59, 0x30, 0x13]);
        assert!(cert.windows(key.len()).any(|w| w == key.as_slice()), "SPKI not inside the certificate");
    }
    assert_ne!(spki(LEAF), spki(SELF));
    assert_eq!(
        spki_of(&CertificateDer::from(b"not a certificate".to_vec())),
        Err(rustls::Error::InvalidCertificate(CertificateError::BadEncoding))
    );
}

#[test]
fn the_spki_of_any_certificate_version_is_read_without_its_extensions() {
    for cert in [LEAF, SELF, CA] {
        assert_eq!(cert_spki(cert), Some(spki(cert).as_slice()));
    }
    assert_eq!(cert_spki(V1), Some(key_spki(V1_KEY).as_slice()));
    assert_eq!(cert_spki(CRITICAL), Some(key_spki(CRITICAL_KEY).as_slice()));
    assert_eq!(spki(V1), key_spki(V1_KEY));
    for cert in [V1, CRITICAL, SELF] {
        assert_eq!(cert_spki(&cert[..cert.len() - 1]), None);
        assert_eq!(cert_spki(&[cert, &[0]].concat()), None);
    }
    let mut no_key = V1.to_vec();
    let at = no_key.windows(4).position(|w| w == [0x30, 0x59, 0x30, 0x13]).unwrap();
    no_key[at] = 0x31;
    assert_eq!(cert_spki(&no_key), None);
    assert_eq!(cert_spki(b""), None);
    assert_eq!(cert_spki(&[0x30, 0x00]), None);
}

#[tokio::test]
async fn a_system_trusted_certificate_needs_no_pin() {
    let addr = server(vec![(LEAF, LEAF_KEY)]).await;
    let client = Client::new("localhost", &[], &anchors()).unwrap();
    assert_eq!(client.seen(), None);
    assert_eq!(client.settle(false), None, "nothing seen yet");
    shake(&client, addr).await.unwrap();
    assert_eq!(
        client.seen(),
        Some(Seen { spki: spki(LEAF), system_trusted: true, certificate: cert_info(LEAF) })
    );
    assert_eq!(client.settle(false), None);
}

#[tokio::test]
async fn a_pinned_account_gets_the_key_even_when_trusted() {
    let addr = server(vec![(LEAF, LEAF_KEY)]).await;
    let client = Client::new("127.0.0.1", &[], &anchors()).unwrap();
    shake(&client, addr).await.unwrap();
    assert!(client.seen().unwrap().system_trusted, "IP SAN matches");
    let id = client.settle(true).unwrap();
    assert_eq!(
        id,
        ServerIdentity {
            kind: IdentityKind::Tls,
            algorithm: "tls-spki-sha256".to_owned(),
            public_key: spki(LEAF),
            fingerprint: "SHA256:YRJNT1raOBF1/lvOiGJd7ek5P0kbBz/nm/WIOLFcoA0".to_owned(),
            certificate: CertificateInfo {
                name: "localhost".to_owned(),
                expires_ms: 4_948_540_750_000,
                sha256: hex("1DE02AFAE573F56F62E856511F2DFF8EE5D4EBDD1855253FC42A13E63D1442A4"),
            },
        }
    );
}

fn hex(text: &str) -> Vec<u8> {
    data_encoding::HEXUPPER.decode(text.as_bytes()).unwrap()
}

#[test]
fn certificate_info_reads_name_expiry_and_digest() {
    let info = cert_info(SELF);
    assert_eq!((info.name.as_str(), info.expires_ms), ("localhost", 4_948_540_750_000));
    assert_eq!(info.sha256, hex("C987A1AB009B0BA195F25AD70F783C0B9751F9675D6956D320AEC9B99C3B2BE4"));
    let san = cert_info(SAN_ONLY);
    assert_eq!(
        (san.name.as_str(), san.expires_ms),
        ("files.example", 2_111_858_388_000),
        "UTCTime, IP SAN first"
    );
    assert_eq!(san.sha256, hex("4AFC9903BCA3AF3F7672235C35B4804C828D3E4E15A4B8B1B27C173CBD5210B4"));
    assert_eq!(cert_info(V1).name, "localhost", "no extensions");
    assert_eq!(cert_info(CA).name, "netvfs test CA", "extensions without a name");
    let garbage = cert_info(b"not a certificate");
    assert_eq!((garbage.name.as_str(), garbage.expires_ms), ("", 0));
    assert_eq!(garbage.sha256.len(), 32);
}

fn utf8(text: &str) -> AnyRef<'_> {
    AnyRef::new(Tag::Utf8String, text.as_bytes()).unwrap()
}

#[test]
fn certificate_names_are_capped_and_checked() {
    let long = "a".repeat(MAX_NAME_BYTES + 10);
    assert_eq!(text_of(utf8(&long)).unwrap().len(), MAX_NAME_BYTES);
    let wide = "é".repeat(MAX_NAME_BYTES);
    let cut = text_of(utf8(&wide)).unwrap();
    assert!(cut.len() <= MAX_NAME_BYTES && cut.len() >= MAX_NAME_BYTES - 1);
    assert_eq!(text_of(utf8("nas\nhome")), None);
    assert_eq!(text_of(utf8("")), None);
    assert_eq!(text_of(AnyRef::new(Tag::BmpString, b"\0a").unwrap()), None);
    assert_eq!(text_of(AnyRef::new(Tag::PrintableString, b"nas").unwrap()).as_deref(), Some("nas"));
    assert_eq!(text_of(AnyRef::new(Tag::Ia5String, &[0xff]).unwrap()), None);
}

#[tokio::test]
async fn a_self_signed_certificate_is_reported() {
    let addr = server(vec![(SELF, SELF_KEY)]).await;
    let client = Client::new("localhost", &[], &anchors()).unwrap();
    shake(&client, addr).await.unwrap();
    assert_eq!(
        client.seen(),
        Some(Seen { spki: spki(SELF), system_trusted: false, certificate: cert_info(SELF) })
    );
    assert_eq!(client.settle(false), Some(identity(spki(SELF), cert_info(SELF))));
}

#[tokio::test]
async fn another_host_name_is_not_trusted() {
    let addr = server(vec![(LEAF, LEAF_KEY)]).await;
    let client = Client::new("nas.example", &[], &anchors()).unwrap();
    shake(&client, addr).await.unwrap();
    assert!(!client.seen().unwrap().system_trusted);
    assert_eq!(client.settle(false), Some(identity(spki(LEAF), cert_info(LEAF))));
}

#[tokio::test]
async fn without_anchors_nothing_is_trusted() {
    let addr = server(vec![(LEAF, LEAF_KEY)]).await;
    let client = Client::new("localhost", &[], &Anchors::Custom(Arc::new(RootCertStore::empty()))).unwrap();
    shake(&client, addr).await.unwrap();
    assert!(!client.seen().unwrap().system_trusted);
}

#[tokio::test]
async fn later_handshakes_must_present_the_settled_key() {
    let addr = server(vec![(SELF, SELF_KEY), (SELF, SELF_KEY), (LEAF, LEAF_KEY)]).await;
    let client = Client::new("localhost", &[], &anchors()).unwrap();
    shake(&client, addr).await.unwrap();
    client.settle(false).unwrap();
    shake(&client, addr).await.unwrap();
    let e = shake(&client, addr).await.unwrap_err();
    assert_eq!(e.name, ErrorName::ServerIdentityChanged, "{e:?}");
    assert_eq!(client.seen().unwrap().spki, spki(LEAF));
}

#[tokio::test]
async fn certificates_webpki_cannot_read_are_pinned_by_their_key() {
    for (cert, key) in [(V1, V1_KEY), (CRITICAL, CRITICAL_KEY)] {
        assert!(webpki::EndEntityCert::try_from(&CertificateDer::from(cert)).is_err());
        let addr = server(vec![(cert, key), (cert, key), (SELF, SELF_KEY)]).await;
        let client = Client::new("localhost", &[], &anchors()).unwrap();
        shake(&client, addr).await.unwrap();
        assert_eq!(
            client.seen(),
            Some(Seen { spki: key_spki(key), system_trusted: false, certificate: cert_info(cert) })
        );
        assert_eq!(client.settle(false), Some(identity(key_spki(key), cert_info(cert))));
        shake(&client, addr).await.unwrap();
        let e = shake(&client, addr).await.unwrap_err();
        assert_eq!(e.name, ErrorName::ServerIdentityChanged, "{e:?}");
    }
}

#[tokio::test]
async fn a_handshake_signed_by_another_key_than_the_certificates_fails() {
    for (cert, key) in [(V1, SELF_KEY), (SELF, V1_KEY), (LEAF, SELF_KEY)] {
        let addr = server(vec![(cert, key)]).await;
        let client = Client::new("localhost", &[], &anchors()).unwrap();
        let e = shake(&client, addr).await.unwrap_err();
        assert_eq!(e.name, ErrorName::ConnectionLost, "{e:?}");
    }
}

#[tokio::test]
async fn later_handshakes_must_stay_system_trusted() {
    let addr = server(vec![(LEAF, LEAF_KEY), (LEAF, LEAF_KEY), (SELF, SELF_KEY)]).await;
    let client = Client::new("localhost", &[], &anchors()).unwrap();
    shake(&client, addr).await.unwrap();
    assert_eq!(client.settle(false), None);
    shake(&client, addr).await.unwrap();
    let e = shake(&client, addr).await.unwrap_err();
    assert_eq!(e.name, ErrorName::ServerIdentityChanged, "{e:?}");
}

#[tokio::test]
async fn tls_1_2_is_refused() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let acceptor = TlsAcceptor::from(server_config(LEAF, LEAF_KEY, &[&rustls::version::TLS12]));
        acceptor.accept(tcp).await.ok();
    });
    let client = Client::new("localhost", &[], &anchors()).unwrap();
    let tcp = connect_tcp(&[addr], LONG).await.unwrap();
    let e = client.handshake(tcp, LONG).await.unwrap_err();
    assert_eq!(e.name, ErrorName::SecurityPolicy, "{e:?}");
    assert_eq!(client.seen(), None, "no certificate was looked at");
}

#[tokio::test]
async fn alpn_is_offered() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut config = (*server_config(LEAF, LEAF_KEY, &[&rustls::version::TLS13])).clone();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = TlsAcceptor::from(Arc::new(config)).accept(tcp).await.unwrap();
        tx.send(tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec)).unwrap();
    });
    let client = Client::new("localhost", &[b"http/1.1"], &anchors()).unwrap();
    let tcp = connect_tcp(&[addr], LONG).await.unwrap();
    client.handshake(tcp, LONG).await.unwrap();
    assert_eq!(rx.await.unwrap(), Some(b"http/1.1".to_vec()));
}

#[tokio::test]
async fn a_silent_server_times_out() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (keep_tx, keep_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (_tcp, _) = listener.accept().await.unwrap();
        keep_rx.await.ok();
    });
    let client = Client::new("localhost", &[], &anchors()).unwrap();
    let tcp = connect_tcp(&[addr], LONG).await.unwrap();
    let e = client.handshake(tcp, Duration::from_millis(200)).await.unwrap_err();
    assert_eq!(e.name, ErrorName::Timeout);
    drop(keep_tx);
}

#[tokio::test]
async fn a_closed_connection_is_lost() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        drop(tcp);
    });
    let client = Client::new("localhost", &[], &anchors()).unwrap();
    let tcp = connect_tcp(&[addr], LONG).await.unwrap();
    let e = client.handshake(tcp, LONG).await.unwrap_err();
    assert_eq!(e.name, ErrorName::ConnectionLost, "{e:?}");
}

#[test]
fn host_names_and_literals() {
    for host in ["nas.local", "127.0.0.1", "[::1]", "::1"] {
        Client::new(host, &[], &anchors()).unwrap();
    }
    for host in ["", "a b", "nas..local"] {
        assert_eq!(Client::new(host, &[], &anchors()).unwrap_err().name, ErrorName::InvalidName, "{host}");
    }
}

#[tokio::test]
async fn names_resolve_and_closed_ports_are_unreachable() {
    let addrs = resolve("127.0.0.1", 9).await.unwrap();
    assert_eq!(addrs, vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 9))]);
    assert_eq!(resolve("[::1]", 9).await.unwrap()[0].port(), 9);
    assert_eq!(resolve("nas.invalid", 9).await.unwrap_err().name, ErrorName::NetworkUnreachable);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    assert_eq!(connect_tcp(&[addr], LONG).await.unwrap_err().name, ErrorName::NetworkUnreachable);
    assert_eq!(connect_tcp(&[], LONG).await.unwrap_err().name, ErrorName::NetworkUnreachable);
}

#[tokio::test]
async fn a_server_whose_first_address_never_answers_is_reached_on_the_next() {
    let hole = netvfs_faults::Blackhole::open().await.unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let live = listener.local_addr().unwrap();
    let tcp = connect_tcp(&[hole.addr(), live], LONG).await.unwrap();
    assert_eq!(tcp.peer_addr().unwrap(), live);
}

#[test]
fn the_system_store_loads_once() {
    let a = system_roots();
    let b = system_roots();
    assert!(Arc::ptr_eq(&a, &b));
    Client::new("localhost", &[], &Anchors::System).unwrap();
}

#[test]
fn pins_name_one_key() {
    let key = spki(SELF);
    let pin = format!("tls-spki-sha256 {}", data_encoding::BASE64.encode(&key));
    assert!(pin_matches(&pin, &key));
    assert!(pin_matches(&format!("  {pin} \n"), &key));
    assert!(!pin_matches(&pin, &spki(LEAF)));
    let other_algorithm = format!("ssh-ed25519 {}", data_encoding::BASE64.encode(&key));
    for bad in [
        String::new(),
        "tls-spki-sha256".to_owned(),
        format!("{pin} extra"),
        other_algorithm,
        "tls-spki-sha256 not*base64".to_owned(),
        "tls-spki-sha256 =".to_owned(),
    ] {
        assert!(!pin_matches(&bad, &key), "{bad}");
    }
    assert!(!pin_matches("tls-spki-sha256 ", &[]));
}

#[test]
fn debug_names_the_host_and_whether_system_trust_applies() {
    let trusting = Client::new("nas.example", &[], &anchors()).unwrap();
    assert_eq!(
        format!("{trusting:?}"),
        "Client { name: DnsName(\"nas.example\"), verifier: Verifier { anchors: true, .. }, .. }"
    );
    let bare = Client::new("nas.example", &[], &Anchors::Custom(Arc::new(RootCertStore::empty()))).unwrap();
    assert!(format!("{bare:?}").contains("anchors: false"), "{bare:?}");
}

async fn resuming_server(tickets: Vec<usize>) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<bool>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = server_config(LEAF, LEAF_KEY, &[&rustls::version::TLS13]);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        for n in tickets {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut config = (*base).clone();
            config.send_tls13_tickets = n;
            let mut tls = TlsAcceptor::from(Arc::new(config)).accept(tcp).await.unwrap();
            tx.send(tls.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed)).unwrap();
            let mut b = [0u8; 1];
            tls.read_exact(&mut b).await.unwrap();
            tls.write_all(&b).await.unwrap();
            tls.shutdown().await.ok();
        }
    });
    (addr, rx)
}

#[tokio::test]
async fn tickets_are_counted_used_once_and_capped() {
    let (addr, mut resumed) = resuming_server(vec![3, 0, 10]).await;
    let client = Client::new("localhost", &[], &anchors()).unwrap();
    assert_eq!(client.tickets(), 0);
    shake(&client, addr).await.unwrap();
    assert!(!resumed.recv().await.unwrap());
    assert_eq!(client.tickets(), 3);
    shake(&client, addr).await.unwrap();
    assert!(resumed.recv().await.unwrap());
    assert_eq!(client.tickets(), 2);
    shake(&client, addr).await.unwrap();
    assert!(resumed.recv().await.unwrap());
    assert_eq!(client.tickets(), Tickets::MAX);
    client.forget_tickets();
    assert_eq!(client.tickets(), 0);
}

#[test]
fn hosts_ports_and_timeouts_of_params() {
    let at = |host: &str, port: i32| host_port(&Params { host: host.into(), port, ..Params::default() }, 21);
    assert_eq!(at("[::1]", 0).unwrap(), ("::1".to_owned(), 21));
    assert_eq!(at("h", -1).unwrap(), ("h".to_owned(), 21));
    assert_eq!(at("h", 990).unwrap(), ("h".to_owned(), 990));
    for (host, port) in [("", 0), ("u@h", 0), ("h/x", 0), ("h", 70_000)] {
        assert_eq!(at(host, port).unwrap_err().name, ErrorName::Internal, "{host}:{port}");
    }
    let default = Duration::from_secs(9);
    assert_eq!(timeout_or(1500, default), Duration::from_millis(1500));
    assert_eq!(timeout_or(0, default), default);
    assert_eq!(timeout_or(-5, default), default);
}

#[test]
fn credentials_go_only_where_the_pin_matches() {
    let seen = Seen { spki: spki(SELF), system_trusted: false, certificate: cert_info(SELF) };
    let right = format!("tls-spki-sha256 {}", data_encoding::BASE64.encode(&seen.spki));
    let wrong = format!("tls-spki-sha256 {}", data_encoding::BASE64.encode(&spki(LEAF)));
    assert!(!refuses_credentials(None, None));
    assert!(!refuses_credentials(None, Some(&seen)));
    assert!(!refuses_credentials(Some(&right), Some(&seen)));
    assert!(refuses_credentials(Some(&wrong), Some(&seen)));
    assert!(refuses_credentials(Some(&right), None));
    assert_eq!(identity_changed().name, ErrorName::ServerIdentityChanged);
}

#[test]
fn a_connection_lost_while_connecting_is_unreachable_and_other_failures_stay() {
    let lost = Status::new(ErrorName::ConnectionLost, "The TLS handshake failed").with_detail("reset");
    let s = connecting(lost);
    assert_eq!(
        (s.name, s.message.as_str(), s.detail.as_str()),
        (
            ErrorName::NetworkUnreachable,
            "The server closed the connection",
            "The TLS handshake failed: reset"
        )
    );
    let bare = connecting(Status::new(ErrorName::ConnectionLost, "gone"));
    assert_eq!((bare.name, bare.detail.as_str()), (ErrorName::NetworkUnreachable, "gone"));
    for other in
        [ErrorName::Timeout, ErrorName::SecurityPolicy, ErrorName::Canceled, ErrorName::ProtocolError]
    {
        let s = Status::new(other, "x").with_detail("y");
        assert_eq!(connecting(s.clone()), s);
    }
}

#[tokio::test]
async fn a_connection_is_probed_only_when_asked() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let tcp = connect_tcp(&[listener.local_addr().unwrap()], LONG).await.unwrap();
    assert!(!SockRef::from(&tcp).keepalive().unwrap());
    keep_alive(&tcp, Duration::from_secs(45)).unwrap();
    let socket = SockRef::from(&tcp);
    assert!(socket.keepalive().unwrap());
    assert_eq!(socket.tcp_keepalive_time().unwrap(), Duration::from_secs(45));
    assert_eq!(socket.tcp_keepalive_interval().unwrap(), Duration::from_secs(45));
    assert_eq!(socket.tcp_keepalive_retries().unwrap(), 3);
    assert_eq!(socket.tcp_user_timeout().unwrap(), Some(Duration::from_mins(3)));
}
