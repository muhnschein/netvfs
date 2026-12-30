// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(clippy::arithmetic_side_effects, clippy::items_after_statements, reason = "tests")]
use super::*;
use crate::fake::{CA, Cert, Fake, LEAF, MTIME_MS, Node, OntoFolder, SELF};
use netvfs_vfs::{Disposition, IdentityKind, ReadHandle, Value};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;

const AUTH: &str = "Basic YWxpY2U6c2VjcmV0";

fn anchors() -> Anchors {
    let mut store = RootCertStore::empty();
    store.add(CertificateDer::from(CA.to_vec())).unwrap();
    Anchors::Custom(Arc::new(store))
}

fn spki(cert: &[u8]) -> Vec<u8> {
    webpki_spki(cert)
}

fn webpki_spki(cert: &[u8]) -> Vec<u8> {
    let at = cert.windows(4).position(|w| w == [0x30, 0x59, 0x30, 0x13]).unwrap();
    cert[at..at + 91].to_vec()
}

fn pin(cert: &[u8]) -> String {
    format!("tls-spki-sha256 {}", data_encoding::BASE64.encode(&spki(cert)))
}

fn params(fake: &Fake, options: &[(&str, &str)]) -> Params {
    let mut p = Params {
        provider: "webdav".into(),
        host: "localhost".into(),
        port: i32::from(fake.addr.port()),
        username: "alice".into(),
        ..Params::default()
    };
    for (k, v) in options {
        p.options.insert((*k).into(), Value::Str((*v).into()));
    }
    p
}

fn creds(user: &str, secret: &str) -> Credentials {
    Credentials {
        user: user.into(),
        secret: Zeroizing::new(secret.as_bytes().to_vec()),
        domain: String::new(),
    }
}

async fn server(cert: Cert) -> Fake {
    let fake = Fake::start(cert).await;
    fake.with(|s| s.auth = Some(AUTH.to_owned()));
    fake
}

async fn signed_in(fake: &Fake, base: &str) -> Webdav {
    let mut w = Webdav::with_anchors(anchors());
    let c = CancelToken::new();
    assert_eq!(w.connect(&params(fake, &[("base_path", base)]), &c).await.unwrap(), None);
    w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap();
    fake.clear_seen();
    w
}

async fn signed_in_within(fake: &Fake, base: &str, request_timeout: Duration) -> Webdav {
    let mut w = Webdav::with_anchors(anchors());
    let c = CancelToken::new();
    let mut p = params(fake, &[("base_path", base)]);
    p.request_timeout_ms = i32::try_from(request_timeout.as_millis()).unwrap();
    w.connect(&p, &c).await.unwrap();
    w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap();
    fake.clear_seen();
    w
}

#[derive(Default)]
struct Collect(Vec<Entry>);

impl ListSink for Collect {
    fn entries(&mut self, batch: &[Entry]) -> bool {
        self.0.extend_from_slice(batch);
        true
    }
}

struct Data(Vec<u8>, usize, bool);

impl Source for Data {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        let n = buf.len().min(self.0.len() - self.1).min(100_000);
        buf[..n].copy_from_slice(&self.0[self.1..self.1 + n]);
        self.1 += n;
        Ok(n)
    }
    fn size(&self) -> Option<u64> {
        self.2.then_some(self.0.len() as u64)
    }
}

#[derive(Default)]
struct Out(Vec<u8>);

impl Sink for Out {
    fn write(&mut self, data: &[u8]) -> Result<(), Status> {
        self.0.extend_from_slice(data);
        Ok(())
    }
}

#[derive(Default)]
struct Moves {
    after: Option<u64>,
    last: (u64, Option<u64>),
    opened: bool,
}

impl Progress for Moves {
    fn upload_opened(&mut self) {
        self.opened = true;
    }
    fn update(&mut self, done: u64, total: Option<u64>) {
        self.last = (done, total);
    }
    fn canceled(&mut self) -> bool {
        self.after.is_some_and(|a| self.last.0 >= a)
    }
}

fn names(entries: &[Entry]) -> Vec<String> {
    let mut n: Vec<String> = entries.iter().map(|e| String::from_utf8_lossy(&e.name).into_owned()).collect();
    n.sort();
    n
}

fn file(data: &[u8]) -> Node {
    Node::File(data.to_vec())
}

#[tokio::test]
async fn a_self_signed_server_reports_its_key_and_hears_no_credentials() {
    let fake = server(Cert::SelfSigned).await;
    let mut w = Webdav::with_anchors(anchors());
    let id = w.connect(&params(&fake, &[]), &CancelToken::new()).await.unwrap().unwrap();
    assert_eq!((id.kind, id.algorithm.as_str()), (IdentityKind::Tls, "tls-spki-sha256"));
    assert_eq!(id.public_key, spki(SELF));
    assert!(fake.seen().is_empty(), "connect sends no request");
    assert_eq!(w.capabilities(), Capabilities::default());
}

#[tokio::test]
async fn a_trusted_server_needs_no_pin_but_a_pinned_account_sees_the_key() {
    let fake = server(Cert::Trusted).await;
    let mut w = Webdav::with_anchors(anchors());
    let c = CancelToken::new();
    assert_eq!(w.connect(&params(&fake, &[]), &c).await.unwrap(), None);
    let id = w.connect(&params(&fake, &[("host_key", &pin(LEAF))]), &c).await.unwrap().unwrap();
    assert_eq!(id.public_key, spki(LEAF));
    w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap();
    let mut system = Webdav::new();
    assert!(system.connect(&params(&fake, &[]), &c).await.unwrap().is_some());
}

#[tokio::test]
async fn a_key_other_than_the_pin_gets_no_credentials() {
    let fake = server(Cert::SelfSigned).await;
    let mut w = Webdav::with_anchors(anchors());
    let c = CancelToken::new();
    w.connect(&params(&fake, &[("host_key", &pin(LEAF))]), &c).await.unwrap().unwrap();
    let e = w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::ServerIdentityChanged);
    assert!(fake.seen().is_empty());
    w.connect(&params(&fake, &[("host_key", "tls-spki-sha256 ***")]), &c).await.unwrap();
    let e = w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::ServerIdentityChanged);
    w.connect(&params(&fake, &[("host_key", &pin(SELF))]), &c).await.unwrap();
    w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap();
    assert_eq!(fake.methods(), ["PROPFIND"]);
}

#[tokio::test]
async fn sign_in_sends_basic_credentials() {
    let fake = server(Cert::Trusted).await;
    let mut w = Webdav::with_anchors(anchors());
    let c = CancelToken::new();
    w.connect(&params(&fake, &[]), &c).await.unwrap();
    let e = w.authenticate(&creds("alice", "wrong"), None, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::AuthFailed);
    w.connect(&params(&fake, &[]), &c).await.unwrap();
    w.authenticate(&creds("", "secret"), None, &c).await.unwrap();
    let seen = fake.seen();
    let last = seen.last().unwrap();
    assert_eq!(last.headers.get("authorization").unwrap(), AUTH);
    assert_eq!(last.headers.get("depth").unwrap(), "0");
    assert_eq!(last.path, b"/");
    assert_eq!(
        w.capabilities().names(),
        [
            "AtomicReplace",
            "ETags",
            "NativeNoReplace",
            "ReadHandles",
            "RecursiveDelete",
            "ServerCopy",
            "ServerCopyRecursive"
        ]
    );
    fake.with(|s| s.quota = Some(("-3", "20")));
    w.connect(&params(&fake, &[]), &c).await.unwrap();
    w.authenticate(&creds("", "secret"), None, &c).await.unwrap();
    assert!(w.capabilities().names().contains(&"SpaceInfo"));
}

const CLOUD: &str = "/cloud/remote.php/dav/files/alice";

async fn cloud(dasl: Option<&'static str>) -> Fake {
    let fake = server(Cert::Trusted).await;
    for dir in ["/cloud", "/cloud/remote.php", "/cloud/remote.php/dav", "/cloud/remote.php/dav/files", CLOUD]
    {
        fake.put(dir, Node::Dir);
    }
    fake.with(|s| {
        s.owncloud = true;
        s.dasl = dasl;
    });
    fake
}

#[tokio::test]
async fn owncloud_and_nextcloud_folders_have_etags_that_cover_what_is_below() {
    let fake = cloud(None).await;
    fake.put(&format!("{CLOUD}/a"), Node::Dir);
    fake.put(&format!("{CLOUD}/a/deep"), Node::Dir);
    fake.put(&format!("{CLOUD}/b"), Node::Dir);
    let mut w = signed_in(&fake, CLOUD).await;
    let c = CancelToken::new();
    assert_eq!(
        w.capabilities().names(),
        [
            "AtomicReplace",
            "DeepETags",
            "ETags",
            "NativeNoReplace",
            "ReadHandles",
            "RecursiveDelete",
            "ServerCopy",
            "ServerCopyRecursive",
            "SetModifiedOnUpload"
        ]
    );
    let etag = |e: Entry| e.etag;
    let (root, a, b) = (
        etag(w.stat(b"", false, &c).await.unwrap()),
        etag(w.stat(b"a", false, &c).await.unwrap()),
        etag(w.stat(b"b", false, &c).await.unwrap()),
    );
    assert!(!root.is_empty() && !a.is_empty());
    fake.put(&format!("{CLOUD}/a/deep/new.txt"), file(b"n"));
    assert_ne!(etag(w.stat(b"", false, &c).await.unwrap()), root);
    assert_ne!(etag(w.stat(b"a", false, &c).await.unwrap()), a);
    assert_eq!(etag(w.stat(b"b", false, &c).await.unwrap()), b);

    let plain = server(Cert::Trusted).await;
    let w = signed_in(&plain, "").await;
    assert!(!w.capabilities().has(Capability::DeepETags), "a server that does not know oc:fileid");
    assert!(!w.capabilities().has(Capability::Search));
    assert_eq!(plain.methods(), Vec::<String>::new());
}

#[tokio::test]
async fn search_is_offered_where_the_dav_root_says_so() {
    for (dasl, base, offered) in [
        (Some("<DAV:basicsearch>"), CLOUD, true),
        (Some("<DAV:sql>, <DAV:basicsearch>"), CLOUD, true),
        (Some("<DAV:sql>"), CLOUD, false),
        (None, CLOUD, false),
    ] {
        let fake = cloud(dasl).await;
        let mut w = Webdav::with_anchors(anchors());
        let c = CancelToken::new();
        w.connect(&params(&fake, &[("base_path", base)]), &c).await.unwrap();
        w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap();
        assert_eq!(w.capabilities().has(Capability::Search), offered, "{dasl:?}");
        let seen = fake.seen();
        let asked: Vec<(&str, &[u8])> = seen.iter().map(|s| (s.method.as_str(), s.path.as_slice())).collect();
        assert_eq!(asked, [("PROPFIND", CLOUD.as_bytes()), ("OPTIONS", b"/cloud/remote.php/dav/")]);
        if !offered {
            let e = w.search(b"", "x", 10, &mut Collect::default(), &c).await.unwrap_err();
            assert_eq!(e.name, ErrorName::Unsupported);
            assert!(fake.state.lock().unwrap().searches.is_empty(), "no request without the offer");
        }
    }
    let fake = server(Cert::Trusted).await;
    fake.with(|s| s.owncloud = true);
    let w = signed_in(&fake, "").await;
    assert!(w.capabilities().has(Capability::DeepETags) && !w.capabilities().has(Capability::Search));
    assert_eq!(fake.methods(), Vec::<String>::new(), "no question outside the ownCloud layout");
}

#[tokio::test]
async fn search_finds_names_below_a_folder() {
    let fake = cloud(Some("<DAV:basicsearch>")).await;
    for dir in ["Docs", "Docs/Tax 2026", "Docs/Tax 2026/deep", "Pics"] {
        fake.put(&format!("{CLOUD}/{dir}"), Node::Dir);
    }
    fake.put(&format!("{CLOUD}/Docs/tax-return.pdf"), file(b"12345"));
    fake.put(&format!("{CLOUD}/Docs/Tax 2026/deep/TAX notes & more.txt"), file(b"1"));
    fake.put(&format!("{CLOUD}/Docs/other.txt"), file(b"1"));
    fake.put(&format!("{CLOUD}/Pics/tax.jpg"), file(b"1"));
    let mut w = signed_in(&fake, CLOUD).await;
    let c = CancelToken::new();
    let mut found = Collect::default();
    w.search(b"/Docs", "tax", 100, &mut found, &c).await.unwrap();
    assert_eq!(names(&found.0), ["Tax 2026", "Tax 2026/deep/TAX notes & more.txt", "tax-return.pdf"]);
    let pdf = found.0.iter().find(|e| e.name == b"tax-return.pdf").unwrap();
    assert_eq!((pdf.kind, pdf.size, pdf.mtime_ms), (EntryType::File, Some(5), Some(MTIME_MS)));
    assert_eq!(found.0[0].kind, EntryType::Directory);
    let seen = fake.seen();
    let last = seen.last().unwrap();
    assert_eq!((last.method.as_str(), last.path.as_slice()), ("SEARCH", &b"/cloud/remote.php/dav/"[..]));
    assert!(last.headers.get("content-type").unwrap().to_str().unwrap().starts_with("text/xml"));
    let body = fake.state.lock().unwrap().searches.last().unwrap().clone();
    assert!(body.contains("<d:href>/files/alice/Docs</d:href><d:depth>infinity</d:depth>"), "{body}");
    assert!(body.contains("<d:literal>%tax%</d:literal>") && body.contains("<d:nresults>100</d:nresults>"));

    let mut everywhere = Collect::default();
    w.search(b"", "TAX", 100, &mut everywhere, &c).await.unwrap();
    assert_eq!(everywhere.0.len(), 4);
    assert!(names(&everywhere.0).contains(&"Pics/tax.jpg".to_owned()));
    let mut two = Collect::default();
    w.search(b"", "tax", 2, &mut two, &c).await.unwrap();
    assert_eq!(two.0.len(), 2, "the limit holds");
    let mut escaped = Collect::default();
    w.search(b"Docs", "notes & more", 5, &mut escaped, &c).await.unwrap();
    assert_eq!(names(&escaped.0), ["Tax 2026/deep/TAX notes & more.txt"]);
    let body = fake.state.lock().unwrap().searches.last().unwrap().clone();
    assert!(body.contains("<d:literal>%notes &amp; more%</d:literal>"), "{body}");
    assert_eq!(
        w.search(b"/a/../b", "x", 5, &mut Collect::default(), &c).await.unwrap_err().name,
        ErrorName::InvalidName
    );
}

#[tokio::test]
async fn search_results_are_checked_and_handed_on_in_batches() {
    let fake = cloud(Some("<DAV:basicsearch>")).await;
    let mut w = signed_in(&fake, CLOUD).await;
    let c = CancelToken::new();
    let response = |href: &str| {
        format!(
            "<d:response><d:href>{href}</d:href><d:propstat><d:prop><d:resourcetype/></d:prop>\
             <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        )
    };
    let hostile = [
        "/cloud/remote.php/dav/files/alice/Docs/ok.txt",
        "/cloud/remote.php/dav/files/alice/Docs/",
        "/cloud/remote.php/dav/files/alice/Docs/../../bob/secret",
        "/cloud/remote.php/dav/files/bob/x",
        "/etc/passwd",
        "https://evil.example/cloud/remote.php/dav/files/alice/Docs/sub/also%20ok",
    ]
    .map(response)
    .concat();
    let body = format!(r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:">{hostile}</d:multistatus>"#);
    let search = Method::from_bytes(b"SEARCH").unwrap();
    fake.with(|s| s.canned.push((search.clone(), StatusCode::MULTI_STATUS, vec![], body.into())));
    let mut found = Collect::default();
    w.search(b"Docs", "ok", 10, &mut found, &c).await.unwrap();
    assert_eq!(names(&found.0), ["ok.txt", "sub/also ok"], "only what lies below the folder");

    for (code, name) in [
        (StatusCode::NOT_IMPLEMENTED, ErrorName::Unsupported),
        (StatusCode::METHOD_NOT_ALLOWED, ErrorName::Unsupported),
        (StatusCode::BAD_REQUEST, ErrorName::ProtocolError),
        (StatusCode::OK, ErrorName::ProtocolError),
    ] {
        fake.with(|s| s.canned.push((search.clone(), code, vec![], "".into())));
        let e = w.search(b"Docs", "ok", 10, &mut Collect::default(), &c).await.unwrap_err();
        assert_eq!(e.name, name, "{code}");
    }

    for i in 0..600 {
        fake.put(&format!("{CLOUD}/hit-{i:03}"), file(b"1"));
    }
    struct Batches(Vec<usize>, usize);
    impl ListSink for Batches {
        fn entries(&mut self, batch: &[Entry]) -> bool {
            self.0.push(batch.len());
            self.0.len() < self.1
        }
    }
    let mut all = Batches(Vec::new(), usize::MAX);
    w.search(b"", "hit", 1000, &mut all, &c).await.unwrap();
    assert_eq!(all.0, [SEARCH_BATCH, SEARCH_BATCH, 600 - 2 * SEARCH_BATCH]);
    let mut stop = Batches(Vec::new(), 1);
    assert_eq!(w.search(b"", "hit", 1000, &mut stop, &c).await.unwrap_err().name, ErrorName::Canceled);
    assert_eq!(stop.0.len(), 1);
    let canceled = CancelToken::new();
    canceled.cancel();
    let e = w.search(b"", "hit", 1000, &mut Collect::default(), &canceled).await.unwrap_err();
    assert_eq!(e.name, ErrorName::Canceled);
}

#[tokio::test]
async fn an_open_server_signs_in_without_credentials() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut w = Webdav::with_anchors(anchors());
    let c = CancelToken::new();
    let mut p = params(&fake, &[]);
    p.username.clear();
    w.connect(&p, &c).await.unwrap();
    w.authenticate(&creds("", ""), None, &c).await.unwrap();
    assert!(fake.seen()[0].headers.get("authorization").is_none());
}

#[test]
fn basic_credentials() {
    assert_eq!(basic("", b"").unwrap(), None);
    assert_eq!(basic("alice", b"secret").unwrap().unwrap(), AUTH);
    assert!(basic("alice", b"secret").unwrap().unwrap().is_sensitive());
    assert_eq!(basic("", b"x").unwrap().unwrap(), "Basic Ong=");
    assert_eq!(basic("a:b", b"x").unwrap_err().name, ErrorName::AuthFailed);
    assert_eq!(basic("ä", "ö".as_bytes()).unwrap().unwrap(), "Basic w6Q6w7Y=");
}

#[tokio::test]
async fn sign_in_checks_the_folder() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    let mut w = Webdav::with_anchors(anchors());
    let c = CancelToken::new();
    w.connect(&params(&fake, &[("base_path", "/missing")]), &c).await.unwrap();
    let e = w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap_err();
    assert_eq!((e.name, e.message.as_str()), (ErrorName::NotFound, "No WebDAV folder at this address"));
    w.connect(&params(&fake, &[("base_path", "/f")]), &c).await.unwrap();
    let e = w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotADirectory);
    fake.with(|s| {
        s.canned.push((Method::from_bytes(b"PROPFIND").unwrap(), StatusCode::OK, vec![], "<html/>".into()));
    });
    w.connect(&params(&fake, &[]), &c).await.unwrap();
    let e = w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::ProtocolError);
    assert_eq!(w.stat(b"/", false, &c).await.unwrap_err().message, "Not signed in");
}

#[tokio::test]
async fn folders_open_on_a_server_that_wants_a_slash_after_their_names() {
    let fake = server(Cert::Trusted).await;
    fake.put("/dav", Node::Dir);
    fake.put("/dav/d", Node::Dir);
    fake.put("/dav/d/f", file(b"abc"));
    fake.with(|s| {
        s.directory_slash = true;
        s.quota = Some(("70", "30"));
    });
    let mut w = signed_in(&fake, "/dav").await;
    let c = CancelToken::new();
    assert_eq!(w.stat(b"d", false, &c).await.unwrap().kind, EntryType::Directory);
    let asked: Vec<Vec<u8>> = fake.seen().into_iter().map(|s| s.path).collect();
    assert_eq!(asked, [b"/dav/d".to_vec(), b"/dav/d/".to_vec()]);
    let mut all = Collect::default();
    w.list(b"d", ListOptions::default(), &mut all, &c).await.unwrap();
    assert_eq!(names(&all.0), ["f"]);
    assert_eq!(w.space_info(b"d", &c).await.unwrap().free, Some(70));
    w.make_dir(b"d", false, &c).await.unwrap();
    w.copy(b"d", b"e", true, RenameMode::NoReplace, &c).await.unwrap();
    w.rename(b"e", b"g", RenameMode::NoReplace, &c).await.unwrap();
    assert_eq!(
        w.rename(b"d/f", b"g", RenameMode::Replace, &c).await.unwrap_err().name,
        ErrorName::AlreadyExists
    );
    w.remove_file(b"g/f", &c).await.unwrap();
    w.remove_dir(b"g", &c).await.unwrap();
    assert_eq!((fake.get("/dav/d/f"), fake.get("/dav/g")), (Some(file(b"abc")), None));
}

#[tokio::test]
async fn a_redirect_is_not_followed_and_only_answered_with_a_slash_once() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let propfind = Method::from_bytes(b"PROPFIND").unwrap();
    let elsewhere = vec![("location", "https://elsewhere.example/d/")];
    fake.with(|s| {
        for code in [StatusCode::MOVED_PERMANENTLY, StatusCode::MOVED_PERMANENTLY, StatusCode::FOUND] {
            s.canned.push((propfind.clone(), code, elsewhere.clone(), "".into()));
        }
    });
    let c = CancelToken::new();
    for (path, asked) in [(&b"d"[..], vec!["/d", "/d/"]), (b"f", vec!["/f"])] {
        fake.clear_seen();
        let e = w.stat(path, false, &c).await.unwrap_err();
        assert_eq!(e.message, "The server redirects elsewhere; check the address");
        let seen: Vec<String> = fake.seen().into_iter().map(|s| String::from_utf8(s.path).unwrap()).collect();
        assert_eq!(seen, asked);
    }
}

#[tokio::test]
async fn authenticate_needs_a_fresh_connection() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "/").await;
    let c = CancelToken::new();
    let e = w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::Internal);
    w.stat(b"/", false, &c).await.unwrap();
    let mut idle = Webdav::new();
    assert_eq!(idle.authenticate(&creds("a", "b"), None, &c).await.unwrap_err().name, ErrorName::Internal);
}

#[test]
fn settings_from_params() {
    let p = Params {
        host: "[::1]".into(),
        port: 0,
        options: [("base_path".to_owned(), Value::Str("dav//x/".into()))].into(),
        ..Params::default()
    };
    let s = Settings::of(&p).unwrap();
    assert_eq!((s.target.host.as_str(), s.target.port), ("::1", 443));
    assert_eq!(s.base, Base::new("/dav/x").unwrap());
    assert_eq!(
        (s.target.connect_timeout, s.target.request_timeout),
        (DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT)
    );
    assert_eq!(s.pin, None);
    assert_eq!(s.target.stale_after, Duration::from_secs(1));
    let p = Params {
        host: "nas".into(),
        port: 8443,
        connect_timeout_ms: 5,
        request_timeout_ms: 6,
        options: [("host_key".to_owned(), Value::Str("k".into()))].into(),
        ..Params::default()
    };
    let s = Settings::of(&p).unwrap();
    assert_eq!(s.target.port, 8443);
    assert_eq!(
        (s.target.connect_timeout, s.target.request_timeout),
        (Duration::from_millis(5), Duration::from_millis(6))
    );
    assert_eq!(s.pin.as_deref(), Some("k"));
    let empty_pin = Params {
        host: "nas".into(),
        options: [("host_key".to_owned(), Value::Str(String::new()))].into(),
        ..Params::default()
    };
    assert_eq!(Settings::of(&empty_pin).unwrap().pin, None);
    for host in ["", "a@b", "a/b"] {
        assert_eq!(
            Settings::of(&Params { host: host.into(), ..Params::default() }).unwrap_err().name,
            ErrorName::Internal
        );
    }
    assert_eq!(
        Settings::of(&Params { host: "h".into(), port: 70_000, ..Params::default() }).unwrap_err().name,
        ErrorName::Internal
    );
    let dots = Params {
        host: "h".into(),
        options: [("base_path".to_owned(), Value::Str("/a/..".into()))].into(),
        ..Params::default()
    };
    assert_eq!(Settings::of(&dots).unwrap_err().name, ErrorName::InvalidName);
}

#[tokio::test]
async fn stat_files_folders_and_missing_ones() {
    let fake = server(Cert::Trusted).await;
    fake.put("/dav", Node::Dir);
    fake.put("/dav/d", Node::Dir);
    fake.put("/dav/d/f x", file(b"hello"));
    let mut w = signed_in(&fake, "/dav").await;
    let c = CancelToken::new();
    let f = w.stat(b"/d/f x", true, &c).await.unwrap();
    assert_eq!(
        f,
        Entry {
            name: b"f x".to_vec(),
            kind: EntryType::File,
            size: Some(5),
            mtime_ms: Some(MTIME_MS),
            etag: b"\"532\"".to_vec(),
            content_type: "application/octet-stream".into(),
            ..Entry::default()
        }
    );
    assert_eq!(fake.seen()[0].path, b"/dav/d/f x");
    assert_eq!(fake.seen()[0].headers.get("depth").unwrap(), "0");
    let d = w.stat(b"d", false, &c).await.unwrap();
    assert_eq!((d.name.as_slice(), d.kind, d.size), (&b"d"[..], EntryType::Directory, None));
    let root = w.stat(b"", false, &c).await.unwrap();
    assert_eq!((root.name.as_slice(), root.kind), (&b""[..], EntryType::Directory));
    assert_eq!(w.stat(b"/nope", false, &c).await.unwrap_err().name, ErrorName::NotFound);
    assert_eq!(w.stat(b"/d/..", false, &c).await.unwrap_err().name, ErrorName::InvalidName);
}

fn still_processing(fake: &Fake, path: &str, answers: usize) {
    fake.with(|s| {
        s.processing.insert(path.as_bytes().to_vec(), answers);
    });
}

fn processing_left(fake: &Fake, path: &str) -> usize {
    let mut left = 0;
    fake.with(|s| left = s.processing.get(path.as_bytes()).copied().unwrap_or_default());
    left
}

#[tokio::test]
async fn a_file_the_server_is_still_processing_is_waited_for_before_it_is_renamed() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    let mut w = signed_in(&fake, "/").await;
    still_processing(&fake, "/f", 2);
    let c = CancelToken::new();
    w.rename(b"/f", b"/g", RenameMode::NoReplace, &c).await.unwrap();
    assert_eq!(fake.get("/g"), Some(file(b"x")));
    assert_eq!(processing_left(&fake, "/f"), 0);
}

#[tokio::test]
async fn a_file_still_processing_when_the_request_timeout_runs_out_is_locked() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    let mut w = Webdav::with_anchors(anchors());
    let c = CancelToken::new();
    let mut p = params(&fake, &[("base_path", "/")]);
    p.request_timeout_ms = 300;
    assert_eq!(w.connect(&p, &c).await.unwrap(), None);
    w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap();
    still_processing(&fake, "/f", 50);
    let e = w.rename(b"/f", b"/g", RenameMode::NoReplace, &c).await.unwrap_err();
    assert_eq!((e.name, e.message.as_str()), (ErrorName::Locked, "The server is still processing this file"));
    assert!(processing_left(&fake, "/f") > 40);
    assert_eq!(fake.get("/g"), None);
    assert_eq!(fake.get("/f"), Some(file(b"x")));
}

fn folder_with_busy_file(fake: &Fake, answers: usize) {
    fake.put("/d", Node::Dir);
    fake.put("/d/sub", Node::Dir);
    fake.put("/d/sub/f", file(b"x"));
    still_processing(fake, "/d/sub/f", answers);
}

fn canned_copy(fake: &Fake, code: StatusCode) {
    fake.with(|s| s.canned.push((Method::from_bytes(b"COPY").unwrap(), code, vec![], "".into())));
}

#[tokio::test]
async fn a_folder_holding_a_file_still_processing_is_copied_once_the_file_is_done() {
    let fake = server(Cert::Trusted).await;
    folder_with_busy_file(&fake, 3);
    let mut w = signed_in(&fake, "/").await;
    w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &CancelToken::new()).await.unwrap();
    assert_eq!(fake.get("/e/sub/f"), Some(file(b"x")));
    assert_eq!(processing_left(&fake, "/d/sub/f"), 0);
}

#[tokio::test]
async fn a_folder_copy_still_blocked_when_the_request_timeout_runs_out_is_locked_and_leaves_no_half_copy() {
    let fake = server(Cert::Trusted).await;
    folder_with_busy_file(&fake, 50);
    let mut w = Webdav::with_anchors(anchors());
    let c = CancelToken::new();
    let mut p = params(&fake, &[("base_path", "/")]);
    p.request_timeout_ms = 300;
    assert_eq!(w.connect(&p, &c).await.unwrap(), None);
    w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap();
    let e = w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &c).await.unwrap_err();
    assert_eq!((e.name, e.message.as_str()), (ErrorName::Locked, "The server is still processing this file"));
    assert_eq!(fake.get("/e"), None);
    assert_eq!(fake.get("/d/sub/f"), Some(file(b"x")));
}

#[tokio::test]
async fn a_folder_copy_onto_a_taken_name_never_removes_it_even_when_the_server_answers_500() {
    let fake = server(Cert::Trusted).await;
    folder_with_busy_file(&fake, 3);
    fake.put("/e", Node::Dir);
    fake.put("/e/keep", file(b"k"));
    canned_copy(&fake, StatusCode::INTERNAL_SERVER_ERROR);
    let mut w = signed_in(&fake, "/").await;
    let e = w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &CancelToken::new()).await.unwrap_err();
    assert_eq!(e.name, ErrorName::AlreadyExists);
    assert_eq!(fake.get("/e/keep"), Some(file(b"k")));
}

#[tokio::test]
async fn a_folder_copy_the_server_refuses_for_another_reason_is_not_retried_while_a_file_inside_is_processing()
 {
    let fake = server(Cert::Trusted).await;
    folder_with_busy_file(&fake, 3);
    canned_copy(&fake, StatusCode::INSUFFICIENT_STORAGE);
    let mut w = signed_in(&fake, "/").await;
    let e = w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &CancelToken::new()).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NoSpace);
    assert_eq!(fake.get("/e"), None);
}

#[tokio::test]
async fn a_folder_copy_failing_twice_reports_the_error_and_is_not_sent_a_third_time() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/d/f", file(b"x"));
    canned_copy(&fake, StatusCode::INTERNAL_SERVER_ERROR);
    canned_copy(&fake, StatusCode::INTERNAL_SERVER_ERROR);
    let mut w = signed_in(&fake, "/").await;
    let e = w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &CancelToken::new()).await.unwrap_err();
    assert_eq!((e.name, e.detail.as_str()), (ErrorName::ProtocolError, "HTTP 500 Internal Server Error"));
    assert_eq!(fake.get("/e"), None);
}

#[tokio::test]
async fn a_folder_copy_whose_files_finish_processing_before_they_are_listed_is_copied() {
    let fake = server(Cert::Trusted).await;
    folder_with_busy_file(&fake, 1);
    let mut w = signed_in(&fake, "/").await;
    w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &CancelToken::new()).await.unwrap();
    assert_eq!(fake.get("/e/sub/f"), Some(file(b"x")));
}

#[tokio::test]
async fn a_folder_copy_that_left_no_half_copy_is_still_copied_once_the_file_is_done() {
    let fake = server(Cert::Trusted).await;
    folder_with_busy_file(&fake, 3);
    canned_copy(&fake, StatusCode::INTERNAL_SERVER_ERROR);
    let mut w = signed_in(&fake, "/").await;
    w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &CancelToken::new()).await.unwrap();
    assert_eq!(fake.get("/e/sub/f"), Some(file(b"x")));
}

#[tokio::test]
async fn a_half_copy_the_server_refuses_to_remove_is_reported() {
    let fake = server(Cert::Trusted).await;
    folder_with_busy_file(&fake, 3);
    fake.with(|s| s.canned.push((Method::DELETE, StatusCode::FORBIDDEN, vec![], "".into())));
    let mut w = signed_in(&fake, "/").await;
    let e = w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &CancelToken::new()).await.unwrap_err();
    assert_eq!(e.name, ErrorName::PermissionDenied);
}

#[tokio::test]
async fn a_file_copy_over_a_file_answered_500_is_not_called_a_taken_name() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    fake.put("/g", file(b"y"));
    canned_copy(&fake, StatusCode::INTERNAL_SERVER_ERROR);
    let mut w = signed_in(&fake, "/").await;
    let e = w.copy(b"/f", b"/g", false, RenameMode::Replace, &CancelToken::new()).await.unwrap_err();
    assert_eq!((e.name, e.detail.as_str()), (ErrorName::ProtocolError, "HTTP 500 Internal Server Error"));
}

#[tokio::test]
async fn an_empty_multistatus_is_not_found() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "/").await;
    let ms = r#"<d:multistatus xmlns:d="DAV:"/>"#;
    fake.with(|s| {
        s.canned.push((
            Method::from_bytes(b"PROPFIND").unwrap(),
            StatusCode::MULTI_STATUS,
            vec![],
            ms.into(),
        ));
    });
    assert_eq!(w.stat(b"/x", false, &CancelToken::new()).await.unwrap_err().name, ErrorName::NotFound);
    fake.with(|s| {
        s.canned.push((
            Method::from_bytes(b"PROPFIND").unwrap(),
            StatusCode::MULTI_STATUS,
            vec![],
            ms.into(),
        ));
    });
    let e = w
        .list(b"/x", ListOptions::default(), &mut Collect::default(), &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(e.name, ErrorName::NotFound);
}

#[tokio::test]
async fn list_gives_children_in_batches() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    for n in ["a", "b", "c"] {
        fake.put(&format!("/d/{n}"), file(n.as_bytes()));
    }
    fake.put("/d/sub", Node::Dir);
    fake.put("/d/sub/deep", file(b""));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    struct Batches(Vec<usize>);
    impl ListSink for Batches {
        fn entries(&mut self, batch: &[Entry]) -> bool {
            self.0.push(batch.len());
            true
        }
    }
    let mut b = Batches(Vec::new());
    w.list(b"/d", ListOptions { batch_size: 3, resolve_symlink_types: false }, &mut b, &c).await.unwrap();
    assert_eq!(b.0, [3, 1]);
    let mut all = Collect::default();
    w.list(b"/d/", ListOptions::default(), &mut all, &c).await.unwrap();
    assert_eq!(names(&all.0), ["a", "b", "c", "sub"]);
    assert_eq!(fake.seen().last().unwrap().path, b"/d");
    assert_eq!(fake.seen().last().unwrap().headers.get("depth").unwrap(), "1");
    let mut none = Collect::default();
    w.list(b"/d/sub/deep", ListOptions::default(), &mut none, &c).await.map(drop).unwrap_err();
    assert_eq!(
        w.list(b"/d/a", ListOptions::default(), &mut none, &c).await.unwrap_err().name,
        ErrorName::NotADirectory
    );
    assert_eq!(
        w.list(b"/gone", ListOptions::default(), &mut none, &c).await.unwrap_err().name,
        ErrorName::NotFound
    );
    struct Stop;
    impl ListSink for Stop {
        fn entries(&mut self, _: &[Entry]) -> bool {
            false
        }
    }
    assert_eq!(
        w.list(b"/d", ListOptions::default(), &mut Stop, &c).await.unwrap_err().name,
        ErrorName::Canceled
    );
}

#[tokio::test]
async fn entries_reach_the_sink_while_the_answer_is_read() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "/").await;
    let r = |href: &str| {
        format!(
            "<d:response><d:href>{href}</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        )
    };
    let body = format!(r#"<d:multistatus xmlns:d="DAV:">{}"#, [r("/d/a"), r("/d/b"), r("/d/c")].concat());
    fake.with(|s| {
        s.canned.push((
            Method::from_bytes(b"PROPFIND").unwrap(),
            StatusCode::MULTI_STATUS,
            vec![],
            body.into(),
        ));
    });
    struct Batches(Vec<Vec<String>>);
    impl ListSink for Batches {
        fn entries(&mut self, batch: &[Entry]) -> bool {
            self.0.push(names(batch));
            true
        }
    }
    let mut b = Batches(Vec::new());
    let options = ListOptions { batch_size: 2, resolve_symlink_types: false };
    let e = w.list(b"/d", options, &mut b, &CancelToken::new()).await.unwrap_err();
    assert_eq!((e.name, e.detail.as_str()), (ErrorName::ProtocolError, "truncated"));
    assert_eq!(b.0, [["a", "b"]]);
}

#[tokio::test]
async fn children_without_the_folder_itself_still_list() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "/").await;
    let body = r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/d/a</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#;
    fake.with(|s| {
        s.canned.push((
            Method::from_bytes(b"PROPFIND").unwrap(),
            StatusCode::MULTI_STATUS,
            vec![],
            body.into(),
        ));
    });
    let mut all = Collect::default();
    w.list(b"/d", ListOptions::default(), &mut all, &CancelToken::new()).await.unwrap();
    assert_eq!(names(&all.0), ["a"]);
}

#[tokio::test]
async fn an_empty_folder_lists_nothing() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    let mut w = signed_in(&fake, "").await;
    let mut sink = Collect::default();
    w.list(b"/d", ListOptions::default(), &mut sink, &CancelToken::new()).await.unwrap();
    assert_eq!(sink.0, []);
}

#[tokio::test]
async fn hostile_listings_yield_only_children() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "/").await;
    let r = |href: &str| {
        format!(
            "<d:response><d:href>{href}</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
        )
    };
    let body = format!(
        r#"<d:multistatus xmlns:d="DAV:">{}</d:multistatus>"#,
        [
            r("/d/").replace("<d:resourcetype/>", "<d:resourcetype><d:collection/></d:resourcetype>"),
            r("/d/ok"),
            r("/etc/passwd"),
            r("/d/a/b"),
            r("/d/.."),
            r("/d/%2e%2e"),
            r("https://evil/d/x"),
            r("/d//")
        ]
        .concat()
    );
    fake.with(|s| {
        s.canned.push((
            Method::from_bytes(b"PROPFIND").unwrap(),
            StatusCode::MULTI_STATUS,
            vec![],
            body.into(),
        ));
    });
    let mut all = Collect::default();
    w.list(b"/d", ListOptions::default(), &mut all, &CancelToken::new()).await.unwrap();
    assert_eq!(names(&all.0), ["ok", "x"]);
}

fn listed(href: &str, kind: &str) -> String {
    format!(
        "<d:response><d:href>{href}</d:href><d:propstat><d:prop><d:resourcetype>{kind}</d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
    )
}

fn can_propfind(fake: &Fake, responses: &[String]) {
    let body = format!(r#"<d:multistatus xmlns:d="DAV:">{}</d:multistatus>"#, responses.concat());
    fake.with(|s| {
        s.canned.push((
            Method::from_bytes(b"PROPFIND").unwrap(),
            StatusCode::MULTI_STATUS,
            vec![],
            body.into(),
        ));
    });
}

#[tokio::test]
async fn a_folder_whose_child_has_an_unreadable_href_is_not_removed() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/d/100%.txt", file(b"keep"));
    let mut w = signed_in(&fake, "/").await;
    can_propfind(&fake, &[listed("/d/", "<d:collection/>"), listed("/d/100%.txt", "")]);
    let removed = w.remove_dir(b"/d", &CancelToken::new()).await;
    assert_eq!(fake.get("/d/100%.txt"), Some(file(b"keep")));
    assert_eq!(removed.map_err(|e| e.name), Err(ErrorName::DirectoryNotEmpty));
}

fn hidden_children() -> [(&'static str, String); 5] {
    [
        ("bad escape", listed("/d/100%.txt", "")),
        ("no href", "<d:response><d:status>HTTP/1.1 200 OK</d:status></d:response>".to_owned()),
        (
            "two hrefs",
            "<d:response><d:href>/d/a</d:href><d:href>/d/b</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response>"
                .to_owned(),
        ),
        (
            "failed status",
            "<d:response><d:href>/d/locked</d:href><d:status>HTTP/1.1 403 Forbidden</d:status></d:response>"
                .to_owned(),
        ),
        ("over-long href", listed(&format!("/d/{}", "a".repeat(crate::paths::MAX_HREF)), "")),
    ]
}

#[tokio::test]
async fn a_folder_with_any_child_left_out_of_its_listing_is_not_removed() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/d/x", file(b"keep"));
    let mut w = signed_in(&fake, "/").await;
    for (why, child) in hidden_children() {
        can_propfind(&fake, &[listed("/d/", "<d:collection/>"), child]);
        let removed = w.remove_dir(b"/d", &CancelToken::new()).await;
        assert_eq!(removed.map_err(|e| e.name), Err(ErrorName::DirectoryNotEmpty), "{why}");
    }
    assert_eq!(fake.get("/d/x"), Some(file(b"keep")));
    assert!(fake.seen().iter().all(|s| s.method != Method::DELETE));
}

#[tokio::test]
async fn a_folder_whose_listing_hides_only_itself_absent_or_other_entries_is_removed() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    let mut w = signed_in(&fake, "/").await;
    let failed = |href: &str, status: &str| {
        format!("<d:response><d:href>{href}</d:href><d:status>HTTP/1.1 {status}</d:status></d:response>")
    };
    can_propfind(
        &fake,
        &[
            listed("/d/", "<d:collection/>"),
            failed("/d", "403 Forbidden"),
            failed("/d/gone", "404 Not Found"),
            failed("/other/x", "403 Forbidden"),
        ],
    );
    w.remove_dir(b"/d", &CancelToken::new()).await.unwrap();
    assert_eq!(fake.get("/d"), None);
}

#[tokio::test]
async fn listings_still_show_the_children_they_can_read() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "/").await;
    for (why, child) in hidden_children() {
        can_propfind(&fake, &[listed("/d/", "<d:collection/>"), child, listed("/d/ok", "")]);
        let mut all = Collect::default();
        w.list(b"/d", ListOptions::default(), &mut all, &CancelToken::new()).await.unwrap();
        assert_eq!(names(&all.0), ["ok"], "{why}");
    }
}

#[tokio::test]
async fn a_folder_the_server_names_unreadably_is_not_replaced() {
    let fake = server(Cert::Trusted).await;
    fake.put("/a", file(b"new"));
    fake.put("/100%", Node::Dir);
    fake.put("/100%/x", file(b"keep"));
    let mut w = signed_in(&fake, "/").await;
    can_propfind(&fake, &[listed("/a", "")]);
    can_propfind(&fake, &[listed("/100%/", "<d:collection/>")]);
    let moved = w.rename(b"/a", b"/100%", RenameMode::Replace, &CancelToken::new()).await;
    assert_eq!(moved.map_err(|e| e.name), Err(ErrorName::ProtocolError));
    assert_eq!((fake.get("/a"), fake.get("/100%/x")), (Some(file(b"new")), Some(file(b"keep"))));
}

#[tokio::test]
async fn stat_is_not_found_only_when_nothing_could_be_the_entry() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "/").await;
    let c = CancelToken::new();
    let failed = |href: &str, status: &str| {
        format!("<d:response><d:href>{href}</d:href><d:status>HTTP/1.1 {status}</d:status></d:response>")
    };
    can_propfind(&fake, &[failed("/f", "404 Not Found"), failed("/other", "403 Forbidden")]);
    assert_eq!(w.stat(b"/f", false, &c).await.unwrap_err().name, ErrorName::NotFound);
    can_propfind(&fake, &[failed("/f", "403 Forbidden")]);
    assert_eq!(w.stat(b"/f", false, &c).await.unwrap_err().name, ErrorName::ProtocolError);
    can_propfind(&fake, &[listed("/f%", "")]);
    assert_eq!(w.stat(b"/f", false, &c).await.unwrap_err().name, ErrorName::ProtocolError);
}

#[tokio::test]
async fn make_dir_exclusive_or_not() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b""));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    w.make_dir(b"/d", true, &c).await.unwrap();
    assert_eq!(fake.get("/d"), Some(Node::Dir));
    assert_eq!(w.make_dir(b"/d", true, &c).await.unwrap_err().name, ErrorName::AlreadyExists);
    w.make_dir(b"/d", false, &c).await.unwrap();
    assert_eq!(w.make_dir(b"/f", false, &c).await.unwrap_err().name, ErrorName::AlreadyExists);
    assert_eq!(w.make_dir(b"/no/d", false, &c).await.unwrap_err().name, ErrorName::NotFound);
    let mkcol = fake.seen().into_iter().find(|s| s.method.as_str() == "MKCOL").unwrap();
    assert_eq!(mkcol.path, b"/d/");
}

#[tokio::test]
async fn remove_files_and_empty_folders_only() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    fake.put("/d", Node::Dir);
    fake.put("/full", Node::Dir);
    fake.put("/full/x", file(b""));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    assert_eq!(w.remove_file(b"/d", &c).await.unwrap_err().name, ErrorName::IsADirectory);
    assert_eq!(w.remove_dir(b"/f", &c).await.unwrap_err().name, ErrorName::NotADirectory);
    assert_eq!(w.remove_dir(b"/full", &c).await.unwrap_err().name, ErrorName::DirectoryNotEmpty);
    assert_eq!(fake.get("/full/x"), Some(file(b"")));
    assert_eq!(w.remove_dir(b"/", &c).await.unwrap_err().name, ErrorName::PermissionDenied);
    assert_eq!(w.remove_file(b"/gone", &c).await.unwrap_err().name, ErrorName::NotFound);
    assert_eq!(w.remove_dir(b"/gone", &c).await.unwrap_err().name, ErrorName::NotFound);
    w.remove_file(b"/f", &c).await.unwrap();
    w.remove_dir(b"/d", &c).await.unwrap();
    assert_eq!((fake.get("/f"), fake.get("/d")), (None, None));
    let deletes: Vec<Vec<u8>> =
        fake.seen().into_iter().filter(|s| s.method == Method::DELETE).map(|s| s.path).collect();
    assert_eq!(deletes, [b"/f".to_vec(), b"/d/".to_vec()]);
}

#[tokio::test]
async fn a_folder_goes_with_everything_in_it_in_one_request() {
    let fake = server(Cert::Trusted).await;
    for dir in ["/d", "/d/sub"] {
        fake.put(dir, Node::Dir);
    }
    fake.put("/d/sub/f", file(b"x"));
    fake.put("/f", file(b"x"));
    let mut w = signed_in(&fake, "").await;
    assert!(w.capabilities().has(Capability::RecursiveDelete));
    let c = CancelToken::new();
    assert_eq!(w.remove_tree(b"/", &c).await.unwrap_err().name, ErrorName::PermissionDenied);
    assert_eq!(w.remove_tree(b"/f", &c).await.unwrap_err().name, ErrorName::NotADirectory);
    assert_eq!(w.remove_tree(b"/gone", &c).await.unwrap_err().name, ErrorName::NotFound);
    assert!(!fake.methods().contains(&"DELETE".to_owned()));
    w.remove_tree(b"/d", &c).await.unwrap();
    assert_eq!((fake.get("/d"), fake.get("/d/sub/f"), fake.get("/f")), (None, None, Some(file(b"x"))));
    let deletes: Vec<Vec<u8>> =
        fake.seen().into_iter().filter(|s| s.method == Method::DELETE).map(|s| s.path).collect();
    assert_eq!(deletes, [b"/d/".to_vec()]);
}

#[tokio::test]
async fn a_tree_removal_answered_with_a_failed_member_is_not_a_success() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    let mut w = signed_in(&fake, "").await;
    answer_with_multistatus(&fake, b"DELETE", &multistatus_of(&["HTTP/1.1 423 Locked"]));
    let e = w.remove_tree(b"/d", &CancelToken::new()).await.unwrap_err();
    assert_eq!(e.name, ErrorName::Locked);
}

#[tokio::test]
async fn only_a_server_that_refuses_the_whole_tree_removal_calls_it_unsupported() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    for code in [405, 501] {
        answer_with_multistatus(&fake, b"DELETE", &multistatus_of(&[&format!("HTTP/1.1 {code} No")]));
        let e = w.remove_tree(b"/d", &c).await.unwrap_err();
        assert_eq!(e.name, ErrorName::PermissionDenied, "{code}");
        assert_eq!(e.detail, format!("HTTP 207, an item HTTP {code}"));
    }
    for code in [StatusCode::METHOD_NOT_ALLOWED, StatusCode::NOT_IMPLEMENTED] {
        fake.with(|s| s.canned.push((Method::DELETE, code, Vec::new(), Bytes::new())));
        assert_eq!(w.remove_tree(b"/d", &c).await.unwrap_err().name, ErrorName::Unsupported, "{code}");
    }
}

#[tokio::test]
async fn a_large_folder_may_take_the_server_longer_than_the_request_timeout_to_remove() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    let mut w = signed_in_within(&fake, "", Duration::from_secs(1)).await;
    fake.with(|s| s.slow = Some((Method::DELETE, Duration::from_millis(1500))));
    w.remove_tree(b"/d", &CancelToken::new()).await.unwrap();
    assert_eq!(fake.get("/d"), None);
}

#[tokio::test]
async fn rename_modes() {
    let fake = server(Cert::Trusted).await;
    fake.put("/a", file(b"a"));
    fake.put("/b", file(b"b"));
    fake.put("/d", Node::Dir);
    fake.put("/d/in", file(b"i"));
    fake.put("/e", Node::Dir);
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    assert_eq!(
        w.rename(b"/a", b"/b", RenameMode::NoReplace, &c).await.unwrap_err().name,
        ErrorName::AlreadyExists
    );
    assert_eq!(
        w.rename(b"/a", b"/e", RenameMode::NoReplace, &c).await.unwrap_err().name,
        ErrorName::AlreadyExists
    );
    w.rename(b"/a", b"/c", RenameMode::NoReplace, &c).await.unwrap();
    let mv = fake.seen().into_iter().find(|s| s.method.as_str() == "MOVE").unwrap();
    assert_eq!(mv.headers.get("overwrite").unwrap(), "F");
    assert_eq!(mv.headers.get("depth").unwrap(), "infinity");
    let origin = format!("https://localhost:{}", fake.addr.port());
    assert_eq!(mv.headers.get("destination").unwrap().to_str().unwrap(), format!("{origin}/c"));
    w.rename(b"/c", b"/b", RenameMode::Replace, &c).await.unwrap();
    assert_eq!(fake.get("/c"), None);
    assert_eq!((fake.get("/a"), fake.get("/b")), (None, Some(file(b"a"))));
    assert_eq!(
        w.rename(b"/b", b"/e", RenameMode::Replace, &c).await.unwrap_err().name,
        ErrorName::AlreadyExists
    );
    assert_eq!(
        w.rename(b"/d", b"/b", RenameMode::Replace, &c).await.unwrap_err().name,
        ErrorName::AlreadyExists
    );
    assert_eq!(
        w.rename(b"/gone", b"/x", RenameMode::Replace, &c).await.unwrap_err().name,
        ErrorName::NotFound
    );
    assert_eq!(
        w.rename(b"/b", b"/no/x", RenameMode::Replace, &c).await.unwrap_err().name,
        ErrorName::NotFound
    );
    fake.clear_seen();
    w.rename(b"/d", b"/d 2", RenameMode::NoReplace, &c).await.unwrap();
    assert_eq!((fake.get("/d/in"), fake.get("/d 2/in")), (None, Some(file(b"i"))));
    let mv = fake.seen().into_iter().find(|s| s.method.as_str() == "MOVE").unwrap();
    assert_eq!(mv.path, b"/d/");
    assert_eq!(mv.headers.get("destination").unwrap().to_str().unwrap(), format!("{origin}/d%202/"));
    fake.clear_seen();
    w.rename(b"/b", b"b", RenameMode::NoReplace, &c).await.unwrap();
    assert!(!fake.methods().contains(&"MOVE".to_owned()), "same path: nothing to do");
    w.rename(b"/b", b"/c", RenameMode::Replace, &c).await.unwrap();
    assert_eq!((fake.get("/b"), fake.get("/c")), (None, Some(file(b"a"))));
    fake.with(|s| s.forbidden = Some(b"/locked".to_vec()));
    fake.clear_seen();
    let e = w.rename(b"/c", b"/locked", RenameMode::Replace, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::PermissionDenied);
    assert!(!fake.methods().contains(&"MOVE".to_owned()));
}

fn destinations(fake: &Fake) -> Vec<String> {
    let of = |s: &crate::fake::Seen| Some(s.headers.get("destination")?.to_str().unwrap().to_owned());
    fake.seen().iter().filter_map(of).collect()
}

async fn behind_a_proxy(code: u16) -> (Fake, Webdav) {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    fake.put("/d", Node::Dir);
    fake.with(|s| s.plain_destination = Some(StatusCode::from_u16(code).unwrap()));
    let w = signed_in(&fake, "").await;
    (fake, w)
}

#[tokio::test]
async fn servers_that_speak_plain_http_behind_a_proxy_rename_and_copy() {
    for code in [400, 502] {
        let (fake, mut w) = behind_a_proxy(code).await;
        let c = CancelToken::new();
        w.rename(b"f", b"g", RenameMode::Replace, &c).await.unwrap();
        assert_eq!((fake.get("/f"), fake.get("/g")), (None, Some(file(b"x"))), "{code}");
        w.copy(b"g", b"h", false, RenameMode::NoReplace, &c).await.unwrap();
        w.copy(b"d", b"e", true, RenameMode::NoReplace, &c).await.unwrap();
        assert_eq!((fake.get("/h"), fake.get("/e")), (Some(file(b"x")), Some(Node::Dir)), "{code}");
        let port = fake.addr.port();
        let to = |scheme: &str, path: &str| format!("{scheme}://localhost:{port}{path}");
        let want = [to("https", "/g"), to("http", "/g"), to("http", "/h"), to("http", "/e/")];
        assert_eq!(destinations(&fake), want, "{code}: remembered");
    }
}

#[tokio::test]
async fn a_move_refused_with_both_addresses_reports_the_first_answer_and_forgets_the_second() {
    let (fake, mut w) = behind_a_proxy(502).await;
    let c = CancelToken::new();
    let method = Method::from_bytes(b"MOVE").unwrap();
    for code in [StatusCode::BAD_GATEWAY, StatusCode::BAD_REQUEST] {
        fake.with(|s| s.canned.push((method.clone(), code, Vec::new(), Bytes::new())));
    }
    let e = w.rename(b"f", b"g", RenameMode::Replace, &c).await.unwrap_err();
    assert_eq!(e.detail, "HTTP 502 Bad Gateway");
    assert_eq!(destinations(&fake).len(), 2);
    w.rename(b"f", b"g", RenameMode::Replace, &c).await.unwrap();
    assert!(destinations(&fake)[2].starts_with("https://"));
}

#[tokio::test]
async fn the_second_address_is_remembered_only_once_it_worked() {
    let method = Method::from_bytes(b"MOVE").unwrap();
    let c = CancelToken::new();
    for code in [StatusCode::FORBIDDEN, StatusCode::SERVICE_UNAVAILABLE] {
        let (fake, mut w) = behind_a_proxy(502).await;
        for code in [StatusCode::BAD_GATEWAY, code] {
            fake.with(|s| s.canned.push((method.clone(), code, Vec::new(), Bytes::new())));
        }
        let e = w.rename(b"f", b"g", RenameMode::Replace, &c).await.unwrap_err();
        assert!(e.detail.starts_with(&format!("HTTP {}", code.as_u16())), "{}", e.detail);
        w.rename(b"f", b"g", RenameMode::Replace, &c).await.unwrap();
        w.rename(b"g", b"f", RenameMode::Replace, &c).await.unwrap();
        let schemes: Vec<String> =
            destinations(&fake).iter().map(|d| d.split(':').next().unwrap().to_owned()).collect();
        assert_eq!(schemes, ["https", "http", "https", "http", "http"], "{code}");
    }
}

#[tokio::test]
async fn a_copy_is_repeated_only_while_its_target_is_as_before() {
    let c = CancelToken::new();
    for (there, mode) in
        [(None, RenameMode::NoReplace), (Some("old"), RenameMode::Replace), (Some("y"), RenameMode::Replace)]
    {
        for done in [true, false] {
            let (fake, mut w) = behind_a_proxy(502).await;
            if let Some(there) = there {
                fake.put("/g", file(there.as_bytes()));
            }
            fake.with(|s| s.done_all_the_same = done);
            let copied = w.copy(b"f", b"g", false, mode, &c).await;
            assert_eq!(fake.get("/g"), Some(file(b"x")), "{there:?} {done}");
            if done {
                assert_eq!(copied.unwrap_err().detail, "HTTP 502 Bad Gateway", "{there:?}");
                assert_eq!(destinations(&fake).len(), 1, "{there:?}");
            } else {
                copied.unwrap();
                assert_eq!(destinations(&fake).len(), 2, "{there:?}");
            }
        }
    }
    for (code, name) in [(502, ErrorName::ProtocolError), (400, ErrorName::AlreadyExists)] {
        let (fake, mut w) = behind_a_proxy(code).await;
        fake.with(|s| s.done_all_the_same = true);
        let e = w.copy(b"d", b"e", true, RenameMode::NoReplace, &c).await.unwrap_err();
        assert_eq!((e.name, destinations(&fake).len()), (name, 1), "{code}");
        assert_eq!(fake.get("/e"), Some(Node::Dir), "{code}");
        assert!(!fake.methods().contains(&"DELETE".to_owned()), "{code}");
    }
}

#[tokio::test]
async fn a_folder_copy_refused_as_malformed_removes_nothing_and_is_not_sent_again() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    let mut w = signed_in(&fake, "/").await;
    let c = CancelToken::new();
    for _ in 0..2 {
        canned_copy(&fake, StatusCode::BAD_REQUEST);
    }
    let e = w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &c).await.unwrap_err();
    assert_eq!(e.detail, "HTTP 400 Bad Request");
    assert_eq!(destinations(&fake).len(), 2, "one per address");
    assert!(!fake.methods().contains(&"DELETE".to_owned()));
}

#[tokio::test]
async fn a_move_is_repeated_only_while_its_source_is_there_and_the_address_may_be_why() {
    let method = Method::from_bytes(b"MOVE").unwrap();
    let c = CancelToken::new();
    for code in [StatusCode::INTERNAL_SERVER_ERROR, StatusCode::FORBIDDEN, StatusCode::CONFLICT] {
        let (fake, mut w) = behind_a_proxy(400).await;
        fake.with(|s| s.canned.push((method.clone(), code, Vec::new(), Bytes::new())));
        w.rename(b"f", b"g", RenameMode::Replace, &c).await.unwrap_err();
        assert_eq!(destinations(&fake).len(), 1, "{code}");
    }
    let (fake, mut w) = behind_a_proxy(502).await;
    fake.with(|s| s.done_all_the_same = true);
    w.rename(b"f", b"g", RenameMode::Replace, &c).await.unwrap_err();
    assert_eq!((destinations(&fake).len(), fake.get("/g")), (1, Some(file(b"x"))));

    let (fake, mut w) = behind_a_proxy(502).await;
    fake.with(|s| s.slow = Some((Method::from_bytes(b"COPY").unwrap(), Duration::from_secs(5))));
    w.copy(b"f", b"g", false, RenameMode::NoReplace, &c).await.unwrap_err();
    assert_eq!(destinations(&fake).len(), 1, "a proxy that gave up on a server still at work");

    let cloud = nextcloud().await;
    cloud.put(&format!("{CLOUD}/f"), file(b"x"));
    let mut w = signed_in(&cloud, CLOUD).await;
    cloud.with(|s| s.plain_destination = Some(StatusCode::BAD_REQUEST));
    w.rename(b"f", b"g", RenameMode::Replace, &c).await.unwrap_err();
    assert_eq!(destinations(&cloud).len(), 1, "ownCloud and Nextcloud read only the path");
}

#[tokio::test]
async fn copy_files_and_trees() {
    let fake = server(Cert::Trusted).await;
    fake.put("/a", file(b"a"));
    fake.put("/d", Node::Dir);
    fake.put("/d/in", file(b"i"));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    w.copy(b"/a", b"/b", false, RenameMode::NoReplace, &c).await.unwrap();
    assert_eq!((fake.get("/a"), fake.get("/b")), (Some(file(b"a")), Some(file(b"a"))));
    let cp = fake.seen().into_iter().find(|s| s.method.as_str() == "COPY").unwrap();
    assert_eq!(cp.headers.get("depth").unwrap(), "0");
    assert_eq!(
        w.copy(b"/d", b"/e", false, RenameMode::NoReplace, &c).await.unwrap_err().name,
        ErrorName::IsADirectory
    );
    fake.clear_seen();
    w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &c).await.unwrap();
    assert_eq!((fake.get("/d/in"), fake.get("/e/in")), (Some(file(b"i")), Some(file(b"i"))));
    let cp = fake.seen().into_iter().find(|s| s.method.as_str() == "COPY").unwrap();
    assert_eq!(cp.headers.get("depth").unwrap(), "infinity");
    let origin = format!("https://localhost:{}", fake.addr.port());
    assert_eq!(cp.headers.get("destination").unwrap().to_str().unwrap(), format!("{origin}/e/"));
    assert_eq!(
        w.copy(b"/a", b"/b", false, RenameMode::NoReplace, &c).await.unwrap_err().name,
        ErrorName::AlreadyExists
    );
}

fn multistatus_of(statuses: &[&str]) -> String {
    let members = statuses
        .iter()
        .map(|st| ["<d:response><d:href>/e/in</d:href><d:status>", st, "</d:status></d:response>"].concat())
        .collect::<Vec<_>>()
        .concat();
    format!(r#"<d:multistatus xmlns:d="DAV:">{members}</d:multistatus>"#)
}

fn answer_with_multistatus(fake: &Fake, method: &'static [u8], body: &str) {
    let method = Method::from_bytes(method).unwrap();
    fake.with(|s| s.canned.push((method, StatusCode::MULTI_STATUS, vec![], body.to_owned().into())));
}

#[tokio::test]
async fn a_tree_copy_answered_with_a_failed_member_is_not_a_success() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/d/in", file(b"i"));
    let mut w = signed_in(&fake, "").await;
    answer_with_multistatus(&fake, b"COPY", &multistatus_of(&["HTTP/1.1 423 Locked"]));
    let copied = w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &CancelToken::new()).await;
    assert_eq!(copied.unwrap_err().name, ErrorName::Locked);
}

#[tokio::test]
async fn a_tree_move_answered_with_a_failed_member_is_not_a_success() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/d/in", file(b"i"));
    let mut w = signed_in(&fake, "").await;
    answer_with_multistatus(&fake, b"MOVE", &multistatus_of(&["HTTP/1.1 403 Forbidden"]));
    let moved = w.rename(b"/d", b"/e", RenameMode::NoReplace, &CancelToken::new()).await;
    assert_eq!(moved.unwrap_err().name, ErrorName::PermissionDenied);
}

#[tokio::test]
async fn a_file_copy_answered_with_a_failed_member_is_not_a_success() {
    let fake = server(Cert::Trusted).await;
    fake.put("/a", file(b"a"));
    let mut w = signed_in(&fake, "").await;
    answer_with_multistatus(&fake, b"COPY", &multistatus_of(&["HTTP/1.1 507 Insufficient Storage"]));
    let copied = w.copy(b"/a", b"/b", false, RenameMode::NoReplace, &CancelToken::new()).await;
    assert_eq!(copied.unwrap_err().name, ErrorName::NoSpace);
}

#[tokio::test]
async fn a_folder_removal_answered_with_a_failed_member_is_not_a_success() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    let mut w = signed_in(&fake, "").await;
    answer_with_multistatus(&fake, b"DELETE", &multistatus_of(&["HTTP/1.1 423 Locked"]));
    let removed = w.remove_dir(b"/d", &CancelToken::new()).await;
    assert_eq!(removed.unwrap_err().name, ErrorName::Locked);
}

#[tokio::test]
async fn a_file_removal_answered_with_a_failed_member_is_not_a_success() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    let mut w = signed_in(&fake, "").await;
    answer_with_multistatus(&fake, b"DELETE", &multistatus_of(&["HTTP/1.1 403 Forbidden"]));
    let removed = w.remove_file(b"/f", &CancelToken::new()).await;
    assert_eq!(removed.unwrap_err().name, ErrorName::PermissionDenied);
}

#[tokio::test]
async fn the_first_failed_member_names_the_error() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/d/in", file(b"i"));
    let mut w = signed_in(&fake, "").await;
    let body = multistatus_of(&["HTTP/1.1 200 OK", "HTTP/1.1 423 Locked", "HTTP/1.1 403 Forbidden"]);
    answer_with_multistatus(&fake, b"COPY", &body);
    let copied = w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &CancelToken::new()).await;
    assert_eq!(copied.unwrap_err().name, ErrorName::Locked);
}

#[tokio::test]
async fn a_tree_move_whose_member_failed_is_not_called_a_taken_name_when_the_target_exists() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/d/in", file(b"i"));
    fake.put("/e", Node::Dir);
    let mut w = signed_in(&fake, "").await;
    answer_with_multistatus(&fake, b"MOVE", &multistatus_of(&["HTTP/1.1 500 Internal Server Error"]));
    let moved = w.rename(b"/d", b"/e", RenameMode::NoReplace, &CancelToken::new()).await;
    let e = moved.unwrap_err();
    assert_eq!((e.name, e.detail.as_str()), (ErrorName::ProtocolError, "HTTP 207, an item HTTP 500"));
}

#[tokio::test]
async fn a_multistatus_answer_that_cannot_be_read_is_a_failure() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/d/in", file(b"i"));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    for body in ["<html>busy</html>", "", "<d:multistatus xmlns:d=\"DAV:\"><d:response>"] {
        answer_with_multistatus(&fake, b"COPY", body);
        let copied = w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &c).await;
        assert_eq!(copied.unwrap_err().name, ErrorName::ProtocolError, "{body}");
    }
    assert_eq!(fake.get("/e/in"), None);
}

#[tokio::test]
async fn a_failed_member_without_a_status_code_is_a_protocol_error() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/d/in", file(b"i"));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    for status in ["nonsense", "HTTP/1.1 42 Odd"] {
        answer_with_multistatus(&fake, b"COPY", &multistatus_of(&[status]));
        let copied = w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &c).await;
        assert_eq!(copied.unwrap_err().name, ErrorName::ProtocolError, "{status}");
    }
}

#[tokio::test]
async fn a_folder_creation_answered_with_a_failed_member_is_judged_as_one() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    answer_with_multistatus(&fake, b"MKCOL", &multistatus_of(&["HTTP/1.1 405 Method Not Allowed"]));
    let made = w.make_dir(b"/n", true, &CancelToken::new()).await;
    assert_eq!(made.unwrap_err().name, ErrorName::AlreadyExists);
}

#[tokio::test]
async fn a_multistatus_answer_without_failed_members_is_a_success() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/d/in", file(b"i"));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    answer_with_multistatus(
        &fake,
        b"COPY",
        &multistatus_of(&["HTTP/1.1 201 Created", "HTTP/1.1 204 No Content"]),
    );
    w.copy(b"/d", b"/e", true, RenameMode::NoReplace, &c).await.unwrap();
    answer_with_multistatus(&fake, b"MOVE", &multistatus_of(&[]));
    w.rename(b"/d", b"/f", RenameMode::NoReplace, &c).await.unwrap();
}

#[tokio::test]
async fn free_space_from_quota() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    assert_eq!(w.space_info(b"/", &c).await.unwrap_err().name, ErrorName::Unsupported);
    fake.with(|s| s.quota = Some(("100", "20")));
    assert_eq!(
        w.space_info(b"/", &c).await.unwrap(),
        SpaceInfo { free: Some(100), total: Some(120), used: Some(20) }
    );
    fake.with(|s| s.quota = Some(("-3", "20")));
    assert_eq!(w.space_info(b"/", &c).await.unwrap(), SpaceInfo { free: None, total: None, used: Some(20) });
    fake.with(|s| s.quota = Some(("18446744073709551615", "1")));
    assert_eq!(w.space_info(b"/", &c).await.unwrap().free, None);
}

#[tokio::test]
async fn unresolved_paths_are_explained_by_their_parents() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    fake.put("/d", Node::Dir);
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let propfind = || Method::from_bytes(b"PROPFIND").unwrap();
    fake.with(|s| s.canned.push((propfind(), StatusCode::BAD_REQUEST, vec![], "".into())));
    assert_eq!(w.stat(b"/f/below", true, &c).await.unwrap_err().name, ErrorName::NotADirectory);
    fake.with(|s| s.canned.extend((0..2).map(|_| (propfind(), StatusCode::BAD_REQUEST, vec![], "".into()))));
    assert_eq!(w.stat(b"f/a/b", true, &c).await.unwrap_err().name, ErrorName::NotADirectory);
    let mut sink = Collect::default();
    fake.with(|s| s.canned.push((propfind(), StatusCode::BAD_REQUEST, vec![], "".into())));
    let e = w.list(b"/f/x", ListOptions::default(), &mut sink, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotADirectory);
    fake.with(|s| {
        s.canned.push((Method::from_bytes(b"MKCOL").unwrap(), StatusCode::BAD_REQUEST, vec![], "".into()));
    });
    assert_eq!(w.make_dir(b"/f/new", true, &c).await.unwrap_err().name, ErrorName::NotADirectory);
    fake.with(|s| {
        s.canned.push((
            Method::from_bytes(b"MOVE").unwrap(),
            StatusCode::INTERNAL_SERVER_ERROR,
            vec![],
            "".into(),
        ));
    });
    assert_eq!(
        w.rename(b"/f", b"/missing/f", RenameMode::NoReplace, &c).await.unwrap_err().name,
        ErrorName::NotFound
    );
    for to in [&b"/d/g"[..], b"/g"] {
        fake.with(|s| {
            s.canned.push((
                Method::from_bytes(b"MOVE").unwrap(),
                StatusCode::INTERNAL_SERVER_ERROR,
                vec![],
                "".into(),
            ));
        });
        let e = w.rename(b"/f", to, RenameMode::NoReplace, &c).await.unwrap_err();
        assert_eq!((e.name, e.detail.as_str()), (ErrorName::ProtocolError, "HTTP 500 Internal Server Error"));
    }
    fake.with(|s| {
        s.canned.push((propfind(), StatusCode::BAD_REQUEST, vec![], "".into()));
        s.canned.push((propfind(), StatusCode::FORBIDDEN, vec![], "".into()));
    });
    let e = w.stat(b"/f/a/b", true, &c).await.unwrap_err();
    assert_eq!((e.name, e.detail.as_str()), (ErrorName::ProtocolError, "HTTP 400 Bad Request"));
    fake.clear_seen();
    fake.with(|s| s.canned.push((propfind(), StatusCode::FORBIDDEN, vec![], "".into())));
    assert_eq!(w.stat(b"/f/below", true, &c).await.unwrap_err().name, ErrorName::PermissionDenied);
    assert_eq!(fake.seen().len(), 1);
}

const NEXTCLOUD_FORBIDDEN: &str = concat!(
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n",
    "<d:error xmlns:d=\"DAV:\" xmlns:s=\"http://sabredav.org/ns\" xmlns:o=\"http://owncloud.org/ns\">\n",
    "  <s:exception>OCA\\DAV\\Connector\\Sabre\\Exception\\InvalidPath</s:exception>\n",
    "  <s:message>\".part\" is a forbidden file type.</s:message>\n",
    "  <o:retry xmlns:o=\"o:\">false</o:retry>\n",
    "  <o:reason xmlns:o=\"o:\">\".part\" is a forbidden file type.</o:reason>\n",
    "</d:error>\n",
);

const SABRE_BAD_REQUEST: &str = concat!(
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n",
    "<d:error xmlns:d=\"DAV:\" xmlns:s=\"http://sabredav.org/ns\">\n",
    "  <s:exception>Sabre\\DAV\\Exception\\BadRequest</s:exception>\n",
    "  <s:message>Expected filename to be a string</s:message>\n",
    "</d:error>\n",
);

#[tokio::test]
async fn names_nextcloud_forbids_are_invalid_names_for_every_request() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let refuse = |method: &[u8], page: &'static str| {
        let method = Method::from_bytes(method).unwrap();
        fake.with(|s| s.canned.push((method, StatusCode::BAD_REQUEST, vec![], page.into())));
    };
    let invalid = |e: Status| (e.name, e.message, e.detail);
    let want = || {
        (
            ErrorName::InvalidName,
            "The server does not allow this name".to_owned(),
            "HTTP 400 Bad Request".to_owned(),
        )
    };

    refuse(b"PUT", NEXTCLOUD_FORBIDDEN);
    let mut data = Data(b"x".to_vec(), 0, true);
    let e = w
        .upload(b"/a.part", &WriteOptions::default(), &mut data, &mut Moves::default(), &c)
        .await
        .unwrap_err();
    assert_eq!(invalid(e), want());
    refuse(b"MOVE", NEXTCLOUD_FORBIDDEN);
    assert_eq!(invalid(w.rename(b"/f", b"/b.part", RenameMode::NoReplace, &c).await.unwrap_err()), want());
    refuse(b"COPY", NEXTCLOUD_FORBIDDEN);
    assert_eq!(
        invalid(w.copy(b"/f", b"/c.part", false, RenameMode::NoReplace, &c).await.unwrap_err()),
        want()
    );
    refuse(b"MKCOL", NEXTCLOUD_FORBIDDEN);
    assert_eq!(invalid(w.make_dir(b"/d.part", true, &c).await.unwrap_err()), want());
    refuse(b"PROPFIND", NEXTCLOUD_FORBIDDEN);
    assert_eq!(invalid(w.stat(b"/e.part", true, &c).await.unwrap_err()), want());
    refuse(b"GET", NEXTCLOUD_FORBIDDEN);
    let e = w.download(b"/f", 0, None, &mut Out::default(), &mut Moves::default(), &c).await.unwrap_err();
    assert_eq!(invalid(e), want());

    refuse(b"PUT", SABRE_BAD_REQUEST);
    let mut data = Data(b"x".to_vec(), 0, true);
    let e =
        w.upload(b"/g", &WriteOptions::default(), &mut data, &mut Moves::default(), &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::ProtocolError, "{e:?}");
    let method = Method::from_bytes(b"MOVE").unwrap();
    fake.with(|s| s.canned.push((method, StatusCode::FORBIDDEN, vec![], NEXTCLOUD_FORBIDDEN.into())));
    let e = w.rename(b"/f", b"/h", RenameMode::NoReplace, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::PermissionDenied, "{e:?}");
    w.stat(b"/f", true, &c).await.unwrap();
}

#[tokio::test]
async fn a_file_stays_put_when_its_new_name_is_a_folder_on_servers_that_move_into_folders() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    fake.put("/d", Node::Dir);
    fake.with(|s| s.onto_folder = OntoFolder::Inside);
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    for mode in [RenameMode::NoReplace, RenameMode::Replace] {
        let e = w.rename(b"/f", b"/d", mode, &c).await.unwrap_err();
        assert_eq!(e.name, ErrorName::AlreadyExists, "rename {mode:?}");
        let e = w.copy(b"/f", b"/d", false, mode, &c).await.unwrap_err();
        assert_eq!(e.name, ErrorName::AlreadyExists, "copy {mode:?}");
    }
    assert_eq!((fake.get("/f"), fake.get("/d"), fake.get("/d/f")), (Some(file(b"x")), Some(Node::Dir), None));
}

#[tokio::test]
async fn a_bad_request_for_a_folder_where_a_file_is_means_the_name_is_taken() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    fake.put("/d", Node::Dir);
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let canned = |method: &[u8]| {
        let method = Method::from_bytes(method).unwrap();
        fake.with(|s| s.canned.push((method, StatusCode::BAD_REQUEST, vec![], "".into())));
    };
    for exclusive in [true, false] {
        canned(b"MKCOL");
        assert_eq!(w.make_dir(b"/f", exclusive, &c).await.unwrap_err().name, ErrorName::AlreadyExists);
    }
    for (method, name) in [(&b"MOVE"[..], "rename"), (b"COPY", "copy")] {
        canned(method);
        let e = if name == "rename" {
            w.rename(b"/d", b"/f", RenameMode::NoReplace, &c).await
        } else {
            w.copy(b"/d", b"/f", true, RenameMode::NoReplace, &c).await
        };
        assert_eq!(e.unwrap_err().name, ErrorName::AlreadyExists, "{name}");
    }
    canned(b"MOVE");
    canned(b"MOVE");
    let e = w.rename(b"/d", b"/new", RenameMode::NoReplace, &c).await.unwrap_err();
    assert_eq!((e.name, e.detail.as_str()), (ErrorName::ProtocolError, "HTTP 400 Bad Request"));
    canned(b"MOVE");
    canned(b"MOVE");
    let e = w.rename(b"/f", b"/g", RenameMode::NoReplace, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::ProtocolError, "a file move keeps the server's answer");
}

#[tokio::test]
async fn not_found_for_a_folder_where_a_file_is_means_the_name_is_taken() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    fake.put("/d", Node::Dir);
    fake.put("/e", Node::Dir);
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let canned = |method: &[u8]| {
        let method = Method::from_bytes(method).unwrap();
        fake.with(|s| s.canned.push((method, StatusCode::NOT_FOUND, vec![], "".into())));
    };
    for exclusive in [true, false] {
        canned(b"MKCOL");
        assert_eq!(w.make_dir(b"/f", exclusive, &c).await.unwrap_err().name, ErrorName::AlreadyExists);
    }
    for (method, name) in [(&b"MOVE"[..], "rename"), (b"COPY", "copy")] {
        canned(method);
        let e = if name == "rename" {
            w.rename(b"/d", b"/f", RenameMode::NoReplace, &c).await
        } else {
            w.copy(b"/d", b"/f", true, RenameMode::NoReplace, &c).await
        };
        assert_eq!(e.unwrap_err().name, ErrorName::AlreadyExists, "{name}");
    }
    canned(b"MKCOL");
    assert_eq!(w.make_dir(b"/new", true, &c).await.unwrap_err().name, ErrorName::NotFound);
    canned(b"MOVE");
    let e = w.rename(b"/d", b"/e", RenameMode::NoReplace, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotFound, "a folder in the way is not what a not found means");
    assert_eq!(
        (fake.get("/f"), fake.get("/d"), fake.get("/e")),
        (Some(file(b"x")), Some(Node::Dir), Some(Node::Dir))
    );
}

#[tokio::test]
async fn names_that_are_not_utf8_are_flagged() {
    let fake = server(Cert::Trusted).await;
    fake.with(|s| drop(s.tree.insert(b"/caf\xe9".to_vec(), file(b"x"))));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let odd = w.stat(b"/caf\xe9", true, &c).await.unwrap();
    assert_eq!((odd.name, odd.flags), (b"caf\xe9".to_vec(), EntryFlags::NAME_NOT_UTF8));
    assert_eq!(w.stat(b"/caf\xc3\xa9", true, &c).await.unwrap_err().name, ErrorName::NotFound);
}

#[tokio::test]
async fn download_whole_and_ranges() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"0123456789"));
    fake.put("/d", Node::Dir);
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let get = async |w: &mut Webdav, offset, length| {
        let mut out = Out::default();
        let mut p = Moves::default();
        w.download(b"/f", offset, length, &mut out, &mut p, &c).await.map(|()| (out.0, p.last))
    };
    assert_eq!(get(&mut w, 0, None).await.unwrap(), (b"0123456789".to_vec(), (10, Some(10))));
    assert_eq!(get(&mut w, 3, Some(4)).await.unwrap(), (b"3456".to_vec(), (4, Some(4))));
    assert_eq!(get(&mut w, 8, None).await.unwrap(), (b"89".to_vec(), (2, Some(2))));
    assert_eq!(get(&mut w, 8, Some(5)).await.unwrap().0, b"89");
    assert_eq!(get(&mut w, 10, None).await.unwrap().0, b"");
    assert_eq!(get(&mut w, 3, Some(0)).await.unwrap().0, b"");
    let ranges: Vec<String> = fake
        .seen()
        .iter()
        .filter(|s| s.method == Method::GET)
        .map(|s| s.headers.get("range").map_or_else(|| "-".into(), |r| r.to_str().unwrap().to_owned()))
        .collect();
    assert_eq!(ranges, ["-", "bytes=3-6", "bytes=8-", "bytes=8-12", "bytes=10-"]);
    fake.with(|s| s.no_ranges = true);
    assert_eq!(get(&mut w, 3, Some(4)).await.unwrap().0, b"3456");
    assert_eq!(get(&mut w, 12, None).await.unwrap().0, b"");
    let mut out = Out::default();
    let e = w.download(b"/d", 0, None, &mut out, &mut Moves::default(), &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::IsADirectory);
    let e = w.download(b"/gone", 0, None, &mut out, &mut Moves::default(), &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotFound);
}

fn partial(fake: &Fake, range: &'static str, data: &'static str) {
    fake.with(|s| {
        s.canned.push((
            Method::GET,
            StatusCode::PARTIAL_CONTENT,
            vec![("content-range", range)],
            data.into(),
        ));
    });
}

#[tokio::test]
async fn short_ranges_are_continued_until_the_request_or_file_ends() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"0123456789"));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    partial(&fake, "bytes 2-4/10", "234");
    let mut out = Out::default();
    let mut progress = Moves::default();
    w.download(b"/f", 2, None, &mut out, &mut progress, &c).await.unwrap();
    assert_eq!(out.0, b"23456789");
    assert_eq!(progress.last, (8, Some(8)));
    let mut h = w.open_read(b"/f", &c).await.unwrap();
    let mut buf = [0; 5];
    partial(&fake, "bytes 2-2/10", "2");
    partial(&fake, "bytes 3-4/10", "34");
    assert_eq!(h.read(2, &mut buf, &c).await.unwrap(), 5);
    assert_eq!(&buf, b"23456");
    partial(&fake, "bytes 7-7/10", "7");
    assert_eq!(h.read(7, &mut buf, &c).await.unwrap(), 3);
    assert_eq!(&buf[..3], b"789");
}

#[tokio::test]
async fn inconsistent_range_answers_cannot_finish_a_read() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"0123456789"));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let mut h = w.open_read(b"/f", &c).await.unwrap();
    for (range, data) in [
        ("bytes 2-5/10", "234"),
        ("bytes 2-5/10", "23456"),
        ("bytes 2-6/10", "23456"),
        ("bytes 2-3/3", "23"),
        ("bytes 2-1/10", ""),
        ("bytes 2-3/*", "23"),
    ] {
        partial(&fake, range, data);
        let e = h.read(2, &mut [0; 4], &c).await.unwrap_err();
        assert_eq!(e.name, ErrorName::ProtocolError, "{range}");
    }
    for next in ["bytes 4-5/9", "bytes 3-5/10", "bytes 5-5/10"] {
        partial(&fake, "bytes 2-3/10", "23");
        partial(&fake, next, "45");
        let e = h.read(2, &mut [0; 4], &c).await.unwrap_err();
        assert_eq!(e.name, ErrorName::ProtocolError, "{next}");
    }
    for status in [StatusCode::OK, StatusCode::RANGE_NOT_SATISFIABLE] {
        partial(&fake, "bytes 2-3/10", "23");
        fake.with(|s| s.canned.push((Method::GET, status, Vec::new(), "0123456789".into())));
        let e = h.read(2, &mut [0; 4], &c).await.unwrap_err();
        assert_eq!(e.name, ErrorName::ProtocolError, "{status}");
    }
}

#[tokio::test]
async fn a_range_answer_for_another_offset_is_refused() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"0123456789"));
    let mut w = signed_in(&fake, "").await;
    fake.with(|s| {
        s.canned.push((
            Method::GET,
            StatusCode::PARTIAL_CONTENT,
            vec![("content-range", "bytes 0-3/10")],
            "0123".into(),
        ));
    });
    let e = w
        .download(b"/f", 2, Some(4), &mut Out::default(), &mut Moves::default(), &CancelToken::new())
        .await
        .unwrap_err();
    assert_eq!(e.name, ErrorName::ProtocolError);
}

#[tokio::test]
async fn a_download_stops_when_progress_says_so() {
    let fake = server(Cert::Trusted).await;
    let big = vec![7u8; 3 * 1024 * 1024];
    fake.put("/f", Node::File(big.clone()));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let mut p = Moves { after: Some(1), ..Moves::default() };
    let e = w.download(b"/f", 0, None, &mut Out::default(), &mut p, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::Canceled);
    let mut out = Out::default();
    w.download(b"/f", 0, None, &mut out, &mut Moves::default(), &c).await.unwrap();
    assert_eq!(out.0, big);
}

#[tokio::test]
async fn a_create_only_upload_never_replaces_on_a_server_that_ignores_if_none_match() {
    let fake = server(Cert::Trusted).await;
    fake.with(|s| s.ignore_if_none_match = true);
    fake.put("/d", Node::Dir);
    fake.put("/f", file(b"old"));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let new = WriteOptions { disposition: Disposition::CreateNew, ..WriteOptions::default() };
    for taken in [&b"/f"[..], b"/d"] {
        fake.clear_seen();
        let e = w
            .upload(taken, &new, &mut Data(b"new".to_vec(), 0, true), &mut Moves::default(), &c)
            .await
            .unwrap_err();
        assert_eq!(e.name, ErrorName::AlreadyExists);
        assert!(fake.seen().iter().all(|s| s.method != Method::PUT));
    }
    assert_eq!(fake.get("/f"), Some(file(b"old")));
    w.upload(b"/d/g", &new, &mut Data(b"new".to_vec(), 0, true), &mut Moves::default(), &c).await.unwrap();
    assert_eq!(fake.get("/d/g"), Some(file(b"new")));
}

#[tokio::test]
async fn a_create_only_upload_sends_nothing_when_the_name_check_fails() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    fake.clear_seen();
    fake.with(|s| {
        s.canned.push((
            Method::from_bytes(b"PROPFIND").unwrap(),
            StatusCode::SERVICE_UNAVAILABLE,
            vec![],
            "".into(),
        ));
    });
    let new = WriteOptions { disposition: Disposition::CreateNew, ..WriteOptions::default() };
    let e = w
        .upload(b"/f", &new, &mut Data(b"x".to_vec(), 0, true), &mut Moves::default(), &c)
        .await
        .unwrap_err();
    assert_ne!(e.name, ErrorName::AlreadyExists);
    assert!(fake.seen().iter().all(|s| s.method != Method::PUT));
    assert_eq!(fake.get("/f"), None);
}

#[tokio::test]
async fn an_upload_the_server_fails_with_500_into_a_missing_folder_is_not_found() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let replace = WriteOptions { disposition: Disposition::Truncate, ..WriteOptions::default() };
    for (path, want) in [(&b"/missing/f"[..], ErrorName::NotFound), (b"/d/f", ErrorName::ProtocolError)] {
        fake.with(|s| s.canned.push((Method::PUT, StatusCode::INTERNAL_SERVER_ERROR, vec![], "".into())));
        let e = w
            .upload(path, &replace, &mut Data(b"x".to_vec(), 0, true), &mut Moves::default(), &c)
            .await
            .unwrap_err();
        assert_eq!(e.name, want);
    }
}

#[tokio::test]
async fn uploads() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    let new = WriteOptions { disposition: Disposition::CreateNew, ..WriteOptions::default() };
    let replace = WriteOptions { disposition: Disposition::Truncate, ..WriteOptions::default() };
    let mut p = Moves::default();
    w.upload(b"/f", &new, &mut Data(data.clone(), 0, true), &mut p, &c).await.unwrap();
    assert_eq!(fake.get("/f"), Some(Node::File(data.clone())));
    assert_eq!(p.last, (1_000_000, Some(1_000_000)));
    let put = fake.seen().into_iter().find(|s| s.method == Method::PUT).unwrap();
    assert_eq!(put.headers.get("content-length").unwrap(), "1000000");
    assert_eq!(put.headers.get("if-none-match").unwrap(), "*");
    let e = w
        .upload(b"/f", &new, &mut Data(b"x".to_vec(), 0, true), &mut Moves::default(), &c)
        .await
        .unwrap_err();
    assert_eq!(e.name, ErrorName::AlreadyExists);
    fake.clear_seen();
    w.upload(b"/f", &replace, &mut Data(b"new".to_vec(), 0, false), &mut Moves::default(), &c).await.unwrap();
    assert_eq!(fake.get("/f"), Some(file(b"new")));
    let put = fake.seen().into_iter().find(|s| s.method == Method::PUT).unwrap();
    assert!(put.headers.get("if-none-match").is_none());
    assert_eq!(put.headers.get("transfer-encoding").unwrap(), "chunked");
    let e = w
        .upload(b"/d", &replace, &mut Data(b"x".to_vec(), 0, true), &mut Moves::default(), &c)
        .await
        .unwrap_err();
    assert_eq!(e.name, ErrorName::IsADirectory);
    let e = w
        .upload(b"/no/f", &replace, &mut Data(b"x".to_vec(), 0, true), &mut Moves::default(), &c)
        .await
        .unwrap_err();
    assert_eq!(e.name, ErrorName::NotFound);
    let resume =
        WriteOptions { disposition: Disposition::Resume, resume_offset: 3, ..WriteOptions::default() };
    let e = w
        .upload(b"/f", &resume, &mut Data(b"x".to_vec(), 0, true), &mut Moves::default(), &c)
        .await
        .unwrap_err();
    assert_eq!(e.name, ErrorName::Unsupported);
    w.upload(b"/empty", &new, &mut Data(Vec::new(), 0, true), &mut Moves::default(), &c).await.unwrap();
    assert_eq!(fake.get("/empty"), Some(file(b"")));
}

const UPLOADS: &str = "/cloud/remote.php/dav/uploads";

async fn nextcloud() -> Fake {
    let fake = cloud(Some("<DAV:basicsearch>")).await;
    fake.put(UPLOADS, Node::Dir);
    fake.put(&format!("{UPLOADS}/alice"), Node::Dir);
    fake
}

fn staged(fake: &Fake) -> usize {
    let below = format!("{UPLOADS}/alice/");
    fake.state.lock().unwrap().tree.keys().filter(|p| p.starts_with(below.as_bytes())).count()
}

const REPLACE: WriteOptions = WriteOptions {
    disposition: Disposition::Truncate,
    create_mode: None,
    resume_offset: 0,
    expected_size: None,
    mtime_ms: None,
    if_etag: None,
};

#[tokio::test]
async fn nextcloud_replaces_a_file_from_its_uploads_folder() {
    let fake = nextcloud().await;
    let target = format!("{CLOUD}/a file");
    fake.put(&target, file(b"old"));
    let mut w = signed_in(&fake, CLOUD).await;
    assert!(w.capabilities().has(Capability::AtomicPut));
    let options = WriteOptions { mtime_ms: Some(1_700_000_000_500), ..REPLACE };
    let mut p = Moves::default();
    w.upload(b"a file", &options, &mut Data(b"new one".to_vec(), 0, true), &mut p, &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(fake.get(&target), Some(file(b"new one")));
    assert_eq!((p.last, p.opened), ((7, Some(7)), true));
    let seen = fake.seen();
    assert_eq!(fake.methods(), ["PROPFIND", "MKCOL", "PUT", "MOVE"]);
    let staging = String::from_utf8(seen[1].path.clone()).unwrap();
    assert!(staging.starts_with(&format!("{UPLOADS}/alice/netvfs-")), "{staging}");
    assert_eq!(seen[2].path, format!("{staging}00001").as_bytes());
    assert_eq!(seen[3].path, format!("{staging}.file").as_bytes());
    let sent = |at: usize, name: &str| seen[at].headers.get(name).map(|v| v.to_str().unwrap().to_owned());
    assert_eq!(sent(2, "content-length").as_deref(), Some("7"));
    assert!(sent(3, "destination").unwrap().ends_with("/cloud/remote.php/dav/files/alice/a%20file"));
    assert_eq!(sent(3, "overwrite").as_deref(), Some("T"));
    assert_eq!(sent(3, "oc-total-length").as_deref(), Some("7"));
    assert_eq!(sent(3, "x-oc-mtime").as_deref(), Some("1700000000"));
    assert_eq!(staged(&fake), 0);
}

const T: u64 = 1_700_000_000;

struct Meanwhile<'a>(&'a Fake, Option<Node>, u64);

impl Progress for Meanwhile<'_> {
    fn update(&mut self, _done: u64, _total: Option<u64>) {
        let target = format!("{CLOUD}/a file").into_bytes();
        self.0.with(|s| match self.1.clone() {
            Some(node) => drop(s.tree.insert(target.clone(), node)),
            None => drop(s.tree.remove(&target)),
        });
        self.0.with(|s| s.modified.extend([(target, self.2)]));
    }
    fn canceled(&mut self) -> bool {
        false
    }
}

fn known(data: &[u8]) -> WriteOptions {
    WriteOptions { if_etag: Some(crate::fake::etag_of(data).into_bytes()), ..REPLACE }
}

#[tokio::test]
async fn nextcloud_itself_checks_the_version_it_replaces() {
    let fake = nextcloud().await;
    let target = format!("{CLOUD}/a file");
    fake.put(&target, file(b"old"));
    let mut w = signed_in(&fake, CLOUD).await;
    assert!(w.capabilities().has(Capability::ConditionalReplace));
    let mut data = Data(b"new".to_vec(), 0, true);
    let c = CancelToken::new();
    w.upload(b"a file", &known(b"old"), &mut data, &mut Moves::default(), &c).await.unwrap();
    assert_eq!(fake.get(&target), Some(file(b"new")));
    let seen = fake.seen();
    let moved = seen.iter().find(|s| s.method.as_str() == "MOVE").unwrap();
    let condition = moved.headers.get("if").unwrap().to_str().unwrap();
    assert_eq!(condition, "</cloud/remote.php/dav/files/alice/a%20file> ([\"319\"])");
}

#[tokio::test]
async fn a_file_that_changed_during_the_upload_stays_as_it_is_on_nextcloud() {
    let server_checks = ["MKCOL", "PUT", "PROPFIND", "MOVE", "DELETE"];
    let same_etag = ["MKCOL", "PUT", "PROPFIND", "DELETE"];
    for (now, secs, detail, requests) in [
        (Some(file(b"new")), T, "changed", &server_checks[..]),
        (None, T, "deleted", &server_checks),
        (Some(file(b"dol")), T + 1, "changed", &same_etag),
        (Some(file(b"\0old")), T, "changed", &same_etag),
    ] {
        let fake = nextcloud().await;
        let target = format!("{CLOUD}/a file");
        fake.put(&target, file(b"old"));
        fake.with(|s| s.modified.extend([(target.clone().into_bytes(), T)]));
        let mut w = signed_in(&fake, CLOUD).await;
        let mut data = Data(b"new".to_vec(), 0, true);
        let mut p = Meanwhile(&fake, now.clone(), secs);
        let e = w.upload(b"a file", &known(b"old"), &mut data, &mut p, &CancelToken::new()).await;
        let e = e.unwrap_err();
        assert_eq!((e.name, e.detail.as_str()), (ErrorName::TargetChanged, detail));
        assert_eq!((fake.get(&target), staged(&fake)), (now, 0), "{detail}");
        assert_eq!(fake.methods()[1..], *requests, "{detail}");
    }
}

#[tokio::test]
async fn nothing_is_sent_to_nextcloud_for_a_file_that_changed_before_the_upload() {
    for (now, detail) in [(Some(file(b"theirs")), "changed"), (None, "deleted")] {
        let fake = nextcloud().await;
        let target = format!("{CLOUD}/a file");
        fake.with(|s| s.tree.extend(now.clone().map(|node| (target.clone().into_bytes(), node))));
        let mut w = signed_in(&fake, CLOUD).await;
        let mut data = Data(b"new".to_vec(), 0, true);
        let c = CancelToken::new();
        let e = w.upload(b"a file", &known(b"old"), &mut data, &mut Moves::default(), &c).await;
        let e = e.unwrap_err();
        assert_eq!((e.name, e.detail.as_str()), (ErrorName::TargetChanged, detail));
        assert_eq!((fake.get(&target), fake.methods()), (now, vec!["PROPFIND".to_owned()]), "{detail}");
    }
}

#[tokio::test]
async fn a_replacement_of_a_known_version_that_fails_otherwise_says_so() {
    let fake = nextcloud().await;
    fake.put(&format!("{CLOUD}/a file"), file(b"old"));
    let mut w = signed_in(&fake, CLOUD).await;
    let relocate = Method::from_bytes(b"MOVE").unwrap();
    fake.with(|s| s.canned.push((relocate, StatusCode::LOCKED, Vec::new(), Bytes::new())));
    let mut data = Data(b"new".to_vec(), 0, true);
    let c = CancelToken::new();
    let e = w.upload(b"a file", &known(b"old"), &mut data, &mut Moves::default(), &c).await;
    assert_eq!(e.unwrap_err().name, ErrorName::Locked);
}

#[tokio::test]
async fn every_upload_to_nextclouds_uploads_folder_has_its_own_name() {
    let fake = nextcloud().await;
    fake.put(&format!("{CLOUD}/f"), file(b"old"));
    let mut w = signed_in(&fake, CLOUD).await;
    for _ in 0..2 {
        let mut data = Data(b"x".to_vec(), 0, true);
        w.upload(b"f", &REPLACE, &mut data, &mut Moves::default(), &CancelToken::new()).await.unwrap();
    }
    let seen = fake.seen();
    let made: Vec<_> = seen.iter().filter(|s| s.method.as_str() == "MKCOL").map(|s| &s.path).collect();
    assert_eq!(made.len(), 2);
    assert_ne!(made[0], made[1]);
}

#[tokio::test]
async fn a_new_file_of_known_size_goes_straight_to_its_place_on_nextcloud() {
    let fake = nextcloud().await;
    let mut w = signed_in(&fake, CLOUD).await;
    let c = CancelToken::new();
    w.upload(b"f", &REPLACE, &mut Data(b"x".to_vec(), 0, true), &mut Moves::default(), &c).await.unwrap();
    let new = WriteOptions { disposition: Disposition::CreateNew, ..REPLACE };
    w.upload(b"g", &new, &mut Data(b"y".to_vec(), 0, true), &mut Moves::default(), &c).await.unwrap();
    assert_eq!(fake.methods(), ["PROPFIND", "PUT", "PROPFIND", "PUT"]);
    assert_eq!(fake.get(&format!("{CLOUD}/f")), Some(file(b"x")));
    assert_eq!(fake.get(&format!("{CLOUD}/g")), Some(file(b"y")));
}

#[tokio::test]
async fn a_new_file_of_unknown_size_is_assembled_on_nextcloud_and_never_replaces() {
    let fake = nextcloud().await;
    let mut w = signed_in(&fake, CLOUD).await;
    let c = CancelToken::new();
    let new = WriteOptions { disposition: Disposition::CreateNew, ..REPLACE };
    w.upload(b"f", &new, &mut Data(b"abc".to_vec(), 0, false), &mut Moves::default(), &c).await.unwrap();
    assert_eq!(fake.get(&format!("{CLOUD}/f")), Some(file(b"abc")));
    let seen = fake.seen();
    assert_eq!(fake.methods(), ["PROPFIND", "MKCOL", "PUT", "MOVE"]);
    assert_eq!(seen[3].headers.get("overwrite").unwrap(), "F");
    assert_eq!(seen[3].headers.get("oc-total-length").unwrap(), "3");
}

#[tokio::test]
async fn an_upload_over_a_file_that_fails_leaves_it_whole_on_nextcloud() {
    let fake = nextcloud().await;
    let target = format!("{CLOUD}/f");
    fake.put(&target, file(b"old"));
    let mut w = signed_in(&fake, CLOUD).await;
    let c = CancelToken::new();
    let mut p = Moves { after: Some(1), ..Moves::default() };
    let mut data = Data(vec![1; 2_000_000], 0, true);
    let e = w.upload(b"f", &REPLACE, &mut data, &mut p, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::Canceled);
    assert_eq!(fake.get(&target), Some(file(b"old")));
    assert!(!fake.methods().contains(&"MOVE".to_owned()));

    let (refusals, busy) = (["MKCOL", "PUT", "MOVE"], StatusCode::LOCKED);
    for method in refusals {
        fake.clear_seen();
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        fake.with(|s| s.canned.push((method.clone(), busy, Vec::new(), Bytes::new())));
        let mut data = Data(b"new".to_vec(), 0, true);
        let e = w.upload(b"f", &REPLACE, &mut data, &mut Moves::default(), &c).await.unwrap_err();
        assert_eq!(e.name, ErrorName::Locked, "{method}");
        assert_eq!(fake.get(&target), Some(file(b"old")), "{method}");
        let cleaned = fake.methods().contains(&"DELETE".to_owned());
        assert_eq!(cleaned, method.as_str() != "MKCOL", "{method}");
        assert_eq!(staged(&fake), usize::from(p.last.0 > 0), "{method}: only what the cancel left");
    }
}

#[tokio::test]
async fn an_upload_is_done_when_nextcloud_puts_it_together_after_its_proxy_gave_up() {
    let fake = nextcloud().await;
    let target = format!("{CLOUD}/f");
    fake.put(&target, file(b"old"));
    let mut w = signed_in(&fake, CLOUD).await;
    let c = CancelToken::new();
    fake.with(|s| s.assembles_after = Some(2));
    w.upload(b"f", &REPLACE, &mut Data(b"newer".to_vec(), 0, true), &mut Moves::default(), &c).await.unwrap();
    assert_eq!((fake.get(&target), staged(&fake)), (Some(file(b"newer")), 0));
    let looked = ["PROPFIND", "PROPFIND", "PROPFIND", "PROPFIND"];
    assert_eq!(fake.methods(), [&["PROPFIND", "MKCOL", "PUT", "MOVE"][..], &looked].concat());

    let new = WriteOptions { disposition: Disposition::CreateNew, ..REPLACE };
    fake.with(|s| s.assembles_after = Some(2));
    w.upload(b"g", &new, &mut Data(b"newer".to_vec(), 0, false), &mut Moves::default(), &c).await.unwrap();
    assert_eq!(fake.get(&format!("{CLOUD}/g")), Some(file(b"newer")));
}

#[tokio::test]
async fn an_upload_its_proxy_gave_up_on_fails_without_the_whole_file_in_place() {
    let (propfind, relocate) =
        (Method::from_bytes(b"PROPFIND").unwrap(), Method::from_bytes(b"MOVE").unwrap());
    let (gone, bad) = (StatusCode::NOT_FOUND, StatusCode::BAD_GATEWAY);
    for (there, second, looks) in
        [(None, gone, 2), (Some("other one"), gone, 2), (Some("older"), gone, 2), (Some("newer"), bad, 1)]
    {
        let fake = nextcloud().await;
        let mut w = signed_in(&fake, CLOUD).await;
        if let Some(there) = there {
            fake.put(&format!("{CLOUD}/f"), file(there.as_bytes()));
        }
        fake.with(|s| {
            for (method, code) in
                [(&propfind, gone), (&relocate, StatusCode::GATEWAY_TIMEOUT), (&propfind, second)]
            {
                s.canned.push((method.clone(), code, Vec::new(), Bytes::new()));
            }
        });
        let mtime_ms = (there == Some("newer")).then_some(MTIME_MS);
        let new = WriteOptions { disposition: Disposition::CreateNew, mtime_ms, ..REPLACE };
        let mut data = Data(b"newer".to_vec(), 0, false);
        let e = w.upload(b"f", &new, &mut data, &mut Moves::default(), &CancelToken::new()).await;
        assert_eq!(e.unwrap_err().detail, "HTTP 504 Gateway Timeout", "{there:?}");
        let after = fake.methods().split_off(4);
        assert_eq!(after, vec!["PROPFIND"; looks], "{there:?}");
    }
}

#[tokio::test]
async fn an_old_file_of_the_same_size_does_not_pass_for_the_new_one_after_a_proxy_gave_up() {
    let fake = nextcloud().await;
    let target = format!("{CLOUD}/f");
    fake.put(&target, file(b"older"));
    let mut w = signed_in(&fake, CLOUD).await;
    let c = CancelToken::new();
    let mut p = Moves::default();
    fake.with(|s| s.assembles_after = Some(2));
    w.upload(b"f", &REPLACE, &mut Data(b"newer".to_vec(), 0, true), &mut p, &c).await.unwrap();
    assert_eq!(fake.get(&target), Some(file(b"newer")));

    fake.with(|s| {
        s.assembles_after = Some(0);
        s.lost = true;
    });
    let e = w.upload(b"f", &REPLACE, &mut Data(b"other".to_vec(), 0, true), &mut p, &c).await.unwrap_err();
    assert_eq!(e.detail, "HTTP 504 Gateway Timeout");
    assert_eq!((fake.get(&target), staged(&fake)), (Some(file(b"newer")), 0));
}

#[tokio::test]
async fn an_upload_a_proxy_gave_up_on_counts_only_with_its_own_date_and_a_new_etag() {
    const OURS: &str = "Tue, 14 Nov 2023 22:13:20 GMT";
    const LATER: &str = "Tue, 14 Nov 2023 22:13:21 GMT";
    let c = CancelToken::new();
    let dated = WriteOptions { mtime_ms: Some(1_700_000_000_500), ..REPLACE };
    for (before, after, date, done) in [
        (Some("a"), "b", OURS, true),
        (Some("a"), "b", LATER, false),
        (Some("a"), "b", "", false),
        (Some("a"), "a", OURS, false),
        (Some("a"), "", OURS, false),
        (Some(""), "b", OURS, false),
        (Some(""), "", OURS, false),
        (None, "b", OURS, true),
        (None, "", OURS, true),
        (None, "b", LATER, false),
        (None, "b", "", false),
    ] {
        let fake = nextcloud().await;
        let mut w = signed_in(&fake, CLOUD).await;
        let look = |etag: &str, date: &str| {
            let filled = |name: &str, text: &str| {
                if text.is_empty() { String::new() } else { format!("<d:{name}>{text}</d:{name}>") }
            };
            let props = [filled("getetag", etag), filled("getlastmodified", date)].concat();
            Bytes::from(format!(
                "<d:multistatus xmlns:d=\"DAV:\"><d:response><d:href>{CLOUD}/f</d:href><d:propstat><d:prop>\
                 <d:resourcetype/><d:getcontentlength>5</d:getcontentlength>{props}</d:prop>\
                 <d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"
            ))
        };
        let first = before.map_or((StatusCode::NOT_FOUND, Bytes::new()), |etag| {
            (StatusCode::MULTI_STATUS, look(etag, OURS))
        });
        fake.with(|s| {
            for (method, (code, body)) in [
                ("PROPFIND", first),
                ("MOVE", (StatusCode::GATEWAY_TIMEOUT, Bytes::new())),
                ("PROPFIND", (StatusCode::NOT_FOUND, Bytes::new())),
                ("PROPFIND", (StatusCode::MULTI_STATUS, look(after, date))),
            ] {
                let method = Method::from_bytes(method.as_bytes()).unwrap();
                s.canned.push((method, code, Vec::new(), body));
            }
        });
        let mut data = Data(b"newer".to_vec(), 0, false);
        let uploaded = w.upload(b"f", &dated, &mut data, &mut Moves::default(), &c).await;
        assert_eq!(uploaded.is_ok(), done, "{before:?} {after:?} {date:?}: {uploaded:?}");
        assert_eq!(fake.methods().len(), 6, "{before:?} {after:?} {date:?}");
    }
}

#[tokio::test]
async fn an_upload_nextcloud_never_puts_together_fails_in_the_end_and_keeps_what_is_there() {
    let fake = nextcloud().await;
    fake.put(&format!("{CLOUD}/f"), file(b"old"));
    let mut w = signed_in_within(&fake, CLOUD, Duration::from_secs(1)).await;
    fake.with(|s| s.assembles_after = Some(usize::MAX));
    let mut data = Data(b"newer".to_vec(), 0, true);
    let e = w.upload(b"f", &REPLACE, &mut data, &mut Moves::default(), &CancelToken::new()).await;
    assert_eq!(e.unwrap_err().detail, "HTTP 504 Gateway Timeout");
    assert_eq!(staged(&fake), 2);
}

const PIECE: usize = 64 * 1024 * 1024;

struct Long(usize, bool);

impl Source for Long {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        let n = buf.len().min(self.0);
        self.0 -= n;
        buf[..n].fill(7);
        Ok(n)
    }
    fn size(&self) -> Option<u64> {
        self.1.then_some(self.0 as u64)
    }
}

async fn pieces_of(size: usize, known: bool) -> (Vec<(String, Option<String>)>, (u64, Option<u64>)) {
    let fake = nextcloud().await;
    let mut w = signed_in(&fake, CLOUD).await;
    let mut p = Moves::default();
    let new = WriteOptions { disposition: Disposition::CreateNew, ..REPLACE };
    w.upload(b"big", &new, &mut Long(size, known), &mut p, &CancelToken::new()).await.unwrap();
    let Some(Node::File(stored)) = fake.get(&format!("{CLOUD}/big")) else { panic!("no file") };
    assert!(stored.len() == size && stored.iter().all(|b| *b == 7));
    let name =
        |path: &[u8]| String::from_utf8_lossy(path.rsplit(|b| *b == b'/').next().unwrap()).into_owned();
    let puts = fake.seen().into_iter().filter(|s| s.method == Method::PUT);
    let length = |s: &crate::fake::Seen| s.headers.get("content-length").map(|v| v.to_str().unwrap().into());
    (puts.map(|s| (name(&s.path), length(&s))).collect(), p.last)
}

#[tokio::test]
async fn a_large_file_goes_to_nextcloud_in_pieces() {
    let total = PIECE as u64 + 3;
    let (puts, last) = pieces_of(PIECE + 3, true).await;
    let piece = |name: &str, len: usize| (name.to_owned(), Some(len.to_string()));
    assert_eq!(puts, [piece("00001", PIECE), piece("00002", 3)]);
    assert_eq!(last, (total, Some(total)));
}

#[tokio::test]
async fn a_file_of_one_piece_goes_to_nextcloud_at_once() {
    let (puts, _) = pieces_of(PIECE, true).await;
    assert_eq!(puts, [("big".to_owned(), Some(PIECE.to_string()))]);
}

#[tokio::test]
async fn a_long_stream_of_unknown_size_goes_to_nextcloud_in_pieces() {
    let (puts, last) = pieces_of(PIECE + 300_000, false).await;
    assert_eq!(puts, [("00001".to_owned(), None), ("00002".to_owned(), None)]);
    assert_eq!(last, (PIECE as u64 + 300_000, None));
    let (puts, _) = pieces_of(PIECE, false).await;
    assert_eq!(puts, [("00001".to_owned(), None)], "no empty piece at the end");
}

#[tokio::test]
async fn a_large_file_goes_to_other_servers_in_one_request() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    w.upload(b"f", &REPLACE, &mut Long(PIECE + 1, true), &mut Moves::default(), &c).await.unwrap();
    assert_eq!(fake.methods(), ["PUT"]);
}

#[tokio::test]
async fn a_server_may_take_longer_than_the_request_timeout_to_store_copy_or_move_a_large_file() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in_within(&fake, "", Duration::from_secs(1)).await;
    let c = CancelToken::new();
    let slow = |method: &[u8]| {
        let method = Method::from_bytes(method).unwrap();
        fake.with(|s| s.slow = Some((method, Duration::from_millis(1500))));
    };
    slow(b"PUT");
    w.upload(b"f", &REPLACE, &mut Long(10_000_000, true), &mut Moves::default(), &c).await.unwrap();
    slow(b"COPY");
    w.copy(b"f", b"g", false, RenameMode::NoReplace, &c).await.unwrap();
    slow(b"MOVE");
    w.rename(b"g", b"h", RenameMode::NoReplace, &c).await.unwrap();
    fake.put("/d", Node::Dir);
    slow(b"COPY");
    w.copy(b"d", b"e", true, RenameMode::NoReplace, &c).await.unwrap();
    slow(b"PUT");
    let small = w.upload(b"s", &REPLACE, &mut Long(10, true), &mut Moves::default(), &c).await;
    assert_eq!(small.unwrap_err().name, ErrorName::Timeout);
}

#[tokio::test]
async fn what_a_refused_assembly_left_in_nextclouds_uploads_folder_is_removed() {
    let fake = nextcloud().await;
    fake.put(&format!("{CLOUD}/f"), file(b"old"));
    let mut w = signed_in(&fake, CLOUD).await;
    let method = Method::from_bytes(b"MOVE").unwrap();
    fake.with(|s| s.canned.push((method, StatusCode::INSUFFICIENT_STORAGE, Vec::new(), Bytes::new())));
    let mut data = Data(b"new".to_vec(), 0, true);
    let e = w.upload(b"f", &REPLACE, &mut data, &mut Moves::default(), &CancelToken::new()).await;
    assert_eq!(e.unwrap_err().name, ErrorName::NoSpace);
    assert_eq!(staged(&fake), 0);
}

#[tokio::test]
async fn an_assembly_whose_answer_is_lost_is_reported_as_lost() {
    let fake = nextcloud().await;
    fake.put(&format!("{CLOUD}/f"), file(b"old"));
    let mut w = signed_in(&fake, CLOUD).await;
    fake.with(|s| s.drop_answer_to = Some(Method::from_bytes(b"MOVE").unwrap()));
    let mut data = Data(b"new".to_vec(), 0, true);
    let e = w.upload(b"f", &REPLACE, &mut data, &mut Moves::default(), &CancelToken::new()).await;
    assert_eq!(e.unwrap_err().name, ErrorName::ConnectionLost);
    assert!(!fake.methods().contains(&"DELETE".to_owned()));
}

#[tokio::test]
async fn an_upload_onto_a_folder_is_refused_before_it_starts_on_nextcloud() {
    let fake = nextcloud().await;
    fake.put(&format!("{CLOUD}/d"), Node::Dir);
    let mut w = signed_in(&fake, CLOUD).await;
    let mut data = Data(b"new".to_vec(), 0, true);
    let c = CancelToken::new();
    let e = w.upload(b"d", &REPLACE, &mut data, &mut Moves::default(), &c).await;
    assert_eq!(e.unwrap_err().name, ErrorName::IsADirectory);
    assert_eq!(fake.methods(), ["PROPFIND"]);
    let e = w.upload(b"d", &REPLACE, &mut Long(PIECE + 1, true), &mut Moves::default(), &c).await;
    assert_eq!(e.unwrap_err().name, ErrorName::IsADirectory);
    assert_eq!(fake.methods(), ["PROPFIND", "PROPFIND"]);
}

#[tokio::test]
async fn a_target_that_cannot_be_looked_up_is_not_uploaded_over_on_nextcloud() {
    let fake = nextcloud().await;
    let target = format!("{CLOUD}/f");
    fake.put(&target, file(b"old"));
    let mut w = signed_in(&fake, CLOUD).await;
    fake.with(|s| s.forbidden = Some(target.clone().into_bytes()));
    let mut data = Data(b"new".to_vec(), 0, true);
    let c = CancelToken::new();
    let e = w.upload(b"f", &REPLACE, &mut data, &mut Moves::default(), &c).await;
    assert_eq!(e.unwrap_err().name, ErrorName::PermissionDenied);
    assert_eq!(fake.methods(), ["PROPFIND"]);
    let e = w.upload(b"f", &REPLACE, &mut Long(PIECE + 1, true), &mut Moves::default(), &c).await;
    assert_eq!(e.unwrap_err().name, ErrorName::PermissionDenied);
    assert_eq!(fake.methods(), ["PROPFIND", "PROPFIND"]);
}

#[tokio::test]
async fn other_servers_do_not_claim_that_an_upload_is_atomic() {
    let fake = cloud(None).await;
    fake.put(&format!("{CLOUD}/f"), file(b"old"));
    let mut w = signed_in(&fake, CLOUD).await;
    assert!(!w.capabilities().has(Capability::AtomicPut));
    assert!(!w.capabilities().has(Capability::ConditionalReplace));
    let mut data = Data(b"new".to_vec(), 0, true);
    w.upload(b"f", &REPLACE, &mut data, &mut Moves::default(), &CancelToken::new()).await.unwrap();
    assert_eq!(fake.methods(), ["PUT"]);
}

#[test]
fn the_time_allowed_to_store_a_file_grows_with_its_size_up_to_half_an_hour() {
    for (bytes, seconds) in [(0, 0), (4_999_999, 0), (5_000_000, 1), (1_000_000_000, 200), (u64::MAX, 1800)] {
        assert_eq!(storing(Some(bytes)), Duration::from_secs(seconds), "{bytes}");
    }
    assert_eq!(storing(None), Duration::from_mins(30));
}

#[tokio::test]
async fn an_upload_to_owncloud_or_nextcloud_sends_its_modification_time() {
    let fake = cloud(None).await;
    let mut w = signed_in(&fake, CLOUD).await;
    let c = CancelToken::new();
    let dated = WriteOptions { mtime_ms: Some(1_700_000_000_500), ..WriteOptions::default() };
    w.upload(b"f", &dated, &mut Data(b"x".to_vec(), 0, true), &mut Moves::default(), &c).await.unwrap();
    w.upload(b"g", &WriteOptions::default(), &mut Data(b"y".to_vec(), 0, true), &mut Moves::default(), &c)
        .await
        .unwrap();
    let early = WriteOptions { mtime_ms: Some(86_400_000), ..WriteOptions::default() };
    w.upload(b"h", &early, &mut Data(b"z".to_vec(), 0, true), &mut Moves::default(), &c).await.unwrap();
    let sent: Vec<Option<HeaderValue>> = fake
        .seen()
        .into_iter()
        .filter(|s| s.method == Method::PUT)
        .map(|s| s.headers.get("x-oc-mtime").cloned())
        .collect();
    assert_eq!(sent, [Some(HeaderValue::from_static("1700000000")), None, None]);
    assert_eq!(fake.get(&format!("{CLOUD}/f")), Some(file(b"x")));
}

#[tokio::test]
async fn an_upload_to_a_plain_webdav_server_sends_no_modification_time() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    assert!(!w.capabilities().has(Capability::SetModifiedOnUpload));
    let dated = WriteOptions { mtime_ms: Some(1_700_000_000_000), ..WriteOptions::default() };
    w.upload(b"/f", &dated, &mut Data(b"x".to_vec(), 0, true), &mut Moves::default(), &CancelToken::new())
        .await
        .unwrap();
    let put = fake.seen().into_iter().find(|s| s.method == Method::PUT).unwrap();
    assert!(put.headers.get("x-oc-mtime").is_none());
    assert_eq!(fake.get("/f"), Some(file(b"x")));
}

#[tokio::test]
async fn an_upload_from_a_stream_of_known_size_sends_its_length() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let options = WriteOptions { expected_size: Some(300_000), ..WriteOptions::default() };
    let mut p = Moves::default();
    w.upload(b"/f", &options, &mut Data(data.clone(), 0, false), &mut p, &CancelToken::new()).await.unwrap();
    assert_eq!(fake.get("/f"), Some(Node::File(data)));
    assert_eq!(p.last, (300_000, Some(300_000)));
    let put = fake.seen().into_iter().find(|s| s.method == Method::PUT).unwrap();
    assert_eq!(put.headers.get("content-length").unwrap(), "300000");
    assert!(put.headers.get("transfer-encoding").is_none());
}

#[tokio::test]
async fn an_upload_sends_the_expected_size_over_its_sources_size() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let options = WriteOptions { expected_size: Some(3), ..WriteOptions::default() };
    let mut source = Data(b"..new".to_vec(), 2, true);
    w.upload(b"/f", &options, &mut source, &mut Moves::default(), &CancelToken::new()).await.unwrap();
    assert_eq!(fake.get("/f"), Some(file(b"new")));
    let put = fake.seen().into_iter().find(|s| s.method == Method::PUT).unwrap();
    assert_eq!(put.headers.get("content-length").unwrap(), "3");
}

#[tokio::test]
async fn an_upload_whose_source_ends_before_or_runs_past_the_expected_size_fails() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    for (size, data, known, read) in [(9, b"new".as_slice(), true, "3 of 9"), (4, b"abcdef", false, "6 of 4")]
    {
        let options = WriteOptions { expected_size: Some(size), ..WriteOptions::default() };
        let e = w
            .upload(b"/f", &options, &mut Data(data.to_vec(), 0, known), &mut Moves::default(), &c)
            .await
            .unwrap_err();
        let message = format!("Local file changed during upload ({read} bytes read)");
        assert_eq!((e.name, e.message), (ErrorName::Internal, message));
        assert_eq!(fake.get("/f"), None);
    }
}

#[tokio::test]
async fn an_upload_from_a_stream_shorter_than_expected_fails() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let options = WriteOptions { expected_size: Some(9), ..WriteOptions::default() };
    let e = w
        .upload(b"/f", &options, &mut Data(b"new".to_vec(), 0, false), &mut Moves::default(), &c)
        .await
        .unwrap_err();
    assert_eq!(e.name, ErrorName::Internal);
    assert_eq!(fake.get("/f"), None);
    w.upload(
        b"/f",
        &WriteOptions::default(),
        &mut Data(b"again".to_vec(), 0, true),
        &mut Moves::default(),
        &c,
    )
    .await
    .unwrap();
    assert_eq!(fake.get("/f"), Some(file(b"again")));
}

struct Zeros {
    left: usize,
    largest: usize,
}

impl Source for Zeros {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        self.largest = self.largest.max(buf.len());
        let n = buf.len().min(self.left);
        buf[..n].fill(0);
        self.left -= n;
        Ok(n)
    }
    fn size(&self) -> Option<u64> {
        None
    }
}

#[tokio::test]
async fn uploads_read_256_kib_at_a_time() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let mut source = Zeros { left: 1_000_000, largest: 0 };
    w.upload(b"/f", &WriteOptions::default(), &mut source, &mut Moves::default(), &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(source.largest, 262_144);
}

#[tokio::test]
async fn a_failed_upload_does_not_reuse_its_connection() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let upload = async |w: &mut Webdav, path: &[u8]| {
        let mut data = Data(b"x".to_vec(), 0, true);
        w.upload(path, &WriteOptions::default(), &mut data, &mut Moves::default(), &c).await
    };
    let connections = || fake.state.lock().unwrap().connections;
    upload(&mut w, b"/f").await.unwrap();
    let after_success = connections();
    w.stat(b"/f", false, &c).await.unwrap();
    assert_eq!(connections(), after_success);
    assert_eq!(upload(&mut w, b"/no/f").await.unwrap_err().name, ErrorName::NotFound);
    let after_failure = connections();
    w.stat(b"/f", false, &c).await.unwrap();
    assert_eq!(connections(), after_failure + 1);
}

#[tokio::test]
async fn a_server_without_ranges_is_read_up_to_the_length() {
    let fake = server(Cert::Trusted).await;
    let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    fake.put("/f", Node::File(data.clone()));
    fake.with(|s| s.no_ranges = true);
    let mut w = signed_in(&fake, "").await;
    let mut out = Out::default();
    w.download(b"/f", 1000, Some(600_000), &mut out, &mut Moves::default(), &CancelToken::new())
        .await
        .unwrap();
    assert_eq!(out.0, data[1000..601_000]);
}

#[tokio::test]
async fn an_upload_stops_when_progress_says_so_and_the_next_call_works() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let data = vec![1u8; 2_000_000];
    let mut p = Moves { after: Some(1), ..Moves::default() };
    let e =
        w.upload(b"/f", &WriteOptions::default(), &mut Data(data, 0, true), &mut p, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::Canceled);
    assert!(p.opened);
    assert_eq!(fake.get("/f"), None, "the server got no complete body");
    w.stat(b"/", false, &c).await.unwrap();
}

#[tokio::test]
async fn an_upload_that_sends_nothing_does_not_claim_the_destination() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"theirs"));
    let mut w = signed_in(&fake, "").await;
    let new = WriteOptions { disposition: Disposition::CreateNew, ..WriteOptions::default() };
    let canceled = CancelToken::new();
    canceled.cancel();
    for (cancel, error) in [(CancelToken::new(), ErrorName::AlreadyExists), (canceled, ErrorName::Canceled)] {
        let mut p = Moves::default();
        let e = w.upload(b"/f", &new, &mut Data(b"x".to_vec(), 0, true), &mut p, &cancel).await.unwrap_err();
        assert_eq!(e.name, error);
        assert!(!p.opened, "{error:?}");
    }
    assert_eq!(fake.get("/f"), Some(file(b"theirs")));
}

#[tokio::test]
async fn read_handles_read_ranges() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"0123456789"));
    fake.put("/d", Node::Dir);
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let mut h = w.open_read(b"/f", &c).await.unwrap();
    assert_eq!(h.size(), Some(10));
    let mut buf = [0u8; 4];
    assert_eq!(h.read(2, &mut buf, &c).await.unwrap(), 4);
    assert_eq!(&buf, b"2345");
    assert_eq!(h.read(8, &mut buf, &c).await.unwrap(), 2);
    assert_eq!(&buf[..2], b"89");
    assert_eq!(h.read(10, &mut buf, &c).await.unwrap(), 0);
    assert_eq!(h.read(0, &mut [], &c).await.unwrap(), 0);
    fake.with(|s| s.no_ranges = true);
    assert_eq!(h.read(5, &mut buf, &c).await.unwrap(), 4);
    assert_eq!(&buf, b"5678");
    h.read_ahead(0, 10);
    w.stat(b"/f", false, &c).await.unwrap();
    assert_eq!(w.open_read(b"/d", &c).await.unwrap_err().name, ErrorName::IsADirectory);
    w.disconnect().await;
    assert_eq!(h.read(0, &mut buf, &c).await.unwrap_err().name, ErrorName::ConnectionLost);
    h.close(&c).await.unwrap();
}

async fn reading(data: &[u8]) -> (Fake, Webdav, WebdavRead) {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(data));
    let mut w = signed_in(&fake, "").await;
    let h = w.open_read(b"/f", &CancelToken::new()).await.unwrap();
    fake.clear_seen();
    (fake, w, h)
}

fn ranges_of(fake: &Fake) -> Vec<(u64, u64)> {
    let of = |s: &crate::fake::Seen| {
        let range = s.headers["range"].to_str().unwrap().strip_prefix("bytes=").unwrap();
        let (first, last) = range.split_once('-').unwrap();
        (first.parse().unwrap(), last.parse::<u64>().unwrap() + 1)
    };
    fake.seen().iter().map(of).collect()
}

fn counting(len: usize) -> Vec<u8> {
    (0..=250u8).cycle().take(len).collect()
}

fn at(data: &[u8], offset: u64, len: usize) -> &[u8] {
    data.get(usize::try_from(offset).unwrap()..).and_then(|d| d.get(..len)).unwrap()
}

#[tokio::test]
async fn reads_in_order_ask_for_more_each_time_and_are_served_from_memory() {
    let data = counting(3_000_000);
    let (fake, _w, mut h) = reading(&data).await;
    let c = CancelToken::new();
    let mut got = Vec::new();
    let mut buf = vec![0u8; 65_536];
    loop {
        let n = h.read(got.len() as u64, &mut buf, &c).await.unwrap();
        got.extend_from_slice(&buf[..n]);
        if n < buf.len() {
            break;
        }
    }
    assert!(got == data);
    let asked = ranges_of(&fake);
    assert_eq!(asked[0], (0, 65_536), "the first read asks for no more than it wants");
    assert!(asked.len() < 46 && asked.windows(2).all(|w| w[0].1 == w[1].0), "{asked:?}");
}

#[tokio::test]
async fn a_read_somewhere_else_asks_only_for_what_it_wants() {
    let data = counting(3_000_000);
    let (fake, _w, mut h) = reading(&data).await;
    let c = CancelToken::new();
    let mut buf = [0u8; 1000];
    for offset in [0, 2_000_000, 500_000, 2_900_000, 7] {
        assert_eq!(h.read(offset, &mut buf, &c).await.unwrap(), 1000);
        assert_eq!(buf, at(&data, offset, 1000), "{offset}");
    }
    let want = [0, 2_000_000, 500_000, 2_900_000, 7].map(|at| (at, at + 1000));
    assert_eq!(ranges_of(&fake), want);
}

#[tokio::test]
async fn a_hint_fetches_what_it_names_with_the_first_read_in_it() {
    let data = counting(6_000_000);
    let (fake, _w, mut h) = reading(&data).await;
    let c = CancelToken::new();
    let mut buf = [0u8; 1000];
    h.read_ahead(1_000_000, 200_000);
    h.read(500_000, &mut buf, &c).await.unwrap();
    for offset in [1_000_000, 1_100_000, 1_199_000] {
        assert_eq!(h.read(offset, &mut buf, &c).await.unwrap(), 1000);
        assert_eq!(buf, at(&data, offset, 1000), "{offset}");
    }
    assert_eq!(ranges_of(&fake), [(500_000, 501_000), (1_000_000, 1_200_000)]);
    fake.clear_seen();
    h.read_ahead(1_500_000, u64::MAX);
    h.read(1_500_000, &mut buf, &c).await.unwrap();
    assert_eq!(ranges_of(&fake), [(1_500_000, 1_500_000 + 4 * 1024 * 1024)]);
}

#[tokio::test]
async fn a_read_past_what_is_held_fetches_only_the_rest() {
    let data = counting(5000);
    let (fake, _w, mut h) = reading(&data).await;
    let c = CancelToken::new();
    h.read_ahead(0, 1500);
    let mut buf = [0u8; 1000];
    h.read(0, &mut buf, &c).await.unwrap();
    assert_eq!(h.read(1000, &mut buf, &c).await.unwrap(), 1000);
    assert!(buf[..] == data[1000..2000]);
    let asked = ranges_of(&fake);
    assert_eq!((asked[0], asked[1].0, asked.len()), ((0, 1500), 1500, 2));
    assert!(asked[1].1 >= 2000, "{asked:?}");
}

#[tokio::test]
async fn a_failed_read_serves_nothing_from_memory_afterwards() {
    let (fake, _w, mut h) = reading(b"0123456789").await;
    let c = CancelToken::new();
    let mut buf = [0u8; 4];
    let locked = (Method::GET, StatusCode::LOCKED, Vec::new(), Bytes::new());
    fake.with(|s| s.canned.push(locked));
    assert_eq!(h.read(0, &mut buf, &c).await.unwrap_err().name, ErrorName::Locked);
    assert_eq!(h.read(0, &mut buf, &c).await.unwrap(), 4);
    assert_eq!(&buf, b"0123");
}

#[tokio::test]
async fn a_ranged_read_answered_to_its_end_keeps_the_connection() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"0123456789"));
    fake.put("/big", Node::File(vec![7; 4 * 1024 * 1024]));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let connections = || fake.state.lock().unwrap().connections;
    let mut h = w.open_read(b"/f", &c).await.unwrap();
    let before = connections();
    let mut buf = [0u8; 4];
    assert_eq!(h.read(2, &mut buf, &c).await.unwrap(), 4);
    assert_eq!(h.read(6, &mut buf, &c).await.unwrap(), 4);
    assert_eq!(&buf, b"6789");
    let mut out = Out::default();
    w.download(b"/f", 3, Some(4), &mut out, &mut Moves::default(), &c).await.unwrap();
    assert_eq!(out.0, b"3456");
    w.stat(b"/f", false, &c).await.unwrap();
    assert_eq!(connections(), before);
    fake.with(|s| s.no_ranges = true);
    let mut big = w.open_read(b"/big", &c).await.unwrap();
    assert_eq!(big.read(2, &mut buf, &c).await.unwrap(), 4);
    w.upload(b"/g", &WriteOptions::default(), &mut Data(b"y".to_vec(), 0, true), &mut Moves::default(), &c)
        .await
        .unwrap();
    assert_eq!(fake.get("/g"), Some(file(b"y")));
    assert_eq!(connections(), before + 1, "the rest of a whole-file answer is not read");
}

#[tokio::test]
async fn a_server_that_closes_each_connection_is_reopened() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    let mut w = signed_in(&fake, "").await;
    fake.with(|s| s.close = true);
    let c = CancelToken::new();
    let before = fake.state.lock().unwrap().connections;
    for _ in 0..3 {
        w.stat(b"/f", false, &c).await.unwrap();
        assert!(w.alive(), "a closed HTTP connection is reopened by the next request");
    }
    w.upload(b"/g", &WriteOptions::default(), &mut Data(b"y".to_vec(), 0, true), &mut Moves::default(), &c)
        .await
        .unwrap();
    w.keep_alive(&c).await.unwrap();
    assert!(fake.state.lock().unwrap().connections >= before + 4);
    assert_eq!(fake.methods().last().unwrap(), "OPTIONS");
}

#[tokio::test]
async fn a_request_the_server_drops_on_a_reused_connection_is_sent_again() {
    let fake = server(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    fake.with(|s| s.drop_after = Some(1));
    let before = fake.state.lock().unwrap().connections;
    w.stat(b"/f", false, &c).await.unwrap();
    w.stat(b"/f", false, &c).await.unwrap();
    assert_eq!(fake.state.lock().unwrap().connections, before + 2);
    fake.with(|s| s.drop_after = Some(0));
    assert_eq!(w.stat(b"/f", false, &c).await.unwrap_err().name, ErrorName::ConnectionLost);
    fake.with(|s| s.drop_after = None);
    w.stat(b"/f", false, &c).await.unwrap();
    fake.with(|s| s.drop_after = Some(1));
    let e = w
        .upload(b"/g", &WriteOptions::default(), &mut Data(b"y".to_vec(), 0, true), &mut Moves::default(), &c)
        .await
        .unwrap_err();
    assert_eq!(e.name, ErrorName::ConnectionLost);
}

#[tokio::test]
async fn a_write_the_server_did_before_dropping_the_connection_is_not_sent_again() {
    let fake = server(Cert::Trusted).await;
    fake.put("/a", file(b"a"));
    fake.put("/f", file(b"f"));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    fake.with(|s| s.drop_answer_to = Some(Method::from_bytes(b"MOVE").unwrap()));
    let e = w.rename(b"/a", b"/b", RenameMode::NoReplace, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::ConnectionLost);
    assert_eq!((fake.get("/a"), fake.get("/b")), (None, Some(file(b"a"))));
    w.stat(b"/", false, &c).await.unwrap();
    fake.with(|s| s.drop_answer_to = Some(Method::from_bytes(b"MKCOL").unwrap()));
    assert_eq!(w.make_dir(b"/d", true, &c).await.unwrap_err().name, ErrorName::ConnectionLost);
    assert_eq!(fake.get("/d"), Some(Node::Dir));
    fake.with(|s| s.drop_answer_to = Some(Method::DELETE));
    assert_eq!(w.remove_file(b"/f", &c).await.unwrap_err().name, ErrorName::ConnectionLost);
    assert_eq!(fake.get("/f"), None);
    let sent: Vec<String> = fake.methods().into_iter().filter(|m| m != "PROPFIND").collect();
    assert_eq!(sent, ["MOVE", "MKCOL", "DELETE"]);
}

#[tokio::test]
async fn alive_while_signed_in() {
    let fake = server(Cert::Trusted).await;
    let mut w = Webdav::with_anchors(anchors());
    assert!(!w.alive());
    let c = CancelToken::new();
    w.connect(&params(&fake, &[]), &c).await.unwrap();
    assert!(!w.alive());
    w.authenticate(&creds("alice", "secret"), None, &c).await.unwrap();
    fake.clear_seen();
    assert!(w.alive());
    assert!(fake.seen().is_empty());
    w.disconnect().await;
    assert!(!w.alive());
}

#[tokio::test]
async fn keep_alive_reuses_one_connection() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let before = fake.state.lock().unwrap().connections;
    for _ in 0..3 {
        w.keep_alive(&c).await.unwrap();
        w.stat(b"/", false, &c).await.unwrap();
    }
    assert_eq!(fake.state.lock().unwrap().connections, before);
}

#[tokio::test]
async fn rate_limits_and_server_errors() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    fake.with(|s| {
        s.canned.push((
            Method::from_bytes(b"PROPFIND").unwrap(),
            StatusCode::TOO_MANY_REQUESTS,
            vec![("retry-after", "3")],
            "".into(),
        ));
    });
    let e = w.stat(b"/", false, &c).await.unwrap_err();
    assert_eq!((e.name, e.retry_after_ms), (ErrorName::RateLimited, 3000));
    fake.with(|s| s.canned.push((Method::OPTIONS, StatusCode::INTERNAL_SERVER_ERROR, vec![], "boom".into())));
    assert_eq!(w.keep_alive(&c).await.unwrap_err().name, ErrorName::ProtocolError);
    w.keep_alive(&c).await.unwrap();
}

#[tokio::test]
async fn a_canceled_token_stops_calls() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    c.cancel();
    assert_eq!(w.stat(b"/", false, &c).await.unwrap_err().name, ErrorName::Canceled);
    assert_eq!(w.keep_alive(&c).await.unwrap_err().name, ErrorName::Canceled);
    assert!(fake.seen().is_empty());
    let mut fresh = Webdav::with_anchors(anchors());
    assert_eq!(fresh.connect(&params(&fake, &[]), &c).await.unwrap_err().name, ErrorName::Canceled);
}

#[tokio::test]
async fn disconnect_ends_the_connection() {
    let fake = server(Cert::Trusted).await;
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    w.disconnect().await;
    assert_eq!(w.capabilities(), Capabilities::default());
    assert_eq!(w.stat(b"/", false, &c).await.unwrap_err().name, ErrorName::Internal);
    w.connect(&params(&fake, &[]), &c).await.unwrap();
    w.disconnect().await;
    w.disconnect().await;
}

#[tokio::test]
async fn unreachable_servers() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut w = Webdav::with_anchors(anchors());
    let p = Params { host: "127.0.0.1".into(), port: i32::from(port), ..Params::default() };
    assert_eq!(w.connect(&p, &CancelToken::new()).await.unwrap_err().name, ErrorName::NetworkUnreachable);
}

#[tokio::test]
async fn a_folder_with_as_many_entries_as_a_listing_holds_lists() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    let children = xml::MAX_RESPONSES - 1;
    for n in 0..children {
        fake.put(&format!("/d/file-{n:06}.txt"), file(b""));
    }
    let mut w = signed_in(&fake, "").await;
    let mut all = Collect::default();
    w.list(b"/d", ListOptions::default(), &mut all, &CancelToken::new()).await.unwrap();
    assert_eq!(all.0.len(), children);
    assert_eq!(all.0.last().unwrap().name, format!("file-{:06}.txt", children - 1).into_bytes());
}

mod faults;
