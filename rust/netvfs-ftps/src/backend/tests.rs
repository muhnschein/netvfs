// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(
    clippy::arithmetic_side_effects,
    clippy::items_after_statements,
    clippy::many_single_char_names,
    reason = "tests"
)]
use super::*;
use crate::fake::{BrokenMove, CA, Cert, Described, Fake, LEAF, MTIME_MS, Node, PASSWORD, SELF, USER};
use netvfs_vfs::{EntryFlags, IdentityKind, Value};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use std::sync::Arc;
use std::sync::mpsc::Receiver;
use tokio::sync::Notify;

fn anchors() -> Anchors {
    let mut store = RootCertStore::empty();
    store.add(CertificateDer::from(CA.to_vec())).unwrap();
    Anchors::Custom(Arc::new(store))
}

fn spki(cert: &[u8]) -> Vec<u8> {
    let at = cert.windows(4).position(|w| w == [0x30, 0x59, 0x30, 0x13]).unwrap();
    cert[at..at + 91].to_vec()
}

fn pin(cert: &[u8]) -> String {
    format!("tls-spki-sha256 {}", data_encoding::BASE64.encode(&spki(cert)))
}

fn params(fake: &Fake, options: &[(&str, &str)]) -> Params {
    let mut p = Params {
        provider: "ftps".into(),
        host: "localhost".into(),
        port: i32::from(fake.addr.port()),
        username: USER.into(),
        request_timeout_ms: 5000,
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

async fn signed_in(fake: &Fake) -> Ftps {
    let mut f = Ftps::with_anchors(anchors());
    let c = CancelToken::new();
    assert_eq!(f.connect(&params(fake, &[]), &c).await.unwrap(), None);
    f.authenticate(&creds(USER, PASSWORD), None, &c).await.unwrap();
    fake.with(|s| s.seen.clear());
    f
}

#[derive(Default)]
struct Collect(Vec<Entry>, usize);

impl ListSink for Collect {
    fn entries(&mut self, batch: &[Entry]) -> bool {
        self.0.extend_from_slice(batch);
        self.1 += 1;
        true
    }
}

struct Data(Vec<u8>, usize, usize);

impl Source for Data {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        self.2 = self.2.max(buf.len());
        let n = buf.len().min(self.0.len() - self.1);
        buf[..n].copy_from_slice(&self.0[self.1..self.1 + n]);
        self.1 += n;
        Ok(n)
    }
    fn size(&self) -> Option<u64> {
        Some(self.0.len() as u64)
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
    opened: bool,
    after: Option<u64>,
    last: (u64, Option<u64>),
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

fn opts(disposition: Disposition) -> WriteOptions {
    WriteOptions { disposition, ..WriteOptions::default() }
}

#[tokio::test]
async fn a_self_signed_server_reports_its_key_and_hears_no_credentials() {
    let fake = Fake::start(Cert::SelfSigned).await;
    let mut f = Ftps::with_anchors(anchors());
    let id = f.connect(&params(&fake, &[]), &CancelToken::new()).await.unwrap().unwrap();
    assert_eq!((id.kind, id.algorithm.as_str()), (IdentityKind::Tls, "tls-spki-sha256"));
    assert_eq!(id.public_key, spki(SELF));
    assert_eq!(fake.verbs(), ["AUTH"], "connect only shakes hands");
    assert_eq!(f.capabilities(), Capabilities::default());
}

#[tokio::test]
async fn a_trusted_server_needs_no_pin_but_a_pinned_account_sees_the_key() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut f = Ftps::with_anchors(anchors());
    let c = CancelToken::new();
    assert_eq!(f.connect(&params(&fake, &[]), &c).await.unwrap(), None);
    let id = f.connect(&params(&fake, &[("host_key", &pin(LEAF))]), &c).await.unwrap().unwrap();
    assert_eq!(id.public_key, spki(LEAF));
    f.authenticate(&creds(USER, PASSWORD), None, &c).await.unwrap();
    let mut system = Ftps::new();
    assert!(system.connect(&params(&fake, &[]), &c).await.unwrap().is_some());
}

#[tokio::test]
async fn a_key_other_than_the_pin_gets_no_credentials() {
    let fake = Fake::start(Cert::SelfSigned).await;
    let mut f = Ftps::with_anchors(anchors());
    let c = CancelToken::new();
    for wrong in [pin(LEAF), "tls-spki-sha256 ***".to_owned()] {
        f.connect(&params(&fake, &[("host_key", &wrong)]), &c).await.unwrap().unwrap();
        let e = f.authenticate(&creds(USER, PASSWORD), None, &c).await.unwrap_err();
        assert_eq!(e.name, ErrorName::ServerIdentityChanged);
    }
    assert!(!fake.verbs().contains(&"USER".to_owned()));
    f.connect(&params(&fake, &[("host_key", &pin(SELF))]), &c).await.unwrap();
    f.authenticate(&creds(USER, PASSWORD), None, &c).await.unwrap();
}

#[tokio::test]
async fn sign_in_protects_data_and_asks_for_utf8() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut f = Ftps::with_anchors(anchors());
    let c = CancelToken::new();
    f.connect(&params(&fake, &[]), &c).await.unwrap();
    f.authenticate(&creds("", PASSWORD), None, &c).await.unwrap();
    let seen = fake.with(|s| s.seen.clone());
    let lines: Vec<&[u8]> = seen.iter().map(Vec::as_slice).collect();
    assert_eq!(
        lines,
        [
            &b"AUTH TLS"[..],
            b"USER alice",
            b"PASS ***",
            b"PBSZ 0",
            b"PROT P",
            b"TYPE I",
            b"FEAT",
            b"OPTS UTF8 ON"
        ]
    );
    fake.with(|s| s.features.retain(|f| *f != "UTF8"));
    f.connect(&params(&fake, &[]), &c).await.unwrap();
    f.authenticate(&creds(USER, PASSWORD), None, &c).await.unwrap();
    assert_eq!(fake.verbs().last().unwrap(), "FEAT");
}

#[tokio::test]
async fn sign_in_failures() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut f = Ftps::with_anchors(anchors());
    let c = CancelToken::new();
    let mut fail = async |user: &str, secret: &str| {
        f.connect(&params(&fake, &[]), &c).await.unwrap();
        let e = f.authenticate(&creds(user, secret), None, &c).await.unwrap_err();
        assert_eq!(f.stat(b"/", false, &c).await.unwrap_err().message, "Not signed in");
        e
    };
    assert_eq!(fail(USER, "wrong").await.name, ErrorName::AuthFailed);
    assert_eq!(fail("bob", PASSWORD).await.name, ErrorName::AuthFailed);
    let mut p = params(&fake, &[]);
    p.username.clear();
    f.connect(&p, &c).await.unwrap();
    let e = f.authenticate(&creds("", PASSWORD), None, &c).await.unwrap_err();
    assert_eq!((e.name, e.message.as_str()), (ErrorName::AuthFailed, "FTP needs a user name"));
    let mut fail = async |user: &str, secret: &str| {
        f.connect(&params(&fake, &[]), &c).await.unwrap();
        f.authenticate(&creds(user, secret), None, &c).await.unwrap_err()
    };
    assert_eq!(fail(USER, "a\r\nDELE /x").await.message, "Unusable password");
    assert_eq!(fail("a\r\nDELE /x", PASSWORD).await.name, ErrorName::InvalidName);
    fake.with(|s| s.prot_code = 534);
    assert_eq!(fail(USER, PASSWORD).await.name, ErrorName::SecurityPolicy);
    fake.with(|s| {
        s.prot_code = 200;
        s.features = vec!["EPSV", "UTF8"];
    });
    assert_eq!(fail(USER, PASSWORD).await.name, ErrorName::Unsupported);
    assert!(!fake.verbs().contains(&"DELE".to_owned()));
}

#[tokio::test]
async fn a_refused_protection_buffer_size_is_a_security_policy_not_a_wrong_password() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut f = Ftps::with_anchors(anchors());
    let c = CancelToken::new();
    for refusal in ["530 PBSZ not allowed", "502 Not implemented", "534 Policy"] {
        fake.with(|s| s.refuse = Some(("PBSZ", b"0".to_vec(), refusal)));
        f.connect(&params(&fake, &[]), &c).await.unwrap();
        let e = f.authenticate(&creds(USER, PASSWORD), None, &c).await.unwrap_err();
        assert_eq!(
            (e.name, e.message.as_str(), e.detail.as_str()),
            (ErrorName::SecurityPolicy, "The server does not protect file transfers", refusal),
            "{refusal}"
        );
    }
    assert!(!fake.verbs().contains(&"PROT".to_owned()));
}

#[tokio::test]
async fn a_server_without_tls_is_refused() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.with(|s| s.auth_code = 500);
    let mut f = Ftps::with_anchors(anchors());
    let e = f.connect(&params(&fake, &[]), &CancelToken::new()).await.unwrap_err();
    assert_eq!(e.name, ErrorName::SecurityPolicy);
    assert_eq!(fake.verbs(), ["AUTH"]);
}

#[tokio::test]
async fn authenticate_needs_a_fresh_connection() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    assert_eq!(f.authenticate(&creds(USER, PASSWORD), None, &c).await.unwrap_err().name, ErrorName::Internal);
    f.stat(b"/", false, &c).await.unwrap();
    let mut idle = Ftps::new();
    assert_eq!(idle.authenticate(&creds("a", "b"), None, &c).await.unwrap_err().name, ErrorName::Internal);
}

#[test]
fn settings_from_params() {
    let p = Params {
        host: "[::1]".into(),
        port: 0,
        username: "u".into(),
        connect_timeout_ms: 5,
        request_timeout_ms: -1,
        ..Params::default()
    };
    let s = Settings::of(&p).unwrap();
    assert_eq!(
        s.target,
        Target {
            host: "::1".into(),
            port: DEFAULT_PORT,
            connect_timeout: Duration::from_millis(5),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    );
    assert_eq!((s.username.as_str(), s.pin), ("u", None));
    let mut p = Params { host: "h".into(), port: 990, ..Params::default() };
    p.options.insert("host_key".into(), Value::Str("tls-spki-sha256 x".into()));
    let s = Settings::of(&p).unwrap();
    assert_eq!(
        (s.target.port, s.target.connect_timeout, s.pin.as_deref()),
        (990, DEFAULT_CONNECT_TIMEOUT, Some("tls-spki-sha256 x"))
    );
    p.options.insert("host_key".into(), Value::Str(String::new()));
    assert_eq!(Settings::of(&p).unwrap().pin, None);
    for bad in [
        Params { host: String::new(), ..Params::default() },
        Params { host: "a@b".into(), ..Params::default() },
        Params { host: "a/b".into(), ..Params::default() },
        Params { host: "h".into(), port: 65_536, ..Params::default() },
    ] {
        assert_eq!(Settings::of(&bad).unwrap_err().name, ErrorName::Internal);
    }
}

#[tokio::test]
async fn stat_files_folders_and_missing_ones() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/d/f.txt", file(b"hello"));
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let e = f.stat(b"/d/f.txt", true, &c).await.unwrap();
    assert_eq!(
        (e.name.as_slice(), e.kind, e.size, e.mtime_ms, e.mode),
        (&b"f.txt"[..], EntryType::File, Some(5), Some(MTIME_MS), Some(0o644))
    );
    let d = f.stat(b"/d/", false, &c).await.unwrap();
    assert_eq!((d.kind, d.size), (EntryType::Directory, None));
    assert_eq!(f.stat(b"/", false, &c).await.unwrap().kind, EntryType::Directory);
    assert_eq!(f.stat(b"/nope", false, &c).await.unwrap_err().name, ErrorName::NotFound);
    assert_eq!(f.stat(b"/a\nb", false, &c).await.unwrap_err().name, ErrorName::InvalidName);
    assert_eq!(fake.with(|s| s.seen.last().cloned()).unwrap(), b"MLST /nope");
}

#[tokio::test]
async fn list_gives_children_in_batches_and_skips_hostile_lines() {
    let fake = Fake::start(Cert::Trusted).await;
    for n in ["/a", "/b", "/c"] {
        fake.put(n, file(b"x"));
    }
    fake.put("/sub", Node::Dir);
    fake.with(|s| {
        s.extra_lines = vec![
            b"type=dir; .".to_vec(),
            b"garbage without facts".to_vec(),
            b"type=file;size=1; ".to_vec(),
            b"type=file;size=2; caf\xe9".to_vec(),
        ];
    });
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let mut sink = Collect::default();
    f.list(b"/", ListOptions { batch_size: 2, ..ListOptions::default() }, &mut sink, &c).await.unwrap();
    assert_eq!(names(&sink.0), ["a", "b", "c", "caf\u{fffd}", "sub"]);
    assert_eq!(sink.1, 3);
    let latin = sink.0.iter().find(|e| e.name == b"caf\xe9").unwrap();
    assert_eq!((latin.flags, latin.size), (EntryFlags::NAME_NOT_UTF8, Some(2)));
    assert_eq!(fake.with(|s| s.resumed), 1, "the data connection resumed the control session");
    fake.with(|s| s.extra_lines.clear());
    let mut empty = Collect::default();
    f.list(b"/sub", ListOptions::default(), &mut empty, &c).await.unwrap();
    assert_eq!(names(&empty.0), Vec::<String>::new());
    struct Stop;
    impl ListSink for Stop {
        fn entries(&mut self, _: &[Entry]) -> bool {
            false
        }
    }
    let e = f.list(b"/", ListOptions::default(), &mut Stop, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::Canceled);
    let mut sink = Collect::default();
    let e = f.list(b"/nope", ListOptions::default(), &mut sink, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotFound);
    let e = f.list(b"/a", ListOptions::default(), &mut sink, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotADirectory);
}

#[tokio::test]
async fn the_empty_path_is_the_login_folder_not_the_servers_root() {
    let fake = Fake::start(Cert::Trusted).await;
    for (path, node) in [
        ("/etc", Node::Dir),
        ("/home", Node::Dir),
        ("/home/alice", Node::Dir),
        ("/home/alice/music", Node::Dir),
        ("/home/alice/note", file(b"x")),
    ] {
        fake.put(path, node);
    }
    fake.with(|s| s.home = b"/home/alice".to_vec());
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let mut own = Collect::default();
    f.list(b"", ListOptions::default(), &mut own, &c).await.unwrap();
    assert_eq!(names(&own.0), ["music", "note"]);
    let mut top = Collect::default();
    f.list(b"/", ListOptions::default(), &mut top, &c).await.unwrap();
    assert_eq!(names(&top.0), ["etc", "home"]);
    fake.with(|s| s.refuse = Some(("MLST", b"/".to_vec(), "550 No access")));
    assert_eq!(f.stat(b"", true, &c).await.unwrap().kind, EntryType::Directory);
    f.upload(b"up", &opts(Disposition::CreateNew), &mut Data(b"y".to_vec(), 0, 0), &mut Moves::default(), &c)
        .await
        .unwrap();
    assert_eq!(fake.get("/home/alice/up"), Some(file(b"y")));
}

#[tokio::test]
async fn data_connections_must_resume_the_control_session() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    for _ in 0..3 {
        f.list(b"/", ListOptions::default(), &mut Collect::default(), &c).await.unwrap();
    }
    assert_eq!(fake.with(|s| s.resumed), 3);
}

#[tokio::test]
async fn make_dir_exclusive_or_not() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    f.make_dir(b"/d", true, &c).await.unwrap();
    assert_eq!(fake.get("/d"), Some(Node::Dir));
    f.make_dir(b"/d", false, &c).await.unwrap();
    assert_eq!(f.make_dir(b"/d", true, &c).await.unwrap_err().name, ErrorName::AlreadyExists);
    assert_eq!(f.make_dir(b"/f", false, &c).await.unwrap_err().name, ErrorName::AlreadyExists);
    f.make_dir(b"/", false, &c).await.unwrap();
    assert_eq!(f.make_dir(b"/", true, &c).await.unwrap_err().name, ErrorName::AlreadyExists);
    assert_eq!(f.make_dir(b"/no/d", false, &c).await.unwrap_err().name, ErrorName::NotFound);
    assert_eq!(f.make_dir(b"/f/d", false, &c).await.unwrap_err().name, ErrorName::NotADirectory);
}

#[tokio::test]
async fn remove_files_and_empty_folders_only() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    fake.put("/d", Node::Dir);
    fake.put("/d/g", file(b"y"));
    fake.put("/e", Node::Dir);
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    assert_eq!(f.remove_file(b"/d", &c).await.unwrap_err().name, ErrorName::IsADirectory);
    assert_eq!(f.remove_dir(b"/f", &c).await.unwrap_err().name, ErrorName::NotADirectory);
    assert_eq!(f.remove_dir(b"/d", &c).await.unwrap_err().name, ErrorName::DirectoryNotEmpty);
    assert_eq!(f.remove_dir(b"/", &c).await.unwrap_err().name, ErrorName::PermissionDenied);
    assert_eq!(f.remove_file(b"/nope", &c).await.unwrap_err().name, ErrorName::NotFound);
    f.remove_file(b"/f", &c).await.unwrap();
    f.remove_dir(b"/e", &c).await.unwrap();
    assert_eq!((fake.get("/f"), fake.get("/e")), (None, None));
    assert_eq!(fake.get("/d"), Some(Node::Dir));
}

fn link(target: &[u8]) -> Node {
    Node::Link(target.to_vec())
}

#[tokio::test]
async fn a_link_to_a_folder_is_removed_alone_where_the_server_describes_its_target() {
    for (home, at) in [(&b"/"[..], &b"/"[..]), (b"/home/alice", b"/home/alice/"), (b"/home/alice", b"")] {
        let fake = Fake::start(Cert::Trusted).await;
        let inside = |name: &str| {
            let base = if at.is_empty() { b"/home/alice/" } else { at };
            format!("{}{name}", String::from_utf8_lossy(base))
        };
        fake.put("/home", Node::Dir);
        fake.put("/home/alice", Node::Dir);
        fake.put(&inside("music"), Node::Dir);
        fake.put(&inside("music/song"), file(b"x"));
        fake.put(&inside("a file"), file(b"y"));
        fake.put(&inside("music-link"), link(inside("music").as_bytes()));
        fake.with(|s| {
            s.home = home.to_vec();
            s.mlst_describes = Described::Targets;
        });
        let mut f = signed_in(&fake).await;
        let c = CancelToken::new();
        let named = |name: &[u8]| [at, name].concat();
        let (link, folder) = (named(b"music-link"), named(b"music"));
        assert_eq!(f.stat(&link, true, &c).await.unwrap().kind, EntryType::Directory);
        let e = f.stat(&link, false, &c).await.unwrap();
        assert_eq!((e.kind, e.name.as_slice()), (EntryType::Symlink, &b"music-link"[..]));
        assert_eq!(f.stat(&folder, false, &c).await.unwrap().kind, EntryType::Directory);
        assert_eq!(f.remove_file(&folder, &c).await.unwrap_err().name, ErrorName::IsADirectory);
        f.remove_file(&link, &c).await.unwrap();
        assert_eq!(fake.get(&inside("music-link")), None);
        assert_eq!(fake.get(&inside("music/song")), Some(file(b"x")));
    }
}

#[tokio::test]
async fn only_a_folder_that_is_not_the_root_is_looked_up_in_its_parent() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/f", file(b"x"));
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    for path in [&b"/f"[..], b"/", b""] {
        f.stat(path, false, &c).await.unwrap();
    }
    f.stat(b"/d", true, &c).await.unwrap();
    f.remove_file(b"/f", &c).await.unwrap();
    assert_eq!(fake.verbs(), ["MLST", "MLST", "MLST", "MLST", "MLST", "DELE"]);
    f.stat(b"/d", false, &c).await.unwrap();
    assert_eq!(fake.verbs()[6..], ["MLST", "EPSV", "MLSD"]);
}

#[tokio::test]
async fn a_folder_its_parent_does_not_list_may_be_a_link() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let unknown = (EntryType::Directory, EntryFlags::TARGET_UNKNOWN);
    fake.with(|s| s.listing = Some(b"type=file;size=1; other\r\n".to_vec()));
    let e = f.stat(b"/d", false, &c).await.unwrap();
    assert_eq!((e.kind, e.flags), unknown, "missing");
    fake.with(|s| {
        s.listing = None;
        s.list_end = Some("226 Output truncated to 1 matches");
    });
    let e = f.stat(b"/d", false, &c).await.unwrap();
    assert_eq!((e.kind, e.flags), unknown, "cut short");
    fake.with(|s| s.refuse = Some(("MLSD", b"/".to_vec(), "550 No access")));
    let e = f.stat(b"/d", false, &c).await.unwrap();
    assert_eq!((e.kind, e.flags), unknown, "refused");
    fake.with(|s| s.refuse = Some(("MLSD", b"/".to_vec(), "425 No data connection")));
    assert_eq!(f.stat(b"/d", false, &c).await.unwrap_err().name, ErrorName::ConnectionLost);
    fake.with(|s| (s.refuse, s.list_end) = (None, None));
    let e = f.stat(b"/d", false, &c).await.unwrap();
    assert_eq!((e.kind, e.flags), (EntryType::Directory, EntryFlags::NONE), "listed");
}

fn times_listed(fake: &Fake, dir: &str) -> usize {
    let line = format!("MLSD {dir}").into_bytes();
    fake.with(|s| s.seen.iter().filter(|l| **l == line).count())
}

#[tokio::test]
async fn the_folders_of_a_listing_are_told_from_links_without_listing_it_again() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/wide", Node::Dir);
    for n in 0..20 {
        fake.put(&format!("/wide/{n}"), Node::Dir);
        fake.put(&format!("/wide/{n}/in"), Node::Dir);
    }
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let options = ListOptions::default();
    f.list(b"/wide", options, &mut Collect::default(), &c).await.unwrap();
    for n in 0..20 {
        let State::Ready(ftp) = &mut f.state else { panic!("signed out") };
        ftp.listed.iter_mut().for_each(|l| l.at = Instant::now());
        let folder = format!("/wide/{n}");
        assert_eq!(f.stat(folder.as_bytes(), false, &c).await.unwrap().kind, EntryType::Directory);
        f.list(folder.as_bytes(), options, &mut Collect::default(), &c).await.unwrap();
        let inner = format!("{folder}/in");
        assert_eq!(f.stat(inner.as_bytes(), false, &c).await.unwrap().kind, EntryType::Directory);
        f.remove_dir(inner.as_bytes(), &c).await.unwrap();
        f.remove_dir(folder.as_bytes(), &c).await.unwrap();
    }
    assert_eq!(times_listed(&fake, "/wide"), 1);
    assert_eq!(times_listed(&fake, "/wide/7"), 2, "to walk it and to see that it is empty");
    let State::Ready(ftp) = &f.state else { panic!("signed out") };
    let kept: Vec<_> = ftp.listed.iter().map(|l| l.dir.as_slice()).collect();
    assert_eq!(kept, [&b"/wide"[..], b"/wide/19"]);
}

#[tokio::test]
async fn a_folder_that_changed_since_it_was_listed_is_looked_up_again() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/music", Node::Dir);
    fake.put("/d", Node::Dir);
    fake.with(|s| {
        s.features.push("MLST type*;modify*;unique*;");
        s.mlst_describes = Described::Targets;
    });
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    f.stat(b"/d", false, &c).await.unwrap();
    f.stat(b"/d", false, &c).await.unwrap();
    assert_eq!(times_listed(&fake, "/"), 1);
    fake.put("/d", link(b"/music"));
    assert_eq!(f.stat(b"/d", false, &c).await.unwrap().kind, EntryType::Symlink);
    assert_eq!(times_listed(&fake, "/"), 2);

    fake.put("/d", Node::Dir);
    fake.with(|s| {
        s.features.pop();
        s.listing = Some(b"type=dir;modify=20010101000000; d\r\n".to_vec());
    });
    f.stat(b"/d", false, &c).await.unwrap();
    f.stat(b"/d", false, &c).await.unwrap();
    assert_eq!(times_listed(&fake, "/"), 4, "listed with another date");
}

#[tokio::test]
async fn a_listing_tells_folders_from_links_for_five_seconds() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    f.stat(b"/d", false, &c).await.unwrap();
    for (age, listed) in [(2, 1), (5, 2)] {
        let State::Ready(ftp) = &mut f.state else { panic!("signed out") };
        ftp.listed[0].at = Instant::now().checked_sub(Duration::from_secs(age)).unwrap();
        f.stat(b"/d", false, &c).await.unwrap();
        assert_eq!(times_listed(&fake, "/"), listed, "{age}");
    }
}

#[tokio::test]
async fn a_link_to_nothing_is_removed_where_the_server_does_not_describe_it() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/dangling", link(b"/gone"));
    fake.with(|s| s.mlst_describes = Described::Targets);
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    assert_eq!(f.stat(b"/dangling", false, &c).await.unwrap_err().name, ErrorName::NotFound);
    f.remove_file(b"/dangling", &c).await.unwrap();
    assert_eq!(fake.get("/dangling"), None);
    let e = f.remove_file(b"/dangling", &c).await.unwrap_err();
    assert_eq!((e.name, e.detail.as_str()), (ErrorName::NotFound, "550 No such file"));
    fake.with(|s| s.refuse = Some(("DELE", b"/dangling".to_vec(), "421 Shutting down")));
    assert_eq!(f.remove_file(b"/dangling", &c).await.unwrap_err().name, ErrorName::ConnectionLost);
}

#[tokio::test]
async fn a_refused_removal_and_a_failed_lookup_are_reported_as_they_are() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/f", file(b"x"));
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    fake.with(|s| s.refuse = Some(("DELE", b"/f".to_vec(), "550 Read only")));
    assert_eq!(f.remove_file(b"/f", &c).await.unwrap_err().name, ErrorName::PermissionDenied);
    fake.with(|s| s.refuse = Some(("MLST", b"/f".to_vec(), "500 Syntax error")));
    assert_eq!(f.remove_file(b"/f", &c).await.unwrap_err().name, ErrorName::Unsupported);
    assert_eq!(fake.get("/f"), Some(file(b"x")));
}

async fn with_links(described: Described) -> (Fake, Ftps) {
    let fake = Fake::start(Cert::Trusted).await;
    for folder in ["/home", "/home/al \"ice\"", "/disk", "/disk/films"] {
        fake.put(folder, Node::Dir);
    }
    fake.put("/disk/song", file(&[7; 5000]));
    fake.put("/home/al \"ice\"/plain", file(b"plain"));
    for (name, target) in [("file", "/disk/song"), ("folder", "/disk"), ("nothing", "/gone")] {
        fake.put(&format!("/home/al \"ice\"/{name}"), link(target.as_bytes()));
    }
    fake.with(|s| {
        s.home = b"/home/al \"ice\"".to_vec();
        s.mlst_describes = described;
    });
    let f = signed_in(&fake).await;
    (fake, f)
}

#[tokio::test]
async fn a_link_is_followed_to_the_type_and_size_of_its_target() {
    for described in [Described::Links, Described::Targets] {
        let (_fake, mut f) = with_links(described).await;
        let c = CancelToken::new();
        for _ in 0..2 {
            let e = f.stat(b"file", true, &c).await.unwrap();
            assert_eq!((e.kind, e.size, e.name.as_slice()), (EntryType::File, Some(5000), &b"file"[..]));
            let e = f.stat(b"folder", true, &c).await.unwrap();
            assert_eq!((e.kind, e.size, e.flags), (EntryType::Directory, None, EntryFlags::NONE));
            let e = f.stat(b"folder/films", true, &c).await.unwrap();
            assert_eq!(e.kind, EntryType::Directory);
        }
        let nothing = f.stat(b"nothing", true, &c).await;
        if described == Described::Links {
            let e = nothing.unwrap();
            assert_eq!((e.kind, e.size, e.flags), (EntryType::Symlink, None, EntryFlags::TARGET_UNKNOWN));
            let e = f.stat(b"file", false, &c).await.unwrap();
            assert_eq!((e.kind, e.size), (EntryType::Symlink, Some(10)));
        } else {
            assert_eq!(nothing.unwrap_err().name, ErrorName::NotFound);
        }
    }
}

#[tokio::test]
async fn linked_files_are_read_whole_and_in_parts() {
    for described in [Described::Links, Described::Targets] {
        let (_fake, mut f) = with_links(described).await;
        let c = CancelToken::new();
        for (offset, length, want) in
            [(0, None, 5000), (4000, None, 1000), (4000, Some(10), 10), (5000, None, 0)]
        {
            let (mut out, mut moves) = (Out::default(), Moves::default());
            f.download(b"file", offset, length, &mut out, &mut moves, &c).await.unwrap();
            assert_eq!(out.0.len(), want, "{offset} {length:?}");
            assert_eq!(moves.last.1.unwrap_or(0), want as u64);
        }
        let e = f.download(b"folder", 0, None, &mut Out::default(), &mut Moves::default(), &c).await;
        assert_eq!(e.unwrap_err().name, ErrorName::IsADirectory);
    }
}

#[tokio::test]
async fn only_a_file_that_may_be_a_link_is_asked_for_its_size() {
    let (fake, mut f) = with_links(Described::Links).await;
    let c = CancelToken::new();
    f.stat(b"plain", true, &c).await.unwrap();
    assert_eq!(fake.verbs(), ["MLST"]);
    fake.put("/long", link(&[b'x'; 4096]));
    fake.put("/short", link(&[b'x'; 4095]));
    for target in [&[b'x'; 4096][..], &[b'x'; 4095]] {
        fake.with(|s| s.tree.insert(target.to_vec(), file(b"four")));
    }
    fake.with(|s| s.mlst_describes = Described::Targets);
    assert_eq!(f.stat(b"/long", true, &c).await.unwrap().size, Some(4096));
    assert_eq!(f.stat(b"/short", true, &c).await.unwrap().size, Some(4));
    fake.with(|s| s.refuse = Some(("SIZE", b"/short".to_vec(), "550 No size")));
    assert_eq!(f.stat(b"/short", true, &c).await.unwrap().size, Some(4095));
    fake.with(|s| s.refuse = Some(("SIZE", b"/short".to_vec(), "200 12")));
    assert_eq!(f.stat(b"/short", true, &c).await.unwrap().size, Some(4095));
}

async fn listed(
    f: &mut Ftps,
    dir: &[u8],
    resolve: bool,
) -> Result<Vec<(String, EntryType, EntryFlags)>, Status> {
    let mut got = Collect::default();
    let options = ListOptions { batch_size: 2, resolve_symlink_types: resolve };
    f.list(dir, options, &mut got, &CancelToken::new()).await?;
    Ok(got
        .0
        .iter()
        .map(|e| (String::from_utf8_lossy(&e.name).into_owned(), e.target_kind, e.flags))
        .collect())
}

#[tokio::test]
async fn a_listing_names_what_links_lead_to_when_asked() {
    let want = |file, folder, unknown| {
        [
            ("file", file, EntryFlags::NONE),
            ("folder", folder, EntryFlags::NONE),
            ("nothing", EntryType::Unknown, unknown),
            ("plain", EntryType::Unknown, EntryFlags::NONE),
        ]
        .map(|(name, kind, flags)| (name.to_owned(), kind, flags))
    };
    let resolved = want(EntryType::File, EntryType::Directory, EntryFlags::TARGET_UNKNOWN);
    let (fake, mut f) = with_links(Described::Links).await;
    for dir in [&b""[..], b".", b"/home/al \"ice\"", b"/home/al \"ice\"/"] {
        assert_eq!(listed(&mut f, dir, true).await.unwrap(), resolved);
    }
    assert_eq!(fake.verbs().iter().filter(|v| *v == "PWD").count(), 1);
    fake.with(|s| s.seen.clear());
    let plain = want(EntryType::Unknown, EntryType::Unknown, EntryFlags::NONE);
    assert_eq!(listed(&mut f, b"", false).await.unwrap(), plain);
    assert_eq!(fake.verbs(), ["EPSV", "MLSD"]);
}

#[tokio::test]
async fn a_listing_follows_128_links_at_most() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/target", file(b"x"));
    for i in 0..129 {
        fake.put(&format!("/l{i:03}"), link(b"/target"));
    }
    let mut f = signed_in(&fake).await;
    let got = listed(&mut f, b"/", true).await.unwrap();
    assert!(got[..128].iter().all(|e| e.1 == EntryType::File));
    assert_eq!((got[128].1, got[128].2), (EntryType::Unknown, EntryFlags::TARGET_UNKNOWN));
    fake.with(|s| s.refuse = Some(("SIZE", b"/l000".to_vec(), "421 Shutting down")));
    assert_eq!(listed(&mut f, b"/", true).await.unwrap_err().name, ErrorName::ConnectionLost);
}

#[tokio::test]
async fn a_folder_link_stays_unknown_where_the_login_folder_has_no_name() {
    let (fake, mut f) = with_links(Described::Links).await;
    let c = CancelToken::new();
    fake.with(|s| s.refuse = Some(("PWD", b"/".to_vec(), "502 Not implemented")));
    assert_eq!(f.stat(b"folder", true, &c).await.unwrap().flags, EntryFlags::TARGET_UNKNOWN);
    assert_eq!(f.stat(b"file", true, &c).await.unwrap().kind, EntryType::File);
    assert_eq!(fake.verbs().iter().filter(|v| *v == "CWD").count(), 0);
}

#[tokio::test]
async fn a_login_folder_that_cannot_be_entered_again_ends_the_connection() {
    let (fake, mut f) = with_links(Described::Links).await;
    let c = CancelToken::new();
    fake.with(|s| s.refuse = Some(("CWD", s.home.clone(), "550 No access")));
    assert_eq!(f.stat(b"folder", true, &c).await.unwrap().kind, EntryType::Directory);
    assert_eq!(f.stat(b"plain", true, &c).await.unwrap_err().name, ErrorName::ConnectionLost);
    assert!(!f.alive());
}

#[tokio::test]
async fn a_folder_check_canceled_midway_leaves_relative_paths_in_the_login_folder() {
    let (fake, mut f) = with_links(Described::Links).await;
    let c = CancelToken::new();
    f.stat(b"folder", true, &c).await.unwrap();
    let (token, answer) = (CancelToken::new(), Arc::new(Notify::new()));
    fake.with(|s| s.cancel_on = Some(("CWD", b"folder".to_vec(), token.clone(), Arc::clone(&answer))));
    assert_eq!(f.stat(b"folder", true, &token).await.unwrap_err().name, ErrorName::Canceled);
    answer.notify_one();
    assert_eq!(f.stat(b"plain", true, &c).await.unwrap().size, Some(5));
    assert_eq!(fake.with(|s| *s.connections.borrow()), 1);
}

#[tokio::test]
async fn folders_are_made_below_a_linked_folder() {
    let (fake, mut f) = with_links(Described::Links).await;
    let c = CancelToken::new();
    f.make_dir(b"folder", false, &c).await.unwrap();
    assert_eq!(f.make_dir(b"folder", true, &c).await.unwrap_err().name, ErrorName::AlreadyExists);
    assert_eq!(f.make_dir(b"file", false, &c).await.unwrap_err().name, ErrorName::AlreadyExists);
    f.make_dir(b"folder/backups", false, &c).await.unwrap();
    assert_eq!(fake.get("/disk/backups"), Some(Node::Dir));
    fake.with(|s| s.refuse = Some(("MKD", b"/home/al \"ice\"/folder/x".to_vec(), "550 No access")));
    assert_eq!(f.make_dir(b"folder/x", false, &c).await.unwrap_err().name, ErrorName::PermissionDenied);
    assert_eq!(f.make_dir(b"file/x", false, &c).await.unwrap_err().name, ErrorName::NotADirectory);
    let e = listed(&mut f, b"file", false).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotADirectory);
    fake.with(|s| s.refuse = Some(("MLSD", b"/home/al \"ice\"/folder".to_vec(), "550 No access")));
    let e = listed(&mut f, b"folder", false).await.unwrap_err();
    assert_eq!(e.name, ErrorName::PermissionDenied);
}

#[tokio::test]
async fn rename_modes() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/a", file(b"a"));
    fake.put("/b", file(b"b"));
    fake.put("/d", Node::Dir);
    fake.put("/d/x", file(b"x"));
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let e = f.rename(b"/a", b"/b", RenameMode::NoReplace, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::AlreadyExists);
    assert_eq!(
        f.rename(b"/a", b"/d", RenameMode::Replace, &c).await.unwrap_err().name,
        ErrorName::AlreadyExists
    );
    assert_eq!(
        f.rename(b"/d", b"/a", RenameMode::Replace, &c).await.unwrap_err().name,
        ErrorName::AlreadyExists
    );
    f.rename(b"/a", b"/a", RenameMode::NoReplace, &c).await.unwrap();
    f.rename(b"/a", b"/b", RenameMode::Replace, &c).await.unwrap();
    assert_eq!((fake.get("/a"), fake.get("/b")), (None, Some(file(b"a"))));
    f.rename(b"/d", b"/e", RenameMode::NoReplace, &c).await.unwrap();
    assert_eq!(fake.get("/e/x"), Some(file(b"x")));
    assert_eq!(
        f.rename(b"/nope", b"/z", RenameMode::Replace, &c).await.unwrap_err().name,
        ErrorName::NotFound
    );
    let e = f.rename(b"/b", b"/missing/z", RenameMode::Replace, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotFound);
    assert_eq!(fake.get("/b"), Some(file(b"a")));
}

#[tokio::test]
async fn refusals_are_explained_by_their_parents() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/locked", Node::Dir);
    fake.put("/f", file(b"x"));
    fake.with(|s| s.forbidden = Some(b"/locked/n".to_vec()));
    let mut ftps = signed_in(&fake).await;
    let c = CancelToken::new();
    let e = ftps.make_dir(b"/locked/n", false, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::PermissionDenied);
    assert_eq!(e.detail, "550 Permission denied");
    let (o, mut p) = (opts(Disposition::Truncate), Moves::default());
    let e = ftps.upload(b"/f/n", &o, &mut Data(b"x".to_vec(), 0, 0), &mut p, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotADirectory);
    let e = ftps.upload(b"/no/n", &o, &mut Data(b"x".to_vec(), 0, 0), &mut p, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotFound);
    ftps.stat(b"/f", false, &c).await.unwrap();
}

#[tokio::test]
async fn other_refusals_of_a_path_whose_folder_is_missing_mean_not_found() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/f", file(b"x"));
    let mut ftps = signed_in(&fake).await;
    let c = CancelToken::new();
    let (o, mut p) = (opts(Disposition::Truncate), Moves::default());
    let missing = "553 Can't open that file: No such file or directory";
    fake.with(|s| s.refuse = Some(("STOR", b"/no/n".to_vec(), missing)));
    let e = ftps.upload(b"/no/n", &o, &mut Data(b"x".to_vec(), 0, 0), &mut p, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotFound);
    fake.with(|s| s.refuse = Some(("STOR", b"/d/n".to_vec(), "553 Prohibited file name")));
    let e = ftps.upload(b"/d/n", &o, &mut Data(b"x".to_vec(), 0, 0), &mut p, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::InvalidName);
    let failed = "451 Rename/move failure: No such file or directory";
    fake.with(|s| s.refuse = Some(("RNTO", b"/no/f".to_vec(), failed)));
    let e = ftps.rename(b"/f", b"/no/f", RenameMode::NoReplace, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotFound);
    fake.with(|s| s.refuse = Some(("RNTO", b"/g".to_vec(), "451 Local error")));
    let e = ftps.rename(b"/f", b"/g", RenameMode::NoReplace, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::ProtocolError);
    ftps.stat(b"/f", false, &c).await.unwrap();
}

#[tokio::test]
async fn a_move_to_another_disk_the_server_cannot_do_is_unsupported() {
    let across = "451 Rename/move failure: Invalid cross-device link";
    let denied = "550 Permission denied";
    for (keeps_source, leaves_target, reply, name) in [
        (true, false, across, ErrorName::Unsupported),
        (true, false, "550 Rename failed", ErrorName::Unsupported),
        (true, false, denied, ErrorName::PermissionDenied),
        (true, true, across, ErrorName::ProtocolError),
        (false, false, across, ErrorName::ProtocolError),
        (false, true, across, ErrorName::ProtocolError),
    ] {
        let fake = Fake::start(Cert::Trusted).await;
        fake.put("/d", Node::Dir);
        fake.put("/f", file(b"x"));
        fake.with(|s| s.broken_move = Some(BrokenMove { keeps_source, leaves_target, reply }));
        let mut ftps = signed_in(&fake).await;
        let e = ftps.rename(b"/f", b"/d/f", RenameMode::NoReplace, &CancelToken::new()).await.unwrap_err();
        assert_eq!((e.name, e.detail.as_str()), (name, reply), "{keeps_source} {leaves_target}");
    }
}

#[tokio::test]
async fn download_whole_and_ranges() {
    let fake = Fake::start(Cert::Trusted).await;
    let body: Vec<u8> = (0..=255u8).cycle().take(600_000).collect();
    fake.put("/f", Node::File(body.clone()));
    fake.put("/d", Node::Dir);
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let mut get = async |offset: u64, length: Option<u64>| {
        let mut out = Out::default();
        let mut p = Moves::default();
        f.download(b"/f", offset, length, &mut out, &mut p, &c).await.unwrap();
        (out.0, p.last)
    };
    let (all, last) = get(0, None).await;
    assert!(all == body);
    assert_eq!(last, (600_000, Some(600_000)));
    let (tail, last) = get(599_990, None).await;
    assert_eq!((tail.as_slice(), last), (&body[599_990..], (10, Some(10))));
    let (mid, last) = get(1000, Some(300_000)).await;
    assert!(mid == body[1000..301_000]);
    assert_eq!(last, (300_000, Some(300_000)));
    assert_eq!(get(600_000, None).await.0, b"");
    assert_eq!(get(5, Some(0)).await.0, b"");
    assert_eq!(get(599_999, Some(10)).await.0, &body[599_999..]);
    assert!(fake.with(|s| s.seen.iter().any(|l| l == b"REST 1000")));
    f.stat(b"/f", false, &c).await.unwrap();
    let mut out = Out::default();
    let e = f.download(b"/d", 0, None, &mut out, &mut Moves::default(), &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::IsADirectory);
}

#[tokio::test]
async fn the_restart_offset_comes_right_before_retr() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/f", Node::File(b"0123456789".to_vec()));
    let mut f = signed_in(&fake).await;
    let mut out = Out::default();
    f.download(b"/f", 5, None, &mut out, &mut Moves::default(), &CancelToken::new()).await.unwrap();
    let seen: Vec<String> =
        fake.with(|s| s.seen.iter().map(|l| String::from_utf8_lossy(l).into_owned()).collect());
    let retr = seen.iter().rposition(|l| l.starts_with("RETR")).unwrap();
    assert_eq!(seen[retr - 1], "REST 5", "{:?}", &seen[retr - 2..=retr]);
    assert_eq!(out.0, b"56789");
}

#[tokio::test]
async fn a_whole_file_read_sends_no_restart() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/f", Node::File(b"0123456789".to_vec()));
    let mut f = signed_in(&fake).await;
    let mut out = Out::default();
    f.download(b"/f", 0, None, &mut out, &mut Moves::default(), &CancelToken::new()).await.unwrap();
    assert_eq!(out.0, b"0123456789");
    assert!(fake.with(|s| s.seen.iter().all(|l| !l.starts_with(b"REST"))));
}

#[tokio::test]
async fn a_refused_restart_fails_the_read_before_retr() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/f", Node::File(b"0123456789".to_vec()));
    fake.with(|s| s.refuse = Some(("REST", b"5".to_vec(), "502 No restarts")));
    let mut f = signed_in(&fake).await;
    let mut out = Out::default();
    let e =
        f.download(b"/f", 5, None, &mut out, &mut Moves::default(), &CancelToken::new()).await.unwrap_err();
    assert_eq!(e.name, ErrorName::Unsupported);
    assert_eq!(e.message, "Reading from an offset: the server does not support this");
    assert_eq!(out.0, b"");
    assert!(fake.with(|s| s.seen.iter().all(|l| !l.starts_with(b"RETR"))));
}

struct Drop(CancelToken);

impl Progress for Drop {
    fn update(&mut self, done: u64, _: Option<u64>) {
        if done > 0 {
            self.0.cancel();
        }
    }
    fn canceled(&mut self) -> bool {
        false
    }
}

#[tokio::test]
async fn canceled_transfers_leave_the_connection_usable() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/f", Node::File(vec![7; 8 << 20]));
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let mut p = Moves { after: Some(1), ..Moves::default() };
    let e = f.download(b"/f", 0, None, &mut Out::default(), &mut p, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::Canceled);
    assert_eq!(f.stat(b"/f", false, &c).await.unwrap().size, Some(8 << 20));
    for _ in 0..2 {
        let token = CancelToken::new();
        let e = f.download(b"/f", 0, None, &mut Out::default(), &mut Drop(token.clone()), &token).await;
        assert_eq!(e.unwrap_err().name, ErrorName::Canceled);
        let token = CancelToken::new();
        let o = opts(Disposition::Truncate);
        let e =
            f.upload(b"/u", &o, &mut Data(vec![1; 8 << 20], 0, 0), &mut Drop(token.clone()), &token).await;
        assert_eq!(e.unwrap_err().name, ErrorName::Canceled);
    }
    f.keep_alive(&c).await.unwrap();
    assert_eq!(fake.with(|s| *s.connections.borrow()), 1);
    assert_eq!(fake.verbs().iter().filter(|v| *v == "ABOR").count(), 3);
}

#[tokio::test]
async fn stray_replies_after_abort_are_skipped() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/f", Node::File(vec![7; 8 << 20]));
    fake.with(|s| s.abort_extra = Some("426 Transfer aborted"));
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let mut out = Out::default();
    f.download(b"/f", 0, Some(1000), &mut out, &mut Moves::default(), &c).await.unwrap();
    assert_eq!(out.0.len(), 1000);
    let mut out = Out::default();
    f.download(b"/f", 0, Some(2000), &mut out, &mut Moves::default(), &c).await.unwrap();
    assert_eq!(out.0.len(), 2000);
    assert_eq!(fake.with(|s| *s.connections.borrow()), 1);
}

#[tokio::test]
async fn uploads() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/old", file(b"old"));
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let body: Vec<u8> = (0..=255u8).cycle().take(CHUNK + 5).collect();
    let mut p = Moves::default();
    f.upload(b"/new", &opts(Disposition::CreateNew), &mut Data(body.clone(), 0, 0), &mut p, &c)
        .await
        .unwrap();
    assert_eq!(fake.get("/new"), Some(Node::File(body.clone())));
    assert!(p.opened);
    p.opened = false;
    assert_eq!(p.last, (CHUNK as u64 + 5, Some(CHUNK as u64 + 5)));
    let e =
        f.upload(b"/old", &opts(Disposition::CreateNew), &mut Data(b"x".to_vec(), 0, 0), &mut p, &c).await;
    assert_eq!(e.unwrap_err().name, ErrorName::AlreadyExists);
    assert!(!p.opened);
    f.upload(b"/old", &opts(Disposition::Truncate), &mut Data(b"new".to_vec(), 0, 0), &mut p, &c)
        .await
        .unwrap();
    assert_eq!(fake.get("/old"), Some(file(b"new")));
    f.upload(b"/empty", &opts(Disposition::Truncate), &mut Data(Vec::new(), 0, 0), &mut p, &c).await.unwrap();
    assert_eq!(fake.get("/empty"), Some(file(b"")));
    let e = f.upload(b"/old", &opts(Disposition::Resume), &mut Data(b"x".to_vec(), 0, 0), &mut p, &c).await;
    assert_eq!(e.unwrap_err().name, ErrorName::Unsupported);
    assert_eq!(fake.get("/old"), Some(file(b"new")));
    let mut stop = Moves { after: Some(1), ..Moves::default() };
    let e = f.upload(b"/cut", &opts(Disposition::Truncate), &mut Data(body, 0, 0), &mut stop, &c).await;
    assert_eq!(e.unwrap_err().name, ErrorName::Canceled);
    assert_eq!(f.stat(b"/new", false, &c).await.unwrap().size, Some(CHUNK as u64 + 5));
}

struct AfterBreak {
    broken: Receiver<()>,
    left: Vec<Result<usize, Status>>,
}

impl Source for AfterBreak {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        if self.left.len() < 2 {
            self.broken.recv().map_err(|_gone| Status::canceled())?;
        }
        self.left.pop().unwrap_or(Ok(0)).map(|n| n.min(buf.len()))
    }
    fn size(&self) -> Option<u64> {
        None
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_broken_upload_gives_the_reason_the_server_names() {
    let fake = Fake::start(Cert::Trusted).await;
    let c = CancelToken::new();
    for (reply, want) in [
        ("452 Transfer aborted. No space left on device", ErrorName::NoSpace),
        ("451 Error during write to file", ErrorName::ProtocolError),
        ("426 Transfer aborted", ErrorName::ConnectionLost),
        ("226 Stored", ErrorName::ConnectionLost),
    ] {
        let unread = Status::permission_denied("The source cannot be read");
        for (more, want) in [(Ok(0), want), (Ok(CHUNK), want), (Err(unread), ErrorName::PermissionDenied)] {
            let (tell, broken) = std::sync::mpsc::channel();
            fake.with(|s| s.breaks_upload = Some((CHUNK, reply, tell)));
            let mut f = signed_in(&fake).await;
            let mut source = AfterBreak { broken, left: vec![more, Ok(CHUNK)] };
            let options = opts(Disposition::Truncate);
            let e = f.upload(b"/f", &options, &mut source, &mut Moves::default(), &c).await.unwrap_err();
            assert_eq!(e.name, want, "{reply}");
            assert_eq!(f.stat(b"/", true, &c).await.unwrap().kind, EntryType::Directory);
        }
    }
}

fn dated(ms: i64) -> WriteOptions {
    WriteOptions { disposition: Disposition::Truncate, mtime_ms: Some(ms), ..WriteOptions::default() }
}

fn seen_lines(fake: &Fake) -> Vec<String> {
    fake.with(|s| s.seen.iter().map(|l| String::from_utf8_lossy(l).into_owned()).collect())
}

#[tokio::test]
async fn an_upload_to_a_server_with_mfmt_sets_the_modification_time_after_the_data() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.with(|s| s.features.push("MFMT"));
    let mut f = signed_in(&fake).await;
    assert_eq!(f.capabilities().names(), ["AtomicReplace", "SetModifiedOnUpload"]);
    let c = CancelToken::new();
    f.upload(b"/f", &dated(1_700_000_000_500), &mut Data(b"x".to_vec(), 0, 0), &mut Moves::default(), &c)
        .await
        .unwrap();
    assert_eq!(fake.get("/f"), Some(file(b"x")));
    let seen = seen_lines(&fake);
    let stor = seen.iter().position(|l| l == "STOR /f").unwrap();
    assert_eq!(seen[stor + 1..], ["MFMT 20231114221320 /f".to_owned()]);
    fake.with(|s| s.seen.clear());
    f.upload(b"/g", &opts(Disposition::Truncate), &mut Data(b"y".to_vec(), 0, 0), &mut Moves::default(), &c)
        .await
        .unwrap();
    f.upload(b"/h", &dated(-1000), &mut Data(b"z".to_vec(), 0, 0), &mut Moves::default(), &c).await.unwrap();
    assert!(!fake.verbs().contains(&"MFMT".to_owned()), "{:?}", fake.verbs());
}

#[tokio::test]
async fn a_server_without_mfmt_hears_no_modification_time() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut f = signed_in(&fake).await;
    assert_eq!(f.capabilities().names(), ["AtomicReplace"]);
    f.upload(
        b"/f",
        &dated(1_700_000_000_000),
        &mut Data(b"x".to_vec(), 0, 0),
        &mut Moves::default(),
        &CancelToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(fake.get("/f"), Some(file(b"x")));
    assert!(!fake.verbs().contains(&"MFMT".to_owned()), "{:?}", fake.verbs());
}

#[tokio::test]
async fn a_refused_modification_time_fails_the_upload() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.with(|s| {
        s.features.push("MFMT");
        s.refuse = Some(("MFMT", b"20231114221320 /f".to_vec(), "550 Not allowed"));
    });
    let mut f = signed_in(&fake).await;
    let e = f
        .upload(
            b"/f",
            &dated(1_700_000_000_000),
            &mut Data(b"x".to_vec(), 0, 0),
            &mut Moves::default(),
            &CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(e.name, ErrorName::PermissionDenied);
    assert_eq!(fake.get("/f"), Some(file(b"x")));
}

#[tokio::test]
async fn keep_alive_disconnect_and_cancel() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    f.keep_alive(&c).await.unwrap();
    let canceled = CancelToken::new();
    canceled.cancel();
    assert_eq!(f.stat(b"/", false, &canceled).await.unwrap_err().name, ErrorName::Canceled);
    f.disconnect().await;
    assert_eq!(fake.verbs(), ["NOOP", "QUIT"]);
    assert_eq!(f.keep_alive(&c).await.unwrap_err().name, ErrorName::Internal);
    assert_eq!(fake.with(|s| *s.connections.borrow()), 1);
}

async fn until_gone(f: &mut Ftps) {
    crate::testwait::eventually("the closed connection to stop counting as alive", || !f.alive()).await;
}

#[tokio::test]
async fn alive_turns_false_when_the_server_closes_or_speaks_unasked() {
    let fake = Fake::start(Cert::Trusted).await;
    assert!(!Ftps::new().alive());
    let c = CancelToken::new();
    let mut f = signed_in(&fake).await;
    assert!(f.alive());
    assert!(f.alive());
    assert_eq!(fake.verbs(), Vec::<String>::new());
    fake.with(|s| s.hang_up_after = Some("NOOP"));
    f.keep_alive(&c).await.unwrap();
    until_gone(&mut f).await;
    assert_eq!(f.stat(b"/", false, &c).await.unwrap_err().name, ErrorName::ConnectionLost);
    fake.with(|s| {
        s.hang_up_after = None;
        s.unasked_after = Some(("NOOP", "421 Idle too long"));
    });
    let mut f = signed_in(&fake).await;
    f.keep_alive(&c).await.unwrap();
    until_gone(&mut f).await;
    fake.with(|s| {
        s.unasked_after = None;
        s.refuse = Some(("NOOP", b"/".to_vec(), "421 Shutting down"));
    });
    let mut f = signed_in(&fake).await;
    assert_eq!(f.keep_alive(&c).await.unwrap_err().name, ErrorName::ConnectionLost);
    assert!(!f.alive());
    let mut f = signed_in(&fake).await;
    f.disconnect().await;
    assert!(!f.alive());
}

#[tokio::test]
async fn unreachable_servers() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut p = params(&fake, &[]);
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    p.port = i32::from(closed.local_addr().unwrap().port());
    drop(closed);
    let mut f = Ftps::with_anchors(anchors());
    let e = f.connect(&p, &CancelToken::new()).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NetworkUnreachable);
}

async fn connect_to_a_server_that_says(said: &'static [u8]) -> (Status, Vec<u8>) {
    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = silent.local_addr().unwrap().port();
    let (heard_tx, heard_rx) = tokio::sync::oneshot::channel();
    let held = tokio::spawn(async move {
        let (mut conn, _) = silent.accept().await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut conn, said).await.unwrap();
        let mut heard = Vec::new();
        let mut byte = [0_u8; 1];
        while !said.is_empty() && !heard.ends_with(b"\r\n") {
            if tokio::io::AsyncReadExt::read(&mut conn, &mut byte).await.unwrap() == 0 {
                break;
            }
            heard.push(byte[0]);
        }
        drop(heard_tx.send(heard));
        std::future::pending::<()>().await;
        drop(conn);
    });
    let p = Params {
        provider: "ftps".into(),
        host: "127.0.0.1".into(),
        port: i32::from(port),
        username: USER.into(),
        connect_timeout_ms: 2000,
        request_timeout_ms: 600_000,
        ..Params::default()
    };
    let mut f = Ftps::with_anchors(anchors());
    let e = tokio::time::timeout(Duration::from_secs(30), f.connect(&p, &CancelToken::new()))
        .await
        .expect("connect outlived its 2 s connect timeout")
        .unwrap_err();
    let heard = if said.is_empty() { Vec::new() } else { heard_rx.await.unwrap() };
    held.abort();
    (e, heard)
}

#[tokio::test]
async fn a_server_that_never_greets_fails_within_the_connect_timeout() {
    let (e, _) = connect_to_a_server_that_says(b"").await;
    assert_eq!(
        (e.name, e.message.as_str()),
        (ErrorName::Timeout, "The server did not answer in time (connecting)")
    );
}

#[tokio::test]
async fn a_server_that_never_answers_auth_tls_fails_within_the_connect_timeout() {
    let (e, heard) = connect_to_a_server_that_says(b"220 ready\r\n").await;
    assert_eq!(heard, b"AUTH TLS\r\n");
    assert_eq!(
        (e.name, e.message.as_str()),
        (ErrorName::Timeout, "The server did not answer in time (connecting)")
    );
}

#[tokio::test]
async fn odd_sign_ins() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.with(|s| s.greeting_wait = true);
    let mut f = Ftps::with_anchors(anchors());
    let c = CancelToken::new();
    f.connect(&params(&fake, &[]), &c).await.unwrap();
    f.authenticate(&creds("guest", ""), None, &c).await.unwrap();
    assert!(!fake.verbs().contains(&"PASS".to_owned()));
    f.stat(b"/", false, &c).await.unwrap();
    for user in ["acct", "pacct"] {
        f.connect(&params(&fake, &[]), &c).await.unwrap();
        let e = f.authenticate(&creds(user, PASSWORD), None, &c).await.unwrap_err();
        assert_eq!(
            (e.name, e.message.as_str()),
            (ErrorName::Unsupported, "The server asks for an account (ACCT)")
        );
    }
}

#[tokio::test]
async fn refusals_other_than_missing_entries_are_errors() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/a", file(b"a"));
    fake.put("/d", Node::Dir);
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    fake.with(|s| s.refuse = Some(("MLST", b"/b".to_vec(), "500 Syntax error")));
    let e = f.rename(b"/a", b"/b", RenameMode::Replace, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::Unsupported);
    assert_eq!(fake.get("/a"), Some(file(b"a")));
    let mut sink = Collect::default();
    fake.with(|s| s.refuse = Some(("MLSD", b"/a".to_vec(), "425 Cannot open data connection")));
    let e = f.list(b"/a", ListOptions::default(), &mut sink, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::ConnectionLost);
    fake.with(|s| s.refuse = Some(("MLSD", b"/d".to_vec(), "550 No access")));
    let e = f.list(b"/d", ListOptions::default(), &mut sink, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::PermissionDenied);
    fake.with(|s| s.refuse = Some(("MLSD", b"/d".to_vec(), "501 Odd")));
    let e = f.list(b"/d", ListOptions::default(), &mut sink, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::ProtocolError);
    fake.with(|s| s.refuse = Some(("MLSD", b"/gone".to_vec(), "501 No such directory.")));
    let e = f.list(b"/gone", ListOptions::default(), &mut sink, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotFound);
    let no_epsv = "The server does not offer extended passive mode (EPSV)";
    for (reply, name, no) in [
        ("425 EPSV: Address already in use", ErrorName::ConnectionLost, false),
        ("500 EPSV not understood", ErrorName::Unsupported, true),
        ("502 Not implemented", ErrorName::Unsupported, true),
        ("501 Odd", ErrorName::ProtocolError, false),
    ] {
        fake.with(|s| s.refuse = Some(("EPSV", b"/".to_vec(), reply)));
        let e = f.list(b"/d", ListOptions::default(), &mut sink, &c).await.unwrap_err();
        assert_eq!((e.name, e.message == no_epsv), (name, no), "{reply}");
    }
}

#[tokio::test]
async fn a_passive_port_refused_with_425_is_asked_for_again_on_the_same_connection() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/d/a", file(b"abc"));
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let refuse = |times| {
        fake.with(|s| {
            s.refuse = Some(("EPSV", b"/".to_vec(), "425 EPSV: Address already in use"));
            s.refuse_times = times;
            s.seen.clear();
        });
    };
    for refusals in [1, 2] {
        refuse(Some(refusals));
        let mut sink = Collect::default();
        f.list(b"/d", ListOptions::default(), &mut sink, &c).await.unwrap();
        assert_eq!(names(&sink.0), ["a"], "{refusals}");
        let mut epsv = vec!["EPSV"; refusals + 1];
        epsv.push("MLSD");
        assert_eq!(fake.verbs(), epsv, "{refusals}");
    }
    refuse(Some(1));
    let mut out = Out::default();
    f.download(b"/d/a", 0, None, &mut out, &mut Moves::default(), &c).await.unwrap();
    assert_eq!(out.0, b"abc");
    refuse(Some(1));
    let mut source = Data(b"xyz".to_vec(), 0, 0);
    f.upload(b"/d/b", &opts(Disposition::Truncate), &mut source, &mut Moves::default(), &c).await.unwrap();
    assert_eq!(fake.get("/d/b"), Some(file(b"xyz")));
    refuse(None);
    let e = f.list(b"/d", ListOptions::default(), &mut Collect::default(), &c).await.unwrap_err();
    assert_eq!(
        (e.name, e.message.as_str(), e.detail.as_str()),
        (
            ErrorName::ConnectionLost,
            "Listing the folder: the server closed the connection",
            "425 EPSV: Address already in use"
        )
    );
    assert_eq!(fake.verbs(), ["EPSV", "EPSV", "EPSV"]);
    assert_eq!(fake.with(|s| *s.connections.borrow()), 1);
}

#[tokio::test]
async fn the_parent_is_the_path_up_to_its_last_slash() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/x/c", Node::Dir);
    fake.with(|s| s.forbidden = Some(b"/x/cd".to_vec()));
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let e = f.make_dir(b"/x/cd", false, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotFound);
}

#[tokio::test]
async fn uploads_read_256_kib_at_a_time() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut f = signed_in(&fake).await;
    let mut source = Data(vec![1; 10], 0, 0);
    let o = opts(Disposition::Truncate);
    f.upload(b"/f", &o, &mut source, &mut Moves::default(), &CancelToken::new()).await.unwrap();
    assert_eq!(source.2, 256 * 1024);
}

#[tokio::test]
async fn an_upload_whose_source_ends_before_or_runs_past_the_expected_size_fails() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let mut up = async |size: u64, data: &[u8]| {
        let o = WriteOptions { expected_size: Some(size), ..opts(Disposition::Truncate) };
        f.upload(b"/f", &o, &mut Data(data.to_vec(), 0, 0), &mut Moves::default(), &c)
            .await
            .map_err(|e| (e.name, e.message))
    };
    let changed =
        |m: &str| Err((ErrorName::Internal, format!("Local file changed during upload ({m} bytes read)")));
    assert_eq!(up(10, b"abcd").await, changed("4 of 10"));
    assert_eq!(up(2, b"abcd").await, changed("4 of 2"));
    assert_eq!(up(4, b"wxyz").await, Ok(()));
    assert_eq!(fake.get("/f"), Some(file(b"wxyz")));
}

#[tokio::test]
async fn downloads_ask_only_for_what_they_need() {
    let fake = Fake::start(Cert::Trusted).await;
    let body = vec![3u8; 8 << 20];
    fake.put("/f", Node::File(body));
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let mut get = async |offset: u64, length: Option<u64>| {
        fake.with(|s| s.seen.clear());
        let mut out = Out::default();
        let r = f.download(b"/f", offset, length, &mut out, &mut Moves::default(), &c).await;
        (r, out.0.len(), fake.verbs())
    };
    let (r, n, verbs) = get(8 << 20, None).await;
    assert_eq!((r, n, verbs), (Ok(()), 0, vec!["MLST".to_owned()]));
    let (r, n, verbs) = get(5, Some(0)).await;
    assert_eq!((r, n, verbs), (Ok(()), 0, vec!["MLST".to_owned()]));
    let (r, n, verbs) = get(0, Some(1000)).await;
    assert_eq!((r, n), (Ok(()), 1000));
    assert_eq!(verbs, ["MLST", "EPSV", "RETR", "ABOR", "NOOP"]);
    let (r, _, verbs) = get(0, Some(0)).await;
    assert_eq!((r, verbs), (Ok(()), vec!["MLST".to_owned()]), "in step");
    fake.with(|s| s.retr_end = Some("451 Local error"));
    let (r, n, _) = get(0, None).await;
    assert_eq!((r.unwrap_err().name, n), (ErrorName::ProtocolError, 8 << 20));
}

#[tokio::test]
async fn a_listing_the_server_cut_short_is_refused() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.with(|s| s.listing = Some(b"type=file; a\r\ntype=file; b\r\n".to_vec()));
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let mut sink = Collect::default();
    fake.with(|s| s.list_end = Some("226 2 matches total"));
    f.list(b"/", ListOptions::default(), &mut sink, &c).await.unwrap();
    assert_eq!(names(&sink.0), ["a", "b"]);
    fake.with(|s| s.list_end = Some("226 Output truncated to 2 matches"));
    let e = f.list(b"/", ListOptions::default(), &mut Collect::default(), &c).await.unwrap_err();
    assert_eq!((e.name, e.message.as_str()), (ErrorName::ProtocolError, "The folder has too many entries"));
    assert_eq!(e.detail, "226 Output truncated to 2 matches");
    fake.with(|s| s.list_end = None);
    let mut again = Collect::default();
    f.list(b"/", ListOptions::default(), &mut again, &c).await.unwrap();
    assert_eq!(names(&again.0), ["a", "b"]);
}

#[tokio::test]
async fn listings_are_read_up_to_32_mib() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut listing = b"type=file; a\r\n".to_vec();
    while listing.len() < 32 << 20 {
        let line = (1024).min((32 << 20) - listing.len());
        listing.extend(std::iter::repeat_n(b'x', line.saturating_sub(2)));
        listing.extend_from_slice(&b"\r\n"[..line.min(2)]);
    }
    assert_eq!(listing.len(), 32 << 20);
    fake.with(|s| s.listing = Some(listing.clone()));
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    let mut sink = Collect::default();
    f.list(b"/", ListOptions::default(), &mut sink, &c).await.unwrap();
    assert_eq!(names(&sink.0), ["a"]);
    listing.push(b'x');
    fake.with(|s| s.listing = Some(listing));
    let e = f.list(b"/", ListOptions::default(), &mut sink, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::ProtocolError);
}

#[tokio::test]
async fn a_closing_server_ends_the_connection() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    fake.with(|s| s.refuse = Some(("NOOP", b"/".to_vec(), "421 Shutting down")));
    assert_eq!(f.keep_alive(&c).await.unwrap_err().name, ErrorName::ConnectionLost);
    let e = f.stat(b"/", false, &c).await.unwrap_err();
    assert_eq!((e.name, e.detail.as_str()), (ErrorName::ConnectionLost, "an earlier command did not finish"));
    f.disconnect().await;
    assert_eq!(fake.verbs(), ["NOOP"], "no QUIT on a torn connection");
}

#[tokio::test]
async fn a_call_canceled_before_its_reply_arrives_leaves_the_session_signed_in() {
    use netvfs_faults::{Action, Fault, Proxy, Side};
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/f", file(b"f"));
    fake.put("/g", file(b"gg"));
    let proxy = Proxy::start(fake.addr).unwrap();
    let mut f = Ftps::with_anchors(anchors());
    let c = CancelToken::new();
    f.connect(&Params { port: i32::from(proxy.port()), ..params(&fake, &[]) }, &c).await.unwrap();
    f.authenticate(&creds(USER, PASSWORD), None, &c).await.unwrap();
    fake.with(|s| s.seen.clear());
    proxy.arm(Fault { side: Side::ToClient, after: 0, action: Action::Stall, every: true });
    let token = CancelToken::new();
    let (canceled, ()) = tokio::join!(f.stat(b"/f", false, &token), async {
        proxy.until(|t| t.tripped > 0).await;
        token.cancel();
    });
    assert_eq!(canceled.unwrap_err().name, ErrorName::Canceled);
    proxy.clear();
    assert_eq!(f.stat(b"/g", false, &c).await.unwrap().size, Some(2));
    assert_eq!(f.stat(b"/f", false, &c).await.unwrap().size, Some(1));
    assert_eq!(fake.verbs(), ["MLST", "MLST", "MLST"]);
    assert_eq!(fake.with(|s| *s.connections.borrow()), 1);
}

#[tokio::test]
async fn a_reply_that_times_out_ends_the_connection() {
    use netvfs_faults::{Action, Fault, Proxy, Side};
    let fake = Fake::start(Cert::Trusted).await;
    let proxy = Proxy::start(fake.addr).unwrap();
    let mut f = Ftps::with_anchors(anchors());
    let c = CancelToken::new();
    f.connect(&Params { port: i32::from(proxy.port()), ..params(&fake, &[]) }, &c).await.unwrap();
    f.authenticate(&creds(USER, PASSWORD), None, &c).await.unwrap();
    proxy.arm(Fault { side: Side::ToClient, after: 0, action: Action::Stall, every: true });
    assert_eq!(f.stat(b"/", false, &c).await.unwrap_err().name, ErrorName::Timeout);
    proxy.clear();
    let e = f.stat(b"/", false, &c).await.unwrap_err();
    assert_eq!((e.name, e.detail.as_str()), (ErrorName::ConnectionLost, "an earlier command did not finish"));
}

#[tokio::test]
async fn a_server_that_hands_out_no_tickets_keeps_one_session_for_every_transfer() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.with(|s| {
        s.tickets = false;
        s.require_reuse = false;
    });
    fake.put("/d", Node::Dir);
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    for i in 0..3 {
        let path = format!("/d/{i}");
        f.upload(
            path.as_bytes(),
            &opts(Disposition::Truncate),
            &mut Data(vec![b'x'], 0, 0),
            &mut Moves::default(),
            &c,
        )
        .await
        .unwrap();
    }
    let mut sink = Collect(Vec::new(), 0);
    f.list(b"/d", ListOptions::default(), &mut sink, &c).await.unwrap();
    assert_eq!(sink.0.len(), 3);
    let mut out = Out::default();
    f.download(b"/d/2", 0, None, &mut out, &mut Moves::default(), &c).await.unwrap();
    assert_eq!(out.0, b"x");
    assert_eq!(fake.with(|s| (*s.connections.borrow(), s.resumed)), (1, 0));
}

#[tokio::test]
async fn a_fresh_session_brings_tickets_when_uploads_used_them_up() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    for i in 0..6 {
        let path = format!("/d/{i}");
        f.upload(
            path.as_bytes(),
            &opts(Disposition::Truncate),
            &mut Data(vec![b'x'], 0, 0),
            &mut Moves::default(),
            &c,
        )
        .await
        .unwrap();
    }
    assert_eq!(fake.get("/d/5"), Some(file(b"x")));
    assert_eq!(fake.with(|s| *s.connections.borrow()), 3);
    f.stat(b"/d", true, &c).await.unwrap();
    assert_eq!(fake.with(|s| *s.connections.borrow()), 3, "no data connection, no fresh session");
    let mut sink = Collect(Vec::new(), 0);
    f.list(b"/d", ListOptions::default(), &mut sink, &c).await.unwrap();
    assert_eq!(sink.0.len(), 6);
    assert_eq!(fake.with(|s| *s.connections.borrow()), 4);
    let mut f = signed_in(&fake).await;
    for i in 0..2 {
        let path = format!("/d/{i}");
        let mut source = Data(b"yz".to_vec(), 0, 0);
        f.upload(path.as_bytes(), &opts(Disposition::Truncate), &mut source, &mut Moves::default(), &c)
            .await
            .unwrap();
    }
    let mut out = Out::default();
    f.download(b"/d/1", 1, None, &mut out, &mut Moves::default(), &c).await.unwrap();
    assert_eq!(out.0, b"z");
    assert_eq!(fake.with(|s| *s.connections.borrow()), 6);
}

#[tokio::test]
async fn a_fresh_session_replaces_the_old_one_where_the_server_allows_no_second() {
    let fake = Fake::start(Cert::Trusted).await;
    fake.with(|s| s.most_signed_in = 1);
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    for i in 0..6 {
        let (path, mut source) = (format!("/{i}"), Data(vec![b'x'], 0, 0));
        f.upload(path.as_bytes(), &opts(Disposition::Truncate), &mut source, &mut Moves::default(), &c)
            .await
            .unwrap();
    }
    assert_eq!(fake.get("/5"), Some(file(b"x")));
    assert_eq!(fake.with(|s| (*s.connections.borrow(), s.now_signed_in)), (5, 1));
    let mut second = Ftps::with_anchors(anchors());
    second.connect(&params(&fake, &[]), &c).await.unwrap();
    let e = second.authenticate(&creds(USER, PASSWORD), None, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::TooManyConnections);
    assert_eq!(f.stat(b"/5", true, &c).await.unwrap().size, Some(1));
}

#[tokio::test]
async fn a_fresh_session_refused_for_another_reason_leaves_the_old_one_signed_in() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut f = signed_in(&fake).await;
    let c = CancelToken::new();
    fake.with(|s| s.refuse = Some(("PASS", PASSWORD.into(), "530 Login incorrect")));
    let mut upload = async |path: &[u8]| {
        let mut source = Data(vec![b'x'], 0, 0);
        f.upload(path, &opts(Disposition::Truncate), &mut source, &mut Moves::default(), &c).await
    };
    upload(b"/1").await.unwrap();
    upload(b"/2").await.unwrap();
    assert_eq!(upload(b"/3").await.unwrap_err().name, ErrorName::AuthFailed);
    assert_eq!(f.stat(b"/2", true, &c).await.unwrap().size, Some(1));
    assert_eq!(fake.with(|s| *s.connections.borrow()), 2);
}

mod faults;
