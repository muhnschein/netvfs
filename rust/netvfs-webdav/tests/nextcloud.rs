// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

use http::{HeaderName, HeaderValue, Method};
use netvfs_tls::Anchors;
use netvfs_vfs::{
    Backend, CancelToken, Capability, Credentials, Disposition, Entry, EntryType, ErrorName, ListOptions,
    ListSink, Params, Progress, ReadHandle, RenameMode, Source, Status, Value, WriteOptions, Zeroizing,
};
use netvfs_webdav::backend::Webdav;
use netvfs_webdav::http::{ALPN, Body, Http, Req, STALE_AFTER, Target};
use rustls::RootCertStore;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const HOME: &str = "/remote.php/dav/files/alice";

struct Server {
    port: i32,
    password: String,
}

fn server() -> Option<Server> {
    let Ok(password) = std::env::var("NETVFS_INTEROP_NEXTCLOUD_PASSWORD") else {
        eprintln!("skipped: NETVFS_INTEROP_NEXTCLOUD_* not set (tests/interop/nextcloud/run.sh sets them)");
        return None;
    };
    let port = std::env::var("NETVFS_INTEROP_NEXTCLOUD_PORT").ok().and_then(|p| p.parse().ok());
    Some(Server {
        port: port.unwrap_or_else(|| panic!("NETVFS_INTEROP_NEXTCLOUD_PORT is not a port")),
        password,
    })
}

impl Server {
    fn params(&self, user: &str, base: &str, pin: Option<&str>) -> Params {
        let mut p = Params {
            provider: "webdav".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: self.port,
            username: user.to_owned(),
            connect_timeout_ms: 20_000,
            request_timeout_ms: 60_000,
            ..Params::default()
        };
        p.options.insert("base_path".to_owned(), Value::Str(base.to_owned()));
        if let Some(pin) = pin {
            p.options.insert("host_key".to_owned(), Value::Str(pin.to_owned()));
        }
        p
    }

    async fn sign_in(&self, user: &str, secret: &str, base: &str) -> Result<Webdav, Status> {
        let anchors = || Anchors::Custom(Arc::new(RootCertStore::empty()));
        let mut w = Webdav::with_anchors(anchors());
        let id = w.connect(&self.params(user, base, None), &c()).await.unwrap().expect("an identity");
        let pin = format!("tls-spki-sha256 {}", data_encoding::BASE64.encode(&id.public_key));
        let mut w = Webdav::with_anchors(anchors());
        w.connect(&self.params(user, base, Some(&pin)), &c()).await.unwrap();
        let credentials = Credentials {
            user: user.to_owned(),
            secret: Zeroizing::new(secret.as_bytes().to_vec()),
            ..Credentials::default()
        };
        w.authenticate(&credentials, None, &c()).await?;
        Ok(w)
    }

    async fn signed_in(&self, base: &str) -> Webdav {
        self.sign_in("alice", &self.password, base).await.unwrap()
    }
}

fn c() -> CancelToken {
    CancelToken::new()
}

fn unique(prefix: &str) -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    format!("{prefix}-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed))
}

#[derive(Default)]
struct Collect(Vec<Entry>);

impl ListSink for Collect {
    fn entries(&mut self, batch: &[Entry]) -> bool {
        self.0.extend_from_slice(batch);
        true
    }
}

struct OneByte(bool);

impl Source for OneByte {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        if self.0 || buf.is_empty() {
            return Ok(0);
        }
        buf[0] = b'x';
        self.0 = true;
        Ok(1)
    }
    fn size(&self) -> Option<u64> {
        Some(1)
    }
}

struct Quiet;

impl Progress for Quiet {
    fn update(&mut self, _: u64, _: Option<u64>) {}
    fn canceled(&mut self) -> bool {
        false
    }
}

async fn folders(w: &mut Webdav, paths: &[String]) {
    for path in paths {
        w.make_dir(path.as_bytes(), true, &c()).await.unwrap();
    }
}

async fn file(w: &mut Webdav, path: &str) {
    let options = WriteOptions {
        disposition: Disposition::CreateNew,
        expected_size: Some(1),
        ..WriteOptions::default()
    };
    w.upload(path.as_bytes(), &options, &mut OneByte(false), &mut Quiet, &c()).await.unwrap();
}

async fn etag(w: &mut Webdav, path: &str) -> Vec<u8> {
    let etag = w.stat(path.as_bytes(), false, &c()).await.unwrap().etag;
    assert!(!etag.is_empty(), "{path} has an etag");
    etag
}

async fn found(w: &mut Webdav, root: &str, text: &str, limit: u32) -> Vec<Entry> {
    let mut sink = Collect::default();
    w.search(root.as_bytes(), text, limit, &mut sink, &c()).await.unwrap();
    sink.0.sort_by(|a, b| a.name.cmp(&b.name));
    sink.0
}

async fn names(w: &mut Webdav, root: &str, text: &str) -> Vec<String> {
    found(w, root, text, 100).await.into_iter().map(|e| String::from_utf8(e.name).unwrap()).collect()
}

#[tokio::test]
async fn an_upload_keeps_the_modification_time_it_names() {
    let Some(s) = server() else { return };
    let mut w = s.signed_in(HOME).await;
    assert!(w.capabilities().has(Capability::SetModifiedOnUpload), "{:?}", w.capabilities().names());
    let path = unique("dated");
    let options = WriteOptions {
        disposition: Disposition::CreateNew,
        expected_size: Some(1),
        mtime_ms: Some(1_500_000_000_000),
        ..WriteOptions::default()
    };
    w.upload(path.as_bytes(), &options, &mut OneByte(false), &mut Quiet, &c()).await.unwrap();
    assert_eq!(w.stat(path.as_bytes(), false, &c()).await.unwrap().mtime_ms, Some(1_500_000_000_000));
    let replace =
        WriteOptions { disposition: Disposition::Truncate, mtime_ms: Some(1_600_000_000_000), ..options };
    w.upload(path.as_bytes(), &replace, &mut OneByte(false), &mut Quiet, &c()).await.unwrap();
    assert_eq!(w.stat(path.as_bytes(), false, &c()).await.unwrap().mtime_ms, Some(1_600_000_000_000));
    w.remove_file(path.as_bytes(), &c()).await.unwrap();
}

#[tokio::test]
async fn sign_in_reports_deep_etags_and_search() {
    let Some(s) = server() else { return };
    let mut w = s.signed_in(HOME).await;
    let caps = w.capabilities();
    assert!(caps.has(Capability::DeepETags) && caps.has(Capability::Search), "{:?}", caps.names());
    let sub = unique("caps");
    folders(&mut w, std::slice::from_ref(&sub)).await;
    let below = s.signed_in(&format!("{HOME}/{sub}")).await.capabilities();
    assert!(below.has(Capability::DeepETags) && below.has(Capability::Search), "{:?}", below.names());
}

#[tokio::test]
async fn a_file_added_below_changes_the_etags_above_it_and_no_other() {
    let Some(s) = server() else { return };
    let mut w = s.signed_in(HOME).await;
    let top = unique("etags");
    let (a, b, other) = (format!("{top}/a"), format!("{top}/a/b"), format!("{top}/other"));
    folders(&mut w, &[top.clone(), a.clone(), b.clone(), other.clone()]).await;
    let before = (etag(&mut w, &top).await, etag(&mut w, &a).await, etag(&mut w, &other).await);
    file(&mut w, &format!("{b}/new.txt")).await;
    let after = (etag(&mut w, &top).await, etag(&mut w, &a).await, etag(&mut w, &other).await);
    assert_ne!(before.0, after.0, "the top folder");
    assert_ne!(before.1, after.1, "the folder between");
    assert_eq!(before.2, after.2, "a sibling");
}

#[tokio::test]
async fn search_finds_names_below_the_folder_asked() {
    let Some(s) = server() else { return };
    let mut w = s.signed_in(HOME).await;
    let top = unique("search");
    let (a, b, other) = (format!("{top}/a"), format!("{top}/a/b"), format!("{top}/other"));
    folders(&mut w, &[top.clone(), a.clone(), b, other, format!("{top}/a/Lakeside album")]).await;
    file(&mut w, &format!("{top}/a/b/Lakeside 100%_sunset.txt")).await;
    file(&mut w, &format!("{top}/other/lakeside elsewhere.txt")).await;

    assert_eq!(
        names(&mut w, &top, "lakeside").await,
        ["a/Lakeside album", "a/b/Lakeside 100%_sunset.txt", "other/lakeside elsewhere.txt"],
        "files and folders, any case, paths below the folder asked"
    );
    assert_eq!(names(&mut w, &a, "lakeside").await, ["Lakeside album", "b/Lakeside 100%_sunset.txt"]);
    assert_eq!(names(&mut w, &top, "100%_").await, ["a/b/Lakeside 100%_sunset.txt"]);
    assert!(names(&mut w, &top, "1_0").await.is_empty(), "an underscore matches itself only");
    assert!(names(&mut w, &top, "0%s").await.is_empty(), "a percent sign matches itself only");
    assert_eq!(names(&mut w, &top, "no such name").await, [""; 0]);
    assert_eq!(found(&mut w, &top, "lakeside", 1).await.len(), 1, "the limit");

    let hits = found(&mut w, &top, "lakeside", 100).await;
    assert_eq!(hits[0].kind, EntryType::Directory);
    let sunset = &hits[1];
    assert_eq!((sunset.kind, sunset.size), (EntryType::File, Some(1)));
    assert!(sunset.mtime_ms.is_some() && !sunset.etag.is_empty(), "{sunset:?}");
}

#[tokio::test]
async fn an_account_on_a_subfolder_searches_below_itself() {
    let Some(s) = server() else { return };
    let mut w = s.signed_in(HOME).await;
    let top = unique("sub");
    folders(&mut w, &[top.clone(), format!("{top}/in"), format!("{top}/in/deep"), format!("{top}/out")])
        .await;
    file(&mut w, &format!("{top}/in/deep/harbour.txt")).await;
    file(&mut w, &format!("{top}/out/harbour.txt")).await;
    let mut sub = s.signed_in(&format!("{HOME}/{top}/in")).await;
    assert_eq!(names(&mut sub, "", "harbour").await, ["deep/harbour.txt"]);
    assert_eq!(names(&mut sub, "deep", "harbour").await, ["harbour.txt"]);
}

struct Bytes(Vec<u8>, usize);

impl Source for Bytes {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        let rest = self.0.get(self.1..).unwrap_or_default();
        let n = buf.len().min(rest.len());
        buf[..n].copy_from_slice(&rest[..n]);
        self.1 = self.1.saturating_add(n);
        Ok(n)
    }
    fn size(&self) -> Option<u64> {
        Some(self.0.len() as u64)
    }
}

struct SizeUnknown(Bytes);

impl Source for SizeUnknown {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        self.0.read(buf)
    }
    fn size(&self) -> Option<u64> {
        None
    }
}

async fn listed(w: &mut Webdav, dir: &str) -> Vec<String> {
    let mut sink = Collect::default();
    w.list(dir.as_bytes(), ListOptions::default(), &mut sink, &c()).await.unwrap();
    let mut names: Vec<_> = sink.0.into_iter().map(|e| String::from_utf8(e.name).unwrap()).collect();
    names.sort();
    names
}

#[tokio::test]
async fn an_app_password_signs_in_and_a_wrong_one_is_auth_failed() {
    let Some(s) = server() else { return };
    let app = std::env::var("NETVFS_INTEROP_NEXTCLOUD_APP_PASSWORD").expect("run.sh sets an app password");
    let mut w = s.sign_in("alice", &app, HOME).await.unwrap();
    let dir = unique("app-password");
    folders(&mut w, std::slice::from_ref(&dir)).await;
    assert_eq!(w.stat(dir.as_bytes(), true, &c()).await.unwrap().kind, EntryType::Directory);
    let wrong = format!("{app}x");
    let e = s.sign_in("alice", &wrong, HOME).await.map(drop).unwrap_err();
    assert_eq!(e.name, ErrorName::AuthFailed, "{e:?}");
}

async fn ocs(s: &Server, method: Method, path: &str, secret: &str) -> (u16, String) {
    ocs_form(s, method, path, secret, String::new()).await
}

async fn ocs_form(s: &Server, method: Method, path: &str, secret: &str, form: String) -> (u16, String) {
    let tls =
        netvfs_tls::Client::new("127.0.0.1", &[ALPN], &Anchors::Custom(Arc::new(RootCertStore::empty())))
            .unwrap();
    let target = Target {
        host: "127.0.0.1".to_owned(),
        port: u16::try_from(s.port).unwrap(),
        connect_timeout: Duration::from_secs(20),
        request_timeout: Duration::from_mins(1),
        stale_after: STALE_AFTER,
    };
    let mut http = Http::new(tls, target).unwrap();
    let basic = data_encoding::BASE64.encode(format!("alice:{secret}").as_bytes());
    http.set_auth(HeaderValue::from_str(&format!("Basic {basic}")).unwrap());
    let req = Req::new(method, path.as_bytes().to_vec())
        .header(HeaderName::from_static("ocs-apirequest"), HeaderValue::from_static("true"))
        .header(http::header::ACCEPT, HeaderValue::from_static("application/json"))
        .header(http::header::CONTENT_TYPE, HeaderValue::from_static("application/x-www-form-urlencoded"))
        .body(Body::Full(Some(form.into_bytes().into())));
    let (head, mut body) = http.send(req).await.unwrap().into_parts();
    let mut text = Vec::new();
    while let Some(chunk) = http.chunk(&mut body).await.unwrap() {
        text.extend_from_slice(&chunk);
    }
    (head.status.as_u16(), String::from_utf8(text).unwrap())
}

#[tokio::test]
async fn an_app_password_revoked_while_signed_in_is_auth_failed_at_once() {
    let Some(s) = server() else { return };
    let (code, text) = ocs(&s, Method::GET, "/ocs/v2.php/core/getapppassword", &s.password).await;
    assert_eq!(code, 200, "{text}");
    let app = text.split("\"apppassword\":\"").nth(1).and_then(|t| t.split('"').next()).unwrap().to_owned();
    let mut w = s.sign_in("alice", &app, HOME).await.unwrap();
    let dir = unique("revoked");
    folders(&mut w, std::slice::from_ref(&dir)).await;
    for _ in 0..3 {
        assert_eq!(w.stat(dir.as_bytes(), true, &c()).await.unwrap().kind, EntryType::Directory);
    }
    let (code, text) = ocs(&s, Method::DELETE, "/ocs/v2.php/core/apppassword", &app).await;
    assert_eq!(code, 200, "{text}");
    for _ in 0..2 {
        let e = w.stat(dir.as_bytes(), true, &c()).await.unwrap_err();
        assert_eq!(e.name, ErrorName::AuthFailed, "{e:?}");
    }
}

#[tokio::test]
async fn a_full_quota_is_no_space_and_leaves_no_file() {
    let Some(s) = server() else { return };
    let mut w = s.sign_in("carol", &s.password, "/remote.php/dav/files/carol").await.unwrap();
    assert!(w.capabilities().has(Capability::SpaceInfo), "{:?}", w.capabilities().names());
    let space = w.space_info(b"", &c()).await.unwrap();
    assert!(space.free.is_some_and(|free| free <= 1 << 20), "{space:?}");
    let name = unique("big");
    let options = WriteOptions { disposition: Disposition::CreateNew, ..WriteOptions::default() };
    let mut data = Bytes(vec![7; 2 << 20], 0);
    let e = w.upload(name.as_bytes(), &options, &mut data, &mut Quiet, &c()).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NoSpace, "{e:?}");
    assert_eq!(w.stat(name.as_bytes(), true, &c()).await.unwrap_err().name, ErrorName::NotFound);
}

#[tokio::test]
async fn an_upload_of_unknown_size_into_a_full_quota_is_no_space() {
    let Some(s) = server() else { return };
    let mut w = s.sign_in("carol", &s.password, "/remote.php/dav/files/carol").await.unwrap();
    let name = unique("big-unsized");
    let options = WriteOptions { disposition: Disposition::CreateNew, ..WriteOptions::default() };
    let mut data = SizeUnknown(Bytes(vec![7; 2 << 20], 0));
    let e = w.upload(name.as_bytes(), &options, &mut data, &mut Quiet, &c()).await.unwrap_err();
    assert_eq!((e.name, e.detail.as_str()), (ErrorName::NoSpace, "HTTP 507 Insufficient Storage"), "{e:?}");
    assert_eq!(w.stat(name.as_bytes(), true, &c()).await.unwrap_err().name, ErrorName::NotFound);
}

#[tokio::test]
async fn a_read_only_share_refuses_every_change_and_still_reads() {
    let Some(s) = server() else { return };
    let mut w = s.sign_in("bob", &s.password, "/remote.php/dav/files/bob").await.unwrap();
    let options = WriteOptions { expected_size: Some(1), ..WriteOptions::default() };
    let e =
        w.upload(b"read-only/new.txt", &options, &mut OneByte(false), &mut Quiet, &c()).await.unwrap_err();
    assert_eq!(e.name, ErrorName::PermissionDenied, "upload: {e:?}");
    let e = w.make_dir(b"read-only/sub", true, &c()).await.unwrap_err();
    assert_eq!(e.name, ErrorName::PermissionDenied, "make_dir: {e:?}");
    let e = w.remove_file(b"read-only/inside.txt", &c()).await.unwrap_err();
    assert_eq!(e.name, ErrorName::PermissionDenied, "remove_file: {e:?}");
    let e = w.rename(b"read-only/inside.txt", b"read-only/renamed.txt", RenameMode::NoReplace, &c()).await;
    assert_eq!(e.unwrap_err().name, ErrorName::PermissionDenied, "rename");
    assert_eq!(listed(&mut w, "read-only").await, ["inside.txt"]);
    let mut handle = w.open_read(b"read-only/inside.txt", &c()).await.unwrap();
    let mut buf = [0; 16];
    let n = handle.read(0, &mut buf, &c()).await.unwrap();
    assert_eq!(&buf[..n], b"shared with bob\n");
    handle.close(&c()).await.unwrap();
}

#[tokio::test]
async fn names_nextcloud_forbids_are_invalid_names_and_leave_nothing() {
    let Some(s) = server() else { return };
    let mut w = s.signed_in(HOME).await;
    let top = unique("forbidden");
    folders(&mut w, std::slice::from_ref(&top)).await;
    let seed = format!("{top}/seed.txt");
    file(&mut w, &seed).await;
    let new = WriteOptions {
        expected_size: Some(1),
        disposition: Disposition::CreateNew,
        ..WriteOptions::default()
    };
    let replace = WriteOptions {
        expected_size: Some(1),
        disposition: Disposition::Truncate,
        ..WriteOptions::default()
    };
    for (name, options) in
        [("a.PART", &new), ("a.filepart", &new), ("back\\slash.txt", &new), ("a.part", &replace)]
    {
        let path = format!("{top}/{name}");
        let e = w.upload(path.as_bytes(), options, &mut OneByte(false), &mut Quiet, &c()).await.unwrap_err();
        assert_eq!(e.name, ErrorName::InvalidName, "{name}: {e:?}");
    }
    let (moved, copied) = (format!("{top}/b.filepart"), format!("{top}/c.filepart"));
    let e = w.rename(seed.as_bytes(), moved.as_bytes(), RenameMode::NoReplace, &c()).await.unwrap_err();
    assert_eq!(e.name, ErrorName::InvalidName, "{e:?}");
    let e = w.copy(seed.as_bytes(), copied.as_bytes(), false, RenameMode::NoReplace, &c()).await.unwrap_err();
    assert_eq!(e.name, ErrorName::InvalidName, "{e:?}");
    let mut sink = Collect::default();
    w.list(top.as_bytes(), ListOptions::default(), &mut sink, &c()).await.unwrap();
    let listed: Vec<_> = sink.0.into_iter().map(|e| String::from_utf8(e.name).unwrap()).collect();
    assert_eq!(listed, ["seed.txt"]);
}

const SHARES: &str = "/ocs/v2.php/apps/files_sharing/api/v1/shares";

async fn content(w: &mut Webdav, path: &str) -> Vec<u8> {
    let mut handle = w.open_read(path.as_bytes(), &c()).await.unwrap();
    let mut data = vec![0; usize::try_from(handle.size().unwrap()).unwrap()];
    let mut at = 0;
    while at < data.len() {
        let n = handle.read(at as u64, &mut data[at..], &c()).await.unwrap();
        assert!(n > 0, "{path} ends at {at}");
        at = at.saturating_add(n);
    }
    handle.close(&c()).await.unwrap();
    data
}

const REPLACE: WriteOptions = WriteOptions {
    disposition: Disposition::Truncate,
    create_mode: None,
    resume_offset: 0,
    expected_size: None,
    mtime_ms: Some(1_500_000_000_000),
    if_etag: None,
};

#[tokio::test]
async fn a_replaced_file_keeps_its_share_link() {
    let Some(s) = server() else { return };
    let mut w = s.signed_in(HOME).await;
    assert!(w.capabilities().has(Capability::AtomicPut), "{:?}", w.capabilities().names());
    let path = unique("shared");
    file(&mut w, &path).await;
    let form = format!("path=/{path}&shareType=3");
    let (code, text) = ocs_form(&s, Method::POST, SHARES, &s.password, form).await;
    assert_eq!(code, 200, "{text}");
    for (known, new) in [(true, b"first".to_vec()), (false, vec![7; 3 << 20]), (true, Vec::new())] {
        let mut data = Bytes(new.clone(), 0);
        if known {
            w.upload(path.as_bytes(), &REPLACE, &mut data, &mut Quiet, &c()).await.unwrap();
        } else {
            w.upload(path.as_bytes(), &REPLACE, &mut SizeUnknown(data), &mut Quiet, &c()).await.unwrap();
        }
        assert_eq!(content(&mut w, &path).await, new);
        assert_eq!(w.stat(path.as_bytes(), true, &c()).await.unwrap().mtime_ms, Some(1_500_000_000_000));
        let (code, text) = ocs(&s, Method::GET, SHARES, &s.password).await;
        assert_eq!(code, 200, "{text}");
        assert!(text.contains(&path), "{} bytes: {text}", new.len());
    }
    w.remove_file(path.as_bytes(), &c()).await.unwrap();
}

struct Cut(u32);

impl Source for Cut {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        self.0 = self.0.checked_sub(1).ok_or_else(Status::canceled)?;
        buf.fill(b'y');
        Ok(buf.len())
    }
    fn size(&self) -> Option<u64> {
        Some(1 << 30)
    }
}

#[tokio::test]
async fn an_upload_cut_short_leaves_the_file_it_was_to_replace_and_no_new_one() {
    let Some(s) = server() else { return };
    let mut w = s.signed_in(HOME).await;
    let path = unique("cut");
    file(&mut w, &path).await;
    let new = format!("{path}-new");
    for target in [&path, &new] {
        let e = w.upload(target.as_bytes(), &REPLACE, &mut Cut(40), &mut Quiet, &c()).await.unwrap_err();
        assert_eq!(e.name, ErrorName::Canceled, "{target}: {e:?}");
    }
    let mut other = s.signed_in(HOME).await;
    assert_eq!(content(&mut other, &path).await, b"x");
    assert_eq!(other.stat(new.as_bytes(), true, &c()).await.unwrap_err().name, ErrorName::NotFound);
}

#[derive(Clone, Copy)]
enum Theirs {
    Written(&'static [u8]),
    MovedOver(&'static [u8]),
    Deleted,
}

struct Interrupted<'a>(&'a Server, String, Theirs, bool);

impl Source for Interrupted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        if std::mem::replace(&mut self.3, true) {
            return Ok(0);
        }
        std::thread::scope(|scope| scope.spawn(|| self.other_client()).join())
            .map_err(|_panic| Status::internal("The other client failed"))?;
        buf[..4].copy_from_slice(b"mine");
        Ok(4)
    }
    fn size(&self) -> Option<u64> {
        Some(4)
    }
}

impl Interrupted<'_> {
    fn other_client(&self) {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let mut w = self.0.signed_in(HOME).await;
            let path = self.1.as_bytes();
            match self.2 {
                Theirs::Written(data) => {
                    let mut data = Bytes(data.to_vec(), 0);
                    w.upload(path, &REPLACE, &mut data, &mut Quiet, &c()).await.unwrap();
                }
                Theirs::MovedOver(data) => {
                    let other = unique("moved over").into_bytes();
                    let mut data = Bytes(data.to_vec(), 0);
                    w.upload(&other, &REPLACE, &mut data, &mut Quiet, &c()).await.unwrap();
                    w.rename(&other, path, RenameMode::Replace, &c()).await.unwrap();
                }
                Theirs::Deleted => w.remove_file(path, &c()).await.unwrap(),
            }
        });
    }
}

#[tokio::test]
async fn nextcloud_replaces_a_known_version_only() {
    let Some(s) = server() else { return };
    let mut w = s.signed_in(HOME).await;
    assert!(w.capabilities().has(Capability::ConditionalReplace), "{:?}", w.capabilities().names());
    let path = unique("known version");
    file(&mut w, &path).await;
    let first = w.stat(path.as_bytes(), true, &c()).await.unwrap().etag;
    let known = |etag: &[u8]| WriteOptions { if_etag: Some(etag.to_vec()), ..REPLACE };
    let mut data = Bytes(b"second".to_vec(), 0);
    w.upload(path.as_bytes(), &known(&first), &mut data, &mut Quiet, &c()).await.unwrap();
    let second = w.stat(path.as_bytes(), true, &c()).await.unwrap().etag;
    assert_ne!(first, second);

    let mut data = Bytes(b"third".to_vec(), 0);
    let e = w.upload(path.as_bytes(), &known(&first), &mut data, &mut Quiet, &c()).await.unwrap_err();
    assert_eq!((e.name, e.detail.as_str()), (ErrorName::TargetChanged, "changed"));
    assert_eq!(content(&mut w, &path).await, b"second");

    for (theirs, detail) in [
        (Theirs::Written(b"theirs, longer"), "changed"),
        (Theirs::MovedOver(b"same length..."), "changed"),
        (Theirs::Deleted, "deleted"),
    ] {
        let etag = w.stat(path.as_bytes(), true, &c()).await.unwrap().etag;
        let mut data = Interrupted(&s, path.clone(), theirs, false);
        let e = w.upload(path.as_bytes(), &known(&etag), &mut data, &mut Quiet, &c()).await.unwrap_err();
        assert_eq!((e.name, e.detail.as_str()), (ErrorName::TargetChanged, detail), "{e:?}");
        if let Theirs::Written(theirs) | Theirs::MovedOver(theirs) = theirs {
            assert_eq!(content(&mut w, &path).await, theirs);
        }
    }
    let gone = w.stat(path.as_bytes(), true, &c()).await.unwrap_err();
    assert_eq!(gone.name, ErrorName::NotFound);
}
