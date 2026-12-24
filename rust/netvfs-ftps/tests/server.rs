// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    clippy::arithmetic_side_effects,
    clippy::many_single_char_names,
    clippy::unwrap_in_result
)]

use netvfs_faults::kit::{Data, Entries, Out, Quiet, credentials, params};
use netvfs_ftps::backend::Ftps;
use netvfs_vfs::{
    Backend, CancelToken, Capability, Disposition, EntryType, ErrorName, IdentityKind, ListOptions, Params,
    Progress, RenameMode, Value, WriteOptions,
};

struct Server {
    port: i32,
    password: String,
}

fn server() -> Option<Server> {
    let Ok(password) = std::env::var("NETVFS_INTEROP_FTPS_PASSWORD") else {
        eprintln!("skipped: NETVFS_INTEROP_FTPS_* not set (tests/interop/ftps/run.sh sets them)");
        return None;
    };
    let port = std::env::var("NETVFS_INTEROP_FTPS_PORT").ok().and_then(|p| p.parse().ok()).expect("a port");
    Some(Server { port, password })
}

impl Server {
    fn params(&self, pin: Option<&str>) -> Params {
        let mut p = params("ftps", "127.0.0.1", self.port, "alice", &[]);
        if let Some(pin) = pin {
            p.options.insert("host_key".to_owned(), Value::Str(pin.to_owned()));
        }
        p
    }

    async fn signed_in(&self) -> Ftps {
        let c = CancelToken::new();
        let mut f = Ftps::new();
        let id =
            f.connect(&self.params(None), &c).await.unwrap().expect("a self-signed certificate is reported");
        assert_eq!(id.kind, IdentityKind::Tls);
        let pin = format!("{} {}", id.algorithm, data_encoding::BASE64.encode(&id.public_key));
        assert_eq!(
            f.connect(&self.params(Some(&pin)), &c).await.unwrap().map(|i| i.public_key),
            Some(id.public_key)
        );
        f.authenticate(&credentials("alice", &self.password), None, &c).await.unwrap();
        f
    }
}

#[tokio::test]
async fn a_wrong_password_is_refused() {
    let Some(s) = server() else { return };
    let c = CancelToken::new();
    let mut f = Ftps::new();
    f.connect(&s.params(None), &c).await.unwrap();
    let e = f.authenticate(&credentials("alice", "wrong"), None, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::AuthFailed);
}

#[tokio::test]
async fn files_and_folders_round_trip() {
    let Some(s) = server() else { return };
    let mut f = s.signed_in().await;
    let c = CancelToken::new();
    let dir = b"/round trip";
    f.make_dir(dir, false, &c).await.unwrap();
    f.make_dir(b"/round trip/inner", true, &c).await.unwrap();
    assert_eq!(f.make_dir(b"/round trip/inner", true, &c).await.unwrap_err().name, ErrorName::AlreadyExists);
    let body: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let o = WriteOptions { disposition: Disposition::CreateNew, ..WriteOptions::default() };
    f.upload(b"/round trip/a b.bin", &o, &mut Data::new(&body), &mut Quiet, &c).await.unwrap();
    let e = f.upload(b"/round trip/a b.bin", &o, &mut Data::new(&[1]), &mut Quiet, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::AlreadyExists);
    let st = f.stat(b"/round trip/a b.bin", true, &c).await.unwrap();
    assert_eq!((st.kind, st.size), (EntryType::File, Some(3_000_000)));
    assert!(st.mtime_ms.is_some());
    let mut list = Entries::default();
    f.list(dir, ListOptions::default(), &mut list, &c).await.unwrap();
    let mut names: Vec<_> =
        list.0.iter().map(|e| (String::from_utf8_lossy(&e.name).into_owned(), e.kind)).collect();
    names.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(names, [("a b.bin".to_owned(), EntryType::File), ("inner".to_owned(), EntryType::Directory)]);
    let mut out = Out::default();
    f.download(b"/round trip/a b.bin", 0, None, &mut out, &mut Quiet, &c).await.unwrap();
    assert!(out.0 == body);
    let mut part = Out::default();
    f.download(b"/round trip/a b.bin", 1000, Some(500), &mut part, &mut Quiet, &c).await.unwrap();
    assert!(part.0 == body[1000..1500]);
    f.rename(b"/round trip/a b.bin", b"/round trip/inner/c.bin", RenameMode::NoReplace, &c).await.unwrap();
    assert_eq!(f.stat(b"/round trip/a b.bin", true, &c).await.unwrap_err().name, ErrorName::NotFound);
    assert_eq!(f.remove_dir(b"/round trip/inner", &c).await.unwrap_err().name, ErrorName::DirectoryNotEmpty);
    f.remove_file(b"/round trip/inner/c.bin", &c).await.unwrap();
    f.remove_dir(b"/round trip/inner", &c).await.unwrap();
    f.remove_dir(dir, &c).await.unwrap();
    let e = f.list(b"/no such", ListOptions::default(), &mut list, &c).await.unwrap_err();
    assert_eq!(e.name, ErrorName::NotFound, "{e:?}");
    f.keep_alive(&c).await.unwrap();
    f.disconnect().await;
}

#[tokio::test]
async fn a_listing_names_what_links_lead_to() {
    let Some(s) = server() else { return };
    let c = CancelToken::new();
    let mut f = s.signed_in().await;
    let options = ListOptions { resolve_symlink_types: true, ..ListOptions::default() };
    for _ in 0..2 {
        let mut got = Entries::default();
        f.list(b"links", options, &mut got, &c).await.unwrap();
        got.0.sort_by(|a, b| a.name.cmp(&b.name));
        let seen: Vec<_> = got.0.iter().map(|e| (e.name.as_slice(), e.kind, e.target_kind)).collect();
        assert_eq!(seen[0], (&b"file"[..], EntryType::Symlink, EntryType::File));
        assert_eq!(seen[1], (&b"folder"[..], EntryType::Symlink, EntryType::Directory));
        assert!(seen[2..].iter().all(|e| *e == (&b"nothing"[..], EntryType::Symlink, EntryType::Unknown)));
    }
    assert_eq!(f.stat(b"links/file", true, &c).await.unwrap().size, Some(7));
    f.disconnect().await;
}

#[tokio::test]
async fn an_upload_keeps_the_modification_time_it_names() {
    let Some(s) = server() else { return };
    let mut f = s.signed_in().await;
    let c = CancelToken::new();
    assert!(f.capabilities().has(Capability::SetModifiedOnUpload), "{:?}", f.capabilities().names());
    let path = format!("/dated-{}", std::process::id());
    let o = WriteOptions { mtime_ms: Some(1_500_000_000_000), ..WriteOptions::default() };
    f.upload(path.as_bytes(), &o, &mut Data::new(&[1, 2, 3]), &mut Quiet, &c).await.unwrap();
    assert_eq!(f.stat(path.as_bytes(), true, &c).await.unwrap().mtime_ms, Some(1_500_000_000_000));
    let o = WriteOptions { disposition: Disposition::Truncate, mtime_ms: Some(1_600_000_000_000), ..o };
    f.upload(path.as_bytes(), &o, &mut Data::new(&[4]), &mut Quiet, &c).await.unwrap();
    let st = f.stat(path.as_bytes(), true, &c).await.unwrap();
    assert_eq!((st.size, st.mtime_ms), (Some(1), Some(1_600_000_000_000)));
    f.remove_file(path.as_bytes(), &c).await.unwrap();
}

#[tokio::test]
async fn many_small_uploads_on_one_connection() {
    let Some(s) = server() else { return };
    let mut f = s.signed_in().await;
    let c = CancelToken::new();
    f.make_dir(b"/small", false, &c).await.unwrap();
    let o = WriteOptions { disposition: Disposition::Truncate, ..WriteOptions::default() };
    for i in 0..6 {
        let path = format!("/small/{i}");
        f.upload(path.as_bytes(), &o, &mut Data::new(b"x"), &mut Quiet, &c).await.unwrap();
    }
    let mut names = Entries::default();
    f.list(b"/small", ListOptions::default(), &mut names, &c).await.unwrap();
    assert_eq!(names.0.len(), 6);
}

struct Stop;

impl Progress for Stop {
    fn update(&mut self, _: u64, _: Option<u64>) {}
    fn canceled(&mut self) -> bool {
        true
    }
}

#[tokio::test]
async fn stopped_transfers_leave_the_session_usable() {
    let Some(s) = server() else { return };
    let mut f = s.signed_in().await;
    let c = CancelToken::new();
    f.make_dir(b"/stops", false, &c).await.unwrap();
    let o = WriteOptions { disposition: Disposition::Truncate, ..WriteOptions::default() };
    let body = vec![7u8; 4 << 20];
    f.upload(b"/stops/data", &o, &mut Data::new(&body), &mut Quiet, &c).await.unwrap();
    for _ in 0..3 {
        let e = f.download(b"/stops/data", 0, None, &mut Out::default(), &mut Stop, &c).await.unwrap_err();
        assert_eq!(e.name, ErrorName::Canceled);
        let e = f.upload(b"/stops/up", &o, &mut Data::new(&body), &mut Stop, &c).await.unwrap_err();
        assert_eq!(e.name, ErrorName::Canceled);
    }
    let token = CancelToken::new();
    let e = f.download(b"/stops/data", 0, None, &mut Out::default(), &mut Trip(token.clone()), &token).await;
    assert_eq!(e.unwrap_err().name, ErrorName::Canceled);
    let token = CancelToken::new();
    let e = f.upload(b"/stops/up", &o, &mut Data::new(&body), &mut Trip(token.clone()), &token).await;
    assert_eq!(e.unwrap_err().name, ErrorName::Canceled);
    let mut out = Out::default();
    f.download(b"/stops/data", 0, None, &mut out, &mut Quiet, &c).await.unwrap();
    assert_eq!(out.0, body);
}

struct Trip(CancelToken);

impl Progress for Trip {
    fn update(&mut self, _: u64, _: Option<u64>) {
        self.0.cancel();
    }
    fn canceled(&mut self) -> bool {
        false
    }
}
