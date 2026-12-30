// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "fake")]

#[path = "../../netvfs-vfs/tests/wait/mod.rs"]
mod wait;

use futures_lite::StreamExt as _;
use netvfs_bridge_proto::Fd;
use netvfs_bridge_proto::fake::{FakeBridge, JobFailure};
use netvfs_bridge_proto::limits::{MAX_HANDLES, MAX_JOBS, MAX_REQUESTS, RETRY_AFTER_MS};
use netvfs_bridge_proto::{
    BridgeError, Connection, Opts, OptsBuilder, Signal, SignalStream, WireCheckItem, WireCheckResult,
    WireNearby, value_i64, value_str, wire::value_bytes,
};
use std::collections::HashMap;
use std::io::Write as _;
use std::os::fd::AsFd as _;
use std::time::Duration;
use zbus::wire::OwnedVariant;

async fn setup() -> (FakeBridge, Connection, SignalStream) {
    let fake = FakeBridge::new();
    fake.add_account(1, "fake", "Fake 1", "fake.example").await;
    fake.add_account(2, "fake", "Fake 2", "other.example").await;
    let conn = fake.connect().await.unwrap();
    let signals = conn.signals();
    conn.proxy().hello("test").await.unwrap();
    (fake, conn, signals)
}

async fn next_signal(signals: &mut SignalStream) -> Signal {
    tokio::time::timeout(Duration::from_secs(5), signals.next())
        .await
        .expect("no signal within five seconds")
        .expect("the stream ended")
        .unwrap()
}

async fn finish(signals: &mut SignalStream, job: u32) -> (Vec<Vec<u8>>, String, HashMap<String, i64>) {
    let mut paths = Vec::new();
    loop {
        let signal = tokio::time::timeout(Duration::from_secs(5), signals.next())
            .await
            .expect("the job never finished")
            .expect("the stream ended")
            .unwrap();
        match signal {
            Signal::WalkBatch { job: j, entries } => {
                assert_eq!(j, job);
                paths.extend(entries.into_iter().map(|e| e.path));
            }
            Signal::JobFinished { job: j, error, extra, .. } => {
                assert_eq!(j, job);
                let ints = extra.iter().filter_map(|(k, v)| value_i64(v).map(|n| (k.clone(), n))).collect();
                return (paths, error, ints);
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn walk_streams_the_tree_depth_first() {
    let (fake, conn, mut signals) = setup().await;
    for path in ["t/a", "t/sub/b", "t/sub/deep/c", "t/z"] {
        fake.put_file("account:1", path.as_bytes(), b"x");
    }
    let job = conn.proxy().walk("account:1", b"t", &OptsBuilder::new().build()).await.unwrap();
    let (paths, error, extra) = finish(&mut signals, job).await;
    assert_eq!(error, "");
    let want: Vec<&[u8]> = vec![b"t/a", b"t/sub", b"t/sub/b", b"t/sub/deep", b"t/sub/deep/c", b"t/z"];
    assert_eq!(paths, want);
    assert_eq!(extra["entries"], 6);

    let shallow = OptsBuilder::new().int("maxDepth", 1).build();
    let job = conn.proxy().walk("account:1", b"t", &shallow).await.unwrap();
    let (paths, _, _) = finish(&mut signals, job).await;
    assert_eq!(paths.len(), 3);

    let post = OptsBuilder::new().bool("postOrder", true).build();
    let job = conn.proxy().walk("account:1", b"t", &post).await.unwrap();
    let (paths, _, _) = finish(&mut signals, job).await;
    assert_eq!(paths.first().map(Vec::as_slice), Some(&b"t/z"[..]), "children come before their folder");

    let job = conn.proxy().walk("account:1", b"missing", &OptsBuilder::new().build()).await.unwrap();
    let (_, error, _) = finish(&mut signals, job).await;
    assert_eq!(error, "NotFound");
}

async fn checked(
    signals: &mut SignalStream,
    job: u32,
) -> (Vec<WireCheckResult>, String, HashMap<String, i64>) {
    let mut results = Vec::new();
    loop {
        match next_signal(signals).await {
            Signal::CheckBatch { job: j, results: batch } => {
                assert_eq!(j, job);
                results.extend(batch);
            }
            Signal::JobFinished { job: j, error, extra, .. } => {
                assert_eq!(j, job);
                let ints = extra.iter().filter_map(|(k, v)| value_i64(v).map(|n| (k.clone(), n))).collect();
                return (results, error, ints);
            }
            _ => {}
        }
    }
}

fn known(path: &[u8], etag: &[u8], mtime_ms: i64) -> WireCheckItem {
    WireCheckItem { path: path.to_vec(), etag: etag.to_vec(), mtime_ms }
}

fn summary(results: &[WireCheckResult]) -> Vec<String> {
    results
        .iter()
        .map(|r| {
            let names: Vec<String> =
                r.children.iter().map(|e| String::from_utf8_lossy(&e.name).into_owned()).collect();
            format!("{} {:?} {} {}", r.index, r.error, r.listed, names.join(","))
        })
        .collect()
}

const T0: i64 = 1_700_000_000_000;

#[tokio::test]
async fn check_lists_only_folders_whose_date_changed() {
    let (fake, conn, mut signals) = setup().await;
    fake.put_file("account:1", b"t/a/1", b"1");
    fake.put_file("account:1", b"t/b/2", b"2");
    let p = conn.proxy();
    let all = [known(b"t/a", b"", -1), known(b"t/gone", b"", -1), known(b"t/b/", b"", -1)];
    let job = p.check("account:1", &all, "").await.unwrap();
    let (results, error, extra) = checked(&mut signals, job).await;
    assert_eq!(error, "");
    assert_eq!(summary(&results), ["0 \"\" true 1", "1 \"NotFound\" false ", "2 \"\" true 2"]);
    assert_eq!((extra["folders"], extra["listed"]), (3, 2));
    assert_eq!((results[0].entry.name.as_slice(), results[0].entry.mtime_ms), (&b"a"[..], T0));

    let same = [known(b"t/a", b"", T0), known(b"t/b", b"", T0)];
    let job = p.check("account:1", &same, "").await.unwrap();
    let (results, _, extra) = checked(&mut signals, job).await;
    assert_eq!(extra["listed"], 2, "dates as new as the clock are never trusted");
    assert!(results.iter().all(|r| r.listed));

    fake.set_now_ms("account:1", T0 + 2000);
    let job = p.check("account:1", &same, "").await.unwrap();
    let (results, _, extra) = checked(&mut signals, job).await;
    assert_eq!((extra["folders"], extra["listed"]), (2, 0));
    assert_eq!(summary(&results), ["0 \"\" false ", "1 \"\" false "]);

    fake.set_mtime("account:1", b"t/b", T0 + 1);
    let job = p.check("account:1", &same, "bulk").await.unwrap();
    let (results, _, _) = checked(&mut signals, job).await;
    assert_eq!(summary(&results), ["0 \"\" false ", "1 \"\" true 2"]);
    assert_eq!(fake.calls_of("Check").len(), 4);
}

#[tokio::test]
async fn deep_etags_change_with_anything_below_a_folder() {
    let (fake, conn, mut signals) = setup().await;
    fake.put_file("account:1", b"t/a/deep/1", b"1");
    fake.put_file("account:1", b"t/b/2", b"2");
    fake.set_deep_etags("account:1", true);
    let p = conn.proxy();
    let job = p.check("account:1", &[known(b"t", b"", -1)], "").await.unwrap();
    let (results, _, _) = checked(&mut signals, job).await;
    let top = results[0].entry.etag.clone();
    assert_ne!(top, b"");
    let etag_of = |name: &[u8]| results[0].children.iter().find(|e| e.name == name).unwrap().etag.clone();
    let (a, b) = (etag_of(b"a"), etag_of(b"b"));
    assert_ne!(a, b);

    let again = [known(b"t", &top, -1), known(b"t/a", &a, -1), known(b"t/b", &b, -1)];
    let job = p.check("account:1", &again, "").await.unwrap();
    let (results, _, extra) = checked(&mut signals, job).await;
    assert_eq!(extra["listed"], 0, "with an etag a fresh date does not matter");
    assert!(results.iter().all(|r| !r.listed));

    fake.put_file("account:1", b"t/a/deep/new", b"n");
    let job = p.check("account:1", &again, "").await.unwrap();
    let (results, _, _) = checked(&mut signals, job).await;
    let listed: Vec<bool> = results.iter().map(|r| r.listed).collect();
    assert_eq!(listed, [true, true, false], "the change shows on every folder above it and nowhere else");
    assert_ne!(results[0].entry.etag, top);
}

#[tokio::test]
async fn check_refuses_what_the_bridge_refuses() {
    let (fake, conn, mut signals) = setup().await;
    let p = conn.proxy();
    let invalid =
        |r: zbus::Result<u32>| matches!(BridgeError::from(r.unwrap_err()), BridgeError::InvalidArgs(_));
    assert!(invalid(p.check("account:1", &[], "").await));
    assert!(invalid(p.check("account:1", &vec![known(b"t", b"", -1); 1025], "").await));
    assert!(invalid(p.check("account:1", &[known(b"t", &[b'e'; 1025], -1)], "").await));
    assert!(invalid(p.check("account:1", &[known(b"t", b"", i64::MIN)], "").await));
    assert!(invalid(p.check("account:1", &[known(b"t", b"", -1)], "fast").await));
    let name = BridgeError::from(p.check("account:1", &[known(b"../t", b"", -1)], "").await.unwrap_err());
    assert_eq!(name.netvfs_name(), Some("InvalidName"));
    let gone = BridgeError::from(p.check("account:9", &[known(b"t", b"", -1)], "").await.unwrap_err());
    assert_eq!(gone.netvfs_name(), Some("NotFound"));
    let job = p.check("account:1", &vec![known(b"t", &[b'e'; 900], 0); 1024], "").await.unwrap();
    assert_eq!(checked(&mut signals, job).await.1, "");
    let job = p.check("account:1", &[known(b"t", &[b'e'; 1024], 0)], "").await.unwrap();
    assert_eq!(checked(&mut signals, job).await.1, "", "the longest etag");

    fake.put_file("account:2", b"in/file", b"f");
    fake.put_file("account:2", b"in/sub/file", b"f");
    fake.set_access("account:2", Some(netvfs_bridge_proto::access::Level::Add)).await;
    let conn = fake.connect().await.unwrap();
    let mut signals = conn.signals();
    conn.proxy().hello("test").await.unwrap();
    let job = conn.proxy().check("account:2", &[known(b"in", b"", -1)], "").await.unwrap();
    let (results, _, _) = checked(&mut signals, job).await;
    assert_eq!(summary(&results), ["0 \"\" true sub"], "add access sees folders only");
}

#[tokio::test]
async fn search_finds_names_below_a_folder() {
    let (fake, conn, mut signals) = setup().await;
    for path in ["docs/Tax/tax-2026.pdf", "docs/other.txt", "taxi.jpg"] {
        fake.put_file("account:1", path.as_bytes(), b"x");
    }
    let p = conn.proxy();
    let none = OptsBuilder::new().build();
    let job = p.search("account:1", b"docs", "TAX", &none).await.unwrap();
    let (paths, error, extra) = finish(&mut signals, job).await;
    assert_eq!(error, "");
    let want: Vec<&[u8]> = vec![b"Tax", b"Tax/tax-2026.pdf"];
    assert_eq!(paths, want, "paths are below the folder asked");
    assert_eq!(extra["entries"], 2);
    let job = p.search("account:1", b"", "tax", &OptsBuilder::new().int("limit", 2).build()).await.unwrap();
    assert_eq!(finish(&mut signals, job).await.2["entries"], 2);
    let job = p.search("account:1", b"gone", "tax", &none).await.unwrap();
    assert_eq!(finish(&mut signals, job).await.1, "NotFound");

    let invalid =
        |r: zbus::Result<u32>| matches!(BridgeError::from(r.unwrap_err()), BridgeError::InvalidArgs(_));
    assert!(invalid(p.search("account:1", b"", "", &none).await));
    assert!(invalid(p.search("account:1", b"", &"x".repeat(257), &none).await));
    assert!(invalid(p.search("account:1", b"", "x", &OptsBuilder::new().int("limit", 0).build()).await));
    assert!(invalid(p.search("account:1", b"", "x", &OptsBuilder::new().int("limit", 2001).build()).await));
    assert!(invalid(p.search("account:1", b"", "x", &OptsBuilder::new().int("depth", 1).build()).await));

    fake.set_capabilities("account:1", &["ReadHandles"], &[], 255);
    let refused = BridgeError::from(p.search("account:1", b"", "tax", &none).await.unwrap_err());
    assert_eq!(refused.netvfs_name(), Some("Unsupported"), "a location without the Search capability");
}

#[tokio::test]
async fn a_check_can_be_canceled() {
    let (fake, conn, mut signals) = setup().await;
    fake.put_dir("account:1", b"t");
    fake.set_latency(Duration::from_millis(200));
    let items = vec![known(b"t", b"", -1); 200];
    let job = conn.proxy().check("account:1", &items, "").await.unwrap();
    conn.proxy().cancel(job).await.unwrap();
    let (results, error, _) = checked(&mut signals, job).await;
    assert_eq!(error, "Canceled");
    assert!(results.len() < 200);
}

#[tokio::test]
async fn the_network_kind_is_told_when_it_changes() {
    let fake = FakeBridge::new();
    fake.set_consent(netvfs_bridge_proto::fake::Consent::Unknown).await;
    let conn = fake.connect().await.unwrap();
    let mut signals = conn.signals();
    conn.proxy().hello("test").await.unwrap();
    assert_eq!(conn.proxy().get_network().await.unwrap(), "wifi", "needs no consent");
    fake.set_network("mobile").await;
    loop {
        if let Signal::NetworkChanged(kind) = next_signal(&mut signals).await {
            assert_eq!(kind, "mobile");
            break;
        }
    }
    assert_eq!(conn.proxy().get_network().await.unwrap(), "mobile");
    let features = conn.proxy().get_features().await.unwrap();
    assert_eq!(
        features,
        ["storage-settings", "drives", "network", "check", "search", "replace-if-unchanged"]
    );
}

#[tokio::test]
async fn copy_across_moves_a_tree_between_locations() {
    let (fake, conn, mut signals) = setup().await;
    fake.put_file("account:1", b"src/a", b"1234");
    fake.put_file("account:1", b"src/sub/b", b"56");
    fake.put_dir("account:2", b"dst");
    let recursive = OptsBuilder::new().bool("recursive", true).build();
    let job =
        conn.proxy().copy_across("account:1", b"src", "account:2", b"dst/copy", &recursive).await.unwrap();
    let (_, error, extra) = finish(&mut signals, job).await;
    assert_eq!(error, "");
    assert_eq!(extra["bytes"], 6);
    assert_eq!(fake.file("account:2", b"dst/copy/sub/b").unwrap(), b"56");

    let job =
        conn.proxy().copy_across("account:1", b"src", "account:2", b"dst/copy", &recursive).await.unwrap();
    assert_eq!(finish(&mut signals, job).await.1, "AlreadyExists");
    let replace = OptsBuilder::new().bool("recursive", true).bool("replace", true).build();
    let job =
        conn.proxy().copy_across("account:1", b"src", "account:2", b"dst/copy", &replace).await.unwrap();
    assert_eq!(finish(&mut signals, job).await.1, "");

    let e = BridgeError::from(
        conn.proxy().copy_across("account:1", b"src", "account:9", b"x", &recursive).await.unwrap_err(),
    );
    assert_eq!(e.netvfs_name(), Some("NotFound"));
}

#[tokio::test]
async fn a_tree_removed_in_one_request_counts_as_one_folder() {
    let (fake, conn, mut signals) = setup().await;
    let trees = [(&[][..], 2, 2), (&["RecursiveDelete"][..], 0, 1)];
    for (flags, files, dirs) in trees {
        fake.set_capabilities("account:1", flags, &[], 255);
        fake.put_file("account:1", b"t/a", b"x");
        fake.put_file("account:1", b"t/sub/b", b"x");
        let job = conn.proxy().remove_tree("account:1", b"t").await.unwrap();
        let (_, error, extra) = finish(&mut signals, job).await;
        assert_eq!((error.as_str(), extra["files"], extra["dirs"]), ("", files, dirs), "{flags:?}");
        assert!(fake.file("account:1", b"t/sub/b").is_none());
    }
    fake.put_file("account:1", b"f", b"x");
    let job = conn.proxy().remove_tree("account:1", b"f").await.unwrap();
    let (_, _, extra) = finish(&mut signals, job).await;
    assert_eq!((extra["files"], extra["dirs"]), (1, 0));
}

#[tokio::test]
async fn server_copy_needs_the_recursive_option_for_folders() {
    let (fake, conn, _signals) = setup().await;
    fake.put_file("account:1", b"d/f", b"x");
    let p = conn.proxy();
    let plain = OptsBuilder::new().build();
    let e = BridgeError::from(p.server_copy("account:1", b"d", b"copy", &plain).await.unwrap_err());
    assert_eq!(e.netvfs_name(), Some("IsADirectory"));
    p.server_copy("account:1", b"d", b"copy", &OptsBuilder::new().bool("recursive", true).build())
        .await
        .unwrap();
    assert_eq!(fake.file("account:1", b"copy/f").unwrap(), b"x");
}

#[tokio::test]
async fn a_listing_can_be_canceled() {
    let (fake, conn, mut signals) = setup().await;
    for i in 0..20 {
        fake.put_file("account:1", format!("d/f{i}").as_bytes(), b"x");
    }
    fake.set_latency(Duration::from_millis(30));
    let req = conn.proxy().list("account:1", b"d", "", 1).await.unwrap();
    conn.proxy().cancel(req).await.unwrap();
    let mut batches = 0;
    loop {
        match next_signal(&mut signals).await {
            Signal::ListBatch { .. } => batches += 1,
            Signal::ListDone { error, .. } => {
                assert_eq!(error, "Canceled");
                break;
            }
            _ => {}
        }
    }
    assert!(batches < 20, "stopped early after {batches} batches");
    conn.proxy().cancel(req).await.unwrap();
    let e = BridgeError::from(conn.proxy().cancel(999).await.unwrap_err());
    assert_eq!(e.netvfs_name(), Some("NotFound"));
}

#[tokio::test]
async fn discovery_results_arrive_as_signals() {
    let (fake, conn, mut signals) = setup().await;
    let server = WireNearby { name: "NAS".into(), provider: "smb".into(), host: "nas".into(), port: 445 };
    fake.set_nearby(vec![server.clone()]).await;
    conn.proxy().discover(true).await.unwrap();
    loop {
        if let Signal::NearbyChanged(list) = next_signal(&mut signals).await {
            assert_eq!(list, vec![server]);
            break;
        }
    }
}

async fn levels(conn: &Connection) -> Vec<(String, String)> {
    let locations = conn.proxy().list_locations().await.unwrap();
    locations
        .into_iter()
        .map(|l| (l.id, l.info.get("access").and_then(|v| value_str(v)).expect("an access")))
        .collect()
}

#[tokio::test]
async fn consent_changes_as_in_the_bridge() {
    use netvfs_bridge_proto::access::Level;
    use netvfs_bridge_proto::fake::Consent;
    let fake = FakeBridge::new();
    fake.set_consent(Consent::Unknown).await;
    fake.add_account(1, "fake", "Fake 1", "fake.example").await;
    fake.add_account(2, "fake", "Fake 2", "other.example").await;
    let conn = fake.connect().await.unwrap();
    let mut signals = conn.signals();
    conn.proxy().hello("test").await.unwrap();
    assert_eq!(conn.proxy().get_consent().await.unwrap(), "unknown");
    assert!(conn.proxy().list_locations().await.unwrap().is_empty());
    fake.set_consent(Consent::Allowed(Level::Read)).await;
    assert!(matches!(next_signal(&mut signals).await, Signal::ConsentChanged(c) if c == "decided"));
    assert!(matches!(next_signal(&mut signals).await, Signal::LocationsChanged));
    let read = |id: &str| (id.to_owned(), "read".to_owned());
    assert_eq!(levels(&conn).await, [read("account:1"), read("account:2")]);
    fake.set_access("account:2", Some(Level::Full)).await;
    assert!(matches!(next_signal(&mut signals).await, Signal::LocationsChanged), "widening keeps clients");
    assert_eq!(levels(&conn).await, [read("account:1"), ("account:2".to_owned(), "full".to_owned())]);
    fake.set_access("account:1", None).await;
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(Ok(_)) = signals.next().await {}
    });
    assert!(ended.await.is_ok(), "narrowing disconnects");
    let again = fake.connect().await.unwrap();
    again.proxy().hello("test").await.unwrap();
    assert_eq!(levels(&again).await, [("account:2".to_owned(), "full".to_owned())]);
    let stat = again.proxy().stat("account:1", b"", true, "").await.unwrap_err();
    let detail = match BridgeError::from(stat) {
        BridgeError::Remote { detail, .. } => detail,
        other => panic!("{other:?}"),
    };
    assert_eq!(detail.as_deref(), Some("denied"));
}

#[tokio::test]
async fn failures_can_start_later_and_repeat() {
    use netvfs_bridge_proto::fake::Failure;
    let (fake, conn, _signals) = setup().await;
    fake.fail(Failure::new("GetConsent", "Locked", "busy").after(1).times(2));
    let p = conn.proxy();
    assert_eq!(p.get_consent().await.unwrap(), "decided", "the first call is spared");
    p.get_consent().await.unwrap_err();
    p.get_consent().await.unwrap_err();
    assert_eq!(p.get_consent().await.unwrap(), "decided", "and then it is over");
    fake.fail(Failure::new("*", "Locked", "everything"));
    p.get_consent().await.unwrap_err();
    fake.clear_failures();
    p.get_consent().await.unwrap();
}

async fn put(
    conn: &Connection,
    signals: &mut SignalStream,
    path: &[u8],
    content: &[u8],
    opts: &Opts,
) -> String {
    let file = tempfile_with(content);
    match conn.proxy().upload("account:1", path, Fd::from(file.as_fd()), opts).await {
        Ok(job) => finish(signals, job).await.1,
        Err(e) => BridgeError::from(e).netvfs_name().unwrap_or_default().to_owned(),
    }
}

fn tempfile_with(content: &[u8]) -> std::fs::File {
    let path = std::env::temp_dir().join(format!("fake-put-{}-{}", std::process::id(), rand_suffix()));
    std::fs::write(&path, content).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    file
}

fn rand_suffix() -> u64 {
    use std::hash::{BuildHasher as _, RandomState};
    RandomState::new().hash_one(std::time::SystemTime::now())
}

fn detail<T: std::fmt::Debug>(result: zbus::Result<T>) -> Option<String> {
    match BridgeError::from(result.unwrap_err()) {
        BridgeError::Remote { detail, .. } => detail,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn add_only_keeps_what_the_app_added() {
    use netvfs_bridge_proto::access::Level;
    use netvfs_bridge_proto::fake::{Consent, JobFailure};
    let fake = FakeBridge::new();
    fake.set_consent(Consent::Allowed(Level::Add)).await;
    fake.add_account(1, "fake", "Fake 1", "fake.example").await;
    let conn = fake.connect().await.unwrap();
    let mut signals = conn.signals();
    conn.proxy().hello("test").await.unwrap();
    fake.put_file("account:1", b"in/a.txt", b"hello");
    fake.put_dir("account:1", b"in/sub");
    let p = conn.proxy();
    let add = Some("add".to_owned());
    let req = p.list("account:1", b"in", "", 0).await.unwrap();
    let names = loop {
        if let Signal::ListBatch { req: r, entries } = next_signal(&mut signals).await {
            assert_eq!(r, req);
            break entries.into_iter().map(|e| e.name).collect::<Vec<_>>();
        }
    };
    assert_eq!(names, [b"sub".to_vec()]);
    assert_eq!(detail(p.stat("account:1", b"in/a.txt", true, "").await), add);
    assert_eq!(detail(p.open_read("account:1", b"in/a.txt", "").await), add);
    let create = OptsBuilder::new().build();
    assert_eq!(put(&conn, &mut signals, b"in/.n.part", b"mine", &create).await, "");
    let (handle, size) = p.open_read("account:1", b"in/.n.part", "").await.unwrap();
    assert_eq!(size, 4);
    p.close(handle).await.unwrap();
    p.rename("account:1", b"in/.n.part", b"in/n.txt", false).await.unwrap();
    assert_eq!(detail(p.stat("account:1", b"in/n.txt", true, "").await), add, "renamed: no longer the app's");
    assert_eq!(put(&conn, &mut signals, b"in/a.txt", b"x", &create).await, "AlreadyExists");
    let truncate = OptsBuilder::new().str("disposition", "truncate").build();
    assert_eq!(put(&conn, &mut signals, b"in/a.txt", b"x", &truncate).await, "PermissionDenied");
    assert_eq!(fake.file("account:1", b"in/a.txt").unwrap(), b"hello");
    fake.fail_job(JobFailure::new("Upload", 0, "ConnectionLost", "cut"));
    assert_eq!(put(&conn, &mut signals, b"in/.cut.part", b"abc", &create).await, "ConnectionLost");
    assert_eq!(
        put(&conn, &mut signals, b"in/.cut.part", b"abc", &truncate).await,
        "",
        "a cut upload stays the app's"
    );
    p.remove_file("account:1", b"in/.cut.part").await.unwrap();
    assert!(!fake.exists("account:1", b"in/.cut.part"));
    assert_eq!(detail(p.remove_file("account:1", b"in/a.txt").await), add);
    assert_eq!(
        BridgeError::from(p.remove_file("account:1", b"in/gone").await.unwrap_err()).netvfs_name(),
        Some("NotFound")
    );
    let walk = p.walk("account:1", b"in", &OptsBuilder::new().build()).await.unwrap();
    let (paths, error, _) = finish(&mut signals, walk).await;
    assert_eq!((paths, error.as_str()), (vec![b"in/sub".to_vec()], ""));
}

async fn replace(
    conn: &Connection,
    signals: &mut SignalStream,
    content: &[u8],
    opts: &Opts,
) -> (String, HashMap<String, OwnedVariant>) {
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(content).unwrap();
    drop(writer);
    let job = conn.proxy().upload("account:1", b"doc", Fd::from(reader.as_fd()), opts).await.unwrap();
    loop {
        if let Signal::JobFinished { job: j, error, extra, .. } = next_signal(signals).await {
            assert_eq!(j, job);
            return (error, extra);
        }
    }
}

fn number(extra: &HashMap<String, OwnedVariant>, key: &str) -> Option<i64> {
    extra.get(key).and_then(|v| value_i64(v))
}

fn text(extra: &HashMap<String, OwnedVariant>, key: &str) -> Option<String> {
    extra.get(key).and_then(|v| value_str(v))
}

async fn seen(conn: &Connection) -> OptsBuilder {
    let now = conn.proxy().stat("account:1", b"doc", false, "").await.unwrap();
    let known = OptsBuilder::new().str("disposition", "truncate");
    let known = known.bytes("ifEtag", &now.etag).int("ifMtimeMs", now.mtime_ms).int("ifSize", now.size);
    known.int("size", 5)
}

#[tokio::test]
async fn a_known_version_is_replaced_and_the_new_one_told() {
    let (fake, conn, mut signals) = setup().await;
    for etags in [false, true] {
        fake.set_deep_etags("account:1", etags);
        fake.put_file("account:1", b"doc", b"old");
        let known = seen(&conn).await.int("mtimeMs", T0 + 5000).build();
        let (error, extra) = replace(&conn, &mut signals, b"newer", &known).await;
        assert_eq!(error, "");
        assert_eq!(fake.file("account:1", b"doc").unwrap(), b"newer");
        let now = conn.proxy().stat("account:1", b"doc", false, "").await.unwrap();
        assert_eq!((now.size, now.mtime_ms, now.etag.is_empty()), (5, T0 + 5000, !etags));
        assert_eq!(number(&extra, "bytes"), Some(5));
        assert_eq!((number(&extra, "size"), number(&extra, "mtimeMs")), (Some(5), Some(T0 + 5000)));
        assert_eq!(extra.get("etag").and_then(|v| value_bytes(v)), etags.then_some(now.etag));

        let (error, extra) = replace(&conn, &mut signals, b"third", &known).await;
        assert_eq!((error.as_str(), text(&extra, "detail").as_deref()), ("TargetChanged", Some("changed")));
        assert_eq!(fake.file("account:1", b"doc").unwrap(), b"newer");
    }
}

#[tokio::test]
async fn a_known_version_stays_where_it_cannot_be_replaced_in_one_step() {
    let (fake, conn, mut signals) = setup().await;
    for (flag, error) in [("Symlinks", "Unsupported"), ("AtomicReplace", ""), ("ConditionalReplace", "")] {
        fake.set_capabilities("account:1", &[flag], &[], 255);
        fake.put_file("account:1", b"doc", b"old");
        let known = seen(&conn).await.build();
        assert_eq!(replace(&conn, &mut signals, b"newer", &known).await.0, error, "{flag}");
        let left: &[u8] = if error.is_empty() { b"newer" } else { b"old" };
        assert_eq!(fake.file("account:1", b"doc").unwrap(), left, "{flag}");
    }
}

#[tokio::test]
async fn a_weak_etag_is_the_same_version_as_its_strong_one() {
    let (fake, conn, mut signals) = setup().await;
    fake.set_deep_etags("account:1", true);
    fake.put_file("account:1", b"doc", b"old");
    let now = conn.proxy().stat("account:1", b"doc", false, "").await.unwrap();
    let weak = [b"W/", now.etag.as_slice()].concat();
    let known = OptsBuilder::new().str("disposition", "truncate").bytes("ifEtag", &weak);
    let known = known.int("size", 5).build();
    assert_eq!(replace(&conn, &mut signals, b"newer", &known).await.0, "");
}

#[tokio::test]
async fn a_file_that_changes_during_the_upload_stays_as_it_is() {
    let (fake, conn, mut signals) = setup().await;
    for (theirs, detail) in [(Some(b"theirs"), "changed"), (None, "deleted")] {
        fake.put_file("account:1", b"doc", b"old");
        let known = seen(&conn).await.build();
        let (reader, mut writer) = std::io::pipe().unwrap();
        writer.write_all(b"new").unwrap();
        let job = conn.proxy().upload("account:1", b"doc", Fd::from(reader.as_fd()), &known).await.unwrap();
        while !matches!(next_signal(&mut signals).await, Signal::JobProgress { .. }) {}
        match theirs {
            Some(data) => fake.put_file("account:1", b"doc", data),
            None => conn.proxy().remove_file("account:1", b"doc").await.unwrap(),
        }
        writer.write_all(b"er").unwrap();
        let (error, extra) = loop {
            if let Signal::JobFinished { job: j, error, extra, .. } = next_signal(&mut signals).await {
                assert_eq!(j, job);
                break (error, extra);
            }
        };
        assert_eq!((error.as_str(), text(&extra, "detail").as_deref()), ("TargetChanged", Some(detail)));
        assert_eq!(fake.file("account:1", b"doc"), theirs.map(|t| t.to_vec()), "{detail}");
    }
}

#[tokio::test]
async fn after_a_lost_connection_the_version_tells_whether_the_replacement_landed() {
    let (fake, conn, mut signals) = setup().await;
    let cut = |bytes| JobFailure::new("Upload", bytes, "ConnectionLost", "cut");
    for (failure, told, landed) in
        [(cut(0), false, false), (cut(5), true, false), (cut(5).landed(), true, true)]
    {
        fake.put_file("account:1", b"doc", b"old");
        let known = seen(&conn).await.int("mtimeMs", T0 + 5000).build();
        fake.fail_job(failure);
        let (error, extra) = replace(&conn, &mut signals, b"newer", &known).await;
        assert_eq!(error, "ConnectionLost");
        let version = told.then_some((5, T0 + 5000));
        assert_eq!(number(&extra, "size").zip(number(&extra, "mtimeMs")), version);
        let now = fake.file("account:1", b"doc").unwrap();
        assert_eq!(now, if landed { &b"newer"[..] } else { b"old" });
    }
}

#[tokio::test]
async fn a_landed_upload_without_a_version_fails_too() {
    let (fake, conn, mut signals) = setup().await;
    fake.fail_job(JobFailure::new("Upload", 0, "ConnectionLost", "cut").landed());
    let (error, _) = replace(&conn, &mut signals, b"new", &OptsBuilder::new().build()).await;
    assert_eq!(error, "ConnectionLost");
    assert_eq!(fake.file("account:1", b"doc").unwrap(), b"new");
}

#[tokio::test]
async fn links_and_folders_are_not_replaced() {
    let (fake, conn, _signals) = setup().await;
    let mut signals = conn.signals();
    fake.put_file("account:1", b"target", b"old");
    conn.proxy().make_symlink("account:1", b"target", b"doc").await.unwrap();
    let known = seen(&conn).await.int("ifMtimeMs", T0).build();
    assert_eq!(replace(&conn, &mut signals, b"newer", &known).await.0, "Unsupported");
    assert_eq!(fake.file("account:1", b"target").unwrap(), b"old");
    conn.proxy().remove_file("account:1", b"doc").await.unwrap();
    fake.put_dir("account:1", b"doc");
    assert_eq!(replace(&conn, &mut signals, b"newer", &known).await.0, "TargetChanged");
}

#[tokio::test]
async fn a_pipe_that_ends_early_leaves_the_old_version() {
    let (fake, conn, mut signals) = setup().await;
    fake.put_file("account:1", b"doc", b"old");
    let known = seen(&conn).await;
    let (error, extra) = replace(&conn, &mut signals, b"new", &known.build()).await;
    assert_eq!((error.as_str(), number(&extra, "size")), ("Internal", None));
    let endless = seen(&conn).await.int("size", -1).build();
    let (reader, _writer) = std::io::pipe().unwrap();
    let e = conn.proxy().upload("account:1", b"doc", Fd::from(reader.as_fd()), &endless).await.unwrap_err();
    assert!(matches!(BridgeError::from(e), BridgeError::InvalidArgs(_)));
    assert_eq!(fake.file("account:1", b"doc").unwrap(), b"old");
}

#[tokio::test]
async fn an_older_bridge_refuses_a_version_it_does_not_know() {
    let (fake, conn, _signals) = setup().await;
    fake.set_features(Some(&["check", "search"]));
    fake.put_file("account:1", b"doc", b"old");
    let known = seen(&conn).await.build();
    let (reader, _writer) = std::io::pipe().unwrap();
    let e = conn.proxy().upload("account:1", b"doc", Fd::from(reader.as_fd()), &known).await.unwrap_err();
    assert!(matches!(BridgeError::from(e), BridgeError::InvalidArgs(_)));
    assert_eq!(fake.file("account:1", b"doc").unwrap(), b"old");
}

async fn until(what: &str, done: impl FnMut() -> bool) {
    wait::eventually(what, done).await;
}

fn too_many(e: zbus::Error) -> (String, Option<u64>) {
    match BridgeError::from(e) {
        BridgeError::Remote { name, retry_after_ms, .. } => (name, retry_after_ms),
        other => panic!("{other:?}"),
    }
}

fn refusal<T: std::fmt::Debug>(r: zbus::Result<T>) -> String {
    match BridgeError::from(r.unwrap_err()) {
        BridgeError::Remote { name, message, retry_after_ms: Some(RETRY_AFTER_MS), .. }
            if name == "org.netvfs.Error.TooManyConnections" =>
        {
            message
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ninth_job_is_refused_until_one_of_eight_ends() {
    let (fake, conn, mut signals) = setup().await;
    let mut writers = Vec::new();
    let mut jobs = Vec::new();
    for n in 0..MAX_JOBS {
        let (reader, writer) = std::io::pipe().unwrap();
        let path = format!("up{n}");
        jobs.push(
            conn.proxy()
                .upload("account:1", path.as_bytes(), Fd::from(reader.as_fd()), &OptsBuilder::new().build())
                .await
                .unwrap(),
        );
        writers.push(writer);
    }
    assert_eq!(fake.running_jobs(), MAX_JOBS);
    let (reader, writer) = std::io::pipe().unwrap();
    let no_opts = OptsBuilder::new().build();
    let over = conn.proxy().upload("account:1", b"over", Fd::from(reader.as_fd()), &no_opts).await;
    let (name, retry) = too_many(over.unwrap_err());
    assert_eq!((name.as_str(), retry), ("org.netvfs.Error.TooManyConnections", Some(RETRY_AFTER_MS)));
    let check = [WireCheckItem { path: b"up0".to_vec(), etag: Vec::new(), mtime_ms: -1 }];
    let (name, _) = too_many(conn.proxy().check("account:1", &check, "").await.unwrap_err());
    assert_eq!(name, "org.netvfs.Error.TooManyConnections");
    let p = conn.proxy();
    let jobs_full = "Too many running jobs";
    assert_eq!(refusal(p.download("account:1", b"up0", Fd::from(writer.as_fd()), &no_opts).await), jobs_full);
    assert_eq!(refusal(p.copy_across("account:1", b"up0", "account:2", b"c", &no_opts).await), jobs_full);
    assert_eq!(refusal(p.remove_tree("account:1", b"up0").await), jobs_full);
    assert_eq!(refusal(p.walk("account:1", b"", &no_opts).await), jobs_full);
    assert_eq!(refusal(p.search("account:1", b"", "up", &no_opts).await), jobs_full);
    drop(writers.remove(0));
    let (_, error, _) = finish(&mut signals, jobs[0]).await;
    assert_eq!(error, "");
    let walk = conn.proxy().walk("account:1", b"", &OptsBuilder::new().build()).await.unwrap();
    let (_, error, _) = finish(&mut signals, walk).await;
    assert_eq!(error, "");
    drop(writers);
    until("all jobs ending", || fake.running_jobs() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_beyond_64_in_flight_is_refused() {
    let (fake, conn, signals) = setup().await;
    drop(signals);
    fake.put_file("account:1", b"f", b"x");
    fake.hold_calls(true);
    let mut pending = Vec::new();
    for _ in 0..MAX_REQUESTS {
        let proxy = conn.proxy().clone();
        pending.push(tokio::spawn(async move { proxy.stat("account:1", b"f", true, "").await }));
    }
    until("64 requests in flight", || fake.active_requests() == MAX_REQUESTS).await;
    let refused = ("org.netvfs.Error.TooManyConnections".to_owned(), Some(RETRY_AFTER_MS));
    assert_eq!(too_many(conn.proxy().stat("account:1", b"f", true, "").await.unwrap_err()), refused);
    assert_eq!(too_many(conn.proxy().list("account:1", b"", "", 0).await.unwrap_err()), refused, "List");
    fake.hold_calls(false);
    for p in pending {
        p.await.unwrap().unwrap();
    }
    assert_eq!(fake.active_requests(), 0);
    conn.proxy().stat("account:1", b"f", true, "").await.unwrap();
    conn.proxy().list("account:1", b"", "", 0).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_files_stop_at_16_for_all_clients_and_free_when_one_leaves() {
    let (fake, conn, signals) = setup().await;
    drop(signals);
    fake.put_file("account:1", b"f", b"x");
    for _ in 0..MAX_HANDLES {
        conn.proxy().open_read("account:1", b"f", "").await.unwrap();
    }
    let other = fake.connect().await.unwrap();
    other.proxy().hello("other").await.unwrap();
    assert_eq!(refusal(other.proxy().open_read("account:1", b"f", "").await), "Too many open files");
    assert_eq!(fake.session_count(), 2);
    drop(conn);
    until("the first client is gone", || fake.session_count() == 1).await;
    other.proxy().open_read("account:1", b"f", "").await.unwrap();
}

#[tokio::test]
async fn read_handles_answer_connection_lost_after_the_server_connections_are_lost() {
    let (fake, conn, _signals) = setup().await;
    fake.put_file("account:1", b"v.bin", b"0123456789");
    let p = conn.proxy();
    let (lost, _) = p.open_read("account:1", b"v.bin", "").await.unwrap();
    assert_eq!(p.read(lost, 0, 2).await.unwrap().0, b"01");
    fake.lose_server_connections();
    let name = |e: zbus::Error| BridgeError::from(e).netvfs_name().map(str::to_owned);
    assert_eq!(name(p.read(lost, 3, 4).await.unwrap_err()).as_deref(), Some("ConnectionLost"));
    assert_eq!(name(p.read_ahead(lost, 0, 4).await.unwrap_err()).as_deref(), Some("ConnectionLost"));
    let (fresh, _) = p.open_read("account:1", b"v.bin", "").await.unwrap();
    assert_eq!(p.read(fresh, 3, 4).await.unwrap().0, b"3456");
    assert_eq!(fake.open_handles(), 2);
    p.close(lost).await.unwrap();
    assert_eq!(fake.open_handles(), 1);
    assert_eq!(name(p.read(lost, 0, 1).await.unwrap_err()).as_deref(), Some("NotFound"));
    assert_eq!(p.read(fresh, 8, 4).await.unwrap().0, b"89");
}

#[tokio::test]
async fn a_special_file_lists_as_special_and_refuses_to_open_download_or_checksum() {
    use netvfs_bridge_proto::entry_kind;
    let (fake, conn, mut signals) = setup().await;
    fake.put_special("account:1", b"sp/fifo");
    fake.put_symlink("account:1", b"sp/ln", b"fifo");
    let p = conn.proxy();
    let fifo = p.stat("account:1", b"sp/fifo", false, "").await.unwrap();
    assert_eq!((fifo.kind, fifo.size), (entry_kind::SPECIAL, 0));
    let ln = p.stat("account:1", b"sp/ln", false, "").await.unwrap();
    assert_eq!((ln.kind, ln.target_kind), (entry_kind::SYMLINK, entry_kind::SPECIAL));
    assert_eq!(p.stat("account:1", b"sp/ln", true, "").await.unwrap().kind, entry_kind::SPECIAL);
    let refused = |e: zbus::Error| match BridgeError::from(e) {
        BridgeError::Remote { name, message, .. } => (name, message),
        other => panic!("{other:?}"),
    };
    let unsupported =
        ("org.netvfs.Error.Unsupported".to_owned(), "A special file, which can't be opened".to_owned());
    for path in [&b"sp/fifo"[..], b"sp/ln"] {
        assert_eq!(refused(p.open_read("account:1", path, "").await.unwrap_err()), unsupported);
        assert_eq!(refused(p.checksum("account:1", path, "sha256").await.unwrap_err()), unsupported);
    }
    let dst = tempfile_with(b"");
    let job = p.download("account:1", b"sp/fifo", Fd::from(dst.as_fd()), &Opts::new()).await.unwrap();
    assert_eq!(finish(&mut signals, job).await.1, "Unsupported");
}

#[tokio::test]
async fn copies_across_skip_special_files_and_server_copies_refuse_them() {
    let (fake, conn, mut signals) = setup().await;
    fake.put_file("account:1", b"src/a", b"12");
    fake.put_special("account:1", b"src/fifo");
    fake.put_dir("account:2", b"dst");
    let p = conn.proxy();
    let recursive = OptsBuilder::new().bool("recursive", true).build();
    let job = p.copy_across("account:1", b"src", "account:2", b"dst/copy", &recursive).await.unwrap();
    assert_eq!(finish(&mut signals, job).await.1, "Unsupported");
    assert_eq!(fake.file("account:2", b"dst/copy/a").unwrap(), b"12");
    assert!(!fake.exists("account:2", b"dst/copy/fifo"));
    let job = p.copy_across("account:1", b"src/fifo", "account:2", b"dst/fifo", &recursive).await.unwrap();
    assert_eq!(finish(&mut signals, job).await.1, "Unsupported");
    assert!(!fake.exists("account:2", b"dst/fifo"));
    let e = BridgeError::from(p.server_copy("account:1", b"src", b"copy", &recursive).await.unwrap_err());
    assert_eq!(e.netvfs_name(), Some("Unsupported"));
    assert!(!fake.exists("account:1", b"copy"));
    let e = BridgeError::from(p.server_copy("account:1", b"src/fifo", b"f2", &recursive).await.unwrap_err());
    assert_eq!(e.netvfs_name(), Some("Unsupported"));
    assert!(!fake.exists("account:1", b"f2"));
}

#[tokio::test]
async fn check_records_the_lane_it_was_asked_on() {
    let (fake, conn, mut signals) = setup().await;
    fake.put_dir("account:1", b"t");
    let item = WireCheckItem { path: b"t".to_vec(), etag: Vec::new(), mtime_ms: -1 };
    let job = conn.proxy().check("account:1", &[item], "interactive").await.unwrap();
    assert_eq!(finish(&mut signals, job).await.1, "");
    assert_eq!(fake.calls_of("Check")[0].lane, "interactive");
}

#[tokio::test]
async fn read_handles_are_refused_where_the_location_has_none() {
    let (fake, conn, _signals) = setup().await;
    fake.put_file("account:1", b"f", b"x");
    fake.set_capabilities("account:1", &["Search"], &[], -1);
    let e = BridgeError::from(conn.proxy().open_read("account:1", b"f", "").await.unwrap_err());
    assert_eq!(e.netvfs_name(), Some("Unsupported"));
    fake.set_capabilities("account:1", &["ReadHandles"], &[], -1);
    conn.proxy().open_read("account:1", b"f", "").await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_narrowing_tells_locations_changed_and_answers_calls_before_it_disconnects() {
    use netvfs_bridge_proto::access::Level;
    let (fake, conn, mut signals) = setup().await;
    fake.stall_narrowing(Duration::from_secs(2));
    let narrowing = tokio::spawn({
        let fake = fake.clone();
        async move { fake.set_access("account:1", Some(Level::Read)).await }
    });
    assert!(matches!(next_signal(&mut signals).await, Signal::LocationsChanged));
    assert_eq!(fake.session_count(), 1);
    let read = levels(&conn).await;
    assert_eq!(read[0], ("account:1".to_owned(), "read".to_owned()));
    narrowing.await.unwrap();
    assert_eq!(fake.session_count(), 0);
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(Ok(_)) = signals.next().await {}
    });
    assert!(ended.await.is_ok(), "the narrowing disconnects in the end");
}

#[tokio::test]
async fn cancels_that_stop_a_running_job_are_counted() {
    let (fake, conn, mut signals) = setup().await;
    fake.put_dir("account:1", b"t");
    fake.set_latency(Duration::from_millis(200));
    let items = vec![known(b"t", b"", -1); 200];
    let job = conn.proxy().check("account:1", &items, "").await.unwrap();
    assert_eq!(fake.jobs_canceled(), 0);
    conn.proxy().cancel(job).await.unwrap();
    assert_eq!(fake.jobs_canceled(), 1);
    assert_eq!(checked(&mut signals, job).await.1, "Canceled");
    fake.set_latency(Duration::ZERO);
    conn.proxy().cancel(job).await.unwrap();
    assert!(conn.proxy().cancel(999).await.is_err());
    assert_eq!(fake.jobs_canceled(), 1, "a finished or unknown job is no stopped job");
}
