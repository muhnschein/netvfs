// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "fake")]

use futures_lite::StreamExt as _;
use netvfs_bridge_proto::fake::{Failure, FakeBridge};
use netvfs_bridge_proto::limits::{MAX_CALL_BODY, MAX_CHECK_ITEMS};
use netvfs_bridge_proto::{BridgeError, OptsBuilder, Signal, SignalStream, WireCheckItem, connect};
use std::time::Duration;

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("netvfs-bridge-proto-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

async fn fake_with_account() -> FakeBridge {
    let fake = FakeBridge::new();
    fake.add_account(1, "fake", "Fake 1", "fake.example").await;
    fake
}

async fn hello(conn: &netvfs_bridge_proto::Connection) {
    conn.proxy().hello("test").await.unwrap();
}

async fn next_signal(signals: &mut SignalStream) -> Signal {
    tokio::time::timeout(Duration::from_secs(5), signals.next())
        .await
        .expect("no signal within five seconds")
        .expect("the stream ended")
        .unwrap()
}

#[tokio::test]
async fn connects_to_a_socket_path_without_a_bus() {
    let dir = TempDir::new("socket-path");
    let path = dir.0.join("netvfs/bridge.sock");
    let fake = fake_with_account().await;
    let _listener = fake.listen(&path).unwrap();
    let conn = connect(&path).await.unwrap();
    let version = conn.proxy().hello("test").await.unwrap();
    assert_eq!(version, "0.2.0-fake");
    let locations = conn.proxy().list_locations().await.unwrap();
    assert_eq!(locations.len(), 1);
    assert_eq!((locations[0].id.as_str(), locations[0].provider.as_str()), ("account:1", "fake"));
}

#[tokio::test]
async fn a_missing_socket_is_a_disconnect() {
    let dir = TempDir::new("missing-socket");
    let e = connect(&dir.0.join("none.sock")).await.err().unwrap();
    assert!(matches!(e, BridgeError::Disconnected(_)), "{e:?}");
}

#[tokio::test]
async fn errors_carry_name_message_detail_and_retry_hint() {
    let fake = fake_with_account().await;
    fake.put_file("account:1", b"f", b"x");
    let conn = fake.connect().await.unwrap();
    hello(&conn).await;

    fake.fail(Failure::new("Stat", "RateLimited", "slow down").detail("HTTP 429").retry_after(1500).times(1));
    let e = BridgeError::from(conn.proxy().stat("account:1", b"f", true, "").await.unwrap_err());
    match e {
        BridgeError::Remote { name, message, detail, retry_after_ms } => {
            assert_eq!(name, "org.netvfs.Error.RateLimited");
            assert_eq!(message, "slow down");
            assert_eq!(detail.as_deref(), Some("HTTP 429"));
            assert_eq!(retry_after_ms, Some(1500));
        }
        other => panic!("unexpected {other:?}"),
    }

    let e = BridgeError::from(conn.proxy().stat("account:1", b"missing", true, "").await.unwrap_err());
    assert_eq!(e.netvfs_name(), Some("NotFound"));
    match e {
        BridgeError::Remote { detail, retry_after_ms, .. } => {
            assert_eq!((detail, retry_after_ms), (None, None));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn malformed_calls_are_invalid_args() {
    let fake = fake_with_account().await;
    let conn = fake.connect().await.unwrap();
    hello(&conn).await;
    let p = conn.proxy();
    let invalid = |e: zbus::Error| matches!(BridgeError::from(e), BridgeError::InvalidArgs(_));
    assert!(invalid(p.stat("account:1", b"", true, "fast").await.unwrap_err()));
    assert!(invalid(p.stat("no such", b"", true, "").await.unwrap_err()));
    assert!(invalid(p.list("account:1", b"", "", 513).await.unwrap_err()));
    assert!(invalid(p.read(1, 0, (1 << 20) + 1).await.unwrap_err()));
    assert!(invalid(p.read(1, -1, 1).await.unwrap_err()));
    let bad_opts = OptsBuilder::new().str("owner", "root").build();
    assert!(invalid(p.set_attributes("account:1", b"a", &bad_opts).await.unwrap_err()));
    let e = BridgeError::from(p.stat("account:1", b"a/../b", true, "").await.unwrap_err());
    assert_eq!(e.netvfs_name(), Some("InvalidName"));
}

#[tokio::test]
async fn calls_before_hello_are_refused() {
    let fake = fake_with_account().await;
    let conn = fake.connect().await.unwrap();
    let e = BridgeError::from(conn.proxy().list_locations().await.unwrap_err());
    assert_eq!(e.netvfs_name(), Some("ProtocolError"));
    hello(&conn).await;
    assert_eq!(conn.proxy().list_locations().await.unwrap().len(), 1);
}

#[tokio::test]
async fn listing_signals_arrive_in_order() {
    let fake = fake_with_account().await;
    for name in ["a", "b", "c"] {
        fake.put_file("account:1", name.as_bytes(), b"x");
    }
    let conn = fake.connect().await.unwrap();
    let mut signals = conn.signals();
    hello(&conn).await;
    let req = conn.proxy().list("account:1", b"", "", 1).await.unwrap();
    let mut names = Vec::new();
    loop {
        match next_signal(&mut signals).await {
            Signal::ListBatch { req: r, entries } => {
                assert_eq!(r, req);
                assert_eq!(entries.len(), 1, "batches of one were asked for");
                names.push(entries[0].name.clone());
            }
            Signal::ListDone { req: r, error, .. } => {
                assert_eq!((r, error.as_str()), (req, ""));
                break;
            }
            Signal::LocationsChanged => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(
        names,
        vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()],
        "ListDone came after the last batch"
    );
}

#[tokio::test]
async fn the_signal_stream_ends_when_the_bridge_goes_away() {
    let fake = fake_with_account().await;
    let conn = fake.connect().await.unwrap();
    let mut signals = conn.signals();
    hello(&conn).await;
    fake.disconnect_clients().await;
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match signals.next().await {
                None | Some(Err(_)) => return,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(ended.is_ok(), "the stream never ended");
    assert!(signals.next().await.is_none(), "and stays ended");
    let e = BridgeError::from(conn.proxy().get_consent().await.unwrap_err());
    assert!(matches!(e, BridgeError::Disconnected(_)), "{e:?}");
}

#[tokio::test]
async fn a_connection_debugs_as_its_type() {
    let fake = fake_with_account().await;
    let conn = fake.connect().await.unwrap();
    assert_eq!(format!("{conn:?}"), "Connection");
}

#[tokio::test]
async fn closing_the_connection_ends_it() {
    let fake = fake_with_account().await;
    let conn = fake.connect().await.unwrap();
    hello(&conn).await;
    assert_eq!(conn.proxy().list_locations().await.unwrap().len(), 1);
    conn.close().await;
    let e = BridgeError::from(conn.proxy().list_locations().await.unwrap_err());
    assert!(matches!(e, BridgeError::Disconnected(_)), "{e:?}");
}

async fn state_of(conn: &netvfs_bridge_proto::Connection, loc: &str) -> (String, Option<String>) {
    let locations = conn.proxy().list_locations().await.unwrap();
    let info = &locations.iter().find(|l| l.id == loc).unwrap().info;
    let text = |key: &str| info.get(key).and_then(|v| netvfs_bridge_proto::value_str(v));
    (text("state").unwrap(), text("stateError"))
}

async fn locations_changed(signals: &mut SignalStream) {
    while !matches!(next_signal(signals).await, Signal::LocationsChanged) {}
}

#[tokio::test]
async fn connection_states_follow_use_disconnect_and_the_script() {
    let fake = fake_with_account().await;
    let conn = fake.connect().await.unwrap();
    let mut signals = conn.signals();
    hello(&conn).await;
    let s = |state: &str, error: Option<&str>| (state.to_owned(), error.map(str::to_owned));
    assert_eq!(state_of(&conn, "account:1").await, s("disconnected", None));
    conn.proxy().capabilities("account:1").await.unwrap();
    locations_changed(&mut signals).await;
    assert_eq!(state_of(&conn, "account:1").await, s("connected", None));
    conn.proxy().disconnect("account:1").await.unwrap();
    locations_changed(&mut signals).await;
    assert_eq!(state_of(&conn, "account:1").await, s("disconnected", None));
    fake.set_state("account:1", "failed", Some("AuthFailed")).await;
    locations_changed(&mut signals).await;
    assert_eq!(state_of(&conn, "account:1").await, s("failed", Some("AuthFailed")));
    fake.set_state("account:1", "failed", Some("AuthFailed")).await;
    conn.proxy().stat("account:1", b"", true, "").await.unwrap();
    locations_changed(&mut signals).await;
    assert_eq!(state_of(&conn, "account:1").await, s("connected", None));
    conn.proxy().stat("account:1", b"", true, "").await.unwrap();
    let quiet = tokio::time::timeout(Duration::from_millis(200), signals.next()).await;
    assert!(quiet.is_err(), "{quiet:?}");
}

#[tokio::test]
async fn features_and_the_storage_handoff_need_no_consent() {
    let fake = fake_with_account().await;
    fake.set_consent(netvfs_bridge_proto::fake::Consent::Unknown).await;
    let conn = fake.connect().await.unwrap();
    hello(&conn).await;
    assert_eq!(
        conn.proxy().get_features().await.unwrap(),
        ["storage-settings", "drives", "network", "check", "search", "replace-if-unchanged"]
    );
    conn.proxy().open_storage_settings().await.unwrap();
    assert_eq!(fake.handoffs(), ["storage"]);
    fake.set_features(Some(&[]));
    assert_eq!(conn.proxy().get_features().await.unwrap(), Vec::<String>::new());
    let e = BridgeError::from(conn.proxy().open_storage_settings().await.unwrap_err());
    assert_eq!(e.netvfs_name(), Some("Unsupported"));
    assert_eq!(fake.handoffs(), ["storage"]);
}

#[tokio::test]
async fn a_bridge_without_features_has_no_get_features_method() {
    let fake = fake_with_account().await;
    fake.set_features(None);
    let conn = fake.connect().await.unwrap();
    hello(&conn).await;
    let e = BridgeError::from(conn.proxy().get_features().await.unwrap_err());
    assert!(matches!(e, BridgeError::UnknownMethod(_)), "{e:?}");
    let e = BridgeError::from(conn.proxy().open_storage_settings().await.unwrap_err());
    assert_eq!(e.netvfs_name(), Some("Unsupported"));
}

#[tokio::test]
async fn drives_are_listed_mounted_and_unmounted_without_consent() {
    use netvfs_bridge_proto::fake::FakeDrive;
    use netvfs_bridge_proto::{drive_info, value_i64, value_str};
    let fake = fake_with_account().await;
    fake.set_consent(netvfs_bridge_proto::fake::Consent::Unknown).await;
    let conn = fake.connect().await.unwrap();
    hello(&conn).await;
    let mut signals = conn.signals();
    fake.set_drives(vec![
        FakeDrive::new("mmcblk1p1", "CARD", "sd", 64),
        FakeDrive::new("sda1", "", "usb", 8),
    ])
    .await;
    assert!(changed(&mut signals).await);
    let drives = conn.proxy().list_drives().await.unwrap();
    let ids: Vec<&str> = drives.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids, ["mmcblk1p1", "sda1"]);
    assert_eq!(drives[0].label, "CARD");
    assert_eq!(drives[0].mount_point, b"");
    assert_eq!(value_str(&drives[0].info[drive_info::KIND]).as_deref(), Some("sd"));
    assert_eq!(value_i64(&drives[0].info[drive_info::SIZE]), Some(64));

    assert_eq!(conn.proxy().mount("mmcblk1p1").await.unwrap(), b"/run/media/user/CARD");
    assert!(changed(&mut signals).await);
    assert_eq!(conn.proxy().mount("mmcblk1p1").await.unwrap(), b"/run/media/user/CARD");
    assert_eq!(conn.proxy().mount("sda1").await.unwrap(), b"/run/media/user/sda1");
    conn.proxy().unmount("mmcblk1p1").await.unwrap();
    conn.proxy().unmount("mmcblk1p1").await.unwrap();
    assert_eq!(fake.drives()[0].mount_point, b"");

    let e = BridgeError::from(conn.proxy().mount("sdb1").await.unwrap_err());
    assert_eq!(e.netvfs_name(), Some("NotFound"));
    let e = BridgeError::from(conn.proxy().unmount("../sda1").await.unwrap_err());
    assert!(matches!(e, BridgeError::InvalidArgs(_)), "{e:?}");
}

async fn changed(signals: &mut SignalStream) -> bool {
    tokio::time::timeout(Duration::from_secs(1), async {
        while let Some(signal) = signals.next().await {
            if matches!(signal, Ok(Signal::DrivesChanged)) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

#[tokio::test]
async fn call_bodies_stop_at_the_bridge_limits() {
    let fake = fake_with_account().await;
    let conn = fake.connect().await.unwrap();
    hello(&conn).await;
    let p = conn.proxy();
    let message = |e: zbus::Error| match BridgeError::from(e) {
        BridgeError::InvalidArgs(message) => message,
        other => panic!("{other:?}"),
    };
    let path = [b"/".as_slice(), &[b'a'; 999]].concat();
    let item = |etag: &[u8]| WireCheckItem { path: path.clone(), etag: etag.to_vec(), mtime_ms: -1 };
    let near_cap = vec![item(b""); MAX_CHECK_ITEMS];
    p.check("account:1", &near_cap, "").await.expect("1024 folders with 1000-byte paths");
    let over_cap = vec![item(&[b'e'; 16]); MAX_CHECK_ITEMS];
    assert_eq!(message(p.check("account:1", &over_cap, "").await.unwrap_err()), "Arguments too large");
    let long = vec![b'a'; MAX_CALL_BODY];
    assert_eq!(message(p.stat("account:1", &long, true, "").await.unwrap_err()), "Arguments too large");
}

#[tokio::test]
async fn a_locked_drive_lists_as_luks_with_its_uuid_and_refuses_to_mount() {
    use netvfs_bridge_proto::fake::FakeDrive;
    use netvfs_bridge_proto::{drive_info, value_bool, value_str};
    let fake = fake_with_account().await;
    let conn = fake.connect().await.unwrap();
    hello(&conn).await;
    fake.set_drives(vec![
        FakeDrive::new("mmcblk1p2", "", "sd", 32).with_uuid("5c1e0a4f").locked(),
        FakeDrive::new("sda1", "STICK", "usb", 8).mounted(b"/media/STICK"),
    ])
    .await;
    let drives = conn.proxy().list_drives().await.unwrap();
    let text = |i: usize, key: &str| drives[i].info.get(key).and_then(|v| value_str(v));
    assert_eq!(text(0, drive_info::FS_TYPE).as_deref(), Some("crypto_LUKS"));
    assert_eq!(text(0, drive_info::UUID).as_deref(), Some("5c1e0a4f"));
    assert_eq!(drives[0].info.get(drive_info::LOCKED).and_then(|v| value_bool(v)), Some(true));
    assert_eq!(text(1, drive_info::FS_TYPE).as_deref(), Some("vfat"));
    assert!(
        !drives[1].info.contains_key(drive_info::UUID) && !drives[1].info.contains_key(drive_info::LOCKED)
    );
    assert_eq!(drives[1].mount_point, b"/media/STICK");

    let e = BridgeError::from(conn.proxy().mount("mmcblk1p2").await.unwrap_err());
    assert_eq!(
        (e.netvfs_name(), e.to_string().ends_with("The drive is locked")),
        (Some("Unsupported"), true)
    );
    assert_eq!(fake.drives()[0].mount_point, b"");
}

#[tokio::test]
async fn drives_mount_by_label_then_uuid_then_id_and_their_folder_follows_under_a_mount_root() {
    use netvfs_bridge_proto::fake::FakeDrive;
    let fake = fake_with_account().await;
    let conn = fake.connect().await.unwrap();
    hello(&conn).await;
    fake.set_drives(vec![
        FakeDrive::new("mmcblk1p1", "CARD", "sd", 64).with_uuid("1111-AAAA"),
        FakeDrive::new("sda1", "", "usb", 8).with_uuid("1234-ABCD"),
        FakeDrive::new("sdb1", "", "usb", 8),
    ])
    .await;
    assert_eq!(conn.proxy().mount("sda1").await.unwrap(), b"/run/media/user/1234-ABCD");
    conn.proxy().unmount("sda1").await.unwrap();

    let dir = TempDir::new("mount-root");
    let root = dir.0.join("media");
    fake.set_mount_root(Some(&root));
    for (id, name) in [("mmcblk1p1", "CARD"), ("sda1", "1234-ABCD"), ("sdb1", "sdb1")] {
        let point = conn.proxy().mount(id).await.unwrap();
        assert_eq!(point, root.join(name).as_os_str().as_encoded_bytes(), "{id}");
        assert!(root.join(name).is_dir(), "{id}");
    }
    conn.proxy().unmount("sda1").await.unwrap();
    assert!(!root.join("1234-ABCD").exists());
    assert!(root.join("CARD").is_dir() && root.join("sdb1").is_dir());
}

#[tokio::test]
async fn without_the_drives_feature_drive_calls_are_unknown_methods() {
    use netvfs_bridge_proto::fake::FakeDrive;
    let fake = fake_with_account().await;
    let conn = fake.connect().await.unwrap();
    hello(&conn).await;
    fake.set_drives(vec![FakeDrive::new("sda1", "STICK", "usb", 8)]).await;
    fake.set_features(Some(&["network"]));
    let unknown = |r: zbus::Error| matches!(BridgeError::from(r), BridgeError::UnknownMethod(_));
    assert!(unknown(conn.proxy().list_drives().await.unwrap_err()));
    assert!(unknown(conn.proxy().mount("sda1").await.unwrap_err()));
    assert!(unknown(conn.proxy().unmount("sda1").await.unwrap_err()));
    assert_eq!(fake.drives()[0].mount_point, b"");
    assert_eq!(fake.calls_of("ListDrives").len(), 1);
    fake.set_features(None);
    assert!(unknown(conn.proxy().list_drives().await.unwrap_err()));
    fake.set_features(Some(&["drives"]));
    assert_eq!(conn.proxy().list_drives().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_path_with_a_leading_slash_is_another_entry_than_one_without() {
    let fake = fake_with_account().await;
    fake.put_file("account:1", b"x", b"relative");
    fake.put_file("account:1", b"/x", b"abs");
    let conn = fake.connect().await.unwrap();
    hello(&conn).await;
    let size = async |path: &[u8]| conn.proxy().stat("account:1", path, true, "").await.unwrap().size;
    assert_eq!((size(b"x").await, size(b"/x").await), (8, 3));
    conn.proxy().remove_file("account:1", b"/x").await.unwrap();
    assert_eq!(size(b"x").await, 8);
    let e = BridgeError::from(conn.proxy().stat("account:1", b"/x", true, "").await.unwrap_err());
    assert_eq!(e.netvfs_name(), Some("NotFound"));
}

#[tokio::test]
async fn a_location_list_answers_with_the_locations_as_they_were_when_the_call_came() {
    let fake = fake_with_account().await;
    let conn = fake.connect().await.unwrap();
    hello(&conn).await;
    assert_eq!(fake.location_replies(), 0);
    fake.set_latency(Duration::from_secs(2));
    let late = tokio::spawn({
        let proxy = conn.proxy().clone();
        async move { proxy.list_locations().await.unwrap() }
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        while fake.calls_of("ListLocations").is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("ListLocations never came");
    fake.add_account(2, "fake", "Fake 2", "other.example").await;
    let ids: Vec<String> = late.await.unwrap().into_iter().map(|l| l.id).collect();
    assert_eq!(ids, ["account:1"]);
    assert_eq!(fake.location_replies(), 1);
    fake.set_latency(Duration::ZERO);
    assert_eq!(conn.proxy().list_locations().await.unwrap().len(), 2);
    assert_eq!(fake.location_replies(), 2);
}
