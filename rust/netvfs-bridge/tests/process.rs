// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::arithmetic_side_effects,
    clippy::assertions_on_result_states
)]

use netvfs_bridge::accounts::watch;
use netvfs_bridge::consent::{Choice, Consent, Level};
const FULL: Choice = Choice::Allow(Level::Full);
use netvfs_bridge::consent::ConsentStore;
use netvfs_bridge::testing::{BridgeRun, WAIT, error_name, wait_disconnected, wait_signal};
use netvfs_bridge::testutil::{TestBus, TestChild};
use netvfs_bridge_proto::{ErrorName, Signal};
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

const BRIDGE: &str = env!("CARGO_BIN_EXE_netvfs-bridge");
const HELPER: &str = env!("CARGO_BIN_EXE_netvfs-accounts-fake");
const FFI_VARIABLES: [&str; 2] = ["NETVFS_BRIDGE_FFI", "NETVFS_BACKEND_PATH"];
const EXIT_WAIT: Duration = Duration::from_secs(10);

fn have_ffi() -> bool {
    let missing = FFI_VARIABLES.iter().any(|v| std::env::var_os(v).is_none());
    if missing {
        println!("skipped: {} not set (make check-rust-ffi sets them)", FFI_VARIABLES.join(", "));
    }
    !missing
}

fn run(args: &[&str], ffi: Option<&Path>) -> (Option<i32>, String) {
    let mut run = BridgeRun::bare(Path::new(BRIDGE), "proc-test");
    run.command.args(args).stdout(Stdio::null()).stderr(Stdio::piped());
    if let Some(ffi) = ffi {
        run.command.env("NETVFS_BRIDGE_FFI", ffi);
    }
    let mut child = TestChild::spawn(&mut run.command).unwrap();
    let status = child.wait_timeout(EXIT_WAIT).expect("netvfs-bridge ends");
    let mut stderr = String::new();
    child.child().stderr.take().unwrap().read_to_string(&mut stderr).unwrap();
    (status.code(), stderr)
}

#[test]
fn usage_errors_exit_with_2() {
    for args in
        [&[][..], &["a", "b"], &["--listen", "x"], &["--other", "x", "a"], &["--listen", "x", "a", "b"]]
    {
        let (code, stderr) = run(args, None);
        assert_eq!(code, Some(2), "{args:?}");
        assert_eq!(stderr, "usage: netvfs-bridge [--listen DBUS-ADDRESS] <consumer-id>\n");
    }
}

#[test]
fn an_unknown_consumer_fails() {
    let (code, stderr) = run(&["nobody"], None);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("nobody"), "{stderr}");
    let (code, _) = run(&["Not/Valid"], None);
    assert_eq!(code, Some(1));
}

#[test]
fn a_bad_listen_address_fails() {
    let (code, stderr) = run(&["--listen", "tcp:host=x", "proc-test"], None);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("Cannot listen on tcp:host=x"), "{stderr}");
}

#[test]
fn a_missing_c_abi_fails() {
    let dir = netvfs_bridge::testutil::TempDir::new();
    let socket = format!("unix:path={}", dir.join("bridge.sock").display());
    let (code, stderr) = run(&["--listen", &socket, "proc-test"], Some(&dir.join("missing.so")));
    assert_eq!(code, Some(1));
    assert!(stderr.contains("Cannot load the backends"), "{stderr}");
}

#[test]
fn not_activated_fails() {
    if !have_ffi() {
        return;
    }
    let (code, stderr) = run(&["proc-test"], None);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("not socket-activated"), "{stderr}");
}

fn idle_exit(child: &mut TestChild, since: Instant) -> (Option<i32>, Duration) {
    let status = child.wait_timeout(EXIT_WAIT).expect("no idle exit");
    (status.code(), since.elapsed())
}

async fn no_idle_exit_while_connected(window: Duration) {
    tokio::time::sleep(window).await;
}

#[test]
fn serves_and_exits_when_idle() {
    if !have_ffi() {
        return;
    }
    let mut run = BridgeRun::new(Path::new(BRIDGE), "proc-test");
    run.with_consent(&Consent::all(FULL));
    let mut child = run.spawn();
    let started = Instant::now();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let c = run.client().await;
        c.proxy().hello("process").await.unwrap();
        assert_eq!(c.proxy().get_consent().await.unwrap(), "decided");
        assert!(c.proxy().list_locations().await.unwrap().is_empty());
        no_idle_exit_while_connected(Duration::from_millis(800)).await;
        assert_eq!(c.proxy().get_consent().await.unwrap(), "decided");
        c.close().await;
    });
    let (code, took) = idle_exit(&mut child, started);
    assert_eq!(code, Some(0), "{}", run.log());
    assert!(took >= Duration::from_millis(1200), "{took:?}");
}

#[test]
fn exits_when_idle_without_a_client() {
    if !have_ffi() {
        return;
    }
    let mut run = BridgeRun::new(Path::new(BRIDGE), "proc-test");
    let started = Instant::now();
    let mut child = run.spawn();
    let (code, took) = idle_exit(&mut child, started);
    assert_eq!(code, Some(0), "{}", run.log());
    assert!(took >= Duration::from_millis(500), "{took:?}");
}

#[test]
fn exits_cleanly_with_a_session_bus() {
    if !have_ffi() {
        return;
    }
    let Some(bus) = TestBus::start() else {
        println!("skipped: no dbus-daemon");
        return;
    };
    let mut run = BridgeRun::new(Path::new(BRIDGE), "proc-test");
    run.with_session_bus(bus.address());
    let started = Instant::now();
    let mut child = run.spawn();
    let (code, _) = idle_exit(&mut child, started);
    assert_eq!(code, Some(0), "{}", run.log());
}

#[test]
fn exits_when_idle_after_a_client_vanished() {
    if !have_ffi() {
        return;
    }
    let mut run = BridgeRun::new(Path::new(BRIDGE), "proc-test");
    run.with_consent(&Consent::all(FULL)).with_fake_accounts(Path::new(HELPER));
    let files: Vec<(Vec<u8>, &[u8])> =
        (0..200).map(|i| (format!("/many/f{i:03}").into_bytes(), &b"x"[..])).collect();
    let files: Vec<(&[u8], &[u8])> = files.iter().map(|(p, c)| (p.as_slice(), *c)).collect();
    run.with_files(&files);
    let mut child = run.spawn();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let c = run.client().await;
        c.proxy().hello("process").await.unwrap();
        let mut signals = c.signals();
        let req = c.proxy().list("account:1", b"/many", "", 1).await.unwrap();
        let batch =
            wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::ListBatch { req: r, .. } if *r == req));
        assert!(batch.await.is_some(), "{}", run.log());
    });
    let (code, _) = idle_exit(&mut child, Instant::now());
    assert_eq!(code, Some(0), "{}", run.log());
}

#[test]
fn socket_activation() {
    if !have_ffi() {
        return;
    }
    let mut run = BridgeRun::activated(Path::new(BRIDGE), "proc-test");
    run.with_consent(&Consent::all(FULL)).with_fake_accounts(Path::new(HELPER));
    run.with_files(&[(b"/hello.txt", b"hello")]);
    let mut child = run.spawn();
    let started = Instant::now();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let c = run.client().await;
        assert_eq!(c.proxy().hello("process").await.unwrap(), env!("CARGO_PKG_VERSION"));
        assert_eq!(c.proxy().get_consent().await.unwrap(), "decided");
        let locations = c.proxy().list_locations().await.unwrap();
        assert_eq!(locations.len(), 1, "{locations:?}");
        let l = &locations[0];
        assert_eq!((l.id.as_str(), l.provider.as_str(), l.name.as_str()), ("account:1", "fake", "Fake 1"));
        assert_eq!(String::try_from(l.info["host"].try_clone().unwrap()).unwrap(), "fake.example");
        let entry = c.proxy().stat("account:1", b"/hello.txt", true, "").await.unwrap();
        assert_eq!((entry.name.as_slice(), entry.size), (&b"hello.txt"[..], 5));
        c.close().await;
    });
    let (code, took) = idle_exit(&mut child, started);
    assert_eq!(code, Some(0), "{}", run.log());
    assert!(took >= Duration::from_millis(500), "{took:?}");
    assert!(!run.dir.join("home/.local/share/proc-test").exists());
    assert!(std::fs::read_dir(run.dir.join("home")).unwrap().next().is_none());
}

#[test]
fn account_changes_on_the_session_bus() {
    if !have_ffi() {
        return;
    }
    let Some(bus) = TestBus::start() else {
        println!("skipped: no dbus-daemon");
        return;
    };
    let mut run = BridgeRun::new(Path::new(BRIDGE), "proc-test");
    run.with_consent(&Consent::all(FULL))
        .with_fake_accounts(Path::new(HELPER))
        .with_session_bus(bus.address());
    let _child = run.spawn();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let writer = bus.connect().await;
        let c = run.client().await;
        c.proxy().hello("process").await.unwrap();
        let mut signals = c.signals();
        assert_eq!(c.proxy().list_locations().await.unwrap().len(), 1);
        for id in [2, 3] {
            let mut table = std::fs::OpenOptions::new().append(true).open(run.dir.join("accounts")).unwrap();
            writeln!(table, "account\t{id}\tfake\tFake {id}\tfake.example\t0\tuser\t/\t").unwrap();
            drop(table);
            writer
                .emit_signal(None::<&str>, "/ServiceType/files", watch::INTERFACE, watch::MEMBER, &())
                .await
                .unwrap();
            let changed = wait_signal(&mut signals, WAIT, |s| matches!(s, Signal::LocationsChanged)).await;
            assert!(changed.is_some(), "account {id}: {}", run.log());
            let ids: Vec<String> =
                c.proxy().list_locations().await.unwrap().into_iter().map(|l| l.id).collect();
            assert_eq!(ids.len(), usize::try_from(id).unwrap(), "{ids:?}");
            assert!(ids.contains(&format!("account:{id}")), "{ids:?}");
        }
    });
}

#[test]
fn without_a_consent_watch_a_call_reads_a_narrowing_first_and_is_not_served() {
    if !have_ffi() {
        return;
    }
    let mut run = BridgeRun::new(Path::new(BRIDGE), "proc-test");
    let config = run.dir.join("config");
    let (folder, real, moved) = (config.join("netvfs"), config.join("real"), config.join("moved"));
    std::fs::create_dir_all(&real).unwrap();
    std::os::unix::fs::symlink("real", &folder).unwrap();
    run.with_consent(&Consent::all(FULL)).with_fake_accounts(Path::new(HELPER));
    run.with_files(&[(b"/hello.txt", b"hello")]);
    let plain = run.dir.write("plain", "");
    let point = |target: &Path| {
        let link = config.join("link");
        std::os::unix::fs::symlink(target, &link).unwrap();
        std::fs::rename(&link, &folder).unwrap();
    };
    let _child = run.spawn();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let c = run.client().await;
        c.proxy().hello("process").await.unwrap();
        let mut signals = c.signals();
        c.proxy().stat("account:1", b"/hello.txt", true, "").await.unwrap();

        point(&plain);
        std::fs::rename(&real, &moved).unwrap();
        let end = Instant::now() + WAIT;
        while !run.log().contains("Consent changes") {
            assert!(Instant::now() < end, "the consent watch did not end: {}", run.log());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        std::fs::rename(&moved, &real).unwrap();
        point(Path::new("real"));
        ConsentStore::new(run.consent_file())
            .set_consent("proc-test", &Consent::all(Choice::Allow(Level::ReadAdd)))
            .unwrap();

        let made = c.proxy().make_dir("account:1", b"/made", true).await;
        assert!(made.is_err(), "served at the old level: {}", run.log());
        assert!(wait_disconnected(&mut signals, WAIT).await, "{}", run.log());

        let again = run.client().await;
        again.proxy().hello("process").await.unwrap();
        let stat = again.proxy().stat("account:1", b"/made", true, "").await;
        assert_eq!(
            error_name(&stat).as_deref(),
            Some(ErrorName::NotFound.dbus_name()),
            "the closed session's call made a folder"
        );
        let entry = again.proxy().stat("account:1", b"/hello.txt", true, "").await.unwrap();
        assert_eq!(entry.size, 5);
    });
}
