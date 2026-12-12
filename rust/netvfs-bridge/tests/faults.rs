// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use netvfs_bridge::consent::{Choice, Consent, Level};
use netvfs_bridge::testing::{BridgeRun, WAIT, block_on, wait_signal};
use netvfs_bridge::testutil::TestChild;
use netvfs_bridge_proto::zvariant::Fd;
use netvfs_bridge_proto::{BridgeError, Connection, Opts, Signal, SignalStream, value_bytes};
use netvfs_faults::{Action, Fault, Pace, Proxy, Side};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::net::ToSocketAddrs as _;
use std::os::fd::AsFd as _;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const BRIDGE: &str = env!("CARGO_BIN_EXE_netvfs-bridge");
const HELPER: &str = env!("CARGO_BIN_EXE_netvfs-accounts-fake");
const TABLE: &str = "NETVFS_BRIDGE_FAULTS_ACCOUNTS";
const PASSED_ON: [&str; 2] = ["DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"];
const CLIENT: &str = "faults";
const HANG: Duration = Duration::from_mins(2);
const SIZE: usize = 512 * 1024;
const CUT: u64 = 64 * 1024;
const SLOW: Pace = Pace { chunk: 4096, pause: Duration::from_millis(1) };
const SEED: &str = "seed.bin";
const NEW: &str = "new.bin";
static NEXT: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    List,
    Download,
    Upload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trouble {
    StallThenCancel,
    Reset,
    ResetOnce,
    HalfClose,
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from((i * 31 + i / 251) % 256).unwrap()).collect()
}

fn account(table: &str, provider: &str, proxy: &Proxy) -> (String, std::net::SocketAddr) {
    let rows: Vec<Vec<&str>> = table.lines().map(|line| line.split('\t').collect()).collect();
    let own = rows
        .iter()
        .find(|row| row[0] == "account" && row[2] == provider)
        .unwrap_or_else(|| panic!("no {provider} account in {TABLE}"));
    let id = own[1];
    let port: u16 = own[5].parse().unwrap();
    let port = if port == 0 && provider == "smb" { 445 } else { port };
    let server = (own[4], port).to_socket_addrs().unwrap().next().unwrap();
    let at = proxy.addr();
    let mut text = String::new();
    for row in rows.iter().filter(|row| row.len() > 1 && row[1] == id) {
        let mut row = row.clone();
        let (host, port) = (at.ip().to_string(), at.port().to_string());
        if row[0] == "account" {
            row[4] = &host;
            row[5] = &port;
        }
        text.push_str(&row.join("\t"));
        text.push('\n');
    }
    (text, server)
}

fn name_of<T>(result: zbus::Result<T>) -> String {
    match result {
        Ok(_) => "Ok".to_owned(),
        Err(e) => {
            let error = BridgeError::from(e);
            error.netvfs_name().map_or_else(|| error.to_string(), str::to_owned)
        }
    }
}

fn ended(error: &str) -> String {
    if error.is_empty() { "Ok".to_owned() } else { error.to_owned() }
}

struct Rig {
    run: BridgeRun,
    child: TestChild,
    proxy: Proxy,
    conn: Connection,
    signals: SignalStream,
    loc: String,
    dir: Vec<u8>,
    cut: u64,
    _passive_ports: Option<File>,
}

fn passive_ports_for_one_test_at_a_time(table: &OsStr, provider: &str) -> Option<File> {
    (provider == "ftps").then(|| {
        let turn = File::open(table).unwrap();
        turn.lock().unwrap();
        turn
    })
}

impl Rig {
    async fn start(provider: &str) -> Option<Self> {
        let Some(table) = std::env::var_os(TABLE) else {
            println!("skipped: {TABLE} not set (tests/interop/bridge/run.sh sets it)");
            return None;
        };
        let passive_ports = passive_ports_for_one_test_at_a_time(&table, provider);
        let table = std::fs::read_to_string(table).unwrap();
        let proxy = Proxy::start("127.0.0.1:9".parse().unwrap()).unwrap();
        let (accounts, server) = account(&table, provider, &proxy);
        proxy.retarget(server);
        let mut run = BridgeRun::new(Path::new(BRIDGE), CLIENT);
        run.with_consent(&Consent::all(Choice::Allow(Level::Full)));
        let accounts = run.dir.write("accounts", accounts);
        run.command.env("NETVFS_ACCOUNTS_HELPER", HELPER).env("NETVFS_FAKE_ACCOUNTS", accounts);
        for name in PASSED_ON {
            if let Some(value) = std::env::var_os(name) {
                run.command.env(name, value);
            }
        }
        let child = run.spawn();
        let conn = run.client().await;
        let signals = conn.signals();
        conn.proxy().hello(CLIENT).await.unwrap();
        let locations = conn.proxy().list_locations().await.unwrap();
        assert_eq!(locations.len(), 1, "{locations:?}");
        let loc = locations[0].id.clone();
        let mut dir = locations[0].info.get("path").and_then(|v| value_bytes(v)).unwrap_or_default();
        if !dir.ends_with(b"/") {
            dir.push(b'/');
        }
        let unique = format!("bridge-faults-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        dir.extend_from_slice(unique.as_bytes());
        let cut = if provider == "ftps" { 0 } else { CUT };
        let mut rig = Self { run, child, proxy, conn, signals, loc, dir, cut, _passive_ports: passive_ports };
        assert_eq!(name_of(rig.conn.proxy().make_dir(&rig.loc, &rig.dir, true).await), "Ok");
        assert_eq!(rig.upload(SEED, None).await, "Ok");
        Some(rig)
    }

    fn path(&self, name: &str) -> Vec<u8> {
        let mut path = self.dir.clone();
        path.push(b'/');
        path.extend_from_slice(name.as_bytes());
        path
    }

    async fn trouble(&self, tripped: u64, trouble: Option<Trouble>, id: u32) {
        if trouble == Some(Trouble::StallThenCancel) {
            tokio::time::timeout(HANG, self.proxy.until(|t| t.tripped > tripped))
                .await
                .expect("the stall bites");
            self.conn.proxy().cancel(id).await.unwrap();
        }
    }

    async fn list_done(&mut self, req: u32) -> (String, Vec<String>) {
        let mut names = Vec::new();
        loop {
            let signal = wait_signal(&mut self.signals, HANG, |s| {
                matches!(s, Signal::ListBatch { req: r, .. } | Signal::ListDone { req: r, .. } if *r == req)
            })
            .await
            .expect("the list ends");
            match signal {
                Signal::ListBatch { entries, .. } => {
                    names.extend(entries.into_iter().map(|e| String::from_utf8_lossy(&e.name).into_owned()));
                }
                Signal::ListDone { error, message, .. } => {
                    if !error.is_empty() {
                        println!("list {req}: {error}: {message}");
                    }
                    names.sort();
                    return (ended(&error), names);
                }
                other => panic!("another signal: {other:?}"),
            }
        }
    }

    async fn job_done(&mut self, job: u32) -> String {
        let signal = wait_signal(
            &mut self.signals,
            HANG,
            |s| matches!(s, Signal::JobFinished { job: j, .. } if *j == job),
        )
        .await
        .expect("the job ends");
        let Signal::JobFinished { error, message, extra, .. } = signal else {
            panic!("another signal: {signal:?}")
        };
        if !error.is_empty() {
            println!("job {job}: {error}: {message} {extra:?}");
        }
        ended(&error)
    }

    async fn list(&mut self, trouble: Option<Trouble>) -> (String, Vec<String>) {
        let tripped = self.proxy.totals().tripped;
        match self.conn.proxy().list(&self.loc, &self.dir, "", 64).await {
            Ok(req) => {
                self.trouble(tripped, trouble, req).await;
                self.list_done(req).await
            }
            Err(e) => (name_of::<()>(Err(e)), Vec::new()),
        }
    }

    async fn upload(&mut self, name: &str, trouble: Option<Trouble>) -> String {
        let tripped = self.proxy.totals().tripped;
        let (reader, mut writer) = std::io::pipe().unwrap();
        let feeder = std::thread::spawn(move || {
            writer.write_all(&pattern(SIZE)).ok();
        });
        let started = self
            .conn
            .proxy()
            .upload(&self.loc, &self.path(name), Fd::from(reader.as_fd()), &Opts::default())
            .await;
        drop(reader);
        let end = match started {
            Ok(job) => {
                self.trouble(tripped, trouble, job).await;
                self.job_done(job).await
            }
            Err(e) => name_of::<()>(Err(e)),
        };
        feeder.join().unwrap();
        end
    }

    async fn download(&mut self, name: &str, trouble: Option<Trouble>) -> (String, Vec<u8>) {
        let tripped = self.proxy.totals().tripped;
        let (mut reader, writer) = std::io::pipe().unwrap();
        let collector = std::thread::spawn(move || {
            let mut got = Vec::new();
            reader.read_to_end(&mut got).ok();
            got
        });
        let started = self
            .conn
            .proxy()
            .download(&self.loc, &self.path(name), Fd::from(writer.as_fd()), &Opts::default())
            .await;
        drop(writer);
        let end = match started {
            Ok(job) => {
                self.trouble(tripped, trouble, job).await;
                self.job_done(job).await
            }
            Err(e) => name_of::<()>(Err(e)),
        };
        (end, collector.join().unwrap())
    }

    async fn troubled(&mut self, call: Call, trouble: Trouble) -> String {
        let action = match trouble {
            Trouble::StallThenCancel => Action::Stall,
            Trouble::Reset | Trouble::ResetOnce => Action::Reset,
            Trouble::HalfClose => Action::HalfClose,
        };
        let (side, after) = match call {
            Call::List => (Side::ToServer, 0),
            Call::Download => (Side::ToClient, self.cut),
            Call::Upload => (Side::ToServer, self.cut),
        };
        let before = self.proxy.totals().tripped;
        self.proxy.arm(Fault { side, after, action, every: trouble != Trouble::ResetOnce });
        let end = match call {
            Call::List => self.list(Some(trouble)).await.0,
            Call::Download => {
                let (end, got) = self.download(SEED, Some(trouble)).await;
                assert_eq!(
                    got.len() == SIZE,
                    end == "Ok",
                    "a download is whole exactly when it reports no error"
                );
                assert!(got == pattern(SIZE)[..got.len()], "a troubled download hands out other bytes");
                end
            }
            Call::Upload => self.upload(NEW, Some(trouble)).await,
        };
        assert!(self.proxy.totals().tripped > before, "{call:?}: the fault did not trigger");
        if trouble == Trouble::StallThenCancel {
            let stalled = self.proxy.totals().tripped;
            self.proxy.arm(Fault { side, after: 0, action: Action::Reset, every: true });
            tokio::time::timeout(HANG, self.proxy.until(|t| t.tripped > stalled))
                .await
                .expect("the stalled connection is reset");
        }
        self.proxy.clear();
        let next = name_of(self.conn.proxy().stat(&self.loc, &self.dir, false, "").await);
        let (listed, names) = self.list(None).await;
        assert_eq!(listed, "Ok", "{call:?}: the folder lists after the trouble");
        let mut row = format!("{call:?}: {end}, then {next}");
        for name in names.iter().filter(|name| *name != SEED) {
            let (read, got) = self.download(name, None).await;
            assert_eq!(read, "Ok", "{name} reads");
            assert!(got == pattern(SIZE)[..got.len().min(SIZE)], "{name} holds other bytes than were sent");
            if call == Call::Upload && end == "Ok" {
                assert_eq!((name.as_str(), got.len()), (NEW, SIZE), "an upload without error is whole");
            } else {
                let kind = if name == NEW { "file" } else { "stray file" };
                let size = if got.len() == SIZE { "whole" } else { "cut" };
                row = format!("{row}, a {size} {kind} stays");
            }
            assert_eq!(name_of(self.conn.proxy().remove_file(&self.loc, &self.path(name)).await), "Ok");
        }
        row
    }

    async fn finish(mut self) {
        let (end, got) = self.download(SEED, None).await;
        assert_eq!(end, "Ok");
        assert!(got == pattern(SIZE), "the seed file reads back changed");
        let job = self.conn.proxy().remove_tree(&self.loc, &self.dir).await.unwrap();
        assert_eq!(self.job_done(job).await, "Ok");
        self.conn.close().await;
        let status =
            self.child.wait_timeout(WAIT).unwrap_or_else(|| panic!("no idle exit: {}", self.run.log()));
        assert!(status.success(), "{status}: {}", self.run.log());
    }
}

fn rows(provider: &str, trouble: Trouble) -> Option<Vec<String>> {
    block_on(async {
        let mut rig = Rig::start(provider).await?;
        let mut rows = Vec::new();
        for call in [Call::List, Call::Download, Call::Upload] {
            rows.push(rig.troubled(call, trouble).await);
        }
        rig.finish().await;
        Some(rows)
    })
}

fn slow(provider: &str) {
    block_on(async {
        let Some(mut rig) = Rig::start(provider).await else { return };
        let writes = rig.proxy.totals().writes;
        rig.proxy.pace(Some(SLOW));
        assert_eq!(rig.list(None).await, ("Ok".to_owned(), vec![SEED.to_owned()]));
        assert_eq!(rig.upload(NEW, None).await, "Ok");
        let (end, got) = rig.download(NEW, None).await;
        assert_eq!(end, "Ok");
        assert!(got == pattern(SIZE), "the slow upload reads back changed");
        assert!(rig.proxy.totals().writes > writes + 16, "the link was not slow");
        rig.proxy.pace(None);
        rig.finish().await;
    });
}

fn expect(provider: &str, trouble: Trouble, expected: [&str; 3]) {
    if let Some(rows) = rows(provider, trouble) {
        assert_eq!(rows, expected);
    }
}

#[test]
fn sftp_calls_canceled_while_the_server_is_silent_end_and_the_next_call_works() {
    expect(
        "sftp",
        Trouble::StallThenCancel,
        [
            "List: Canceled, then Ok",
            "Download: Canceled, then Ok",
            "Upload: Canceled, then Ok, a cut file stays",
        ],
    );
}

#[test]
fn sftp_calls_on_a_reset_connection_fail_and_the_next_call_works() {
    expect(
        "sftp",
        Trouble::Reset,
        [
            "List: NetworkUnreachable, then Ok",
            "Download: ConnectionLost, then Ok",
            "Upload: ConnectionLost, then Ok, a cut file stays",
        ],
    );
}

#[test]
fn sftp_one_reset_fails_a_running_transfer_but_not_a_list() {
    expect(
        "sftp",
        Trouble::ResetOnce,
        [
            "List: Ok, then Ok",
            "Download: ConnectionLost, then Ok",
            "Upload: ConnectionLost, then Ok, a cut file stays",
        ],
    );
}

#[test]
fn sftp_calls_on_a_stream_that_ends_early_fail_and_the_next_call_works() {
    expect(
        "sftp",
        Trouble::HalfClose,
        [
            "List: NetworkUnreachable, then Ok",
            "Download: ConnectionLost, then Ok",
            "Upload: ConnectionLost, then Ok, a cut file stays",
        ],
    );
}

#[test]
fn sftp_calls_on_a_slow_link_work_and_change_no_byte() {
    slow("sftp");
}

#[test]
fn smb_calls_canceled_while_the_server_is_silent_end_and_the_next_call_works() {
    expect(
        "smb",
        Trouble::StallThenCancel,
        [
            "List: Canceled, then Ok",
            "Download: Canceled, then Ok",
            "Upload: Canceled, then Ok, a cut file stays",
        ],
    );
}

#[test]
fn smb_calls_on_a_reset_connection_fail_and_the_next_call_works() {
    expect(
        "smb",
        Trouble::Reset,
        [
            "List: SecurityPolicy, then Ok",
            "Download: ConnectionLost, then Ok",
            "Upload: ConnectionLost, then Ok, a cut file stays",
        ],
    );
}

#[test]
fn smb_one_reset_fails_a_running_transfer_but_not_a_list() {
    expect(
        "smb",
        Trouble::ResetOnce,
        [
            "List: Ok, then Ok",
            "Download: ConnectionLost, then Ok",
            "Upload: ConnectionLost, then Ok, a cut file stays",
        ],
    );
}

#[test]
fn smb_calls_on_a_stream_that_ends_early_fail_and_the_next_call_works() {
    expect(
        "smb",
        Trouble::HalfClose,
        [
            "List: SecurityPolicy, then Ok",
            "Download: ConnectionLost, then Ok",
            "Upload: ConnectionLost, then Ok, a cut file stays",
        ],
    );
}

#[test]
fn smb_calls_on_a_slow_link_work_and_change_no_byte() {
    slow("smb");
}

#[test]
fn webdav_calls_canceled_while_the_server_is_silent_end_and_the_next_call_works() {
    expect(
        "webdav",
        Trouble::StallThenCancel,
        ["List: Canceled, then Ok", "Download: Canceled, then Ok", "Upload: Canceled, then Ok"],
    );
}

#[test]
fn webdav_calls_on_a_reset_connection_fail_and_the_next_call_works() {
    expect(
        "webdav",
        Trouble::Reset,
        [
            "List: NetworkUnreachable, then Ok",
            "Download: ConnectionLost, then Ok",
            "Upload: ConnectionLost, then Ok",
        ],
    );
}

#[test]
fn webdav_one_reset_fails_a_running_transfer_but_not_a_list() {
    expect(
        "webdav",
        Trouble::ResetOnce,
        ["List: Ok, then Ok", "Download: ConnectionLost, then Ok", "Upload: ConnectionLost, then Ok"],
    );
}

#[test]
fn webdav_calls_on_a_stream_that_ends_early_fail_and_the_next_call_works() {
    expect(
        "webdav",
        Trouble::HalfClose,
        [
            "List: NetworkUnreachable, then Ok",
            "Download: ConnectionLost, then Ok",
            "Upload: ProtocolError, then Ok",
        ],
    );
}

#[test]
fn webdav_calls_on_a_slow_link_work_and_change_no_byte() {
    slow("webdav");
}

#[test]
fn ftps_calls_canceled_while_the_server_is_silent_end_and_the_next_call_works() {
    expect(
        "ftps",
        Trouble::StallThenCancel,
        ["List: Canceled, then Ok", "Download: Canceled, then Ok", "Upload: Canceled, then Ok"],
    );
}

#[test]
fn ftps_calls_on_a_reset_connection_fail_and_the_next_call_works() {
    expect(
        "ftps",
        Trouble::Reset,
        [
            "List: NetworkUnreachable, then Ok",
            "Download: ConnectionLost, then Ok",
            "Upload: NetworkUnreachable, then Ok",
        ],
    );
}

#[test]
fn ftps_one_reset_fails_a_running_transfer_but_not_a_list() {
    expect(
        "ftps",
        Trouble::ResetOnce,
        ["List: Ok, then Ok", "Download: ConnectionLost, then Ok", "Upload: NetworkUnreachable, then Ok"],
    );
}

#[test]
fn ftps_calls_on_a_stream_that_ends_early_fail_and_the_next_call_works() {
    expect(
        "ftps",
        Trouble::HalfClose,
        [
            "List: NetworkUnreachable, then Ok",
            "Download: ConnectionLost, then Ok",
            "Upload: NetworkUnreachable, then Ok",
        ],
    );
}

#[test]
fn ftps_calls_on_a_slow_link_work_and_change_no_byte() {
    slow("ftps");
}
