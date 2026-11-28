// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::assertions_on_result_states
)]

use futures_lite::StreamExt as _;
use netvfs_bridge::consent::{Choice, Consent, Level};
use netvfs_bridge::server::inbound::MAX_MESSAGE_BYTES;
use netvfs_bridge::server::session::MAX_QUEUED_INBOUND;
use netvfs_bridge::testing::{BridgeRun, error_name};
use netvfs_bridge::testutil::{TempDir, TestChild};
use netvfs_bridge_proto::limits::{FLOW_LIMIT, MAX_HANDLES, MAX_JOBS, MAX_READ, MAX_REQUESTS};
use netvfs_bridge_proto::zvariant::Fd;
use netvfs_bridge_proto::{Bridge1Proxy, Connection, ErrorName, Opts, Signal};
use std::collections::HashMap;
use std::fs::File;
use std::future::Future;
use std::os::fd::AsFd as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const BRIDGE: &str = env!("CARGO_BIN_EXE_netvfs-bridge");
const HELPER: &str = env!("CARGO_BIN_EXE_netvfs-accounts-fake");
const FFI_VARIABLES: [&str; 3] = ["NETVFS_BRIDGE_FFI", "NETVFS_BACKEND_PATH", "NETVFS_RS_LIB"];
const ACCOUNTS_ENV: &str = "NETVFS_BRIDGE_LOAD_ACCOUNTS";
const CONSUMERS: u64 = 3;
const SOURCE_BYTES: u64 = 64 << 20;
const UPLOAD_BYTES: u64 = 4 << 20;
const OVER: usize = 8;
const CHUNK: usize = 64 * 1024;
const STALL_ID: i32 = 1000;
const STALL_LOC: &str = "account:1000";
const HANG: Duration = Duration::from_mins(2);
const EXIT_WAIT: Duration = Duration::from_secs(30);
const MIB: u64 = 1 << 20;

fn have_ffi() -> bool {
    let missing: Vec<&str> =
        FFI_VARIABLES.iter().copied().filter(|v| std::env::var_os(v).is_none()).collect();
    if !missing.is_empty() {
        println!("skipped: {} not set (make check-rust-ffi sets them)", missing.join(", "));
    }
    missing.is_empty()
}

fn word(seed: u64, index: u64) -> u64 {
    let mut z = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ index.wrapping_add(0x6a09_e667_f3bc_c909);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn pattern(seed: u64, offset: u64, out: &mut [u8]) {
    for (i, byte) in out.iter_mut().enumerate() {
        let at = offset + i as u64;
        *byte = word(seed, at / 8).to_le_bytes()[(at % 8) as usize];
    }
}

fn expect_pattern(seed: u64, offset: u64, got: &[u8], what: &str) {
    let mut want = vec![0; got.len()];
    pattern(seed, offset, &mut want);
    if let Some(i) = got.iter().zip(&want).position(|(g, w)| g != w) {
        panic!("{what}: byte {} differs", offset + i as u64);
    }
}

fn write_pattern(mut to: impl std::io::Write, seed: u64, len: u64) {
    let mut buf = vec![0; CHUNK];
    let mut done = 0;
    while done < len {
        let n = CHUNK.min((len - done) as usize);
        pattern(seed, done, &mut buf[..n]);
        to.write_all(&buf[..n]).unwrap();
        done += n as u64;
    }
}

fn read_pattern(mut from: impl std::io::Read, seed: u64, what: &str) -> u64 {
    let mut buf = vec![0; CHUNK];
    let mut done = 0;
    loop {
        let n = from.read(&mut buf).unwrap();
        if n == 0 {
            return done;
        }
        expect_pattern(seed, done, &buf[..n], what);
        done += n as u64;
    }
}

async fn guard<F: Future>(what: &str, f: F) -> F::Output {
    tokio::time::timeout(HANG, f).await.unwrap_or_else(|_| panic!("{what}: hung for {HANG:?}"))
}

fn too_many<T: std::fmt::Debug>(result: &Result<T, zbus::Error>) -> bool {
    error_name(result).as_deref() == Some(ErrorName::TooManyConnections.dbus_name())
}

#[derive(Debug, Default)]
struct Seen {
    finished: HashMap<u32, (String, String, i64)>,
    listed: HashMap<u32, Vec<Vec<u8>>>,
    list_done: HashMap<u32, String>,
}

#[derive(Clone)]
struct Client {
    proxy: Bridge1Proxy<'static>,
    conn: Arc<Connection>,
    seen: Arc<Mutex<Seen>>,
    changed: tokio::sync::watch::Receiver<u64>,
}

impl Client {
    async fn connect(socket: &Path) -> Self {
        let conn = netvfs_bridge_proto::connect(socket).await.expect("connected");
        let mut signals = conn.signals();
        conn.proxy().hello("load").await.expect("Hello");
        let seen = Arc::new(Mutex::new(Seen::default()));
        let (tell, changed) = tokio::sync::watch::channel(0_u64);
        let record = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Some(Ok(signal)) = signals.next().await {
                let mut seen = record.lock().unwrap();
                match signal {
                    Signal::JobFinished { job, error, message, extra } => {
                        let bytes = extra.get("bytes").and_then(|v| i64::try_from(v).ok()).unwrap_or(-1);
                        seen.finished.insert(job, (error, message, bytes));
                    }
                    Signal::ListBatch { req, entries } => {
                        seen.listed.entry(req).or_default().extend(entries.into_iter().map(|e| e.name));
                    }
                    Signal::ListDone { req, error, .. } => {
                        seen.list_done.insert(req, error);
                    }
                    _ => continue,
                }
                drop(seen);
                tell.send_modify(|n| *n += 1);
            }
        });
        Self { proxy: conn.proxy().clone(), conn: Arc::new(conn), seen, changed }
    }

    async fn wait<T>(&self, mut found: impl FnMut(&Seen) -> Option<T>) -> T {
        let mut changed = self.changed.clone();
        loop {
            let hit = found(&self.seen.lock().unwrap());
            if let Some(v) = hit {
                return v;
            }
            changed.changed().await.expect("the connection ended");
        }
    }

    async fn finished(&self, job: u32) -> (String, String, i64) {
        self.wait(|s| s.finished.get(&job).cloned()).await
    }

    async fn list(&self, loc: &str, dir: &[u8], lane: &str) -> Vec<Vec<u8>> {
        let req = self.proxy.list(loc, dir, lane, 0).await.expect("List");
        let error = self.wait(|s| s.list_done.get(&req).cloned()).await;
        assert_eq!(error, "", "List {loc} {}", String::from_utf8_lossy(dir));
        self.seen.lock().unwrap().listed.remove(&req).unwrap_or_default()
    }

    async fn close(&self) {
        self.conn.close().await;
    }
}

#[derive(Debug, Clone)]
struct Target {
    name: String,
    loc: String,
    root: Vec<u8>,
    table: String,
}

impl Target {
    fn mem() -> Self {
        Self {
            name: "mem".to_owned(),
            loc: "account:1".to_owned(),
            root: b"/".to_vec(),
            table: "account\t1\tmem\tMem\tmem-a.example\t0\tuser\t/\t\n".to_owned(),
        }
    }

    fn from_env() -> Vec<Self> {
        let Some(path) = std::env::var_os(ACCOUNTS_ENV) else { return vec![Self::mem()] };
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{ACCOUNTS_ENV}: {e}"));
        let mut targets: Vec<Self> = Vec::new();
        for line in text.lines().filter(|l| !l.is_empty()) {
            let fields: Vec<&str> = line.split('\t').collect();
            if fields[0] == "account" {
                let root = fields.get(7).copied().unwrap_or("/");
                targets.push(Self {
                    name: fields[2].to_owned(),
                    loc: format!("account:{}", fields[1]),
                    root: root.as_bytes().to_vec(),
                    table: String::new(),
                });
            }
            let last =
                targets.last_mut().unwrap_or_else(|| panic!("{ACCOUNTS_ENV}: a record before any account"));
            last.table.push_str(line);
            last.table.push('\n');
        }
        assert!(!targets.is_empty(), "{ACCOUNTS_ENV}: no account");
        targets
    }

    fn path(&self, dir: &str, name: &str) -> Vec<u8> {
        let mut p = self.root.clone();
        if !p.ends_with(b"/") {
            p.push(b'/');
        }
        p.extend_from_slice(dir.as_bytes());
        if !name.is_empty() {
            p.push(b'/');
            p.extend_from_slice(name.as_bytes());
        }
        p
    }
}

fn stall_account(consumer: u64) -> String {
    format!(
        "account\t{STALL_ID}\tmem\tStall\tmem-b.example\t0\tuser\t/\t\n\
         option\t{STALL_ID}\tstall\ts\ttrue\n\
         option\t{STALL_ID}\tstore\ts\tstall-{consumer}\n"
    )
}

struct Bridge {
    run: BridgeRun,
    child: TestChild,
    pid: u32,
}

impl Bridge {
    fn spawn(consumer: u64, target: &Target) -> Self {
        let mut run = BridgeRun::new(Path::new(BRIDGE), &format!("load{consumer}"));
        run.with_consent(&Consent::all(Choice::Allow(Level::Full)));
        let table = run.dir.write("accounts", format!("{}{}", target.table, stall_account(consumer)));
        run.command
            .env("NETVFS_ACCOUNTS_HELPER", HELPER)
            .env("NETVFS_FAKE_ACCOUNTS", table)
            .env("NETVFS_BRIDGE_IDLE_EXIT_MS", "500");
        if let Some(bus) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS")
            && std::env::var_os(ACCOUNTS_ENV).is_some()
        {
            run.command.env("DBUS_SESSION_BUS_ADDRESS", bus);
        }
        let mut child = run.spawn();
        let pid = child.child().id();
        Self { run, child, pid }
    }

    fn status_kb(&self, key: &str) -> u64 {
        let status = std::fs::read_to_string(format!("/proc/{}/status", self.pid)).expect("the bridge runs");
        let line = status.lines().find(|l| l.starts_with(key)).unwrap_or_else(|| panic!("no {key}"));
        let value = line.strip_prefix(key).expect("the key");
        value.trim().trim_end_matches("kB").trim().parse().expect("a size")
    }
}

fn budget() -> u64 {
    let replies = MAX_REQUESTS as u64 * u64::from(MAX_READ);
    let inbound = MAX_QUEUED_INBOUND as u64 * MAX_MESSAGE_BYTES as u64;
    let transfers = MAX_JOBS as u64 * 2 * MIB;
    replies + inbound + FLOW_LIMIT as u64 + transfers
}

struct Run {
    target: Target,
    consumer: u64,
    socket: std::path::PathBuf,
    dir: TempDir,
}

impl Run {
    fn seed(&self, n: u64) -> u64 {
        self.consumer * 1000 + n
    }

    fn source(&self) -> Vec<u8> {
        self.target.path(&format!("load{}", self.consumer), "source.bin")
    }

    fn upload_path(&self, k: usize) -> Vec<u8> {
        self.target.path(&format!("load{}", self.consumer), &format!("up{k}.bin"))
    }

    async fn upload_source(&self, c: &Client) {
        c.proxy
            .make_dir(&self.target.loc, &self.target.path(&format!("load{}", self.consumer), ""), false)
            .await
            .unwrap();
        let local = self.dir.join("source.bin");
        write_pattern(File::create(&local).unwrap(), self.seed(0), SOURCE_BYTES);
        let fd = File::open(&local).unwrap();
        let job = c
            .proxy
            .upload(&self.target.loc, &self.source(), Fd::from(fd.as_fd()), &Opts::new())
            .await
            .unwrap();
        let (error, message, bytes) = guard("upload of the source", c.finished(job)).await;
        assert_eq!((error.as_str(), bytes), ("", SOURCE_BYTES as i64), "{message}");
        std::fs::remove_file(local).unwrap();
    }

    async fn jobs_at_the_limit(&self, jobs: &Client, other: &Client) {
        let loc = &self.target.loc;
        let mut readers = Vec::new();
        let mut ids = Vec::new();
        for _ in 0..MAX_JOBS {
            let (reader, writer) = std::io::pipe().unwrap();
            ids.push(
                jobs.proxy
                    .download(loc, &self.source(), Fd::from(writer.as_fd()), &Opts::new())
                    .await
                    .unwrap(),
            );
            readers.push(reader);
        }
        let (spare, spare_writer) = std::io::pipe().unwrap();
        for c in [jobs, other] {
            let over =
                c.proxy.download(loc, &self.source(), Fd::from(spare_writer.as_fd()), &Opts::new()).await;
            assert!(too_many(&over), "a job over the limit: {over:?}");
            let over =
                c.proxy.upload(loc, &self.upload_path(99), Fd::from(spare.as_fd()), &Opts::new()).await;
            assert!(too_many(&over), "an upload over the limit: {over:?}");
            assert!(too_many(&c.proxy.remove_tree(loc, &self.upload_path(99)).await));
        }
        drop((spare, spare_writer));

        let listed = guard(
            "List while the bulk lanes are full",
            other.list(loc, &self.target.path(&format!("load{}", self.consumer), ""), "interactive"),
        )
        .await;
        assert_eq!(listed, vec![b"source.bin".to_vec()]);
        let entry = guard(
            "Stat while the bulk lanes are full",
            other.proxy.stat(loc, &self.source(), true, "interactive"),
        )
        .await
        .unwrap();
        assert_eq!(entry.size, SOURCE_BYTES as i64);

        self.handles_at_the_limit(other).await;

        let seed = self.seed(0);
        let mut drains = Vec::new();
        for (i, r) in readers.into_iter().enumerate() {
            drains.push(tokio::task::spawn_blocking(move || read_pattern(r, seed, &format!("download {i}"))));
        }
        for (i, (drain, job)) in drains.into_iter().zip(ids).enumerate() {
            assert_eq!(guard("a download", drain).await.unwrap(), SOURCE_BYTES, "download {i}");
            let (error, message, bytes) = guard("JobFinished of a download", jobs.finished(job)).await;
            assert_eq!((error.as_str(), bytes), ("", SOURCE_BYTES as i64), "download {i}: {message}");
        }
    }

    async fn handles_at_the_limit(&self, c: &Client) {
        let loc = &self.target.loc;
        let capabilities = c.proxy.capabilities(loc).await.unwrap();
        if !capabilities.flags.iter().any(|f| f == "ReadHandles") {
            assert_ne!(self.target.name, "mem", "mem has read handles");
            let open = c.proxy.open_read(loc, &self.source(), "").await;
            assert_eq!(error_name(&open).as_deref(), Some(ErrorName::Unsupported.dbus_name()), "{open:?}");
            println!(
                "{} consumer {}: no read handles, handle limit not reached",
                self.target.name, self.consumer
            );
            return;
        }
        let mut handles = Vec::new();
        for _ in 0..MAX_HANDLES {
            let (handle, size) = c.proxy.open_read(loc, &self.source(), "").await.unwrap();
            assert_eq!(size, SOURCE_BYTES as i64);
            handles.push(handle);
        }
        let over = c.proxy.open_read(loc, &self.source(), "").await;
        assert!(too_many(&over), "a handle over the limit: {over:?}");
        let stride = SOURCE_BYTES / MAX_HANDLES as u64;
        let reads: Vec<_> = handles
            .iter()
            .enumerate()
            .map(|(i, &h)| {
                let proxy = c.proxy.clone();
                let offset = i as u64 * stride + 4093 * i as u64;
                tokio::spawn(async move { (offset, proxy.read(h, offset as i64, MAX_READ).await) })
            })
            .collect();
        for read in reads {
            let (offset, data) = guard("Read", read).await.unwrap();
            let data = data.expect("Read");
            assert!(!data.is_empty() && data.len() <= MAX_READ as usize, "{}", data.len());
            expect_pattern(self.seed(0), offset, &data, "Read");
        }
        for h in handles {
            c.proxy.close(h).await.unwrap();
        }
        let (again, _) = c.proxy.open_read(loc, &self.source(), "").await.expect("a handle after closing");
        c.proxy.close(again).await.unwrap();
    }

    async fn uploads_at_the_limit(&self, c: &Client) {
        let loc = &self.target.loc;
        let mut ids = Vec::new();
        let mut writers = Vec::new();
        for k in 0..MAX_JOBS {
            let (reader, writer) = std::io::pipe().unwrap();
            ids.push(
                c.proxy
                    .upload(loc, &self.upload_path(k), Fd::from(reader.as_fd()), &Opts::new())
                    .await
                    .unwrap(),
            );
            drop(reader);
            let seed = self.seed(1 + k as u64);
            writers.push(std::thread::spawn(move || write_pattern(writer, seed, UPLOAD_BYTES)));
        }
        for (k, job) in ids.into_iter().enumerate() {
            let (error, message, bytes) = guard("an upload", c.finished(job)).await;
            assert_eq!((error.as_str(), bytes), ("", UPLOAD_BYTES as i64), "upload {k}: {message}");
        }
        for w in writers {
            w.join().unwrap();
        }
        let mut ids = Vec::new();
        for k in 0..MAX_JOBS {
            let file = File::create(self.dir.join(&format!("back{k}"))).unwrap();
            ids.push(
                c.proxy
                    .download(loc, &self.upload_path(k), Fd::from(file.as_fd()), &Opts::new())
                    .await
                    .unwrap(),
            );
        }
        for (k, job) in ids.into_iter().enumerate() {
            let (error, message, _) = guard("a download back", c.finished(job)).await;
            assert_eq!(error, "", "download back {k}: {message}");
            let local = self.dir.join(&format!("back{k}"));
            assert_eq!(
                read_pattern(File::open(&local).unwrap(), self.seed(1 + k as u64), "download back"),
                UPLOAD_BYTES
            );
            std::fs::remove_file(local).unwrap();
        }
        let dir = self.target.path(&format!("load{}", self.consumer), "");
        let mut names = guard("List", c.list(loc, &dir, "")).await;
        names.sort();
        let mut want: Vec<Vec<u8>> = (0..MAX_JOBS).map(|k| format!("up{k}.bin").into_bytes()).collect();
        want.push(b"source.bin".to_vec());
        want.sort();
        assert_eq!(names, want, "no .part or other leftover");
    }

    async fn requests_at_the_limit(&self) {
        let c = Client::connect(&self.socket).await;
        let (tell, mut results) = tokio::sync::mpsc::unbounded_channel();
        for n in 0..MAX_REQUESTS + OVER {
            let (proxy, tell) = (c.proxy.clone(), tell.clone());
            tokio::spawn(async move {
                let stat = proxy.stat(STALL_LOC, format!("/r{n}").as_bytes(), true, "").await;
                drop(tell.send(stat));
            });
        }
        drop(tell);
        for _ in 0..OVER {
            let stat = guard("refusals over the request limit", results.recv()).await.expect("a result");
            assert!(too_many(&stat), "a request over the limit: {stat:?}");
        }
        guard("Disconnect of the held location", c.proxy.disconnect(STALL_LOC)).await.expect("Disconnect");
        let mut ended = 0;
        while let Some(stat) = guard("held requests after Disconnect", results.recv()).await {
            assert!(
                stat.is_err() && !too_many(&stat) && error_name(&stat).is_some(),
                "a held request: {stat:?}"
            );
            ended += 1;
        }
        assert_eq!(ended, MAX_REQUESTS);
        c.close().await;
    }

    async fn cleanup(&self, c: &Client) {
        let loc = &self.target.loc;
        for k in 0..MAX_JOBS {
            c.proxy.remove_file(loc, &self.upload_path(k)).await.unwrap();
        }
        c.proxy.remove_file(loc, &self.source()).await.unwrap();
        c.proxy.remove_dir(loc, &self.target.path(&format!("load{}", self.consumer), "")).await.unwrap();
    }
}

fn consumer(target: &Target, consumer: u64) -> (u64, u64) {
    let mut bridge = Bridge::spawn(consumer, target);
    let run =
        Run { target: target.clone(), consumer, socket: bridge.run.socket.clone(), dir: TempDir::new() };
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let (baseline, hwm) = runtime.block_on(async {
        let jobs = Client::connect(&run.socket).await;
        let other = Client::connect(&run.socket).await;
        let baseline = bridge.status_kb("VmRSS:") * 1024;
        run.upload_source(&jobs).await;
        run.jobs_at_the_limit(&jobs, &other).await;
        run.uploads_at_the_limit(&jobs).await;
        for _ in 0..2 {
            run.requests_at_the_limit().await;
            let entry = other.proxy.stat(&run.target.loc, &run.source(), true, "").await;
            assert_eq!(entry.expect("a request after the held ones ended").size, SOURCE_BYTES as i64);
        }
        run.cleanup(&jobs).await;
        let hwm = bridge.status_kb("VmHWM:") * 1024;
        jobs.close().await;
        other.close().await;
        (baseline, hwm)
    });
    drop(runtime);
    let status = bridge.child.wait_timeout(EXIT_WAIT).expect("no idle exit after the load");
    assert_eq!(status.code(), Some(0), "{}", bridge.run.log());
    (baseline, hwm)
}

#[test]
fn three_consumers_at_their_limits() {
    if !have_ffi() {
        return;
    }
    let store = SOURCE_BYTES + MAX_JOBS as u64 * UPLOAD_BYTES;
    for target in Target::from_env() {
        let results: Vec<(u64, u64)> = std::thread::scope(|s| {
            let mut runs = Vec::new();
            for n in 1..=CONSUMERS {
                let target = &target;
                runs.push(s.spawn(move || consumer(target, n)));
            }
            runs.into_iter().map(|r| r.join().unwrap_or_else(|p| std::panic::resume_unwind(p))).collect()
        });
        let local_store = if target.name == "mem" { store } else { 0 };
        for (n, (baseline, hwm)) in results.into_iter().enumerate() {
            let cap = baseline + local_store + budget();
            println!(
                "{} consumer {}: VmHWM {} MiB, cap {} MiB (VmRSS at start {} MiB)",
                target.name,
                n + 1,
                hwm / MIB,
                cap / MIB,
                baseline / MIB
            );
            if std::env::var_os("NETVFS_TEST_SANITIZER").is_some() {
                println!("skipped: VmHWM cap under a sanitizer");
            } else {
                assert!(hwm <= cap, "{} consumer {}: VmHWM {hwm} over {cap}", target.name, n + 1);
            }
        }
    }
}
