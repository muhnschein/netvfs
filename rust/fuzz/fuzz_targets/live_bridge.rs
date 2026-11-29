// SPDX-License-Identifier: LGPL-2.1-or-later
#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use futures_lite::StreamExt as _;
use libfuzzer_sys::fuzz_target;
use netvfs_bridge::accounts::{AccountLocation, Attention, ConnectionParams, Value};
use netvfs_bridge::testing::{self, Fixture, Harness, Probe, Setup};
use netvfs_bridge_proto::limits::{MAX_HANDLES, MAX_JOBS, MAX_REQUESTS};
use netvfs_bridge_proto::zvariant::Fd;
use netvfs_bridge_proto::{Bridge1Proxy, Connection, OptsBuilder, Signal};
use std::collections::HashSet;
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

const LOC: &str = "account:1";
const STALL: &str = "account:2";
const HELD: &str = "account:3";
const HELD_PATH: &[u8] = b"/held";
const HELD_BYTES: usize = 8 << 20;
const GUARD: Duration = Duration::from_secs(20);
const MAX_OPS: usize = 48;
const MAX_CLIENTS: usize = 3;
const PATHS: [&[u8]; 10] =
    [b"/a", b"/d/b", b"/d/e/c", b"/d", b"/d/e", b"/", b"", b"/d/../a", b"/a.part", b"/n/x"];
const LANES: [&str; 5] = ["", "interactive", "bulk", "stream", "fast"];

#[derive(Arbitrary, Debug, Clone, Copy)]
enum FdKind {
    File,
    ReadOnly,
    WriteOnly,
    PipeRead,
    PipeWrite,
    Dir,
    DevNull,
    Socket,
}

#[derive(Arbitrary, Debug)]
enum Op {
    Connect,
    Hello(u8),
    Drop(u8),
    OpenRead { c: u8, path: u8, lane: u8 },
    Read { c: u8, h: u8, offset: u32, max: u32 },
    ReadAhead { c: u8, h: u8, offset: i32, bytes: i32 },
    Close { c: u8, h: u8 },
    CloseRaw { c: u8, id: u32 },
    Stat { c: u8, path: u8, lane: u8 },
    List { c: u8, path: u8, lane: u8, batch: u16 },
    MakeDir { c: u8, path: u8, exclusive: bool },
    RemoveFile { c: u8, path: u8 },
    Rename { c: u8, from: u8, to: u8, replace: bool },
    Upload { c: u8, path: u8, fd: FdKind, len: u16, offset: i8, size: i8 },
    Download { c: u8, path: u8, fd: FdKind, offset: i8, size: i8 },
    Walk { c: u8, path: u8, depth: i8 },
    RemoveTree { c: u8, path: u8 },
    Cancel { c: u8, job: u8 },
    CancelRaw { c: u8, id: u32 },
    Stall { c: u8, n: u8 },
    OpenMany { c: u8, n: u8 },
    JobMany { c: u8, n: u8 },
    WaitJob { c: u8, job: u8 },
    Disconnect { c: u8, stall: bool },
}

#[derive(Debug)]
struct Ops(Vec<Op>);

impl<'a> Arbitrary<'a> for Ops {
    fn arbitrary(u: &mut Unstructured<'a>) -> arbitrary::Result<Self> {
        let mut ops = Vec::new();
        while !u.is_empty() && ops.len() < MAX_OPS {
            match Op::arbitrary(u) {
                Ok(op) => ops.push(op),
                Err(_) => break,
            }
        }
        Ok(Self(ops))
    }
}

struct Client {
    conn: Connection,
    proxy: Bridge1Proxy<'static>,
    handles: Vec<u32>,
    jobs: Vec<u32>,
    held_handles: Vec<u32>,
    held_jobs: Vec<u32>,
    held_pipes: Vec<std::io::PipeReader>,
    finished: Arc<Mutex<HashSet<u32>>>,
    changed: tokio::sync::watch::Receiver<u64>,
}

impl Client {
    async fn connect(f: &Fixture) -> Self {
        let conn = guard("connect", f.client()).await;
        let mut signals = conn.signals();
        let finished = Arc::new(Mutex::new(HashSet::new()));
        let (tell, changed) = tokio::sync::watch::channel(0_u64);
        let seen = Arc::clone(&finished);
        tokio::spawn(async move {
            while let Some(Ok(signal)) = signals.next().await {
                if let Signal::JobFinished { job, .. } = signal {
                    seen.lock().unwrap().insert(job);
                    tell.send_modify(|n| *n += 1);
                }
            }
        });
        let proxy = conn.proxy().clone();
        Self {
            conn,
            proxy,
            handles: Vec::new(),
            jobs: Vec::new(),
            held_handles: Vec::new(),
            held_jobs: Vec::new(),
            held_pipes: Vec::new(),
            finished,
            changed,
        }
    }

    async fn close(self, local: &mut Local) {
        guard("close", self.conn.close()).await;
        for mut reader in self.held_pipes {
            local.spawn(move || {
                let _ = std::io::copy(&mut reader, &mut std::io::sink());
            });
        }
    }

    async fn wait_job(&mut self, job: u32) {
        loop {
            if self.finished.lock().unwrap().contains(&job) {
                return;
            }
            if self.changed.changed().await.is_err() {
                return;
            }
        }
    }
}

static HARNESS: OnceLock<Harness> = OnceLock::new();
static STORE: AtomicU64 = AtomicU64::new(0);

fn harness() -> Harness {
    *HARNESS.get_or_init(|| {
        let h = Harness::load().unwrap_or_else(|| {
            panic!("{} must be set (tools/ci/rust-fuzz.sh)", testing::VARIABLES.join(", "))
        });
        h.ffi.init("netvfs-live-bridge-fuzz").expect("init on the main thread");
        // SAFETY: `shut_down` is an `extern "C"` function without arguments, as `atexit` takes.
        assert_eq!(unsafe { libc::atexit(shut_down) }, 0, "atexit");
        // SAFETY: `SIG_IGN` for `SIGPIPE` is the disposition Rust's `main` gives the bridge process.
        assert_ne!(unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) }, libc::SIG_ERR, "signal");
        h
    })
}

extern "C" fn shut_down() {
    if let Some(h) = HARNESS.get() {
        let _ = h.ffi.shutdown();
    }
}

fn mem_account(id: i32, options: &[(&str, &str)]) -> AccountLocation {
    AccountLocation {
        account_id: id,
        provider: "mem".to_owned(),
        display_name: format!("Mem {id}"),
        params: ConnectionParams {
            provider: "mem".to_owned(),
            host: format!("mem{id}.example"),
            username: "user".to_owned(),
            options: options.iter().map(|(k, v)| ((*k).to_owned(), Value::String((*v).to_owned()))).collect(),
            ..ConnectionParams::default()
        },
        files_root: b"/".to_vec(),
        attention: Attention::None,
    }
}

async fn guard<F: std::future::Future>(what: &str, f: F) -> F::Output {
    tokio::time::timeout(GUARD, f).await.unwrap_or_else(|_| panic!("{what}: hung for {GUARD:?}"))
}

fn pick<T: Copy>(from: &[T], i: u8) -> T {
    from[usize::from(i) % from.len()]
}

fn open_fds() -> HashSet<String> {
    std::fs::read_dir("/proc/self/fd")
        .expect("/proc/self/fd")
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            std::fs::read_link(e.path())
                .ok()
                .map(|t| format!("{} {}", e.file_name().to_string_lossy(), t.display()))
        })
        .collect()
}

struct Local {
    dir: netvfs_bridge::testutil::TempDir,
    threads: Vec<std::thread::JoinHandle<()>>,
    tell: std::sync::mpsc::Sender<()>,
    ended: std::sync::mpsc::Receiver<()>,
    n: u32,
}

impl Local {
    fn new() -> Self {
        let (tell, ended) = std::sync::mpsc::channel();
        Self { dir: netvfs_bridge::testutil::TempDir::new(), threads: Vec::new(), tell, ended, n: 0 }
    }

    fn spawn(&mut self, work: impl FnOnce() + Send + 'static) {
        let tell = self.tell.clone();
        self.threads.push(std::thread::spawn(move || {
            work();
            let _ = tell.send(());
        }));
    }

    fn join(&mut self) {
        for _ in 0..self.threads.len() {
            self.ended.recv_timeout(GUARD).expect("the bridge closes every pipe end it was given");
        }
        for t in self.threads.drain(..) {
            t.join().unwrap();
        }
    }

    fn fd(&mut self, kind: FdKind, data: Vec<u8>) -> OwnedFd {
        self.n += 1;
        let path = self.dir.join(&format!("f{}", self.n));
        match kind {
            FdKind::File => {
                std::fs::write(&path, &data).unwrap();
                std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap().into()
            }
            FdKind::ReadOnly => {
                std::fs::write(&path, &data).unwrap();
                std::fs::File::open(&path).unwrap().into()
            }
            FdKind::WriteOnly => std::fs::File::create(&path).unwrap().into(),
            FdKind::PipeRead => {
                let (reader, mut writer) = std::io::pipe().unwrap();
                self.spawn(move || {
                    let _ = std::io::Write::write_all(&mut writer, &data);
                });
                reader.into()
            }
            FdKind::PipeWrite => {
                let (mut reader, writer) = std::io::pipe().unwrap();
                self.spawn(move || {
                    let _ = std::io::copy(&mut reader, &mut std::io::sink());
                });
                writer.into()
            }
            FdKind::Dir => std::fs::File::open(self.dir.path()).unwrap().into(),
            FdKind::DevNull => std::fs::File::open("/dev/null").unwrap().into(),
            FdKind::Socket => std::os::unix::net::UnixStream::pair().unwrap().0.into(),
        }
    }
}

fn opts(offset: i8, size: i8) -> netvfs_bridge_proto::Opts {
    let mut b = OptsBuilder::new();
    if offset != 0 {
        b = b.int("offset", i64::from(offset));
    }
    if size != 0 {
        b = b.int("size", i64::from(size));
    }
    b.build()
}

async fn within_limits(probe: &Probe, clients: &[Client]) {
    let n = guard("counters", probe.counters()).await.expect("the core runs");
    assert!(n.handles <= MAX_HANDLES, "{n:?}");
    assert!(n.jobs <= MAX_JOBS, "{n:?}");
    assert!(n.requests <= MAX_REQUESTS, "{n:?}");
    let held_handles: usize = clients.iter().map(|c| c.held_handles.len()).sum();
    let held_jobs: usize = clients
        .iter()
        .map(|c| {
            let finished = c.finished.lock().unwrap();
            c.held_jobs.iter().filter(|j| !finished.contains(j)).count()
        })
        .sum();
    assert!(held_handles <= MAX_HANDLES, "{held_handles} handles open");
    assert!(held_jobs <= MAX_JOBS, "{held_jobs} jobs running");
}

async fn step(f: &Fixture, clients: &mut Vec<Client>, local: &mut Local, op: Op) {
    let client = |clients: &mut Vec<Client>, c: u8| -> Option<usize> {
        (!clients.is_empty()).then(|| usize::from(c) % clients.len())
    };
    match op {
        Op::Connect => {
            if clients.len() < MAX_CLIENTS {
                let c = Client::connect(f).await;
                let _ = guard("Hello", c.proxy.hello("fuzz")).await;
                clients.push(c);
            }
        }
        Op::Hello(c) => {
            if let Some(i) = client(clients, c) {
                let _ = guard("Hello", clients[i].proxy.hello("again")).await;
            }
        }
        Op::Drop(c) => {
            if let Some(i) = client(clients, c) {
                clients.swap_remove(i).close(local).await;
            }
        }
        Op::OpenRead { c, path, lane } => {
            if let Some(i) = client(clients, c) {
                let r = guard(
                    "OpenRead",
                    clients[i].proxy.open_read(LOC, pick(&PATHS, path), pick(&LANES, lane)),
                )
                .await;
                if let Ok((h, _)) = r {
                    clients[i].handles.push(h);
                }
            }
        }
        Op::Read { c, h, offset, max } => {
            if let Some(i) = client(clients, c)
                && let Some(&h) = clients[i].handles.get(usize::from(h) % clients[i].handles.len().max(1))
            {
                let _ = guard("Read", clients[i].proxy.read(h, i64::from(offset), max % (2 << 20))).await;
            }
        }
        Op::ReadAhead { c, h, offset, bytes } => {
            if let Some(i) = client(clients, c)
                && let Some(&h) = clients[i].handles.get(usize::from(h) % clients[i].handles.len().max(1))
            {
                let _ =
                    guard("ReadAhead", clients[i].proxy.read_ahead(h, i64::from(offset), i64::from(bytes)))
                        .await;
            }
        }
        Op::Close { c, h } => {
            if let Some(i) = client(clients, c)
                && let Some(&h) = clients[i].handles.get(usize::from(h) % clients[i].handles.len().max(1))
            {
                let _ = guard("Close", clients[i].proxy.close(h)).await;
            }
        }
        Op::CloseRaw { c, id } => {
            if let Some(i) = client(clients, c) {
                let id = id % 64;
                if guard("Close", clients[i].proxy.close(id)).await.is_ok() {
                    let c = &mut clients[i];
                    assert!(
                        c.handles.contains(&id) || c.held_handles.contains(&id),
                        "closed handle {id} of another"
                    );
                    c.held_handles.retain(|&h| h != id);
                }
            }
        }
        Op::Stat { c, path, lane } => {
            if let Some(i) = client(clients, c) {
                let _ =
                    guard("Stat", clients[i].proxy.stat(LOC, pick(&PATHS, path), true, pick(&LANES, lane)))
                        .await;
            }
        }
        Op::List { c, path, lane, batch } => {
            if let Some(i) = client(clients, c) {
                let _ = guard(
                    "List",
                    clients[i].proxy.list(LOC, pick(&PATHS, path), pick(&LANES, lane), u32::from(batch)),
                )
                .await;
            }
        }
        Op::MakeDir { c, path, exclusive } => {
            if let Some(i) = client(clients, c) {
                let _ = guard("MakeDir", clients[i].proxy.make_dir(LOC, pick(&PATHS, path), exclusive)).await;
            }
        }
        Op::RemoveFile { c, path } => {
            if let Some(i) = client(clients, c) {
                let _ = guard("RemoveFile", clients[i].proxy.remove_file(LOC, pick(&PATHS, path))).await;
            }
        }
        Op::Rename { c, from, to, replace } => {
            if let Some(i) = client(clients, c) {
                let _ = guard(
                    "Rename",
                    clients[i].proxy.rename(LOC, pick(&PATHS, from), pick(&PATHS, to), replace),
                )
                .await;
            }
        }
        Op::Upload { c, path, fd, len, offset, size } => {
            if let Some(i) = client(clients, c) {
                let data: Vec<u8> = (0..len % 4096).map(|n| n as u8).collect();
                let fd = local.fd(fd, data);
                let r = guard(
                    "Upload",
                    clients[i].proxy.upload(
                        LOC,
                        pick(&PATHS, path),
                        Fd::from(fd.as_fd()),
                        &opts(offset, size),
                    ),
                )
                .await;
                if let Ok(job) = r {
                    clients[i].jobs.push(job);
                }
            }
        }
        Op::Download { c, path, fd, offset, size } => {
            if let Some(i) = client(clients, c) {
                let fd = local.fd(fd, Vec::new());
                let r = guard(
                    "Download",
                    clients[i].proxy.download(
                        LOC,
                        pick(&PATHS, path),
                        Fd::from(fd.as_fd()),
                        &opts(offset, size),
                    ),
                )
                .await;
                if let Ok(job) = r {
                    clients[i].jobs.push(job);
                }
            }
        }
        Op::Walk { c, path, depth } => {
            if let Some(i) = client(clients, c) {
                let o = OptsBuilder::new().int("maxDepth", i64::from(depth)).build();
                if let Ok(job) = guard("Walk", clients[i].proxy.walk(LOC, pick(&PATHS, path), &o)).await {
                    clients[i].jobs.push(job);
                }
            }
        }
        Op::RemoveTree { c, path } => {
            if let Some(i) = client(clients, c)
                && let Ok(job) =
                    guard("RemoveTree", clients[i].proxy.remove_tree(LOC, pick(&PATHS, path))).await
            {
                clients[i].jobs.push(job);
            }
        }
        Op::Cancel { c, job } => {
            if let Some(i) = client(clients, c)
                && let Some(&job) = clients[i].jobs.get(usize::from(job) % clients[i].jobs.len().max(1))
            {
                let _ = guard("Cancel", clients[i].proxy.cancel(job)).await;
            }
        }
        Op::CancelRaw { c, id } => {
            if let Some(i) = client(clients, c) {
                let id = id % 64;
                if guard("Cancel", clients[i].proxy.cancel(id)).await.is_ok() {
                    clients[i].held_jobs.retain(|&j| j != id);
                }
            }
        }
        Op::Stall { c, n } => {
            if let Some(i) = client(clients, c) {
                for _ in 0..usize::from(n) % (MAX_REQUESTS + 8) + 1 {
                    let proxy = clients[i].proxy.clone();
                    tokio::spawn(async move {
                        let _ = proxy.stat(STALL, b"/held", true, "").await;
                    });
                }
            }
        }
        Op::OpenMany { c, n } => {
            if let Some(i) = client(clients, c) {
                for _ in 0..usize::from(n) % (MAX_HANDLES + 4) + 1 {
                    if let Ok((h, _)) =
                        guard("OpenRead", clients[i].proxy.open_read(HELD, HELD_PATH, "")).await
                    {
                        clients[i].held_handles.push(h);
                    }
                }
            }
        }
        Op::JobMany { c, n } => {
            if let Some(i) = client(clients, c) {
                for _ in 0..usize::from(n) % (MAX_JOBS + 4) + 1 {
                    let (reader, writer) = std::io::pipe().unwrap();
                    let r = guard(
                        "Download",
                        clients[i].proxy.download(HELD, HELD_PATH, Fd::from(writer.as_fd()), &opts(0, 0)),
                    )
                    .await;
                    if let Ok(job) = r {
                        clients[i].held_jobs.push(job);
                        clients[i].held_pipes.push(reader);
                    }
                }
            }
        }
        Op::WaitJob { c, job } => {
            if let Some(i) = client(clients, c)
                && let Some(&job) = clients[i].jobs.get(usize::from(job) % clients[i].jobs.len().max(1))
            {
                guard("JobFinished", clients[i].wait_job(job)).await;
            }
        }
        Op::Disconnect { c, stall } => {
            if let Some(i) = client(clients, c) {
                let _ =
                    guard("Disconnect", clients[i].proxy.disconnect(if stall { STALL } else { LOC })).await;
            }
        }
    }
}

fn run(h: &Harness, ops: Vec<Op>, check_fds: bool) {
    let store = format!("fuzz-{}", STORE.fetch_add(1, Ordering::Relaxed));
    let accounts = vec![
        mem_account(1, &[("store", &store)]),
        mem_account(2, &[("store", "stall"), ("stall", "true")]),
        mem_account(3, &[("store", "held")]),
    ];
    let before = open_fds();
    {
        let f = Fixture::start(h, Setup { accounts: Some(accounts), ..Setup::default() });
        let mut local = Local::new();
        testing::block_on(async {
            let probe = f.probe();
            seed_held(&f, &mut local).await;
            let mut clients = Vec::new();
            for op in ops {
                step(&f, &mut clients, &mut local, op).await;
                within_limits(&probe, &clients).await;
            }
            for c in clients.drain(..) {
                c.close(&mut local).await;
            }
            let n = guard(
                "leftovers",
                probe.wait_until(GUARD, |n| {
                    (n.sessions, n.requests, n.handles, n.jobs, n.copy_jobs, n.ops) == (0, 0, 0, 0, 0, 0)
                }),
            )
            .await
            .expect("the core runs");
            assert_eq!(
                (n.sessions, n.requests, n.handles, n.jobs, n.copy_jobs, n.ops),
                (0, 0, 0, 0, 0, 0),
                "{n:?}"
            );
            let mut c = Client::connect(&f).await;
            guard("Hello after the sequence", c.proxy.hello("check")).await.expect("Hello");
            for path in [&b"/a"[..], b"/a.part", b"/d", b"/n"] {
                if let Ok(job) = guard("RemoveTree", c.proxy.remove_tree(LOC, path)).await {
                    guard("cleanup", c.wait_job(job)).await;
                }
            }
            c.close(&mut local).await;
        });
        local.join();
    }
    if check_fds {
        let after = open_fds();
        let leaked: Vec<&String> = after.difference(&before).collect();
        assert!(leaked.is_empty(), "descriptors left open: {leaked:?}");
    }
}

async fn seed_held(f: &Fixture, local: &mut Local) {
    let mut c = Client::connect(f).await;
    guard("Hello", c.proxy.hello("seed")).await.expect("Hello");
    if guard("Stat", c.proxy.stat(HELD, HELD_PATH, false, "")).await.is_err() {
        let fd = local.fd(FdKind::File, vec![7; HELD_BYTES]);
        let job = guard("Upload", c.proxy.upload(HELD, HELD_PATH, Fd::from(fd.as_fd()), &opts(0, 0)))
            .await
            .expect("Upload");
        guard("the held file", c.wait_job(job)).await;
        guard("Stat", c.proxy.stat(HELD, HELD_PATH, false, "")).await.expect("the held file");
    }
    c.close(local).await;
}

fn warm_up() -> Vec<Op> {
    vec![
        Op::Connect,
        Op::Stat { c: 0, path: 0, lane: 0 },
        Op::Stall { c: 0, n: 0 },
        Op::Upload { c: 0, path: 0, fd: FdKind::File, len: 3, offset: 0, size: 0 },
        Op::WaitJob { c: 0, job: 0 },
        Op::Download { c: 0, path: 0, fd: FdKind::PipeWrite, offset: 0, size: 0 },
        Op::WaitJob { c: 0, job: 1 },
        Op::OpenRead { c: 0, path: 0, lane: 0 },
        Op::Read { c: 0, h: 0, offset: 0, max: 3 },
    ]
}

static WARM: std::sync::Once = std::sync::Once::new();

fuzz_target!(|ops: Ops| {
    let h = harness();
    WARM.call_once(|| testing::off_qt_thread(h, |h| run(h, warm_up(), false)));
    testing::off_qt_thread(h, move |h| run(h, ops.0, true));
});
