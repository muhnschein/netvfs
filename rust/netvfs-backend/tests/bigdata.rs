// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stderr,
    clippy::too_many_lines,
    clippy::large_futures,
    clippy::large_enum_variant
)]

use netvfs_ftps::backend::Ftps;
use netvfs_sftp::backend::Sftp;
use netvfs_smb::backend::Smb;
use netvfs_vfs::{
    Backend, CancelToken, Credentials, Entry, EntryType, ErrorName, ListOptions, ListSink, Params, Progress,
    Sink, Source, Status, Value, WriteOptions, Zeroizing,
};
use netvfs_webdav::backend::Webdav;
use std::future::Future;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const BIG: u64 = 4_831_838_208;
const BOUNDARY: u64 = 1 << 32;
const RSS_CAP: u64 = 256 << 20;
const SMALL_FILES: usize = 10_000;
const SMALL_SIZE: usize = 1024;
const DEPTH: usize = 200;
const WIDE: usize = 100_000;
const BIG_HANG: Duration = Duration::from_mins(30);
const HANG: Duration = Duration::from_mins(20);
const RING_HANG: Duration = Duration::from_hours(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proto {
    Sftp,
    Smb,
    Webdav,
    Ftps,
}

impl Proto {
    const fn root(self) -> &'static str {
        match self {
            Self::Ftps => "/",
            Self::Sftp | Self::Smb | Self::Webdav => "",
        }
    }
}

enum Conn {
    Sftp(Sftp),
    Smb(Smb),
    Webdav(Webdav),
    Ftps(Ftps),
}

macro_rules! each {
    ($conn:expr, $b:ident => $call:expr) => {
        match $conn {
            Conn::Sftp($b) => $call,
            Conn::Smb($b) => $call,
            Conn::Webdav($b) => $call,
            Conn::Ftps($b) => $call,
        }
    };
}

fn c() -> CancelToken {
    CancelToken::new()
}

fn enabled() -> bool {
    if std::env::var_os("NETVFS_BIGDATA").is_none() {
        eprintln!("skipped: NETVFS_BIGDATA is not set (tests/bigdata/run.sh sets it)");
        return false;
    }
    true
}

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_unset| panic!("{name} is not set"))
}

fn port(name: &str) -> i32 {
    var(name).parse().unwrap_or_else(|_bad| panic!("{name} is not a port"))
}

fn params(provider: &str, host: String, port: i32, user: &str, options: &[(&str, &str)]) -> Params {
    Params {
        provider: provider.to_owned(),
        host,
        port,
        username: user.to_owned(),
        options: options.iter().map(|(k, v)| ((*k).to_owned(), Value::Str((*v).to_owned()))).collect(),
        connect_timeout_ms: 20_000,
        request_timeout_ms: 60_000,
    }
}

fn credentials(user: &str, password: String) -> Credentials {
    Credentials {
        user: user.to_owned(),
        secret: Zeroizing::new(password.into_bytes()),
        ..Credentials::default()
    }
}

fn sftp_config() -> (i32, String) {
    let text = std::fs::read(var("NETVFS_SFTP_INTEROP_CONFIG")).expect("the SFTP interop configuration");
    let config: serde_json::Value = serde_json::from_slice(&text).expect("the configuration is JSON");
    let port = config["servers"]["o103"]["ports"]["default"].as_i64().expect("the port of o103 default");
    (i32::try_from(port).expect("a port"), config["password"].as_str().expect("the password").to_owned())
}

async fn pinned<B: Backend>(backend: &mut B, mut p: Params, creds: &Credentials) -> Result<(), Status> {
    if let Some(identity) = backend.connect(&p, &c()).await? {
        let pin = format!("{} {}", identity.algorithm, data_encoding::BASE64.encode(&identity.public_key));
        p.options.insert("host_key".to_owned(), Value::Str(pin));
        backend.connect(&p, &c()).await?;
    }
    backend.authenticate(creds, None, &c()).await
}

async fn open(proto: Proto) -> Conn {
    let opened = match proto {
        Proto::Sftp => {
            let (port, password) = sftp_config();
            let mut b = Sftp::new();
            pinned(
                &mut b,
                params("sftp", "127.0.0.1".into(), port, "alice", &[]),
                &credentials("alice", password),
            )
            .await
            .map(|()| Conn::Sftp(b))
        }
        Proto::Smb => {
            let mut b = Smb::new();
            let p = params("smb", var("NETVFS_INTEROP_SMB_STRICT"), 445, "backup", &[("share", "backup")]);
            pinned(&mut b, p, &credentials("backup", var("NETVFS_INTEROP_SMB_PASSWORD")))
                .await
                .map(|()| Conn::Smb(b))
        }
        Proto::Webdav => {
            let mut b = Webdav::new();
            let p = params(
                "webdav",
                "127.0.0.1".into(),
                port("NETVFS_INTEROP_WEBDAV_SELF"),
                "alice",
                &[("base_path", "/dav")],
            );
            pinned(&mut b, p, &credentials("alice", var("NETVFS_INTEROP_WEBDAV_PASSWORD")))
                .await
                .map(|()| Conn::Webdav(b))
        }
        Proto::Ftps => {
            let mut b = Ftps::new();
            let p = params("ftps", "127.0.0.1".into(), port("NETVFS_INTEROP_FTPS_PORT"), "alice", &[]);
            pinned(&mut b, p, &credentials("alice", var("NETVFS_INTEROP_FTPS_PASSWORD")))
                .await
                .map(|()| Conn::Ftps(b))
        }
    };
    opened.unwrap_or_else(|e| panic!("{proto:?}: sign-in failed: {e:?}"))
}

struct Collect(Vec<Entry>);

impl ListSink for Collect {
    fn entries(&mut self, batch: &[Entry]) -> bool {
        self.0.extend_from_slice(batch);
        true
    }
}

struct Quiet;

impl Progress for Quiet {
    fn update(&mut self, _: u64, _: Option<u64>) {}
    fn canceled(&mut self) -> bool {
        false
    }
}

const fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn stream_byte(seed: u64, offset: u64) -> u8 {
    mix(seed ^ (offset >> 3)).to_le_bytes()[(offset & 7) as usize]
}

fn fill(seed: u64, offset: u64, buf: &mut [u8]) {
    let mut at = offset;
    let mut i = 0;
    while i < buf.len() {
        if at.is_multiple_of(8) && buf.len() - i >= 8 {
            buf[i..i + 8].copy_from_slice(&mix(seed ^ (at >> 3)).to_le_bytes());
            i += 8;
            at += 8;
        } else {
            buf[i] = stream_byte(seed, at);
            i += 1;
            at += 1;
        }
    }
}

struct Generated {
    seed: u64,
    offset: u64,
    end: u64,
}

impl Source for Generated {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        let n = usize::try_from(self.end - self.offset).map_or(buf.len(), |left| left.min(buf.len()));
        fill(self.seed, self.offset, &mut buf[..n]);
        self.offset += n as u64;
        Ok(n)
    }

    fn size(&self) -> Option<u64> {
        Some(self.end - self.offset)
    }
}

struct Compare {
    seed: u64,
    offset: u64,
    expected: Vec<u8>,
    wrong_at: Option<u64>,
}

impl Compare {
    const fn new(seed: u64, offset: u64) -> Self {
        Self { seed, offset, expected: Vec::new(), wrong_at: None }
    }
}

impl Sink for Compare {
    fn write(&mut self, data: &[u8]) -> Result<(), Status> {
        self.expected.resize(data.len(), 0);
        fill(self.seed, self.offset, &mut self.expected);
        if let Some(i) = data.iter().zip(&self.expected).position(|(a, b)| a != b) {
            self.wrong_at = Some(self.offset + i as u64);
            return Err(Status::internal("wrong byte"));
        }
        self.offset += data.len() as u64;
        Ok(())
    }
}

#[derive(Default)]
struct Bytes(Vec<u8>);

impl Sink for Bytes {
    fn write(&mut self, data: &[u8]) -> Result<(), Status> {
        self.0.extend_from_slice(data);
        Ok(())
    }
}

struct Slice<'a>(&'a [u8]);

impl Source for Slice<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        let n = self.0.len().min(buf.len());
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }

    fn size(&self) -> Option<u64> {
        Some(self.0.len() as u64)
    }
}

impl Conn {
    async fn make_dir(&mut self, path: &[u8]) -> Result<(), Status> {
        each!(self, b => b.make_dir(path, true, &c()).await)
    }

    async fn remove_file(&mut self, path: &[u8]) -> Result<(), Status> {
        each!(self, b => b.remove_file(path, &c()).await)
    }

    async fn remove_dir(&mut self, path: &[u8]) -> Result<(), Status> {
        each!(self, b => b.remove_dir(path, &c()).await)
    }

    async fn stat(&mut self, path: &[u8]) -> Result<Entry, Status> {
        each!(self, b => b.stat(path, false, &c()).await)
    }

    async fn list_batches(&mut self, dir: &[u8], batch_size: usize) -> Result<Vec<Vec<Entry>>, Status> {
        struct Batches(Vec<Vec<Entry>>);
        impl ListSink for Batches {
            fn entries(&mut self, batch: &[Entry]) -> bool {
                self.0.push(batch.to_vec());
                true
            }
        }
        let mut sink = Batches(Vec::new());
        let options = ListOptions { batch_size, ..ListOptions::default() };
        each!(self, b => b.list(dir, options, &mut sink, &c()).await)?;
        Ok(sink.0)
    }

    async fn list(&mut self, dir: &[u8]) -> Result<Vec<Entry>, Status> {
        let mut sink = Collect(Vec::new());
        each!(self, b => b.list(dir, ListOptions::default(), &mut sink, &c()).await)?;
        Ok(sink.0)
    }

    async fn upload(&mut self, path: &[u8], source: &mut dyn Source) -> Result<(), Status> {
        let options = WriteOptions { expected_size: source.size(), ..WriteOptions::default() };
        each!(self, b => b.upload(path, &options, source, &mut Quiet, &c()).await)
    }

    async fn download(
        &mut self,
        path: &[u8],
        offset: u64,
        length: Option<u64>,
        sink: &mut dyn Sink,
    ) -> Result<(), Status> {
        each!(self, b => b.download(path, offset, length, sink, &mut Quiet, &c()).await)
    }

    async fn disconnect(&mut self) {
        each!(self, b => b.disconnect().await);
    }
}

fn unique(proto: Proto, what: &str) -> Vec<u8> {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    format!(
        "{}bigdata-{what}-{}-{}",
        proto.root(),
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
    .into_bytes()
}

fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut path = dir.to_vec();
    path.push(b'/');
    path.extend_from_slice(name);
    path
}

fn names(entries: &[Entry]) -> Vec<String> {
    let mut names: Vec<String> =
        entries.iter().map(|e| String::from_utf8_lossy(&e.name).into_owned()).collect();
    names.sort();
    names
}

fn text(path: &[u8]) -> String {
    String::from_utf8_lossy(path).into_owned()
}

async fn remove_tree(conn: &mut Conn, top: &[u8]) -> Result<(), Status> {
    let mut pending = vec![(top.to_vec(), false)];
    while let Some((dir, emptied)) = pending.pop() {
        if emptied {
            conn.remove_dir(&dir).await?;
            continue;
        }
        let entries = match conn.list(&dir).await {
            Ok(entries) => entries,
            Err(e) if e.name == ErrorName::NotFound && dir == top => return Ok(()),
            Err(e) => return Err(e),
        };
        pending.push((dir.clone(), true));
        for e in entries {
            let child = join(&dir, &e.name);
            if e.kind == EntryType::Directory {
                pending.push((child, false));
            } else {
                conn.remove_file(&child).await?;
            }
        }
    }
    Ok(())
}

fn block_on<F: Future>(name: &str, f: F) -> F::Output {
    let started = std::time::Instant::now();
    let output = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(f);
    eprintln!("bigdata: {} took {:.1} s", name.to_lowercase(), started.elapsed().as_secs_f64());
    output
}

async fn cleaned(proto: Proto, dirs: &[Vec<u8>]) -> Result<(), String> {
    let mut conn = open(proto).await;
    for dir in dirs {
        remove_tree(&mut conn, dir)
            .await
            .map_err(|e| format!("{proto:?}: removing {} failed: {e:?}", text(dir)))?;
        match conn.stat(dir).await {
            Err(e) if e.name == ErrorName::NotFound => {}
            other => return Err(format!("{proto:?}: {} is still there after removal: {other:?}", text(dir))),
        }
    }
    conn.disconnect().await;
    Ok(())
}

async fn guarded<F: Future<Output = Result<(), String>>>(
    proto: Proto,
    hang: Duration,
    what: &str,
    work: F,
) -> Result<(), String> {
    tokio::time::timeout(hang, work)
        .await
        .unwrap_or_else(|_elapsed| Err(format!("{proto:?}: {what} hung for {hang:?}")))
}

fn peak_rss_reset() {
    std::fs::write("/proc/self/clear_refs", b"5").expect("resetting the peak RSS");
}

fn peak_rss() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("/proc/self/status");
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).expect("VmHWM");
    let kib: u64 = line.split_whitespace().nth(1).and_then(|n| n.parse().ok()).expect("VmHWM in kB");
    kib * 1024
}

async fn big_upload(proto: Proto, dir: &[u8]) -> Result<(), String> {
    let seed = 0x6269_6764_6174_6131 ^ proto as u64;
    let file = join(dir, b"big.bin");
    let mut conn = open(proto).await;
    conn.make_dir(dir).await.map_err(|e| format!("{proto:?}: mkdir: {e:?}"))?;
    peak_rss_reset();
    conn.upload(&file, &mut Generated { seed, offset: 0, end: BIG })
        .await
        .map_err(|e| format!("{proto:?}: upload of {BIG} bytes failed: {e:?}"))?;
    let rss = peak_rss();
    if rss > RSS_CAP {
        return Err(format!("{proto:?}: peak RSS during the upload was {rss} bytes, cap {RSS_CAP}"));
    }
    let listed = conn.list(dir).await.map_err(|e| format!("{proto:?}: list: {e:?}"))?;
    if names(&listed) != ["big.bin"] {
        return Err(format!(
            "{proto:?}: the folder holds {:?} after the upload, not only big.bin",
            names(&listed)
        ));
    }
    let size = conn.stat(&file).await.map_err(|e| format!("{proto:?}: stat: {e:?}"))?.size;
    if size != Some(BIG) {
        return Err(format!("{proto:?}: size after upload {size:?}, uploaded {BIG}"));
    }
    for start in [BOUNDARY - 4096, BOUNDARY + 65_537] {
        let mut range = Compare::new(seed, start);
        conn.download(&file, start, Some(8192), &mut range).await.map_err(|e| {
            format!("{proto:?}: range read at {start} failed: {e:?}, wrong byte at {:?}", range.wrong_at)
        })?;
        if range.offset != start + 8192 {
            return Err(format!(
                "{proto:?}: range read at {start} ended at {}, not {}",
                range.offset,
                start + 8192
            ));
        }
    }
    peak_rss_reset();
    let mut whole = Compare::new(seed, 0);
    conn.download(&file, 0, None, &mut whole).await.map_err(|e| {
        format!("{proto:?}: download failed: {e:?}, first wrong byte at {:?}", whole.wrong_at)
    })?;
    if whole.offset != BIG {
        return Err(format!("{proto:?}: download ended at {}, uploaded {BIG}", whole.offset));
    }
    let rss = peak_rss();
    if rss > RSS_CAP {
        return Err(format!("{proto:?}: peak RSS during the download was {rss} bytes, cap {RSS_CAP}"));
    }
    conn.remove_file(&file).await.map_err(|e| format!("{proto:?}: remove: {e:?}"))?;
    let left = conn.list(dir).await.map_err(|e| format!("{proto:?}: list: {e:?}"))?;
    if !left.is_empty() {
        return Err(format!("{proto:?}: left after removing big.bin: {:?}", names(&left)));
    }
    conn.disconnect().await;
    Ok(())
}

async fn deep_tree(proto: Proto, top: &[u8]) -> Result<(), String> {
    let mut conn = open(proto).await;
    conn.make_dir(top).await.map_err(|e| format!("{proto:?}: mkdir: {e:?}"))?;
    let mut dirs = vec![top.to_vec()];
    for level in 0..DEPTH {
        let dir = join(dirs.last().expect("a parent"), format!("d{level:03}").as_bytes());
        conn.make_dir(&dir).await.map_err(|e| format!("{proto:?}: mkdir at level {level}: {e:?}"))?;
        let body = format!("{level}");
        conn.upload(&join(&dir, b"f"), &mut Slice(body.as_bytes()))
            .await
            .map_err(|e| format!("{proto:?}: upload at level {level}: {e:?}"))?;
        dirs.push(dir);
    }
    let mut seen_dirs = 0;
    let mut seen_files = 0;
    let mut pending = vec![(top.to_vec(), 0_usize)];
    while let Some((dir, depth)) = pending.pop() {
        let entries =
            conn.list(&dir).await.map_err(|e| format!("{proto:?}: walk at depth {depth}: {e:?}"))?;
        let want: Vec<String> = match depth {
            0 => vec!["d000".to_owned()],
            DEPTH => vec!["f".to_owned()],
            _ => vec![format!("d{depth:03}"), "f".to_owned()],
        };
        let got = names(&entries);
        if got != want {
            return Err(format!("{proto:?}: walk at depth {depth} found {got:?}"));
        }
        for e in entries {
            let path = join(&dir, &e.name);
            match e.kind {
                EntryType::Directory => {
                    seen_dirs += 1;
                    pending.push((path, depth + 1));
                }
                EntryType::File => {
                    seen_files += 1;
                    let mut body = Bytes::default();
                    conn.download(&path, 0, None, &mut body)
                        .await
                        .map_err(|e| format!("{proto:?}: read at depth {depth}: {e:?}"))?;
                    if body.0 != format!("{}", depth - 1).into_bytes() {
                        return Err(format!("{proto:?}: file at depth {depth} holds {:?}", text(&body.0)));
                    }
                }
                other => return Err(format!("{proto:?}: {other:?} at depth {depth}")),
            }
        }
    }
    if (seen_dirs, seen_files) != (DEPTH, DEPTH) {
        return Err(format!(
            "{proto:?}: walk saw {seen_dirs} folders and {seen_files} files, made {DEPTH} each"
        ));
    }
    while let Some(dir) = dirs.pop() {
        if dirs.is_empty() {
            conn.remove_dir(&dir).await.map_err(|e| format!("{proto:?}: rmdir top: {e:?}"))?;
            break;
        }
        conn.remove_file(&join(&dir, b"f"))
            .await
            .map_err(|e| format!("{proto:?}: remove at {}: {e:?}", dirs.len()))?;
        conn.remove_dir(&dir).await.map_err(|e| format!("{proto:?}: rmdir at {}: {e:?}", dirs.len()))?;
    }
    match conn.stat(top).await {
        Err(e) if e.name == ErrorName::NotFound => {}
        other => return Err(format!("{proto:?}: the tree's top is still there: {other:?}")),
    }
    conn.disconnect().await;
    Ok(())
}

async fn wide_listing(proto: Proto) -> Result<(), String> {
    let dir = format!("{}{}", proto.root(), var("NETVFS_BIGDATA_WIDE")).into_bytes();
    let mut conn = open(proto).await;
    let batches = conn
        .list_batches(&dir, 256)
        .await
        .map_err(|e| format!("{proto:?}: listing {WIDE} entries: {e:?}"))?;
    if let Some(bad) = batches.iter().find(|b| b.is_empty() || b.len() > 256) {
        return Err(format!("{proto:?}: a batch of {} entries, batch size 256", bad.len()));
    }
    let entries: Vec<Entry> = batches.into_iter().flatten().collect();
    if let Some(e) = entries.iter().find(|e| e.kind != EntryType::File) {
        return Err(format!("{proto:?}: {} is a {:?}", text(&e.name), e.kind));
    }
    let got = names(&entries);
    let want: Vec<String> = (0..WIDE).map(|i| format!("f{i:06}")).collect();
    if got != want {
        let missing = want.iter().filter(|n| got.binary_search(n).is_err()).take(3).collect::<Vec<_>>();
        return Err(format!("{proto:?}: listed {} entries of {WIDE}, missing e.g. {missing:?}", got.len()));
    }
    conn.disconnect().await;
    Ok(())
}

fn small_body(index: usize) -> Vec<u8> {
    let mut body = vec![0; SMALL_SIZE];
    fill(index as u64 ^ 0x736d_616c_6c00_0000, 0, &mut body);
    body
}

fn small_name(index: usize) -> String {
    format!("s{index:05}.bin")
}

async fn copy_ring(dirs: &[(Proto, Vec<u8>)]) -> Result<(), String> {
    let (first, first_dir) = &dirs[0];
    let mut from = open(*first).await;
    from.make_dir(first_dir).await.map_err(|e| format!("{first:?}: mkdir: {e:?}"))?;
    for i in 0..SMALL_FILES {
        let body = small_body(i);
        from.upload(&join(first_dir, small_name(i).as_bytes()), &mut Slice(&body))
            .await
            .map_err(|e| format!("{first:?}: upload of file {i}: {e:?}"))?;
    }
    for hop in dirs.windows(2) {
        let ((src, src_dir), (dst, dst_dir)) = (&hop[0], &hop[1]);
        eprintln!("bigdata: copying {SMALL_FILES} files from {src:?} to {dst:?}");
        let mut to = open(*dst).await;
        to.make_dir(dst_dir).await.map_err(|e| format!("{dst:?}: mkdir: {e:?}"))?;
        let listed = from.list(src_dir).await.map_err(|e| format!("{src:?}: list: {e:?}"))?;
        if listed.len() != SMALL_FILES {
            return Err(format!("{src:?}: lists {} files, {SMALL_FILES} were written", listed.len()));
        }
        for i in 0..SMALL_FILES {
            let name = small_name(i);
            let mut body = Bytes::default();
            from.download(&join(src_dir, name.as_bytes()), 0, None, &mut body)
                .await
                .map_err(|e| format!("{src:?}: read of {name}: {e:?}"))?;
            if body.0 != small_body(i) {
                return Err(format!("{src:?}: {name} holds {} other bytes", body.0.len()));
            }
            to.upload(&join(dst_dir, name.as_bytes()), &mut Slice(&body.0))
                .await
                .map_err(|e| format!("{src:?} to {dst:?}: upload of {name}: {e:?}"))?;
        }
        from.disconnect().await;
        from = to;
    }
    let (last, last_dir) = dirs.last().expect("a last hop");
    let listed = from.list(last_dir).await.map_err(|e| format!("{last:?}: list: {e:?}"))?;
    let want: Vec<String> = (0..SMALL_FILES).map(small_name).collect();
    if names(&listed) != want {
        return Err(format!("{last:?}: lists {} names, not the {SMALL_FILES} copied", listed.len()));
    }
    for i in 0..SMALL_FILES {
        let name = small_name(i);
        let mut body = Bytes::default();
        from.download(&join(last_dir, name.as_bytes()), 0, None, &mut body)
            .await
            .map_err(|e| format!("{last:?}: read of {name}: {e:?}"))?;
        if body.0 != small_body(i) {
            return Err(format!("{last:?}: {name} holds {} other bytes", body.0.len()));
        }
    }
    from.disconnect().await;
    Ok(())
}

fn upload_test(proto: Proto) {
    if !enabled() {
        return;
    }
    block_on(&format!("upload_over_{proto:?}"), async {
        let dir = unique(proto, "big");
        let result = guarded(proto, BIG_HANG, "the 4.5 GiB upload", big_upload(proto, &dir)).await;
        let cleanup = cleaned(proto, &[dir]).await;
        result.unwrap();
        cleanup.unwrap();
    });
}

fn tree_test(proto: Proto) {
    if !enabled() {
        return;
    }
    block_on(&format!("tree_over_{proto:?}"), async {
        let top = unique(proto, "deep");
        let result = guarded(proto, HANG, "the deep tree", deep_tree(proto, &top)).await;
        let cleanup = cleaned(proto, &[top]).await;
        result.unwrap();
        cleanup.unwrap();
    });
}

fn wide_test(proto: Proto) {
    if !enabled() {
        return;
    }
    block_on(&format!("listing_over_{proto:?}"), async {
        guarded(proto, HANG, "the wide listing", wide_listing(proto)).await.unwrap();
    });
}

#[test]
fn a_4_5_gib_upload_reads_back_byte_for_byte_over_sftp() {
    upload_test(Proto::Sftp);
}

#[test]
fn a_4_5_gib_upload_reads_back_byte_for_byte_over_smb() {
    upload_test(Proto::Smb);
}

#[test]
fn a_4_5_gib_upload_reads_back_byte_for_byte_over_webdav() {
    upload_test(Proto::Webdav);
}

#[test]
fn a_4_5_gib_upload_reads_back_byte_for_byte_over_ftps() {
    upload_test(Proto::Ftps);
}

#[test]
fn a_200_level_tree_is_made_walked_and_removed_over_sftp() {
    tree_test(Proto::Sftp);
}

#[test]
fn a_200_level_tree_is_made_walked_and_removed_over_smb() {
    tree_test(Proto::Smb);
}

#[test]
fn a_200_level_tree_is_made_walked_and_removed_over_webdav() {
    tree_test(Proto::Webdav);
}

#[test]
fn a_200_level_tree_is_made_walked_and_removed_over_ftps() {
    tree_test(Proto::Ftps);
}

#[test]
fn a_folder_of_100000_entries_lists_whole_over_sftp() {
    wide_test(Proto::Sftp);
}

#[test]
fn a_folder_of_100000_entries_lists_whole_over_smb() {
    wide_test(Proto::Smb);
}

#[test]
fn a_folder_of_100000_entries_lists_whole_over_webdav() {
    wide_test(Proto::Webdav);
}

#[test]
fn a_folder_of_100000_entries_lists_whole_over_ftps() {
    wide_test(Proto::Ftps);
}

#[test]
fn ten_thousand_small_files_copy_across_all_four_protocols() {
    if !enabled() {
        return;
    }
    let ring: Vec<(Proto, Vec<u8>)> = [Proto::Sftp, Proto::Smb, Proto::Webdav, Proto::Ftps, Proto::Sftp]
        .into_iter()
        .map(|p| (p, unique(p, "small")))
        .collect();
    block_on("small_files_copy_ring", async {
        let result = guarded(Proto::Sftp, RING_HANG, "the copy ring", copy_ring(&ring)).await;
        let mut cleanup = Ok(());
        for (proto, dir) in &ring {
            let done = cleaned(*proto, std::slice::from_ref(dir)).await;
            if cleanup.is_ok() {
                cleanup = done;
            }
        }
        result.unwrap();
        cleanup.unwrap();
    });
}
