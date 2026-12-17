// SPDX-License-Identifier: LGPL-2.1-or-later

use crate::bridge::CONSUMER;
use crate::data::{Checker, Compared, Stream};
use crate::deadline::Deadline;
use crate::router::{Key, Next, Router};
use netvfs_bridge_proto::Fd;
use netvfs_bridge_proto::{
    BridgeError, Connection, Opts, Signal, WireLocation, value_bytes, value_i64, value_str,
};
use std::future::Future;
use std::io::{self, PipeReader, PipeWriter, Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::sync::oneshot;

pub const GUARD: Duration = Duration::from_mins(10);
const CHUNK: usize = 1 << 16;
pub const SMALL: u64 = 64 * 1024;
pub const MEDIUM: u64 = 4 * 1024 * 1024;
const FEED_BEFORE_CANCEL: u64 = 1024 * 1024;
const READ_BEFORE_CANCEL: u64 = 256 * 1024;
const LIST_BATCH: u32 = 512;
const BUSY: &str = "TooManyConnections";
const CANCELED: &str = "Canceled";
const NOT_FOUND: &str = "NotFound";

pub type Outcome<T> = Result<T, String>;

#[derive(Debug, Default)]
pub struct Stats {
    pub bytes: AtomicU64,
    pub jobs: AtomicU64,
    pub cancels: AtomicU64,
    pub disconnects: AtomicU64,
}

impl Stats {
    fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub id: String,
    pub provider: String,
    pub index: usize,
    pub run_dir: Vec<u8>,
    pub handles: bool,
}

pub fn join(base: &[u8], name: &str) -> Vec<u8> {
    let mut path = base.to_vec();
    if !path.is_empty() && !path.ends_with(b"/") {
        path.push(b'/');
    }
    path.extend_from_slice(name.as_bytes());
    path
}

pub fn start_path(location: &WireLocation) -> Vec<u8> {
    location.info.get("path").and_then(|v| value_bytes(v)).unwrap_or_default()
}

pub fn seed(round: u32, index: usize, file: u8) -> u64 {
    let index = u64::try_from(index).unwrap_or(0xFFFF) & 0xFFFF;
    u64::from(round).wrapping_shl(24).wrapping_add(index.wrapping_shl(8)).wrapping_add(u64::from(file))
}

pub fn bare_name(e: &zbus::Error) -> String {
    let error = BridgeError::from(e.clone());
    error.netvfs_name().map_or_else(|| error.to_string(), str::to_owned)
}

pub fn busy_wait(error: &BridgeError) -> Option<Duration> {
    match error {
        BridgeError::Remote { retry_after_ms, .. } if error.netvfs_name() == Some(BUSY) => {
            Some(retry_wait(*retry_after_ms))
        }
        _ => None,
    }
}

pub fn retry_wait(retry_after_ms: Option<u64>) -> Duration {
    Duration::from_millis(retry_after_ms.unwrap_or(100).clamp(10, 5000))
}

#[derive(Debug, PartialEq, Eq)]
pub enum JobEnd {
    Done,
    Retry,
    Failed,
}

pub fn job_end(error: &str, end: Deadline) -> JobEnd {
    if error.is_empty() {
        JobEnd::Done
    } else if error == BUSY && !end.passed() {
        JobEnd::Retry
    } else {
        JobEnd::Failed
    }
}

pub fn removed(path: &[u8], result: Result<(), String>) -> Outcome<()> {
    match result {
        Ok(()) => Ok(()),
        Err(name) if name == NOT_FOUND => Ok(()),
        Err(name) => Err(format!("RemoveFile {}: {name}", shown(path))),
    }
}

pub fn reads_handles(flags: &[String]) -> bool {
    flags.iter().any(|f| f == "ReadHandles")
}

pub fn told(name: &str, message: &str, detail: Option<&str>) -> String {
    let mut said = name.to_owned();
    if !name.is_empty() && !message.is_empty() {
        said = format!("{said}: {message}");
    }
    match detail {
        Some(d) if !name.is_empty() && !d.is_empty() && d != message => format!("{said} ({d})"),
        _ => said,
    }
}

#[derive(Debug)]
struct Finish {
    name: String,
    said: String,
    retry_ms: Option<i64>,
}

pub fn ended(what: &str, error: &str) -> Outcome<()> {
    if error.is_empty() { Ok(()) } else { Err(format!("{what}: {error}")) }
}

pub fn gone(loc: &str, path: &[u8], stat: Result<(), String>) -> Outcome<()> {
    match stat {
        Err(name) if name == NOT_FOUND => Ok(()),
        Err(name) => Err(format!("Stat {}: {name}", shown(path))),
        Ok(()) => Err(format!("{} is left on {loc}", shown(path))),
    }
}

fn shown(path: &[u8]) -> String {
    String::from_utf8_lossy(path).into_owned()
}

#[derive(Debug, Clone)]
pub struct Client {
    pub conn: Connection,
    pub router: Router,
}

impl Client {
    pub async fn hello(conn: Connection) -> Outcome<Self> {
        let router = Router::spawn(conn.signals());
        conn.proxy().hello(CONSUMER).await.map_err(|e| format!("Hello: {}", bare_name(&e)))?;
        Ok(Self { conn, router })
    }

    pub async fn open(socket: &Path) -> Outcome<Self> {
        let conn = netvfs_bridge_proto::connect(socket).await.map_err(|e| format!("connect: {e}"))?;
        Self::hello(conn).await
    }

    async fn retry_busy<T, F, Fut>(&self, what: &str, mut call: F) -> Outcome<T>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = zbus::Result<T>>,
    {
        let end = Deadline::after(GUARD);
        loop {
            match call().await {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let error = BridgeError::from(e);
                    let Some(wait) = busy_wait(&error) else {
                        return Err(format!("{what}: {}", error.netvfs_name().unwrap_or(&error.to_string())));
                    };
                    if end.passed() {
                        return Err(format!("{what}: still {BUSY} after {GUARD:?}"));
                    }
                    tokio::time::sleep(wait).await;
                }
            }
        }
    }

    async fn job_end(&self, job: u32, what: &str) -> Outcome<Finish> {
        let mut waiter = self.router.take(Key::Job(job));
        loop {
            match waiter.next(GUARD).await {
                Ok(Signal::JobFinished { error, message, extra, .. }) => {
                    let detail = extra.get("detail").and_then(|v| value_str(v));
                    return Ok(Finish {
                        said: told(&error, &message, detail.as_deref()),
                        name: error,
                        retry_ms: extra.get("retryAfterMs").and_then(|v| value_i64(v)),
                    });
                }
                Ok(_) => {}
                Err(Next::Closed) => {
                    return Err(format!("{what}: the connection closed before the job ended"));
                }
                Err(_) => return Err(format!("{what}: hang, no JobFinished in {GUARD:?}")),
            }
        }
    }

    async fn fdless_job<F, Fut>(&self, what: &str, mut start: F) -> Outcome<()>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = zbus::Result<u32>>,
    {
        let end = Deadline::after(GUARD);
        loop {
            let job = self.retry_busy(what, &mut start).await?;
            let finish = self.job_end(job, what).await?;
            match job_end(&finish.name, end) {
                JobEnd::Done => return Ok(()),
                JobEnd::Retry => {
                    tokio::time::sleep(retry_wait(finish.retry_ms.and_then(|ms| u64::try_from(ms).ok())))
                        .await;
                }
                JobEnd::Failed => return Err(format!("{what}: {}", finish.said)),
            }
        }
    }

    async fn job_ok(&self, job: u32, what: &str) -> Outcome<()> {
        ended(what, &self.job_end(job, what).await?.said)
    }

    async fn list_names(&self, loc: &str, dir: &[u8]) -> Outcome<Vec<String>> {
        let what = format!("List {}", shown(dir));
        let req = self.retry_busy(&what, || self.conn.proxy().list(loc, dir, "", LIST_BATCH)).await?;
        let mut waiter = self.router.take(Key::Request(req));
        let mut names = Vec::new();
        loop {
            match waiter.next(GUARD).await {
                Ok(Signal::ListBatch { entries, .. }) => {
                    names.extend(entries.into_iter().map(|e| String::from_utf8_lossy(&e.name).into_owned()));
                }
                Ok(Signal::ListDone { error, message, .. }) => {
                    ended(&what, &told(&error, &message, None))?;
                    names.sort();
                    return Ok(names);
                }
                Ok(_) => {}
                Err(Next::Closed) => return Err(format!("{what}: the connection closed")),
                Err(_) => return Err(format!("{what}: hang, no ListDone in {GUARD:?}")),
            }
        }
    }

    async fn upload(&self, loc: &str, path: &[u8], seed: u64, len: u64) -> Outcome<()> {
        let what = format!("Upload {}", shown(path));
        let (reader, writer) = io::pipe().map_err(|e| format!("{what}: pipe: {e}"))?;
        let feeder = feed_all(seed, len, writer);
        let opts = Opts::default();
        let started = self
            .retry_busy(&what, || self.conn.proxy().upload(loc, path, Fd::from(reader.as_fd()), &opts))
            .await;
        drop(reader);
        let ended = match started {
            Ok(job) => self.job_ok(job, &what).await,
            Err(e) => Err(e),
        };
        let fed = feeder.join().map_err(|_e| format!("{what}: the feeding thread panicked"))?;
        ended?;
        fed.map_err(|e| format!("{what}: feeding: {e}"))
    }

    async fn download_check(&self, loc: &str, path: &[u8], seed: u64, len: u64) -> Outcome<()> {
        let what = format!("Download {}", shown(path));
        let (reader, writer) = io::pipe().map_err(|e| format!("{what}: pipe: {e}"))?;
        let checker = drain_check(seed, len, reader);
        let opts = Opts::default();
        let started = self
            .retry_busy(&what, || self.conn.proxy().download(loc, path, Fd::from(writer.as_fd()), &opts))
            .await;
        drop(writer);
        let ended = match started {
            Ok(job) => self.job_ok(job, &what).await,
            Err(e) => Err(e),
        };
        let compared = checker.join().map_err(|_e| format!("{what}: the reading thread panicked"))?;
        ended?;
        match compared.map_err(|e| format!("{what}: reading: {e}"))? {
            Compared::Same => Ok(()),
            other => Err(format!("{what}: bytes differ: {other:?}")),
        }
    }

    async fn put(&self, loc: &str, path: &[u8], seed: u64, len: u64) -> Outcome<()> {
        let part = [path, b".part"].concat();
        self.upload(loc, &part, seed, len).await?;
        let what = format!("Rename {}", shown(&part));
        self.retry_busy(&what, || self.conn.proxy().rename(loc, &part, path, false)).await?;
        let what = format!("Stat {}", shown(path));
        let entry = self.retry_busy(&what, || self.conn.proxy().stat(loc, path, true, "")).await?;
        if u64::try_from(entry.size).ok() != Some(len) {
            return Err(format!("{what}: size {} instead of {len}", entry.size));
        }
        Ok(())
    }

    async fn ranges(&self, loc: &str, path: &[u8], seed: u64, len: u64) -> Outcome<()> {
        let what = format!("OpenRead {}", shown(path));
        let (handle, size) = self.retry_busy(&what, || self.conn.proxy().open_read(loc, path, "")).await?;
        let read = async {
            if u64::try_from(size).ok() != Some(len) {
                return Err(format!("{what}: size {size} instead of {len}"));
            }
            let whole = Stream::bytes(seed, usize::try_from(len).map_err(|e| e.to_string())?);
            for (offset, count) in
                [(0_usize, 4096_usize), (1_048_579, 100_000), (whole.len().saturating_sub(10), 10)]
            {
                let got = self.read_range(handle, offset, count).await?;
                let want = whole.get(offset..offset.saturating_add(count)).unwrap_or_default();
                if got != want {
                    return Err(format!("{what}: bytes at {offset}+{count} differ"));
                }
            }
            Ok(())
        };
        let checked = read.await;
        let closed = self.conn.proxy().close(handle).await.map_err(|e| format!("Close: {}", bare_name(&e)));
        checked.and(closed)
    }

    async fn read_range(&self, handle: u32, offset: usize, count: usize) -> Outcome<Vec<u8>> {
        let mut out = Vec::with_capacity(count);
        loop {
            let left = count.saturating_sub(out.len());
            if left == 0 {
                break;
            }
            let at = i64::try_from(offset.saturating_add(out.len())).map_err(|e| e.to_string())?;
            let max = u32::try_from(left).map_err(|e| e.to_string())?;
            let netvfs_bridge_proto::Bytes(data) =
                self.retry_busy("Read", || self.conn.proxy().read(handle, at, max)).await?;
            if data.is_empty() {
                break;
            }
            out.extend_from_slice(&data);
        }
        Ok(out)
    }

    async fn canceled_upload(&self, loc: &str, path: &[u8], seed: u64) -> Outcome<()> {
        let what = format!("canceled Upload {}", shown(path));
        let (reader, writer) = io::pipe().map_err(|e| format!("{what}: pipe: {e}"))?;
        let (held, fed, stop) = feed_then_hold(seed, FEED_BEFORE_CANCEL, writer);
        let opts = Opts::default();
        let started = self
            .retry_busy(&what, || self.conn.proxy().upload(loc, path, Fd::from(reader.as_fd()), &opts))
            .await;
        drop(reader);
        let result = async {
            let job = started?;
            tokio::time::timeout(GUARD, fed)
                .await
                .map_err(|_e| format!("{what}: hang, the bridge stopped reading"))?
                .map_err(|_e| format!("{what}: the bridge closed the pipe early"))?;
            self.retry_busy("Cancel", || self.conn.proxy().cancel(job)).await?;
            let finish = self.job_end(job, &what).await?;
            if finish.name == CANCELED {
                Ok(())
            } else {
                Err(format!("{what}: ended with \"{}\", not {CANCELED}", finish.said))
            }
        }
        .await;
        drop(stop);
        held.join().map_err(|_e| format!("{what}: the feeding thread panicked"))?;
        result?;
        removed(path, self.conn.proxy().remove_file(loc, path).await.map_err(|e| bare_name(&e)))
    }

    async fn canceled_download(&self, loc: &str, path: &[u8]) -> Outcome<()> {
        let what = format!("canceled Download {}", shown(path));
        let (reader, writer) = io::pipe().map_err(|e| format!("{what}: pipe: {e}"))?;
        let (held, read, stop) = read_then_hold(READ_BEFORE_CANCEL, reader);
        let opts = Opts::default();
        let started = self
            .retry_busy(&what, || self.conn.proxy().download(loc, path, Fd::from(writer.as_fd()), &opts))
            .await;
        drop(writer);
        let result = async {
            let job = started?;
            tokio::time::timeout(GUARD, read)
                .await
                .map_err(|_e| format!("{what}: hang, the bridge stopped writing"))?
                .map_err(|_e| format!("{what}: the download ended early"))?;
            self.retry_busy("Cancel", || self.conn.proxy().cancel(job)).await?;
            let finish = self.job_end(job, &what).await?;
            if finish.name == CANCELED {
                Ok(())
            } else {
                Err(format!("{what}: ended with \"{}\", not {CANCELED}", finish.said))
            }
        }
        .await;
        drop(stop);
        held.join().map_err(|_e| format!("{what}: the reading thread panicked"))?;
        result
    }

    async fn vanishing_download(socket: &Path, loc: &str, path: &[u8]) -> Outcome<()> {
        let what = format!("Download {} by a client that leaves", shown(path));
        let other = Self::open(socket).await.map_err(|e| format!("{what}: {e}"))?;
        let (reader, writer) = io::pipe().map_err(|e| format!("{what}: pipe: {e}"))?;
        let (held, read, stop) = read_then_hold(READ_BEFORE_CANCEL, reader);
        let opts = Opts::default();
        let started = other
            .retry_busy(&what, || other.conn.proxy().download(loc, path, Fd::from(writer.as_fd()), &opts))
            .await;
        drop(writer);
        let result = async {
            started?;
            tokio::time::timeout(GUARD, read)
                .await
                .map_err(|_e| format!("{what}: hang, the bridge stopped writing"))?
                .map_err(|_e| format!("{what}: the download ended early"))
        }
        .await;
        other.conn.close().await;
        drop(stop);
        held.join().map_err(|_e| format!("{what}: the reading thread panicked"))?;
        result
    }

    pub async fn round(
        &self,
        socket: &Path,
        here: &Place,
        there: &Place,
        round: u32,
        stats: &Stats,
    ) -> Outcome<()> {
        let loc = here.id.as_str();
        let dir = join(&here.run_dir, &format!("r{round}"));
        let what = format!("MakeDir {}", shown(&dir));
        self.retry_busy(&what, || self.conn.proxy().make_dir(loc, &dir, true)).await?;
        let small = join(&dir, "small.bin");
        let medium = join(&dir, "medium.bin");
        let (small_seed, medium_seed) = (seed(round, here.index, 1), seed(round, here.index, 2));
        self.put(loc, &small, small_seed, SMALL).await?;
        self.put(loc, &medium, medium_seed, MEDIUM).await?;
        self.download_check(loc, &small, small_seed, SMALL).await?;
        self.download_check(loc, &medium, medium_seed, MEDIUM).await?;
        Stats::add(&stats.bytes, (SMALL.saturating_add(MEDIUM)).saturating_mul(2));
        Stats::add(&stats.jobs, 4);
        if here.handles {
            self.ranges(loc, &medium, medium_seed, MEDIUM).await?;
        }
        let names = self.list_names(loc, &dir).await?;
        if names != ["medium.bin", "small.bin"] {
            return Err(format!("List {}: {names:?}", shown(&dir)));
        }

        let copy = join(&there.run_dir, &format!("from-{}-r{round}.bin", here.index));
        let what = format!("CopyAcross {} to {} {}", shown(&medium), there.id, shown(&copy));
        let opts = Opts::default();
        self.fdless_job(&what, || self.conn.proxy().copy_across(loc, &medium, &there.id, &copy, &opts))
            .await?;
        self.download_check(&there.id, &copy, medium_seed, MEDIUM).await?;
        let what = format!("RemoveFile {}", shown(&copy));
        self.retry_busy(&what, || self.conn.proxy().remove_file(&there.id, &copy)).await?;
        Stats::add(&stats.bytes, MEDIUM.saturating_mul(2));
        Stats::add(&stats.jobs, 2);

        self.canceled_upload(loc, &join(&dir, "canceled.bin.part"), seed(round, here.index, 3)).await?;
        self.canceled_download(loc, &medium).await?;
        Stats::add(&stats.cancels, 2);
        Self::vanishing_download(socket, loc, &medium).await?;
        Stats::add(&stats.disconnects, 1);
        Stats::add(&stats.bytes, FEED_BEFORE_CANCEL.saturating_add(READ_BEFORE_CANCEL.saturating_mul(2)));

        let what = format!("RemoveTree {}", shown(&dir));
        self.fdless_job(&what, || self.conn.proxy().remove_tree(loc, &dir)).await?;
        self.expect_gone(loc, &dir).await
    }

    pub async fn expect_gone(&self, loc: &str, path: &[u8]) -> Outcome<()> {
        let stat = self.conn.proxy().stat(loc, path, false, "").await.map(|_| ()).map_err(|e| bare_name(&e));
        gone(loc, path, stat)
    }

    pub async fn place(&self, location: &WireLocation, index: usize, run: &str) -> Outcome<Place> {
        let loc = location.id.as_str();
        let what = format!("Capabilities {loc}");
        let caps = self.retry_busy(&what, || self.conn.proxy().capabilities(loc)).await?;
        let run_dir = join(&start_path(location), &format!("{run}-{index}"));
        let what = format!("MakeDir {}", shown(&run_dir));
        self.retry_busy(&what, || self.conn.proxy().make_dir(loc, &run_dir, true)).await?;
        Ok(Place {
            id: location.id.clone(),
            provider: location.provider.clone(),
            index,
            run_dir,
            handles: reads_handles(&caps.flags),
        })
    }

    pub async fn clear(&self, place: &Place) -> Outcome<()> {
        let what = format!("RemoveTree {}", shown(&place.run_dir));
        self.fdless_job(&what, || self.conn.proxy().remove_tree(&place.id, &place.run_dir)).await?;
        self.expect_gone(&place.id, &place.run_dir).await
    }

    pub async fn disconnect(&self, loc: &str) -> Outcome<()> {
        self.retry_busy("Disconnect", || self.conn.proxy().disconnect(loc)).await
    }
}

fn feed_all(seed: u64, len: u64, mut writer: PipeWriter) -> JoinHandle<io::Result<()>> {
    std::thread::spawn(move || {
        let mut stream = Stream::new(seed, len);
        let mut buf = vec![0; CHUNK];
        loop {
            let n = stream.fill(&mut buf);
            if n == 0 {
                return Ok(());
            }
            writer.write_all(buf.get(..n).unwrap_or_default())?;
        }
    })
}

fn feed_then_hold(
    seed: u64,
    first: u64,
    writer: PipeWriter,
) -> (JoinHandle<()>, oneshot::Receiver<()>, mpsc::Sender<()>) {
    let (fed_tx, fed_rx) = oneshot::channel();
    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    let held = std::thread::spawn(move || {
        let mut writer = writer;
        let data = Stream::bytes(seed, usize::try_from(first).unwrap_or(CHUNK));
        if writer.write_all(&data).is_ok() {
            fed_tx.send(()).ok();
            stop_rx.recv().ok();
        }
    });
    (held, fed_rx, stop_tx)
}

fn drain_check(seed: u64, len: u64, mut reader: PipeReader) -> JoinHandle<io::Result<Compared>> {
    std::thread::spawn(move || {
        let mut checker = Checker::new(seed, len);
        let mut buf = vec![0; CHUNK];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                return Ok(checker.finish());
            }
            checker.feed(buf.get(..n).unwrap_or_default());
        }
    })
}

fn read_then_hold(
    first: u64,
    reader: PipeReader,
) -> (JoinHandle<()>, oneshot::Receiver<()>, mpsc::Sender<()>) {
    let (read_tx, read_rx) = oneshot::channel();
    let (stop_tx, stop_rx) = mpsc::channel::<()>();
    let held = std::thread::spawn(move || {
        let mut reader = reader;
        let mut buf = vec![0; usize::try_from(first).unwrap_or(CHUNK)];
        if reader.read_exact(&mut buf).is_ok() {
            read_tx.send(()).ok();
            stop_rx.recv().ok();
        }
    });
    (held, read_rx, stop_tx)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, reason = "tests")]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use zbus::wire::{OwnedVariant, Variant};

    fn remote(name: &str, retry_after_ms: Option<u64>) -> BridgeError {
        BridgeError::Remote {
            name: format!("org.netvfs.Error.{name}"),
            message: String::new(),
            detail: None,
            retry_after_ms,
        }
    }

    #[test]
    fn only_too_many_connections_is_waited_out() {
        assert_eq!(busy_wait(&remote(BUSY, Some(250))), Some(Duration::from_millis(250)));
        assert_eq!(busy_wait(&remote(BUSY, None)), Some(Duration::from_millis(100)));
        assert_eq!(busy_wait(&remote("RateLimited", Some(250))), None);
        assert_eq!(busy_wait(&BridgeError::InvalidArgs("x".into())), None);
    }

    #[test]
    fn retry_waits_are_clamped() {
        assert_eq!(retry_wait(Some(0)), Duration::from_millis(10));
        assert_eq!(retry_wait(Some(9_999)), Duration::from_secs(5));
        assert_eq!(retry_wait(Some(10)), Duration::from_millis(10));
        assert_eq!(retry_wait(Some(5000)), Duration::from_secs(5));
    }

    #[test]
    fn only_busy_jobs_are_started_again_and_only_until_the_deadline() {
        let later = || Deadline::after(Duration::from_hours(1));
        assert_eq!(job_end("", later()), JobEnd::Done);
        assert_eq!(job_end("", Deadline::after(Duration::ZERO)), JobEnd::Done);
        assert_eq!(job_end(BUSY, later()), JobEnd::Retry);
        assert_eq!(job_end("NotFound", later()), JobEnd::Failed);
        assert_eq!(job_end(BUSY, Deadline::after(Duration::ZERO)), JobEnd::Failed);
    }

    #[test]
    fn a_part_already_gone_counts_as_removed() {
        assert_eq!(removed(b"/p", Ok(())), Ok(()));
        assert_eq!(removed(b"/p", Err(NOT_FOUND.to_owned())), Ok(()));
        assert_eq!(removed(b"/p", Err("ReadOnly".to_owned())), Err("RemoveFile /p: ReadOnly".to_owned()));
    }

    #[test]
    fn ranged_reads_need_the_read_handles_flag() {
        assert!(reads_handles(&["Search".to_owned(), "ReadHandles".to_owned()]));
        assert!(!reads_handles(&["Search".to_owned()]));
        assert!(!reads_handles(&[]));
    }

    #[test]
    fn a_failure_is_told_with_its_message_and_a_different_detail() {
        assert_eq!(told("", "ignored", Some("ignored too")), "");
        assert_eq!(told("ProtocolError", "", None), "ProtocolError");
        assert_eq!(told("ProtocolError", "", Some("")), "ProtocolError");
        assert_eq!(told("ProtocolError", "bad", None), "ProtocolError: bad");
        assert_eq!(told("ProtocolError", "bad", Some("bad")), "ProtocolError: bad");
        assert_eq!(told("ProtocolError", "bad", Some("NT 0x1")), "ProtocolError: bad (NT 0x1)");
        assert_eq!(told("ProtocolError", "", Some("NT 0x1")), "ProtocolError (NT 0x1)");
    }

    #[test]
    fn an_empty_error_is_success() {
        assert_eq!(ended("List /a", ""), Ok(()));
        assert_eq!(ended("List /a", "NotFound"), Err("List /a: NotFound".to_owned()));
    }

    #[test]
    fn only_not_found_means_gone() {
        assert_eq!(gone("account:1", b"/r1", Err(NOT_FOUND.to_owned())), Ok(()));
        assert_eq!(
            gone("account:1", b"/r1", Err("PermissionDenied".to_owned())),
            Err("Stat /r1: PermissionDenied".to_owned())
        );
        assert_eq!(gone("account:1", b"/r1", Ok(())), Err("/r1 is left on account:1".to_owned()));
    }

    #[test]
    fn seed_packs_round_place_and_file() {
        assert_eq!(seed(1, 2, 3), 0x0100_0203);
        assert_eq!(seed(0, 0x1_0005, 0), 0x0500);
    }

    #[test]
    fn paths_in_messages() {
        assert_eq!(shown(b"/r1/medium.bin"), "/r1/medium.bin");
        assert_eq!(shown(b"a\xffb"), "a\u{fffd}b");
    }

    #[test]
    fn paths() {
        assert_eq!(join(b"", "a"), b"a");
        assert_eq!(join(b"/", "a"), b"/a");
        assert_eq!(join(b"/srv", "a"), b"/srv/a");
        assert_eq!(join(b"/srv/", "a"), b"/srv/a");
        assert_eq!(join(b"dav", "r1"), b"dav/r1");
    }

    #[test]
    fn start_path_from_the_info() {
        let mut info = HashMap::new();
        let mut location = WireLocation {
            id: "account:1".into(),
            provider: "sftp".into(),
            name: "x".into(),
            info: info.clone(),
        };
        assert_eq!(start_path(&location), b"");
        info.insert("path".to_owned(), OwnedVariant::try_from(Variant::from(b"/home/a".to_vec())).unwrap());
        location.info = info;
        assert_eq!(start_path(&location), b"/home/a");
    }

    #[test]
    fn seeds_differ_by_round_place_and_file() {
        let all =
            [seed(0, 0, 1), seed(0, 0, 2), seed(0, 1, 1), seed(1, 0, 1), seed(1, 1, 2), seed(70_000, 3, 1)];
        for (i, a) in all.iter().enumerate() {
            for b in all.iter().skip(i + 1) {
                assert_ne!(a, b);
            }
        }
        assert_eq!(seed(2, 3, 4), (2 << 24) | (3 << 8) | 4);
    }

    #[test]
    fn feeding_and_checking_through_a_pipe() {
        let (reader, writer) = io::pipe().unwrap();
        let fed = feed_all(9, 300_000, writer);
        let checked = drain_check(9, 300_000, reader);
        fed.join().unwrap().unwrap();
        assert_eq!(checked.join().unwrap().unwrap(), Compared::Same);

        let (reader, writer) = io::pipe().unwrap();
        let fed = feed_all(9, 1000, writer);
        let checked = drain_check(10, 1000, reader);
        fed.join().unwrap().unwrap();
        assert!(matches!(checked.join().unwrap().unwrap(), Compared::DiffersAt(_)));
    }

    #[tokio::test]
    async fn holding_threads_stop_when_told() {
        let (reader, writer) = io::pipe().unwrap();
        let (held, fed, stop) = feed_then_hold(5, 200_000, writer);
        let (got, read, stop_reading) = read_then_hold(200_000, reader);
        tokio::time::timeout(Duration::from_secs(30), fed).await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(30), read).await.unwrap().unwrap();
        drop(stop);
        held.join().unwrap();
        drop(stop_reading);
        got.join().unwrap();
    }

    #[tokio::test]
    async fn a_closed_pipe_is_reported_not_held() {
        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        let (held, fed, _stop) = feed_then_hold(5, 10, writer);
        assert!(fed.await.is_err());
        held.join().unwrap();
        let (reader, writer) = io::pipe().unwrap();
        drop(writer);
        let (held, read, _stop) = read_then_hold(10, reader);
        assert!(read.await.is_err());
        held.join().unwrap();
    }
}
