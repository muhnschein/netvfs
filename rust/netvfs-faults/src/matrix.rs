// SPDX-License-Identifier: LGPL-2.1-or-later
//! One fault case against any [`Backend`]: a call at one [`Stage`] of a session meets one
//! [`Trouble`] on the network. The [`Outcome`] says how the call ended, whether the same
//! connection still answers, and what a later connection finds on the server.

use crate::{Action, Fault, Pace, Proxy, Side};
use netvfs_vfs::{
    Backend, CancelToken, Entry, ErrorName, ListOptions, ListSink, Progress, RenameMode, Sink, Source,
    Status, WriteOptions,
};
use std::pin::pin;
use std::time::Duration;

/// Bytes of the file the read and write cases move.
pub const FILE: usize = 256 * 1024;

const CUT: u64 = 64 * 1024;
const MOVED: &[u8] = b"renamed under trouble";
const HANG: Duration = Duration::from_mins(2);
const GRACE: Duration = Duration::from_secs(2);
const SLOW: Pace = Pace { chunk: 1024, pause: Duration::from_millis(1) };

/// The call that meets the trouble.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// `connect`: the server's first bytes are troubled.
    Connect,
    /// `authenticate` on a connected backend: its answers are troubled.
    SignIn,
    /// `list` of the case's folder: its answer is troubled.
    List,
    /// `download` of [`FILE`] bytes: troubled after 64 KiB.
    Read,
    /// `upload` of [`FILE`] bytes to `up`: troubled after 64 KiB.
    Write,
    /// `rename` of `from` to `to`: its answer is troubled.
    Rename,
}

impl Stage {
    /// Every stage, in session order.
    pub const ALL: [Self; 6] =
        [Self::Connect, Self::SignIn, Self::List, Self::Read, Self::Write, Self::Rename];
}

/// What the network does to the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    /// Bytes stop arriving on every connection; the call is canceled once they have.
    Stall,
    /// Every connection is reset.
    Reset,
    /// Every connection's troubled direction ends.
    HalfClose,
    /// Bytes arrive 1 KiB at a time.
    Slow,
}

impl Trouble {
    /// Every trouble.
    pub const ALL: [Self; 4] = [Self::Stall, Self::Reset, Self::HalfClose, Self::Slow];
}

/// What a protocol's test brings: how to reach its server through a proxy.
pub trait Subject {
    /// The backend under test.
    type Backend: Backend;

    /// A backend connected through `port` of 127.0.0.1 with the server's identity accepted, not signed in.
    fn connect(&self, port: u16, cancel: &CancelToken)
    -> impl Future<Output = Result<Self::Backend, Status>>;

    /// Signs `backend` in.
    fn sign_in(
        &self,
        backend: &mut Self::Backend,
        cancel: &CancelToken,
    ) -> impl Future<Output = Result<(), Status>>;

    /// An existing folder the cases may create their own folders in.
    fn folder(&self) -> Vec<u8>;

    /// The stages that reach the network; all of them unless a protocol's `connect` sends nothing.
    fn stages(&self) -> Vec<Stage> {
        Stage::ALL.to_vec()
    }

    /// The proxy file contents pass, where that is not the one the session uses.
    fn transfers(&self) -> Option<&Proxy> {
        None
    }
}

/// How a case ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// The troubled call's result.
    pub call: Result<(), ErrorName>,
    /// Whether the trouble bit: a fault triggered (always `false` for [`Trouble::Slow`]).
    pub tripped: bool,
    /// Whether the call outlived its cancel by two seconds and was dropped, as `libnetvfs-rs.so` drops
    /// a call one second after its cancel; `call` is `Canceled` then.
    pub cut: bool,
    /// `stat` on the same backend once the trouble is over; `None` where the case never signed in.
    pub next: Option<Result<(), ErrorName>>,
    /// Name and size of what a new connection finds in the case's folder besides the seed file.
    pub left: Vec<(String, u64)>,
    /// Whether that new connection reads the seed file and a new upload back unchanged.
    pub intact: bool,
}

/// The bytes of the files the cases move.
#[must_use]
pub fn pattern() -> Vec<u8> {
    (0..FILE).map(|i| u8::try_from(i.wrapping_mul(31).wrapping_add(i / 251) % 256).unwrap_or(0)).collect()
}

struct Bytes {
    data: Vec<u8>,
    at: usize,
}

impl Source for Bytes {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        let left = self.data.get(self.at..).unwrap_or_default();
        let n = left.len().min(buf.len());
        if let (Some(to), Some(from)) = (buf.get_mut(..n), left.get(..n)) {
            to.copy_from_slice(from);
        }
        self.at = self.at.saturating_add(n);
        Ok(n)
    }

    fn size(&self) -> Option<u64> {
        u64::try_from(self.data.len()).ok()
    }
}

#[derive(Default)]
struct Kept(Vec<u8>);

impl Sink for Kept {
    fn write(&mut self, data: &[u8]) -> Result<(), Status> {
        self.0.extend_from_slice(data);
        Ok(())
    }
}

struct Quiet;

impl Progress for Quiet {
    fn update(&mut self, _: u64, _: Option<u64>) {}

    fn canceled(&mut self) -> bool {
        false
    }
}

#[derive(Default)]
struct Names(Vec<(String, u64)>);

impl ListSink for Names {
    fn entries(&mut self, batch: &[Entry]) -> bool {
        let named = |e: &Entry| (String::from_utf8_lossy(&e.name).into_owned(), e.size.unwrap_or(0));
        self.0.extend(batch.iter().map(named));
        true
    }
}

fn join(dir: &[u8], name: &str) -> Vec<u8> {
    let mut path = dir.to_vec();
    if !path.ends_with(b"/") {
        path.push(b'/');
    }
    path.extend_from_slice(name.as_bytes());
    path
}

async fn fresh<S: Subject>(subject: &S, proxy: &Proxy) -> Result<S::Backend, Status> {
    let quiet = CancelToken::new();
    let mut backend = subject.connect(proxy.port(), &quiet).await?;
    subject.sign_in(&mut backend, &quiet).await?;
    Ok(backend)
}

async fn put<B: Backend>(
    backend: &mut B,
    path: &[u8],
    data: &[u8],
    cancel: &CancelToken,
) -> Result<(), Status> {
    let options = WriteOptions { expected_size: u64::try_from(data.len()).ok(), ..WriteOptions::default() };
    let mut source = Bytes { data: data.to_vec(), at: 0 };
    backend.upload(path, &options, &mut source, &mut Quiet, cancel).await
}

async fn get<B: Backend>(backend: &mut B, path: &[u8], cancel: &CancelToken) -> Result<Vec<u8>, Status> {
    let mut kept = Kept::default();
    backend.download(path, 0, None, &mut kept, &mut Quiet, cancel).await?;
    Ok(kept.0)
}

async fn act<S: Subject>(
    subject: &S,
    port: u16,
    stage: Stage,
    victim: &mut Option<S::Backend>,
    dir: &[u8],
    cancel: &CancelToken,
) -> Result<(), Status> {
    if stage == Stage::Connect {
        *victim = Some(subject.connect(port, cancel).await?);
        return Ok(());
    }
    let Some(backend) = victim.as_mut() else { return Err(Status::internal("the case has no connection")) };
    match stage {
        Stage::Connect => Ok(()),
        Stage::SignIn => subject.sign_in(backend, cancel).await,
        Stage::List => backend.list(dir, ListOptions::default(), &mut Names::default(), cancel).await,
        Stage::Read => get(backend, &join(dir, "seed"), cancel).await.map(drop),
        Stage::Write => put(backend, &join(dir, "up"), &pattern(), cancel).await,
        Stage::Rename => {
            backend.rename(&join(dir, "from"), &join(dir, "to"), RenameMode::NoReplace, cancel).await
        }
    }
}

fn calm<S: Subject>(subject: &S, proxy: &Proxy) {
    for each in [Some(proxy), subject.transfers()].into_iter().flatten() {
        each.clear();
        each.pace(None);
    }
}

fn trouble_starts<S: Subject>(subject: &S, proxy: &Proxy, stage: Stage, trouble: Trouble) {
    let moves = matches!(stage, Stage::Read | Stage::Write);
    let (side, after) = if stage == Stage::Write { (Side::ToServer, CUT) } else { (Side::ToClient, 0) };
    let after = if stage == Stage::Read { CUT } else { after };
    let action = match trouble {
        Trouble::Stall => Action::Stall,
        Trouble::Reset => Action::Reset,
        Trouble::HalfClose => Action::HalfClose,
        Trouble::Slow => {
            for each in [Some(proxy), subject.transfers()].into_iter().flatten() {
                each.pace(Some(SLOW));
            }
            return;
        }
    };
    let armed = subject.transfers().filter(|_| moves).unwrap_or(proxy);
    armed.arm(Fault { side, after, action, every: true });
}

fn tripped<S: Subject>(subject: &S, proxy: &Proxy) -> u64 {
    proxy.totals().tripped.saturating_add(subject.transfers().map_or(0, |t| t.totals().tripped))
}

async fn case<S: Subject>(
    subject: &S,
    proxy: &Proxy,
    stage: Stage,
    trouble: Trouble,
) -> Result<Outcome, Status> {
    let quiet = CancelToken::new();
    let dir = join(&subject.folder(), &format!("{stage:?}-{trouble:?}").to_lowercase());
    calm(subject, proxy);
    let mut setup = fresh(subject, proxy).await?;
    setup.make_dir(&dir, true, &quiet).await?;
    put(&mut setup, &join(&dir, "seed"), &pattern(), &quiet).await?;
    put(&mut setup, &join(&dir, "from"), MOVED, &quiet).await?;
    setup.disconnect().await;

    let mut victim = match stage {
        Stage::Connect => None,
        Stage::SignIn => Some(subject.connect(proxy.port(), &quiet).await?),
        _ => Some(fresh(subject, proxy).await?),
    };
    let before = tripped(subject, proxy);
    trouble_starts(subject, proxy, stage, trouble);
    let cancel = CancelToken::new();
    let (call, cut) = {
        let mut call = pin!(act(subject, proxy.port(), stage, &mut victim, &dir, &cancel));
        if trouble == Trouble::Stall {
            let moves = matches!(stage, Stage::Read | Stage::Write);
            let armed = subject.transfers().filter(|_| moves).unwrap_or(proxy);
            let held = armed.totals().tripped;
            let grace = async {
                armed.until(|t| t.tripped > held).await;
                cancel.cancel();
                tokio::time::sleep(GRACE).await;
            };
            tokio::select! {
                biased;
                ended = &mut call => (ended, false),
                () = grace => (Err(Status::canceled()), true),
            }
        } else {
            (call.await, false)
        }
    };
    let tripped = tripped(subject, proxy) > before;
    calm(subject, proxy);
    let signed_in = !matches!(stage, Stage::Connect | Stage::SignIn);
    let next = match victim.as_mut() {
        Some(backend) if signed_in => {
            Some(backend.stat(&dir, false, &quiet).await.map(drop).map_err(|e| e.name))
        }
        _ => None,
    };
    if let Some(backend) = victim.as_mut() {
        backend.disconnect().await;
    }

    let mut after = fresh(subject, proxy).await?;
    let mut found = Names::default();
    after.list(&dir, ListOptions::default(), &mut found, &quiet).await?;
    let seed = get(&mut after, &join(&dir, "seed"), &quiet).await?;
    put(&mut after, &join(&dir, "again"), &pattern(), &quiet).await?;
    let again = get(&mut after, &join(&dir, "again"), &quiet).await?;
    for name in found.0.iter().map(|(name, _)| name.as_str()).chain(["again"]) {
        after.remove_file(&join(&dir, name), &quiet).await?;
    }
    after.remove_dir(&dir, &quiet).await?;
    after.disconnect().await;
    let mut left: Vec<(String, u64)> = found.0.into_iter().filter(|(name, _)| name != "seed").collect();
    left.sort();
    Ok(Outcome {
        call: call.map_err(|e| e.name),
        tripped,
        cut,
        next,
        left,
        intact: seed == pattern() && again == pattern(),
    })
}

/// Runs one case through `proxy`, which must relay to the subject's server.
///
/// # Errors
///
/// The untroubled steps around the case failed (setting up its folder, the later connection,
/// cleaning up), or the case took longer than two minutes (`Timeout`).
pub async fn run<S: Subject>(
    subject: &S,
    proxy: &Proxy,
    stage: Stage,
    trouble: Trouble,
) -> Result<Outcome, Status> {
    let hung = || Status::new(ErrorName::Timeout, format!("{stage:?} under {trouble:?} did not end"));
    let outcome = tokio::time::timeout(HANG, case(subject, proxy, stage, trouble)).await;
    calm(subject, proxy);
    outcome.unwrap_or_else(|_| Err(hung()))
}

fn unsound(stage: Stage, trouble: Trouble, outcome: &Outcome) -> Option<&'static str> {
    let size = |name: &str| outcome.left.iter().find(|(n, _)| n == name).map(|(_, size)| *size);
    let moved = u64::try_from(MOVED.len()).ok();
    let whole = u64::try_from(FILE).unwrap_or(u64::MAX);
    let slow = trouble == Trouble::Slow;
    let renamed = match (size("from"), size("to")) {
        (from, None) if from == moved => false,
        (None, to) if to == moved => true,
        _ => return Some("the renamed file is lost, doubled or changed"),
    };
    let up = size("up");
    let known = usize::from(up.is_some()).saturating_add(1);
    let dead = outcome.next.as_ref().is_some_and(Result::is_err);
    let dropped = matches!(
        outcome.call,
        Err(ErrorName::Canceled
            | ErrorName::ConnectionLost
            | ErrorName::Timeout
            | ErrorName::NetworkUnreachable)
    );
    if dead && !dropped {
        Some("the connection is dead after a result the bridge keeps connections for")
    } else if outcome.tripped == slow {
        Some("the trouble did not bite, or bit a slow link")
    } else if !outcome.intact {
        Some("a later connection reads other bytes than were written")
    } else if renamed && stage != Stage::Rename || !renamed && stage == Stage::Rename && slow {
        Some("the rename is not what the stage asked for")
    } else if outcome.left.len() != known {
        Some("the folder holds entries the case did not make")
    } else if stage != Stage::Write && up.is_some() {
        Some("an upload exists without the write stage")
    } else if stage == Stage::Write && slow && up != Some(whole) {
        Some("the slow upload is not whole")
    } else if matches!(trouble, Trouble::Reset | Trouble::HalfClose) && up.is_some_and(|size| size >= whole) {
        Some("an upload cut at 64 KiB looks whole")
    } else if up.is_some_and(|size| size > whole) {
        Some("the upload is longer than its source")
    } else {
        None
    }
}

fn brief(stage: Stage, outcome: &Outcome) -> String {
    let name = |result: &Result<(), ErrorName>| result.map_or_else(ErrorName::as_str, |()| "Ok");
    let cut = if outcome.cut { " (cut)" } else { "" };
    let next = outcome.next.as_ref().map_or_else(String::new, |next| format!(", then {}", name(next)));
    format!("{stage:?}: {}{cut}{next}", name(&outcome.call))
}

/// Runs every stage of the subject under `trouble` and gives one line per stage: `Stage: call[ (cut)][, then next]`,
/// with `Ok` or the error name for the troubled call and for the next call on the same backend.
///
/// # Errors
///
/// As [`run`]; `Internal` when an outcome breaks what holds for every backend: the trouble bit
/// (unless slow), later connections read what was written, the renamed file exists once under
/// one of its names, a cut upload does not look whole, nothing else is left behind, and a connection
/// that no longer answers ended its call with a name the bridge drops connections for (`Canceled`,
/// `ConnectionLost`, `Timeout`, `NetworkUnreachable`).
pub async fn rows<S: Subject>(subject: &S, proxy: &Proxy, trouble: Trouble) -> Result<Vec<String>, Status> {
    let mut rows = Vec::new();
    for stage in subject.stages() {
        let outcome = Box::pin(run(subject, proxy, stage, trouble)).await?;
        if let Some(broken) = unsound(stage, trouble, &outcome) {
            return Err(Status::internal(format!("{stage:?} under {trouble:?}: {broken}: {outcome:?}")));
        }
        rows.push(brief(stage, &outcome));
    }
    Ok(rows)
}
