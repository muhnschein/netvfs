// SPDX-License-Identifier: LGPL-2.1-or-later
//! One backend connection on its own std thread.
//!
//! Work items run in order. The first item creates ([`Backend::create`]) and establishes ([`Backend::establish`]) the connection lazily; one the backend knows gone ([`Backend::alive`]) is dropped and replaced the same way before the next item.
//! A [`retrying`] item that fails `ConnectionLost` on a reused connection, first try, before anything reached the consumer, runs once more on a new connection.
//! An item that ends with `Canceled`, `ConnectionLost`, `Timeout` or `NetworkUnreachable`, or whose cancel flag is set, drops the connection and its read handles so the next item starts clean; otherwise the connection's cancel state is reset.
//! [`Worker::stop`] cancels, ends every queued item with `Canceled` and ends the thread; [`Worker::finished`] says when it has.
//!
//! The worker reports its phase ([`Worker::phase`]) and how a connect attempt ended to its pool's [`StateTracker`]: a failed attempt is recorded unless canceled (`Canceled`, or the request's flag set by the consumer or a stop); a success clears the record.
//! While the tracker holds a failure ([`StateTracker::held`]), an item that needs a new connection gets that failure and no attempt is made: a refused password is not sent again for every waiting thumbnail, and waiting items do not wait one timeout each. An attempt that failed quickly is not held: the next item tries anew.
//! A connection unused for [`PROBE_AFTER`] is asked first ([`Backend::keep_alive`], at most [`PROBE_LIMIT`]): after a change of network the server's side is gone without a word, and a request would wait for its whole timeout.
//! The record is set before the phase leaves `Connecting`, so the pool never shows the end of a failed attempt as a plain disconnect.
//! Each time its queue runs empty, the worker raises the idle signal it was started with.
//!
//! Shared with the core: only the queue, phase and the connection's cancel handle, under one mutex: a cancel never overlaps or follows the free of the connection, because the thread takes the handle out under it first.

use super::spec::LocationSpec;
use super::state::{Phase, StateSignal, StateTracker};
use super::{TaskContext, canceled};
use crate::Status;
use netvfs_bridge_proto::{ErrorName, Lane};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The name of worker threads.
pub const THREAD_NAME: &str = "nvb-w";

/// A connection unused for this long is asked for a sign of life before its next item.
pub const PROBE_AFTER: Duration = Duration::from_secs(5);
/// How long its answer may take; without one the connection is replaced.
pub const PROBE_LIMIT: Duration = Duration::from_secs(5);

/// What a worker needs of the backends.
pub trait Backend: Send + Sync + 'static {
    /// A connection.
    type Conn: 'static;
    /// A read handle of a connection.
    type Handle: 'static;
    /// What cancels a connection's running call from another thread.
    type Cancel: Send + 'static;

    /// A new, unconnected connection for `spec` (`conn_new`).
    ///
    /// # Errors
    /// No backend for the provider (`Unsupported`), …
    fn create(&self, spec: &LocationSpec) -> Result<Self::Conn, Status>;

    /// The cancel handle of `conn`.
    fn cancel_handle(&self, conn: &Self::Conn) -> Self::Cancel;

    /// Cancels the connection's running call (any thread).
    fn cancel(&self, handle: &Self::Cancel);

    /// Connects, checks the identity and authenticates for `task`'s request.
    ///
    /// # Errors
    /// The failure; the connection is then dropped.
    fn establish(&self, conn: &mut Self::Conn, spec: &LocationSpec, task: &TaskContext)
    -> Result<(), Status>;

    /// Makes the connection usable again after a cancel.
    fn reset_cancel(&self, conn: &mut Self::Conn);

    /// False once `conn` is known gone (the server closed it); sends nothing, never waits.
    fn alive(&self, conn: &mut Self::Conn) -> bool;

    /// One small request the server answers at once (`Backend::keepAlive`).
    ///
    /// # Errors
    /// No answer, or canceled.
    fn keep_alive(&self, conn: &mut Self::Conn) -> Result<(), Status>;
}

/// When an unused connection is asked, and how long for.
#[derive(Debug, Clone, Copy)]
pub struct Probing {
    /// [`PROBE_AFTER`].
    pub after: Duration,
    /// [`PROBE_LIMIT`].
    pub limit: Duration,
}

impl Probing {
    fn due(self, unused: Duration) -> bool {
        unused >= self.after
    }
}

impl Default for Probing {
    fn default() -> Self {
        Self { after: PROBE_AFTER, limit: PROBE_LIMIT }
    }
}

fn answers<B: Backend>(backend: &B, conn: &mut B::Conn, limit: Duration) -> bool {
    let cancel = backend.cancel_handle(conn);
    std::thread::scope(|scope| {
        let (answered, wait) = mpsc::channel::<()>();
        let overdue =
            std::thread::Builder::new().name(THREAD_NAME.to_owned()).spawn_scoped(scope, move || {
                let late = wait.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Timeout);
                if late {
                    backend.cancel(&cancel);
                }
                late
            });
        let Ok(overdue) = overdue else { return false };
        let answer = backend.keep_alive(conn);
        drop(answered);
        !overdue.join().unwrap_or(true) && answer.is_ok()
    })
}

/// A worker, unique in the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WorkerId(pub u64);

impl WorkerId {
    fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// The read handles of a worker's connection (worker thread only), by number from 1.
pub struct Handles<H> {
    map: BTreeMap<u32, H>,
    next: u32,
    count: Arc<AtomicUsize>,
}

impl<H> fmt::Debug for Handles<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handles")
            .field("open", &self.map.len())
            .field("next", &self.next)
            .finish_non_exhaustive()
    }
}

impl<H> Handles<H> {
    /// An empty table whose size is mirrored into `count`.
    #[must_use]
    pub fn new(count: Arc<AtomicUsize>) -> Self {
        count.store(0, Ordering::Release);
        Self { map: BTreeMap::new(), next: 1, count }
    }

    fn mirror(&self) {
        self.count.store(self.map.len(), Ordering::Release);
    }

    /// Keeps `handle`.
    pub fn add(&mut self, handle: H) -> u32 {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        self.map.insert(id, handle);
        self.mirror();
        id
    }

    /// The handle numbered `id`.
    pub fn get_mut(&mut self, id: u32) -> Option<&mut H> {
        self.map.get_mut(&id)
    }

    /// Takes the handle numbered `id` out (dropping it closes it).
    pub fn remove(&mut self, id: u32) -> Option<H> {
        let handle = self.map.remove(&id);
        self.mirror();
        handle
    }

    /// Open handles.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Whether none is open.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Drops every handle.
    pub fn clear(&mut self) {
        self.map.clear();
        self.mirror();
    }
}

/// What a work item gets.
pub struct Turn<'a, B: Backend> {
    /// The established connection, or why there is none (establish failed, the item was canceled while queued, the worker is stopping).
    pub ready: Result<&'a mut B::Conn, Status>,
    /// The connection's read handles.
    pub handles: Option<&'a mut Handles<B::Handle>>,
    /// The worker running the item.
    pub worker: Option<WorkerId>,
    /// Set when the item runs on a reused connection, first try only: a work item put here runs once more on a new connection, after this one is dropped.
    pub retry: Option<&'a mut Option<Work<B>>>,
}

impl<B: Backend> fmt::Debug for Turn<'_, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Turn")
            .field("ready", &self.ready.as_ref().map(|_| ()))
            .field("worker", &self.worker)
            .finish_non_exhaustive()
    }
}

impl<B: Backend> Turn<'_, B> {
    /// The turn of an item that never reached a worker.
    #[must_use]
    pub const fn failed(status: Status) -> Self {
        Self { ready: Err(status), handles: None, worker: None, retry: None }
    }
}

/// What `retrying` reads from an attempt's result.
pub trait Attempted {
    /// The failure, if the attempt failed.
    fn failure(&self) -> Option<&Status>;
}

impl<T> Attempted for Result<T, Status> {
    fn failure(&self) -> Option<&Status> {
        self.as_ref().err()
    }
}

/// A read-only attempt: its result, and whether it may run again (nothing reached the consumer yet).
pub type Attempts<B, T> = Arc<dyn for<'a> Fn(Turn<'a, B>) -> (T, bool) + Send + Sync>;

/// A work item that runs `attempt` once more on a new connection when a reused one turns out lost (`ConnectionLost`) before anything reached the consumer, then hands the result to `finish`.
pub fn retrying<B: Backend, T: Attempted + 'static>(
    attempt: Attempts<B, T>,
    finish: Box<dyn FnOnce(T) -> Result<(), Status> + Send>,
) -> Work<B> {
    Box::new(move |mut turn: Turn<'_, B>| {
        let slot = turn.retry.take();
        let (result, repeatable) = attempt(turn);
        match (slot, result.failure()) {
            (Some(slot), Some(lost)) if repeatable && lost.name == ErrorName::ConnectionLost => {
                let lost = lost.clone();
                *slot = Some(retrying(attempt, finish));
                Err(lost)
            }
            _ => finish(result),
        }
    })
}

/// A work item.
pub type Work<B> = Box<dyn for<'a> FnOnce(Turn<'a, B>) -> Result<(), Status> + Send>;

/// Whether an item that ends with `name` drops the connection.
#[must_use]
pub const fn drops_connection_on(name: ErrorName) -> bool {
    matches!(
        name,
        ErrorName::Canceled | ErrorName::ConnectionLost | ErrorName::Timeout | ErrorName::NetworkUnreachable
    )
}

/// Whether a result drops the connection.
#[must_use]
pub fn drops_connection(result: &Result<(), Status>) -> bool {
    result.as_ref().is_err_and(|s| drops_connection_on(s.name))
}

struct Item<B: Backend> {
    task: TaskContext,
    work: Work<B>,
    on_handle: bool,
}

/// The failure of work on a handle whose connection is gone.
#[must_use]
pub fn handle_gone() -> Status {
    Status::new(ErrorName::ConnectionLost, "The connection of this handle was closed")
}

struct State<B: Backend> {
    queue: VecDeque<Item<B>>,
    stopping: bool,
    running: bool,
    current: Option<super::CancelToken>,
    cancel: Option<B::Cancel>,
    last_activity: Instant,
    phase: Phase,
}

struct Shared<B: Backend> {
    backend: Arc<B>,
    state: Mutex<State<B>>,
    wake: Condvar,
    finished: AtomicBool,
    handles: Arc<AtomicUsize>,
    tracker: Arc<StateTracker>,
    idle: StateSignal,
    probing: Probing,
}

impl<B: Backend> Shared<B> {
    fn lock(&self) -> MutexGuard<'_, State<B>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_phase(&self, phase: Phase) {
        let before = std::mem::replace(&mut self.lock().phase, phase);
        if before != phase {
            self.tracker.changed();
        }
    }
}

/// One connection's thread.
pub struct Worker<B: Backend> {
    id: WorkerId,
    lane: Lane,
    shared: Arc<Shared<B>>,
    thread: Option<JoinHandle<()>>,
}

impl<B: Backend> fmt::Debug for Worker<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Worker")
            .field("id", &self.id)
            .field("lane", &self.lane)
            .field("load", &self.load())
            .field("finished", &self.finished())
            .finish_non_exhaustive()
    }
}

impl<B: Backend> Worker<B> {
    /// Starts the thread of a connection to `spec` in `lane`, which reports
    /// to its pool's `tracker` and raises `idle` each time its queue runs empty.
    ///
    /// # Errors
    /// The thread could not be started.
    pub fn start(
        backend: Arc<B>,
        spec: Arc<LocationSpec>,
        lane: Lane,
        tracker: Arc<StateTracker>,
        idle: StateSignal,
    ) -> io::Result<Self> {
        Self::start_probing(backend, spec, lane, (tracker, idle), Probing::default())
    }

    /// [`Worker::start`] with other times for `probing`.
    ///
    /// # Errors
    /// The thread could not be started.
    pub fn start_probing(
        backend: Arc<B>,
        spec: Arc<LocationSpec>,
        lane: Lane,
        (tracker, idle): (Arc<StateTracker>, StateSignal),
        probing: Probing,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            backend,
            state: Mutex::new(State {
                queue: VecDeque::new(),
                stopping: false,
                running: false,
                current: None,
                cancel: None,
                last_activity: Instant::now(),
                phase: Phase::Closed,
            }),
            wake: Condvar::new(),
            finished: AtomicBool::new(false),
            handles: Arc::new(AtomicUsize::new(0)),
            tracker,
            idle,
            probing,
        });
        let id = WorkerId::next();
        let theirs = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name(THREAD_NAME.to_owned())
            .spawn(move || run(&theirs, &spec, id))?;
        Ok(Self { id, lane, shared, thread: Some(thread) })
    }

    /// The worker's id.
    #[must_use]
    pub const fn id(&self) -> WorkerId {
        self.id
    }

    /// Its lane.
    #[must_use]
    pub const fn lane(&self) -> Lane {
        self.lane
    }

    /// Queues `work` for `task`.
    pub fn post(&self, task: TaskContext, work: Work<B>) {
        self.enqueue(Item { task, work, on_handle: false });
    }

    /// Queues `work` on a read handle of this connection: it runs only on the connection the handle
    /// was opened on, and gets [`handle_gone`] instead of a new connection once that one is gone.
    pub fn post_on_handle(&self, task: TaskContext, work: Work<B>) {
        self.enqueue(Item { task, work, on_handle: true });
    }

    fn enqueue(&self, item: Item<B>) {
        self.shared.lock().queue.push_back(item);
        self.shared.wake.notify_all();
    }

    /// Cancels the running item's backend call if its cancel flag is set (after the core set flags),
    /// and ends each queued item whose flag is set with `Canceled` on the calling thread, raising
    /// the idle signal when that empties the queue.
    pub fn kick(&self) {
        let mut state = self.shared.lock();
        if state.current.as_ref().is_some_and(|c| c.load(Ordering::Acquire))
            && let Some(cancel) = state.cancel.as_ref()
        {
            self.shared.backend.cancel(cancel);
        }
        let (gone, kept): (VecDeque<_>, VecDeque<_>) =
            std::mem::take(&mut state.queue).into_iter().partition(|item| item.task.canceled());
        state.queue = kept;
        let idle = !gone.is_empty() && state.queue.is_empty();
        drop(state);
        for item in gone {
            drop((item.work)(Turn::failed(canceled())));
        }
        if idle {
            self.shared.idle.raise();
        }
    }

    /// Without waiting.
    pub fn stop(&self) {
        let mut state = self.shared.lock();
        state.stopping = true;
        if let Some(current) = state.current.as_ref() {
            current.store(true, Ordering::Release);
        }
        if let Some(cancel) = state.cancel.as_ref() {
            self.shared.backend.cancel(cancel);
        }
        drop(state);
        self.shared.wake.notify_all();
        crate::server::flow::wake_waiters();
    }

    /// Whether the thread has ended (its connection is closed).
    #[must_use]
    pub fn finished(&self) -> bool {
        self.shared.finished.load(Ordering::Acquire)
    }

    /// Queued items plus the running one.
    #[must_use]
    pub fn load(&self) -> usize {
        let state = self.shared.lock();
        state.queue.len().saturating_add(usize::from(state.running))
    }

    /// When the last item ended (or the worker started).
    #[must_use]
    pub fn idle_since(&self) -> Option<Instant> {
        let state = self.shared.lock();
        (!state.running && state.queue.is_empty()).then_some(state.last_activity)
    }

    /// Read handles open on the connection.
    #[must_use]
    pub fn open_handles(&self) -> usize {
        self.shared.handles.load(Ordering::Acquire)
    }

    /// Where its connection is.
    #[must_use]
    pub fn phase(&self) -> Phase {
        self.shared.lock().phase
    }
}

impl<B: Backend> Drop for Worker<B> {
    fn drop(&mut self) {
        self.stop();
        if let Some(thread) = self.thread.take() {
            drop(thread.join());
        }
        let left = std::mem::take(&mut self.shared.lock().queue);
        for item in left {
            drop((item.work)(Turn::failed(canceled())));
        }
    }
}

struct Local<B: Backend> {
    conn: Option<B::Conn>,
    handles: Handles<B::Handle>,
}

impl<B: Backend> Local<B> {
    fn reset(&mut self, shared: &Shared<B>) {
        self.handles.clear();
        shared.lock().cancel = None;
        self.conn = None;
        shared.set_phase(Phase::Closed);
    }

    fn ensure(
        &mut self,
        shared: &Shared<B>,
        spec: &LocationSpec,
        task: &TaskContext,
    ) -> Result<bool, Status> {
        if self.conn.is_some() {
            if self.usable(shared) {
                return Ok(true);
            }
            self.reset(shared);
            if task.canceled() {
                return Err(canceled());
            }
        }
        if let Some(status) = shared.tracker.held(Instant::now()) {
            return Err(status);
        }
        shared.set_phase(Phase::Connecting);
        let started = Instant::now();
        let established = self.connect(shared, spec, task);
        match &established {
            Ok(()) => {
                shared.tracker.clear();
                shared.set_phase(Phase::Established);
            }
            Err(status) => {
                if status.name != ErrorName::Canceled && !task.canceled() {
                    shared.tracker.failed(status, started, Instant::now());
                }
                self.reset(shared);
            }
        }
        established.map(|()| false)
    }

    fn usable(&mut self, shared: &Shared<B>) -> bool {
        let Some(conn) = self.conn.as_mut() else { return false };
        let unused = shared.lock().last_activity.elapsed();
        shared.backend.alive(conn)
            && (!shared.probing.due(unused) || answers(&*shared.backend, conn, shared.probing.limit))
    }

    fn existing(&mut self, shared: &Shared<B>) -> Result<bool, Status> {
        if self.usable(shared) {
            return Ok(true);
        }
        self.reset(shared);
        Err(handle_gone())
    }

    fn turn(
        &mut self,
        (shared, spec, id): (&Shared<B>, &LocationSpec, WorkerId),
        (task, stopping, on_handle): (&TaskContext, bool, bool),
        work: Work<B>,
        retry: Option<&mut Option<Work<B>>>,
    ) -> (Result<(), Status>, bool) {
        let ready = if stopping || task.canceled() {
            Err(canceled())
        } else if on_handle {
            self.existing(shared)
        } else {
            self.ensure(shared, spec, task)
        };
        let reused = matches!(ready, Ok(true));
        let established = ready.is_ok();
        let conn = match (ready, self.conn.as_mut()) {
            (Ok(_), Some(conn)) => Ok(conn),
            (Ok(_), None) => Err(Status::internal("no connection after establish")),
            (Err(status), _) => Err(status),
        };
        let retry = if reused { retry } else { None };
        let result = work(Turn { ready: conn, handles: Some(&mut self.handles), worker: Some(id), retry });
        (result, established)
    }

    fn settle(
        &mut self,
        shared: &Shared<B>,
        canceled: bool,
        (result, established): (Result<(), Status>, bool),
    ) {
        if established && (drops_connection(&result) || canceled) {
            self.reset(shared);
        } else if established && let Some(conn) = self.conn.as_mut() {
            shared.backend.reset_cancel(conn);
        }
    }

    fn connect(&mut self, shared: &Shared<B>, spec: &LocationSpec, task: &TaskContext) -> Result<(), Status> {
        let backend = &shared.backend;
        let mut conn = backend.create(spec)?;
        {
            let mut state = shared.lock();
            let cancel = backend.cancel_handle(&conn);
            if state.stopping || task.canceled() {
                backend.cancel(&cancel);
            }
            state.cancel = Some(cancel);
        }
        let established = backend.establish(&mut conn, spec, task);
        self.conn = Some(conn);
        established
    }
}

fn run<B: Backend>(shared: &Shared<B>, spec: &LocationSpec, id: WorkerId) {
    let mut local: Local<B> = Local { conn: None, handles: Handles::new(Arc::clone(&shared.handles)) };
    loop {
        let (item, stopping) = {
            let mut state = shared.lock();
            while !state.stopping && state.queue.is_empty() {
                state = shared.wake.wait(state).unwrap_or_else(PoisonError::into_inner);
            }
            let stopping = state.stopping;
            let Some(item) = state.queue.pop_front() else { break };
            state.running = true;
            state.current = Some(Arc::clone(&item.task.cancel));
            drop(state);
            (item, stopping)
        };
        let mut again = None;
        let first = local.turn(
            (shared, spec, id),
            (&item.task, stopping, item.on_handle),
            item.work,
            Some(&mut again),
        );
        let outcome = match again {
            Some(work) => {
                local.reset(shared);
                let stopping = shared.lock().stopping;
                local.turn((shared, spec, id), (&item.task, stopping, item.on_handle), work, None)
            }
            None => first,
        };
        shared.lock().current = None;
        let canceled = item.task.canceled();
        local.settle(shared, canceled, outcome);
        let mut state = shared.lock();
        state.running = false;
        state.last_activity = Instant::now();
        let idle = state.queue.is_empty();
        drop(state);
        if idle {
            shared.idle.raise();
        }
    }
    local.reset(shared);
    shared.finished.store(true, Ordering::Release);
}

#[cfg(test)]
#[path = "worker_tests.rs"]
mod tests;
