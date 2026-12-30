// SPDX-License-Identifier: LGPL-2.1-or-later
//! Bridge core: one task on the runtime thread owning all bridge state, lock-free, fed by one channel of `Event`s.

mod admin;
mod drives;
mod files;
mod guard;
mod jobs;
pub mod nearby;
pub mod own;
mod quiet;
pub mod quota;
pub mod relist;
pub mod states;

use crate::access::{After, Own};
use crate::accounts::helper::HelperDirectory;
use crate::accounts::watch::AccountChanges;
use crate::accounts::{AccountDirectory, AccountLocation, Attention, FilesAccess, Listing};
use crate::config::{ConsumerInfo, Env};
use crate::consent::{Consent, ConsentStore, ConsentWatcher, Grant, Level};
use crate::drives::DriveSource;
use crate::drives::udisks::UDisks;
use crate::ffi::{Conn, Ffi, FoundServer};
use crate::handoff::{self, Handoff, HandoffCall, Launcher, SessionBusLauncher};
use crate::jobs::JobOutcome;
use crate::locations::book::LocationBook;
use crate::locations::connector::Connector;
use crate::locations::copyjobs::{CopyId, CopyJobs};
use crate::locations::pool::{CONNECTION_IDLE, PoolSet};
use crate::locations::spec::{LocationSpec, account_location_id};
use crate::locations::state::StateSignal;
use crate::locations::worker::{Attempts, Turn, Work, WorkerId, retrying};
use crate::locations::{CancelToken, TaskContext, WorkerEvent, WorkerEvents};
use crate::network::NetworkSource;
use crate::network::connman::Connman;
use crate::peer::PeerChecker;
use crate::prompt::{ConsentPrompt, NotificationPrompt, PromptEvent};
use crate::server::{self, Call, ListenAddress, Listener, OutSignal, Outbox, Reply, ReplyTo, SessionId};
use crate::status::Status;
use drives::DriveCall;
use nearby::{AccountServer, FfiNearby, Nearby, NearbySource};
use netvfs_bridge_proto::limits::POOL_PER_HOST;
use netvfs_bridge_proto::{ErrorName, Lane};
use own::OwnItems;
use quota::Quota;
use relist::Relist;
use states::{StateReport, States};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

/// How often idle connections are closed and finished ones reaped.
pub const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(5);

/// What the bridge of one consumer runs with.
#[derive(Debug, Clone)]
pub struct Config {
    /// The consumer.
    pub consumer: ConsumerInfo,
    /// `bridge.conf`.
    pub consent_file: PathBuf,
    /// The items the consumer added at an add level.
    pub added_file: PathBuf,
    /// `handoff.conf`.
    pub handoff_config: PathBuf,
    /// The idle exit.
    pub idle_exit: Duration,
    /// Pooled connections without work are closed after this.
    pub connection_idle: Duration,
}

impl Config {
    /// The configuration of `consumer` in `env`.
    #[must_use]
    pub fn new(env: &Env, consumer: ConsumerInfo) -> Self {
        Self {
            consent_file: env.consent_file(),
            added_file: env.added_file(&consumer.id),
            handoff_config: PathBuf::from(handoff::DEFAULT_CONFIG),
            idle_exit: Duration::from_millis(env.idle_exit_ms()),
            connection_idle: CONNECTION_IDLE,
            consumer,
        }
    }
}

/// A future of the runtime thread (not `Send`).
pub type LocalFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// [`AccountDirectory`] as a trait object.
pub trait Directory {
    /// [`AccountDirectory::list`].
    fn list(&self) -> LocalFuture<'_, Option<Listing>>;
    /// [`AccountDirectory::files`].
    fn files(&self, id: i32) -> LocalFuture<'_, Result<FilesAccess, Status>>;
    /// [`AccountDirectory::set_attention`].
    fn set_attention<'a>(&'a self, id: i32, attention: Attention, pin: &'a str) -> LocalFuture<'a, ()>;
}

impl<A: AccountDirectory> Directory for A {
    fn list(&self) -> LocalFuture<'_, Option<Listing>> {
        Box::pin(AccountDirectory::list(self))
    }

    fn files(&self, id: i32) -> LocalFuture<'_, Result<FilesAccess, Status>> {
        Box::pin(AccountDirectory::files(self, id))
    }

    fn set_attention<'a>(&'a self, id: i32, attention: Attention, pin: &'a str) -> LocalFuture<'a, ()> {
        Box::pin(AccountDirectory::set_attention(self, id, attention, pin))
    }
}

/// What the core talks to besides the backends, made on the runtime thread.
pub struct Services {
    /// The accounts.
    pub accounts: Rc<dyn Directory>,
    /// The consent question.
    pub prompt: Box<dyn ConsentPrompt>,
    /// The discovery of nearby servers.
    pub nearby: Box<dyn NearbySource>,
    /// Sends the settings handoff calls.
    pub launcher: Box<dyn Launcher>,
    /// The memory cards and USB drives.
    pub drives: Rc<dyn DriveSource>,
    /// The kind of network.
    pub network: Rc<dyn NetworkSource>,
}

impl fmt::Debug for Services {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Services").field("prompt_shown", &self.prompt.is_shown()).finish_non_exhaustive()
    }
}

/// Makes the [`Services`] on the runtime thread, once the core's channel exists ([`CoreLink`]).
pub type MakeServices = Box<dyn FnOnce(CoreLink) -> LocalFuture<'static, Services> + Send>;

/// The injectable dependencies of [`serve`](crate::serve).
pub struct Deps {
    /// The C ABI (loaded and `init`ed on the main thread).
    pub ffi: Ffi,
    /// Where to listen.
    pub listen: ListenAddress,
    /// The accounts, the prompt, the discovery and the handoff launcher.
    pub services: MakeServices,
}

impl fmt::Debug for Deps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Deps").field("ffi", &self.ffi).field("listen", &self.listen).finish_non_exhaustive()
    }
}

impl Deps {
    /// The bridge's own, for `consumer`.
    #[must_use]
    pub fn system(ffi: Ffi, listen: ListenAddress, env: &Env, consumer: &str) -> Self {
        let helper = env.accounts_helper();
        let shown = env.notification_file(consumer);
        let translations = env.translations_dir();
        let services: MakeServices =
            Box::new(move |link| Box::pin(system_services(ffi, helper, translations, shown, link)));
        Self { ffi, listen, services }
    }
}

async fn session_bus() -> Option<zbus::Connection> {
    zbus::Connection::session()
        .await
        .inspect_err(|e| crate::log::warning(format_args!("No session bus: {e}")))
        .ok()
}

fn stop_on_sigterm(link: CoreLink) {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut terminate) => {
            tokio::task::spawn_local(async move {
                if terminate.recv().await.is_some() {
                    crate::log::debug(format_args!("Stopping on SIGTERM"));
                    let _stopping = link.shutdown();
                }
            });
        }
        Err(e) => crate::log::warning(format_args!("Cannot stop cleanly on SIGTERM: {e}")),
    }
}

async fn system_services(
    ffi: Ffi,
    helper: PathBuf,
    translations: PathBuf,
    shown: PathBuf,
    link: CoreLink,
) -> Services {
    stop_on_sigterm(link.clone());
    let bus = session_bus().await;
    let mut changes = AccountChanges::subscribe(bus.as_ref()).await;
    let accounts_changed = link.clone();
    tokio::task::spawn_local(async move {
        loop {
            changes.next().await;
            if !accounts_changed.accounts_changed() {
                break;
            }
        }
    });
    let answers = link.clone();
    let drives_changed = link.clone();
    let network_changed = link.clone();
    Services {
        accounts: Rc::new(HelperDirectory::new(helper)),
        prompt: Box::new(NotificationPrompt::start(
            bus.clone(),
            shown,
            move |app| ffi.access_request(&translations, app),
            move |e| {
                let _told = answers.prompt(e);
            },
        )),
        nearby: Box::new(FfiNearby::new(ffi, link)),
        launcher: Box::new(SessionBusLauncher::new(bus)),
        drives: Rc::new(UDisks::system(move || drives_changed.drives_changed())),
        network: Rc::new(Connman::system(move |kind| network_changed.network_changed(kind))),
    }
}

/// The core's internal counters, for tests ([`CoreLink::probe`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Connected sessions.
    pub sessions: usize,
    /// Connections in their peer check or handshake.
    pub connecting: usize,
    /// Requests in flight.
    pub requests: usize,
    /// Calls, `List` requests and jobs the sessions still track (their cancel flags and reply slots).
    pub ops: usize,
    /// Open read handles.
    pub handles: usize,
    /// Running jobs.
    pub jobs: usize,
    /// Running copy jobs.
    pub copy_jobs: usize,
    /// Pools of locations.
    pub pools: usize,
    /// Whether the discovery runs.
    pub discovering: bool,
    /// Heap trims: times the core went quiet, with no connection, job, request or handle left.
    pub trims: usize,
    /// Whether consent file changes are watched; without, each call reads it first.
    pub consent_watched: bool,
    /// Whether the maintenance of connections is due: only while some are open or closing.
    pub maintenance_armed: bool,
}

#[derive(Debug)]
pub(crate) enum Event {
    Server(server::Event),
    Worker(WorkerEvent),
    Done { sid: SessionId, op: u64, result: Result<Reply, Status> },
    ListDone { sid: SessionId, request: u32, result: Result<(), Status> },
    Opened { sid: SessionId, op: u64, loc: String, opened: Result<(WorkerId, u32, i64), Status> },
    Progress { sid: SessionId, job: u32, done: i64, total: i64 },
    JobFinished { sid: SessionId, job: u32, outcome: JobOutcome },
    ConsentFile,
    Own { effect: Effect, error: Option<ErrorName> },
    Prompt(PromptEvent),
    AccountsChanged,
    AccountsListed { generation: u64, listing: Option<Listing> },
    Nearby(Vec<FoundServer>),
    HostResolved { host: String, addresses: Vec<IpAddr> },
    ConnectionStates,
    ConnectionIdle,
    DrivesChanged,
    NetworkChanged(String),
    Probe(oneshot::Sender<Counters>),
    Shutdown,
}

/// A way into the core from anywhere.
#[derive(Clone)]
pub struct CoreLink(mpsc::UnboundedSender<Event>);

impl fmt::Debug for CoreLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreLink").field("closed", &self.0.is_closed()).finish()
    }
}

impl CoreLink {
    fn send(&self, event: Event) -> bool {
        self.0.send(event).is_ok()
    }

    /// The request notification was tapped or dismissed.
    #[must_use = "false: the core has stopped"]
    pub fn prompt(&self, event: PromptEvent) -> bool {
        self.send(Event::Prompt(event))
    }

    /// The accounts may have changed.
    #[must_use = "false: the core has stopped"]
    pub fn accounts_changed(&self) -> bool {
        self.send(Event::AccountsChanged)
    }

    /// The discovery's current list of nearby servers.
    #[must_use = "false: the core has stopped"]
    pub fn nearby(&self, services: Vec<FoundServer>) -> bool {
        self.send(Event::Nearby(services))
    }

    /// What `ListDrives` lists changed.
    #[must_use = "false: the core has stopped"]
    pub fn drives_changed(&self) -> bool {
        self.send(Event::DrivesChanged)
    }

    /// The kind of network changed.
    #[must_use = "false: the core has stopped"]
    pub fn network_changed(&self, kind: String) -> bool {
        self.send(Event::NetworkChanged(kind))
    }

    /// Stops serving.
    #[must_use = "false: the core has stopped"]
    pub fn shutdown(&self) -> bool {
        self.send(Event::Shutdown)
    }

    /// The core's counters.
    pub async fn probe(&self) -> Option<Counters> {
        let (tx, rx) = oneshot::channel();
        if !self.send(Event::Probe(tx)) {
            return None;
        }
        rx.await.ok()
    }
}

struct Op {
    reply: Option<ReplyTo>,
    cancel: CancelToken,
}

#[derive(Debug, Clone)]
struct HandleRef {
    loc: String,
    worker: WorkerId,
    handle: u32,
}

struct Session {
    outbox: Outbox,
    hello: bool,
    canceled: bool,
    next_op: u64,
    next_public: u32,
    next_handle: u32,
    ops: HashMap<u64, Op>,
    public: HashMap<u32, u64>,
    handles: HashMap<u32, HandleRef>,
}

impl Session {
    fn new(outbox: Outbox) -> Self {
        Self {
            outbox,
            hello: false,
            canceled: false,
            next_op: 1,
            next_public: 1,
            next_handle: 1,
            ops: HashMap::new(),
            public: HashMap::new(),
            handles: HashMap::new(),
        }
    }

    fn new_op(&mut self, reply: Option<ReplyTo>, public: bool) -> (u64, u32, CancelToken) {
        let op = self.next_op;
        self.next_op = self.next_op.saturating_add(1);
        let cancel: CancelToken = Arc::new(AtomicBool::new(false));
        let id = if public {
            let id = self.next_public;
            self.next_public = self.next_public.saturating_add(1);
            self.public.insert(id, op);
            id
        } else {
            0
        };
        self.ops.insert(op, Op { reply, cancel: Arc::clone(&cancel) });
        (op, id, cancel)
    }

    fn end_public(&mut self, id: u32) {
        if let Some(op) = self.public.remove(&id) {
            self.ops.remove(&op);
        }
    }

    fn signal(&self, signal: &OutSignal) {
        if !self.canceled {
            let _sent = self.outbox.signal(signal);
        }
    }
}

struct DynLauncher(Box<dyn Launcher>);

impl Launcher for DynLauncher {
    fn launch(&self, call: &HandoffCall) -> Result<(), Status> {
        self.0.launch(call)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Effect {
    loc: String,
    path: Vec<u8>,
    after: After,
    existed: bool,
}

pub(crate) struct Core {
    config: Config,
    ffi: Ffi,
    tx: mpsc::UnboundedSender<Event>,
    consent_store: ConsentStore,
    consent: Consent,
    prompt: Box<dyn ConsentPrompt>,
    accounts: Rc<dyn Directory>,
    accounts_generation: u64,
    relist: Relist,
    all_accounts: Vec<AccountLocation>,
    accounts_off: Option<Vec<i32>>,
    own: OwnItems,
    drives: Rc<dyn DriveSource>,
    network: Rc<dyn NetworkSource>,
    handoff: Handoff<DynLauncher>,
    book: LocationBook<Connector>,
    copy_jobs: CopyJobs<Connector>,
    copy_owners: HashMap<CopyId, (SessionId, u32)>,
    quota: Quota,
    nearby: Nearby,
    states: StateReport,
    state_signal: StateSignal,
    sessions: BTreeMap<SessionId, Session>,
    connecting: usize,
    idle_deadline: Option<Instant>,
    consent_watched: Rc<Cell<bool>>,
    maintenance_deadline: Option<Instant>,
    quiet: bool,
    trims: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Continue,
    Stop,
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

pub(crate) async fn run(config: Config, deps: Deps) -> ExitCode {
    let socket = match server::listener::bind(&deps.listen) {
        Ok(socket) => socket,
        Err(status) => {
            crate::log::critical(format_args!("{}", status.message));
            return ExitCode::FAILURE;
        }
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let server_tx = tx.clone();
    let sink = server::EventSink::new(move |event| {
        drop(server_tx.send(Event::Server(event)));
    });
    let listener = Listener::new(socket, PeerChecker::new(&config.consumer.executable), sink);
    let accepting = tokio::task::spawn_local(async move {
        let error = listener.serve().await;
        crate::log::critical(format_args!("The listening socket failed: {error}"));
    });
    crate::log::debug(format_args!("Listening on {:?}", deps.listen));
    let services = (deps.services)(CoreLink(tx.clone())).await;
    let consent_watched = watch_consent_file(&config, &tx);
    let mut core = Core::new(config, deps.ffi, tx, services, consent_watched);
    match core.accounts.list().await {
        Some(listing) => core.set_accounts(listing),
        None => core.relist.failed(Instant::now()),
    }
    core.run(&mut rx).await;
    accepting.abort();
    core.prompt.close().await;
    drop(core);
    ExitCode::SUCCESS
}

fn watch_consent_file(config: &Config, tx: &mpsc::UnboundedSender<Event>) -> Rc<Cell<bool>> {
    let active = Rc::new(Cell::new(false));
    match ConsentWatcher::new(&config.consent_file) {
        Ok(mut watcher) => {
            let (tx, flag) = (tx.clone(), Rc::clone(&active));
            flag.set(true);
            tokio::task::spawn_local(async move {
                loop {
                    if let Err(e) = watcher.changed().await {
                        crate::log::warning(format_args!("Consent changes are read before each call: {e}"));
                        break;
                    }
                    if tx.send(Event::ConsentFile).is_err() {
                        break;
                    }
                }
                flag.set(false);
            });
        }
        Err(e) => crate::log::warning(format_args!("Consent changes are read before each call: {e}")),
    }
    active
}

impl Core {
    fn new(
        config: Config,
        ffi: Ffi,
        tx: mpsc::UnboundedSender<Event>,
        services: Services,
        consent_watched: Rc<Cell<bool>>,
    ) -> Self {
        let worker_tx = tx.clone();
        let events = WorkerEvents::new(move |event| {
            drop(worker_tx.send(Event::Worker(event)));
        });
        let connector = Arc::new(Connector::new(ffi, events.clone()));
        let consent_store = ConsentStore::new(&config.consent_file);
        let consent = consent_store.consent(&config.consumer.id);
        let state_tx = tx.clone();
        let state_signal = StateSignal::new(move || {
            drop(state_tx.send(Event::ConnectionStates));
        });
        let idle_tx = tx.clone();
        let idle_signal = StateSignal::new(move || {
            drop(idle_tx.send(Event::ConnectionIdle));
        });
        let pools = PoolSet::new(Arc::clone(&connector), POOL_PER_HOST)
            .with_signal(state_signal.clone())
            .with_idle_signal(idle_signal);
        Self {
            ffi,
            tx,
            consent_store,
            consent,
            prompt: services.prompt,
            accounts: services.accounts,
            accounts_generation: 0,
            relist: Relist::default(),
            all_accounts: Vec::new(),
            accounts_off: None,
            own: OwnItems::load(&config.added_file, own::now_ms()),
            drives: services.drives,
            network: services.network,
            handoff: Handoff::new(&config.handoff_config, DynLauncher(services.launcher)),
            book: LocationBook::new(pools),
            copy_jobs: CopyJobs::new(connector, events),
            copy_owners: HashMap::new(),
            quota: Quota::default(),
            nearby: Nearby::new(services.nearby),
            states: StateReport::default(),
            state_signal,
            sessions: BTreeMap::new(),
            connecting: 0,
            idle_deadline: None,
            maintenance_deadline: None,
            quiet: true,
            trims: 0,
            consent_watched,
            config,
        }
    }

    async fn run(&mut self, rx: &mut mpsc::UnboundedReceiver<Event>) {
        loop {
            self.update_idle();
            self.update_quiet();
            self.update_maintenance();
            let (idle, nearby, states) = (self.idle_deadline, self.nearby.due(), self.states.due());
            let (maintenance, relist) = (self.maintenance_deadline, self.relist.due());
            let flow = tokio::select! {
                event = rx.recv() => match event {
                    Some(event) => self.handle(event),
                    None => Flow::Stop,
                },
                () = sleep_until(idle) => self.idle_timeout(),
                () = sleep_until(maintenance) => {
                    self.maintenance_deadline = None;
                    self.book.maintain(Instant::now().into_std(), self.config.connection_idle);
                    Flow::Continue
                }
                () = sleep_until(relist) => {
                    self.relist.begun();
                    self.list_accounts();
                    Flow::Continue
                }
                () = sleep_until(nearby) => {
                    self.report_nearby();
                    Flow::Continue
                }
                () = sleep_until(states) => {
                    self.report_states();
                    Flow::Continue
                }
            };
            if flow == Flow::Stop {
                break;
            }
        }
    }

    fn handle(&mut self, event: Event) -> Flow {
        match event {
            Event::Server(event) => self.on_server(event),
            Event::Worker(event) => self.on_worker(event),
            Event::Done { sid, op, result } => self.on_done(sid, op, result),
            Event::ListDone { sid, request, result } => self.on_list_done(sid, request, result),
            Event::Opened { sid, op, loc, opened } => self.on_opened(sid, op, loc, opened),
            Event::Progress { sid, job, done, total } => self.on_progress(sid, job, done, total),
            Event::JobFinished { sid, job, outcome } => {
                self.quota.release_job();
                self.finish_job(sid, job, outcome);
            }
            Event::ConsentFile => self.reload_consent(),
            Event::Own { effect, error } => self.on_own(&effect, error),
            Event::Prompt(event) => self.on_prompt(event),
            Event::AccountsChanged => self.refresh_accounts(),
            Event::AccountsListed { generation, listing } => {
                if generation == self.accounts_generation {
                    self.on_accounts_listed(listing);
                }
            }
            Event::Nearby(services) => {
                self.nearby.changed(services, Instant::now());
                self.resolve_accounts();
            }
            Event::HostResolved { host, addresses } => {
                self.nearby.host_resolved(&host, addresses, Instant::now());
            }
            Event::ConnectionStates => self.states.changed(Instant::now()),
            Event::ConnectionIdle => self.book.retry_waiting(),
            Event::DrivesChanged => self.broadcast(&OutSignal::DrivesChanged),
            Event::NetworkChanged(kind) => self.broadcast(&OutSignal::NetworkChanged(kind)),
            Event::Probe(tx) => drop(tx.send(self.counters())),
            Event::Shutdown => return Flow::Stop,
        }
        Flow::Continue
    }

    fn counters(&self) -> Counters {
        Counters {
            sessions: self.sessions.len(),
            connecting: self.connecting,
            requests: self.quota.active_requests(),
            ops: self.sessions.values().map(|s| s.ops.len()).sum(),
            handles: self.quota.open_handles(),
            jobs: self.quota.running_jobs(),
            copy_jobs: self.copy_jobs.len(),
            pools: self.book.pools().iter().count(),
            discovering: self.nearby.is_running(),
            trims: self.trims,
            consent_watched: self.consent_watched.get(),
            maintenance_armed: self.maintenance_deadline.is_some(),
        }
    }

    fn is_idle(&self) -> bool {
        self.sessions.is_empty()
            && self.connecting == 0
            && self.quota.running_jobs() == 0
            && self.quota.active_requests() == 0
            && self.copy_jobs.is_idle()
            && !self.prompt.is_shown()
    }

    fn update_quiet(&mut self) {
        let quiet = self.load().is_quiet();
        if quiet && !self.quiet {
            crate::sys::malloc::trim();
            self.trims = self.trims.saturating_add(1);
        }
        self.quiet = quiet;
    }

    fn update_maintenance(&mut self) {
        if !self.book.needs_maintenance() {
            self.maintenance_deadline = None;
        } else if self.maintenance_deadline.is_none() {
            self.maintenance_deadline = Instant::now().checked_add(MAINTENANCE_INTERVAL);
        }
    }

    fn update_idle(&mut self) {
        if !self.is_idle() {
            self.idle_deadline = None;
        } else if self.idle_deadline.is_none() {
            self.idle_deadline = Instant::now().checked_add(self.config.idle_exit);
        }
    }

    fn idle_timeout(&mut self) -> Flow {
        self.idle_deadline = None;
        if self.is_idle() {
            crate::log::debug(format_args!("Idle: exiting"));
            return Flow::Stop;
        }
        Flow::Continue
    }

    fn on_server(&mut self, event: server::Event) {
        match event {
            server::Event::Connecting => self.connecting = self.connecting.saturating_add(1),
            server::Event::Dropped => self.connecting = self.connecting.saturating_sub(1),
            server::Event::Accepted { sid, outbox } => {
                self.connecting = self.connecting.saturating_sub(1);
                crate::log::debug(format_args!("Client {sid} connected"));
                self.sessions.insert(sid, Session::new(outbox));
            }
            server::Event::Call { sid, reply, call } => self.on_call(sid, reply, call),
            server::Event::Closed { sid } => {
                self.cancel_session(sid);
                self.sessions.remove(&sid);
                crate::log::debug(format_args!("Client {sid} disconnected"));
            }
            server::Event::Refused { reason } => {
                self.connecting = self.connecting.saturating_sub(1);
                crate::log::warning(format_args!("Refused a connection: {}", reason.message));
            }
        }
    }

    fn on_call(&mut self, sid: SessionId, reply: ReplyTo, call: Call) {
        if !self.consent_watched.get() {
            self.reload_consent();
        }
        if self.sessions.get(&sid).is_none_or(|s| s.canceled) {
            return;
        }
        if call.needs_consent() && !self.consent.is_decided() {
            reply.fail(&crate::locations::book::no_consent());
            return;
        }
        let lane = call.lane();
        match call {
            Call::Hello { client } => self.on_hello(sid, reply, &client),
            Call::GetConsent => self.on_get_consent(reply),
            Call::RequestConsent => self.on_request_consent(reply),
            Call::GetFeatures => self.on_get_features(reply),
            Call::ListLocations => self.on_list_locations(reply),
            Call::Capabilities { loc } => self.on_capabilities(sid, reply, &loc, lane),
            Call::Disconnect { loc } => self.on_disconnect(reply, &loc),
            Call::Discover { on } => self.on_discover(sid, reply, on),
            Call::Cancel { id } => self.on_cancel(sid, reply, id),
            Call::OpenAccountSettings { loc } => self.on_open_account_settings(reply, &loc),
            Call::AddAccount { provider } => self.on_add_account(reply, &provider),
            Call::OpenStorageSettings => self.on_open_storage_settings(reply),
            Call::ListDrives => self.on_drive_call(sid, reply, DriveCall::List),
            Call::Mount { drive } => self.on_drive_call(sid, reply, DriveCall::Mount(drive)),
            Call::Unmount { drive } => self.on_drive_call(sid, reply, DriveCall::Unmount(drive)),
            Call::GetNetwork => self.on_get_network(sid, reply),
            Call::Check { loc, items, lane } => self.on_check_call(sid, reply, &loc, items, lane),
            Call::Search { loc, path, text, limit } => {
                self.on_search_call(sid, reply, (&loc, lane), path, text, limit);
            }
            call => self.on_file_call(sid, reply, call, lane),
        }
    }

    fn cancel_session(&mut self, sid: SessionId) {
        let Some(session) = self.sessions.get_mut(&sid) else { return };
        if session.canceled {
            return;
        }
        session.canceled = true;
        for op in session.ops.values() {
            op.cancel.store(true, Ordering::Release);
        }
        let ops = std::mem::take(&mut session.ops);
        session.public.clear();
        let handles = std::mem::take(&mut session.handles);
        drop(ops);
        for h in handles.into_values() {
            self.quota.release_handle();
            self.book.close_worker_handle(&h.loc, h.worker, h.handle);
        }
        self.nearby.set_discovering(sid, false, Instant::now());
        self.kick_all();
    }

    fn kick_all(&mut self) {
        self.book.kick();
        self.copy_jobs.kick();
        server::flow::wake_waiters();
    }

    fn broadcast(&self, signal: &OutSignal) {
        for session in self.sessions.values().filter(|s| s.hello) {
            session.signal(signal);
        }
    }

    fn locations_changed(&mut self) {
        self.broadcast(&OutSignal::LocationsChanged);
        let states = self.connection_states();
        self.states.announced(states);
    }

    fn connection_states(&self) -> States {
        if self.consent.is_decided() { self.book.states() } else { States::new() }
    }

    fn report_states(&mut self) {
        let _woken = self.state_signal.take();
        let states = self.connection_states();
        if self.states.check(states) && self.consent.is_decided() {
            self.broadcast(&OutSignal::LocationsChanged);
        }
    }

    fn session(&mut self, sid: SessionId) -> Option<&mut Session> {
        self.sessions.get_mut(&sid)
    }

    fn on_done(&mut self, sid: SessionId, op: u64, result: Result<Reply, Status>) {
        self.quota.release_request();
        let Some(reply) = self.take_reply(sid, op) else { return };
        match result {
            Ok(r) => reply.ok(&r),
            Err(status) => reply.fail(&status),
        }
    }

    fn take_reply(&mut self, sid: SessionId, op: u64) -> Option<ReplyTo> {
        self.session(sid).and_then(|s| s.ops.remove(&op)).and_then(|op| op.reply)
    }

    fn on_progress(&mut self, sid: SessionId, job: u32, done: i64, total: i64) {
        if let Some(session) = self.sessions.get(&sid)
            && session.public.contains_key(&job)
        {
            session.signal(&OutSignal::JobProgress { job, done, total });
        }
    }

    fn finish_job(&mut self, sid: SessionId, job: u32, outcome: JobOutcome) {
        let Some(session) = self.session(sid) else { return };
        session.end_public(job);
        session.signal(&OutSignal::JobFinished { job, result: outcome.result, extra: outcome.extra });
    }

    fn on_worker(&mut self, event: WorkerEvent) {
        match event {
            WorkerEvent::FetchAccount { account_id, reply } => {
                let accounts = Rc::clone(&self.accounts);
                tokio::task::spawn_local(async move {
                    let access = accounts.files(account_id).await.map(Into::into);
                    drop(reply.send(access));
                });
            }
            WorkerEvent::Attention { account_id, attention, pin } => {
                let accounts = Rc::clone(&self.accounts);
                let tx = self.tx.clone();
                tokio::task::spawn_local(async move {
                    accounts.set_attention(account_id, attention, &pin).await;
                    drop(tx.send(Event::AccountsChanged));
                });
            }
            WorkerEvent::CopyDone { id, result } => {
                self.copy_jobs.finish(id, self.book.pools_mut());
                self.quota.release_job();
                if let Some((sid, job)) = self.copy_owners.remove(&id) {
                    self.finish_job(sid, job, JobOutcome { result, extra: HashMap::new() });
                }
            }
            WorkerEvent::Warning(text) => crate::log::warning(format_args!("{text}")),
        }
    }

    fn refresh_accounts(&mut self) {
        self.accounts_generation = self.accounts_generation.wrapping_add(1);
        self.relist = Relist::default();
        self.list_accounts();
    }

    fn list_accounts(&self) {
        let generation = self.accounts_generation;
        let (accounts, tx) = (Rc::clone(&self.accounts), self.tx.clone());
        tokio::task::spawn_local(async move {
            let listing = accounts.list().await;
            drop(tx.send(Event::AccountsListed { generation, listing }));
        });
    }

    fn on_accounts_listed(&mut self, listing: Option<Listing>) {
        let Some(listing) = listing else {
            self.relist.failed(Instant::now());
            return;
        };
        self.set_accounts(listing);
        if self.consent.is_decided() {
            self.locations_changed();
        }
        self.update_prompt();
    }

    fn set_accounts(&mut self, listing: Listing) {
        self.all_accounts = listing.accounts;
        self.accounts_off = Some(listing.off);
        self.apply_access();
    }

    fn levels(&self) -> BTreeMap<i32, Option<Level>> {
        self.all_accounts.iter().map(|a| (a.account_id, self.level(a.account_id))).collect()
    }

    fn level(&self, account_id: i32) -> Option<Level> {
        match self.consent.grant(account_id) {
            Grant::Allowed(level) => Some(level),
            Grant::Denied | Grant::Undecided => None,
        }
    }

    fn apply_access(&mut self) {
        let specs = self
            .all_accounts
            .iter()
            .filter_map(|a| self.level(a.account_id).map(|level| account_spec(a).with_access(level)))
            .collect();
        self.book.set_accounts(specs);
        let states = self.connection_states();
        self.states.announced(states);
        self.nearby.accounts_changed(Instant::now());
        self.resolve_accounts();
    }

    fn pending(&self) -> bool {
        !self.consent.is_decided()
            || self.all_accounts.iter().any(|a| self.consent.grant(a.account_id) == Grant::Undecided)
    }

    fn pool_for(&mut self, loc: &str) -> Result<Arc<LocationSpec>, Status> {
        let decided = self.consent.is_decided();
        let ffi = self.ffi;
        let found = self.book.ensure_pool(loc, decided, |p| ffi.provider_available(p)).map(Arc::clone);
        match found {
            Err(status) if status.name == ErrorName::NotFound && self.is_hidden_account(loc) => {
                Err(crate::locations::book::not_allowed())
            }
            other => other,
        }
    }

    fn is_hidden_account(&self, loc: &str) -> bool {
        self.all_accounts
            .iter()
            .any(|a| account_location_id(a.account_id) == loc && self.level(a.account_id).is_none())
            || self
                .accounts_off
                .as_ref()
                .is_none_or(|off| off.iter().any(|id| account_location_id(*id) == loc))
    }

    fn on_own(&mut self, effect: &Effect, error: Option<ErrorName>) {
        let now = own::now_ms();
        let before = self.own.own(&effect.loc, &effect.path, now);
        self.own.set(&effect.loc, &effect.path, effect.own(before, error), now);
    }

    fn own_state(&self, loc: &str, path: &[u8]) -> Own {
        self.own.own(loc, path, own::now_ms())
    }

    fn run_request(
        &mut self,
        sid: SessionId,
        reply: ReplyTo,
        loc: &str,
        lane: Lane,
        body: impl FnOnce(&mut Conn) -> Result<Reply, Status> + Send + 'static,
    ) {
        self.run_request_then(sid, reply, (loc, lane), body, None);
    }

    fn run_read(
        &mut self,
        sid: SessionId,
        reply: ReplyTo,
        (loc, lane): (&str, Lane),
        body: impl Fn(&mut Conn) -> Result<Reply, Status> + Send + Sync + 'static,
    ) {
        if let Err(status) = self.pool_for(loc) {
            reply.fail(&status);
            return;
        }
        let Some((op, cancel)) = self.start_request(sid, reply) else { return };
        let tx = self.tx.clone();
        let attempt: Attempts<Connector, Result<Reply, Status>> =
            Arc::new(move |turn: Turn<'_, Connector>| (turn.ready.and_then(&body), true));
        let finish = Box::new(move |result: Result<Reply, Status>| {
            let kept = result.as_ref().map(|_| ()).map_err(Status::clone);
            drop(tx.send(Event::Done { sid, op, result }));
            kept
        });
        self.book.submit(loc, lane, TaskContext::new(sid, cancel), retrying(attempt, finish));
    }

    fn run_request_then(
        &mut self,
        sid: SessionId,
        reply: ReplyTo,
        (loc, lane): (&str, Lane),
        body: impl FnOnce(&mut Conn) -> Result<Reply, Status> + Send + 'static,
        effect: Option<Effect>,
    ) {
        if let Err(status) = self.pool_for(loc) {
            reply.fail(&status);
            return;
        }
        let Some((op, cancel)) = self.start_request(sid, reply) else { return };
        let tx = self.tx.clone();
        let work: Work<Connector> = Box::new(move |turn: Turn<'_, Connector>| {
            let (result, effect) = match turn.ready {
                Ok(conn) => {
                    let effect = effect.map(|e| e.looked(conn));
                    (body(conn), effect)
                }
                Err(status) => (Err(status), None),
            };
            let kept = result.as_ref().map(|_| ()).map_err(Status::clone);
            if let Some(effect) = effect {
                drop(tx.send(Event::Own { effect, error: kept.as_ref().err().map(|s| s.name) }));
            }
            drop(tx.send(Event::Done { sid, op, result }));
            kept
        });
        self.book.submit(loc, lane, TaskContext::new(sid, cancel), work);
    }

    fn start_request(&mut self, sid: SessionId, reply: ReplyTo) -> Option<(u64, CancelToken)> {
        if !self.quota.acquire_request() {
            reply.fail(&quota::too_many("Too many requests"));
            return None;
        }
        let Some(session) = self.session(sid) else {
            self.quota.release_request();
            return None;
        };
        let (op, _, cancel) = session.new_op(Some(reply), false);
        Some((op, cancel))
    }

    fn resolve_accounts(&mut self) {
        for host in self.nearby.hosts_to_resolve(&account_servers(&self.book)) {
            let tx = self.tx.clone();
            tokio::task::spawn_local(async move {
                let found = tokio::net::lookup_host((host.as_str(), 0)).await;
                let addresses = found.map(|all| all.map(|a| a.ip()).collect()).unwrap_or_default();
                drop(tx.send(Event::HostResolved { host, addresses }));
            });
        }
    }

    fn report_nearby(&mut self) {
        let (to, services) = self.nearby.report(&account_servers(&self.book));
        if !self.consent.is_decided() {
            return;
        }
        for sid in to {
            if let Some(session) = self.sessions.get(&sid) {
                session.signal(&OutSignal::NearbyChanged(services.clone()));
            }
        }
    }
}

fn account_servers(book: &LocationBook<Connector>) -> Vec<AccountServer<'_>> {
    book.visible().map(|s| AccountServer { provider: &s.provider, host: &s.params.host }).collect()
}

fn account_spec(a: &AccountLocation) -> LocationSpec {
    LocationSpec::account(
        a.account_id,
        a.provider.clone(),
        a.display_name.clone(),
        a.params.to_ffi(),
        a.files_root.clone(),
        a.attention,
    )
}
