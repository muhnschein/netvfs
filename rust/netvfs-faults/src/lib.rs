// SPDX-License-Identifier: LGPL-2.1-or-later
//! TCP proxy for tests: relays every connection to one upstream address and holds, cuts or slows
//! the bytes where a test says so.
//!
//! A [`Fault`] triggers on a byte count, never on a clock: each connection counts the bytes it
//! relays in the fault's direction from the moment the fault is armed. [`Proxy::wait_tripped`]
//! tells a test that the fault has bitten.
#![forbid(unsafe_code)]

pub mod kit;
pub mod matrix;

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, oneshot, watch};

const BUFFER: usize = 16_384;

/// Direction of relayed bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// From the client to the upstream server.
    ToServer,
    /// From the upstream server to the client.
    ToClient,
}

/// What happens to a connection once its fault triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Bytes of the fault's direction are held back until [`Proxy::clear`]; the other direction flows.
    Stall,
    /// Both ends are closed at once; the client sees a TCP reset.
    Reset,
    /// The receiver of the fault's direction sees the end of the stream; the other direction flows.
    HalfClose,
}

/// A fault and the place where it triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    /// Direction whose bytes are counted and acted on.
    pub side: Side,
    /// Bytes a connection still relays in that direction, counted from arming, before the fault triggers.
    pub after: u64,
    /// What the fault does.
    pub action: Action,
    /// `true`: every connection triggers at its own count. `false`: the first one disarms a
    /// [`Action::Reset`] or [`Action::HalfClose`].
    pub every: bool,
}

/// Slow relaying: at most `chunk` bytes per write, then `pause`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    /// Largest write, at least one byte.
    pub chunk: usize,
    /// Wait after each write.
    pub pause: Duration,
}

/// Totals since the proxy started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Totals {
    /// Connections accepted from clients.
    pub connections: u64,
    /// Times a fault triggered.
    pub tripped: u64,
    /// Bytes relayed to the upstream server.
    pub to_server: u64,
    /// Bytes relayed to clients.
    pub to_client: u64,
    /// Writes that carried those bytes.
    pub writes: u64,
}

#[derive(Debug)]
struct State {
    upstream: SocketAddr,
    fault: Option<Fault>,
    epoch: u64,
    pace: Option<Pace>,
    totals: Totals,
}

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    seen: Condvar,
    totals: watch::Sender<Totals>,
    changed: Notify,
}

#[derive(Debug, Default)]
struct Link {
    over: AtomicBool,
    reset: AtomicBool,
    ended: Notify,
}

#[derive(Debug, Default)]
struct Count {
    epoch: u64,
    relayed: u64,
    stalled: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Pass(usize),
    Hold,
    Reset,
    HalfClose,
}

impl State {
    fn step(&mut self, side: Side, count: &mut Count, len: usize) -> (Step, bool) {
        if count.epoch != self.epoch {
            *count = Count { epoch: self.epoch, ..Count::default() };
        }
        let Some(fault) = self.fault.filter(|f| f.side == side) else { return (Step::Pass(len), false) };
        let left = fault.after.saturating_sub(count.relayed);
        if left > 0 {
            let pass = usize::try_from(left).map_or(len, |left| left.min(len));
            count.relayed = count.relayed.saturating_add(u64::try_from(pass).unwrap_or(u64::MAX));
            return (Step::Pass(pass), false);
        }
        if fault.action == Action::Stall {
            let first = !count.stalled;
            count.stalled = true;
            return (Step::Hold, self.trip(first));
        }
        if !fault.every {
            self.fault = None;
        }
        (if fault.action == Action::Reset { Step::Reset } else { Step::HalfClose }, self.trip(true))
    }

    fn trip(&mut self, tripped: bool) -> bool {
        self.totals.tripped = self.totals.tripped.saturating_add(u64::from(tripped));
        tripped
    }

    fn relayed(&mut self, side: Side, bytes: usize) {
        let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        let total = match side {
            Side::ToServer => &mut self.totals.to_server,
            Side::ToClient => &mut self.totals.to_client,
        };
        *total = total.saturating_add(bytes);
        self.totals.writes = self.totals.writes.saturating_add(1);
    }

    fn change(&mut self, fault: Option<Fault>) {
        self.fault = fault;
        self.epoch = self.epoch.saturating_add(1);
    }

    fn connected(&mut self) {
        self.totals.connections = self.totals.connections.saturating_add(1);
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn step(&self, side: Side, count: &mut Count, len: usize) -> Step {
        let (step, tripped) = self.lock().step(side, count, len);
        if tripped {
            self.tell();
        }
        step
    }

    fn relayed(&self, side: Side, bytes: usize) {
        self.lock().relayed(side, bytes);
        self.tell();
    }

    fn connected(&self) {
        self.lock().connected();
        self.tell();
    }

    fn tell(&self) {
        let totals = self.lock().totals;
        self.totals.send_replace(totals);
        self.seen.notify_all();
    }
}

impl Link {
    fn end(&self, reset: bool) {
        if reset {
            self.reset.store(true, Ordering::SeqCst);
        }
        self.over.store(true, Ordering::SeqCst);
        self.ended.notify_waiters();
    }

    async fn over(&self) {
        let ended = self.ended.notified();
        if !self.over.load(Ordering::SeqCst) {
            ended.await;
        }
    }
}

struct Pump {
    side: Side,
    from: OwnedReadHalf,
    to: OwnedWriteHalf,
    shared: Arc<Shared>,
    link: Arc<Link>,
    count: Count,
    open: bool,
}

impl Pump {
    fn client(&self) -> &TcpStream {
        match self.side {
            Side::ToServer => self.from.as_ref(),
            Side::ToClient => self.to.as_ref(),
        }
    }

    async fn run(mut self) {
        let mut buffer = vec![0_u8; BUFFER];
        loop {
            let read = tokio::select! {
                read = self.from.read(&mut buffer) => read,
                () = self.link.over() => break,
            };
            match read {
                Ok(0) => {
                    if self.open && self.to.shutdown().await.is_err() {
                        self.link.end(true);
                    }
                    return;
                }
                Ok(n) => {
                    let data = buffer.get(..n).unwrap_or_default();
                    if !self.relay(data).await {
                        break;
                    }
                }
                Err(_) => {
                    self.link.end(true);
                    break;
                }
            }
        }
        if self.link.reset.load(Ordering::SeqCst) {
            drop(self.client().set_zero_linger());
            if self.side == Side::ToClient {
                self.to.forget();
            }
        }
    }

    async fn relay(&mut self, mut data: &[u8]) -> bool {
        let shared = Arc::clone(&self.shared);
        while !data.is_empty() {
            let changed = shared.changed.notified();
            match shared.step(self.side, &mut self.count, data.len()) {
                Step::Pass(n) => {
                    let (now, later) = data.split_at_checked(n).unwrap_or((data, &[]));
                    if !self.write(now).await {
                        return false;
                    }
                    data = later;
                }
                Step::Hold => {
                    tokio::select! {
                        () = changed => {}
                        () = self.link.over() => return false,
                    }
                }
                Step::Reset => {
                    self.link.end(true);
                    return false;
                }
                Step::HalfClose => {
                    self.open = false;
                    if self.to.shutdown().await.is_err() {
                        self.link.end(true);
                        return false;
                    }
                    return true;
                }
            }
        }
        true
    }

    async fn write(&mut self, mut data: &[u8]) -> bool {
        if !self.open {
            return true;
        }
        let shared = Arc::clone(&self.shared);
        while !data.is_empty() {
            let changed = shared.changed.notified();
            let pace = shared.lock().pace;
            let chunk = pace.map_or(data.len(), |p| p.chunk.clamp(1, data.len()));
            let (now, later) = data.split_at_checked(chunk).unwrap_or((data, &[]));
            let written = tokio::select! {
                written = self.to.write_all(now) => written,
                () = self.link.over() => return false,
            };
            if written.is_err() {
                self.link.end(true);
                return false;
            }
            shared.relayed(self.side, now.len());
            data = later;
            if let Some(pace) = pace {
                tokio::select! {
                    () = tokio::time::sleep(pace.pause) => {}
                    () = changed => {}
                    () = self.link.over() => return false,
                }
            }
        }
        true
    }
}

async fn serve(client: TcpStream, shared: Arc<Shared>) {
    let upstream = shared.lock().upstream;
    let Ok(server) = TcpStream::connect(upstream).await else {
        drop(client.set_zero_linger());
        return;
    };
    drop(client.set_nodelay(true));
    drop(server.set_nodelay(true));
    let (client_read, client_write) = client.into_split();
    let (server_read, server_write) = server.into_split();
    let link = Arc::new(Link::default());
    let up = Pump {
        side: Side::ToServer,
        from: client_read,
        to: server_write,
        shared: Arc::clone(&shared),
        link: Arc::clone(&link),
        count: Count::default(),
        open: true,
    };
    let down = Pump {
        side: Side::ToClient,
        from: server_read,
        to: client_write,
        shared,
        link,
        count: Count::default(),
        open: true,
    };
    tokio::join!(up.run(), down.run());
}

async fn accept(listener: TcpListener, shared: Arc<Shared>, stop: oneshot::Receiver<()>) {
    let serving = async {
        while let Ok((client, _)) = listener.accept().await {
            shared.connected();
            tokio::spawn(serve(client, Arc::clone(&shared)));
        }
    };
    tokio::select! {
        () = serving => {}
        _ = stop => {}
    }
}

/// A running proxy. Dropping it closes every connection.
#[derive(Debug)]
pub struct Proxy {
    port: u16,
    shared: Arc<Shared>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

/// An address that never answers a connection attempt: a loopback listener whose backlog one connection fills and
/// that never accepts, so Linux drops further SYNs.
#[derive(Debug)]
pub struct Blackhole {
    _listener: TcpListener,
    _filler: TcpStream,
    addr: SocketAddr,
}

impl Blackhole {
    /// Opens one.
    ///
    /// # Errors
    /// The socket calls' failures.
    pub async fn open() -> io::Result<Self> {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        let listener = socket.listen(0)?;
        let addr = listener.local_addr()?;
        let filler = TcpStream::connect(addr).await?;
        Ok(Self { _listener: listener, _filler: filler, addr })
    }

    /// Its address.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Proxy {
    /// Listens on a free port of 127.0.0.1 and relays every connection to `upstream`.
    ///
    /// # Errors
    ///
    /// The socket, the thread or its runtime could not be set up.
    pub fn start(upstream: SocketAddr) -> io::Result<Self> {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let state = State { upstream, fault: None, epoch: 0, pace: None, totals: Totals::default() };
        let shared = Arc::new(Shared {
            state: Mutex::new(state),
            seen: Condvar::new(),
            totals: watch::Sender::new(Totals::default()),
            changed: Notify::new(),
        });
        let (stop, stopped) = oneshot::channel();
        let serving = Arc::clone(&shared);
        let thread = std::thread::Builder::new().name("fault-proxy".to_owned()).spawn(move || {
            runtime.block_on(async move {
                if let Ok(listener) = TcpListener::from_std(listener) {
                    accept(listener, serving, stopped).await;
                }
            });
        })?;
        Ok(Self { port, shared, stop: Some(stop), thread: Some(thread) })
    }

    /// The port clients connect to, on 127.0.0.1.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The address clients connect to.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.port))
    }

    /// New connections go to `upstream` from now on.
    pub fn retarget(&self, upstream: SocketAddr) {
        self.shared.lock().upstream = upstream;
    }

    /// Arms `fault` in place of any earlier one; every connection counts its bytes from here.
    pub fn arm(&self, fault: Fault) {
        self.change(Some(fault));
    }

    /// Disarms the fault; held bytes flow again.
    pub fn clear(&self) {
        self.change(None);
    }

    fn change(&self, fault: Option<Fault>) {
        self.shared.lock().change(fault);
        self.shared.changed.notify_waiters();
    }

    /// Relays at `pace` from now on, or at full speed with `None`; a pause under way ends.
    pub fn pace(&self, pace: Option<Pace>) {
        self.shared.lock().pace = pace;
        self.shared.changed.notify_waiters();
    }

    /// Totals so far.
    #[must_use]
    pub fn totals(&self) -> Totals {
        self.shared.lock().totals
    }

    /// Waits until `met` holds for the totals; `false` when `limit` passes first.
    #[must_use]
    pub fn wait(&self, limit: Duration, met: impl Fn(&Totals) -> bool) -> bool {
        let totals = self
            .shared
            .seen
            .wait_timeout_while(self.shared.lock(), limit, |s| !met(&s.totals))
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .totals;
        met(&totals)
    }

    /// Resolves once `met` holds for the totals, for callers on a runtime.
    pub async fn until(&self, met: impl Fn(&Totals) -> bool) {
        let mut totals = self.shared.totals.subscribe();
        drop(totals.wait_for(|t| met(t)).await);
    }

    /// Waits until faults have triggered `times` times in all; `false` when `limit` passes first.
    #[must_use]
    pub fn wait_tripped(&self, times: u64, limit: Duration) -> bool {
        self.wait(limit, |t| t.tripped >= times)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.send(()).unwrap_or(());
        }
        if let Some(thread) = self.thread.take() {
            drop(thread.join());
        }
    }
}
