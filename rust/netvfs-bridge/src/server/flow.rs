// SPDX-License-Identifier: LGPL-2.1-or-later
//! Outgoing side of a session: one FIFO ([`Outbox`]) for every reply and signal, written by a single writer task, and the byte budget of streamed signals.
//!
//! zbus 5's `Connection::send` resolves only once the message is in the kernel, so a consumer that stops reading leaves the writer pending.
//! `ListBatch`/`WalkBatch` producers acquire bytes from the session's [`FlowBudget`] before enqueueing; the writer releases them after the send.
//! A session holds at most [`FLOW_LIMIT`] bytes of pending batches (plus one batch and the message being written).
//!
//! Replies and other signals are unbudgeted, but the session stops reading calls while [`MAX_QUEUED`] messages wait to be written.

use super::SessionId;
use super::encode::OutSignal;
use netvfs_bridge_proto::limits::FLOW_LIMIT;
use std::fmt;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use tokio::sync::{mpsc, watch};
use zbus::Message;

/// Messages waiting for the writer above which the session reads no calls.
pub const MAX_QUEUED: usize = 64;

static WAITING: Mutex<u64> = Mutex::new(0);
static WOKEN: Condvar = Condvar::new();

fn lock_waiting() -> MutexGuard<'static, u64> {
    WAITING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Wakes every producer waiting in [`FlowBudget::acquire`] to look at its budget and cancel flag again; call after setting a cancel flag.
pub fn wake_waiters() {
    let mut wakes = lock_waiting();
    *wakes = wakes.wrapping_add(1);
    drop(wakes);
    WOKEN.notify_all();
}

#[cfg(test)]
fn wakes() -> u64 {
    *lock_waiting()
}

/// Bytes of streamed signals that are enqueued but not yet written to the socket (one per session).
#[derive(Debug)]
pub struct FlowBudget {
    limit: usize,
    state: Mutex<FlowState>,
}

#[derive(Debug, Default)]
struct FlowState {
    in_flight: usize,
    closed: bool,
}

impl FlowBudget {
    /// A budget that lets producers in while at most `limit` bytes are in flight.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self { limit, state: Mutex::new(FlowState::default()) }
    }

    fn lock(&self) -> MutexGuard<'_, FlowState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until at most the limit is in flight, then adds `bytes`; false once closed or `cancel` is set (seen when woken: [`wake_waiters`]).
    pub fn acquire(&self, bytes: usize, cancel: &AtomicBool) -> bool {
        let mut waiting = lock_waiting();
        loop {
            let mut state = self.lock();
            if state.closed || cancel.load(Ordering::Acquire) {
                return false;
            }
            if state.in_flight <= self.limit {
                state.in_flight = state.in_flight.saturating_add(bytes);
                return true;
            }
            drop(state);
            waiting = WOKEN.wait(waiting).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Gives back `bytes` once they were written (or dropped).
    pub fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut state = self.lock();
        state.in_flight = state.in_flight.saturating_sub(bytes);
        drop(state);
        wake_waiters();
    }

    /// The session is gone.
    pub fn close(&self) {
        self.lock().closed = true;
        wake_waiters();
    }

    /// Bytes in flight.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.lock().in_flight
    }

    /// Whether [`FlowBudget::close`] was called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }
}

#[derive(Debug)]
pub(crate) struct Outgoing {
    pub(super) message: Message,
    pub(super) flow_bytes: usize,
}

#[derive(Debug)]
pub(crate) struct Link {
    socket: UnixStream,
    closed: watch::Sender<bool>,
    queued: watch::Sender<usize>,
}

impl Link {
    pub(crate) fn new(socket: UnixStream) -> Self {
        Self { socket, closed: watch::Sender::new(false), queued: watch::Sender::new(0) }
    }

    pub(crate) fn close(&self) {
        if !self.closed.send_replace(true) {
            drop(self.socket.shutdown(std::net::Shutdown::Both));
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        *self.closed.borrow()
    }

    pub(crate) async fn wait_closed(&self) {
        let mut rx = self.closed.subscribe();
        drop(rx.wait_for(|closed| *closed).await);
    }

    pub(crate) async fn wait_for_room(&self) {
        let mut rx = self.queued.subscribe();
        drop(rx.wait_for(|n| *n < MAX_QUEUED).await);
    }

    fn queued_add(&self) {
        self.queued.send_modify(|n| *n = n.saturating_add(1));
    }

    fn queued_sub(&self) {
        self.queued.send_modify(|n| *n = n.saturating_sub(1));
    }
}

/// The FIFO of everything a session sends.
#[derive(Clone)]
pub struct Outbox {
    sid: SessionId,
    tx: mpsc::UnboundedSender<Outgoing>,
    budget: Arc<FlowBudget>,
    link: Arc<Link>,
}

impl fmt::Debug for Outbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outbox")
            .field("sid", &self.sid)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl Outbox {
    /// The session this outbox belongs to.
    #[must_use]
    pub const fn session(&self) -> SessionId {
        self.sid
    }

    /// Enqueues a signal that is not flow-controlled (`ConsentChanged`, `LocationsChanged`, `NearbyChanged`, `ListDone`, `JobProgress`, `JobFinished`).
    #[must_use = "false: the session is closed"]
    pub fn signal(&self, signal: &OutSignal) -> bool {
        signal.build().is_ok_and(|message| self.send_message(message, 0))
    }

    /// The session's byte budget for streamed signals.
    #[must_use]
    pub const fn flow(&self) -> &Arc<FlowBudget> {
        &self.budget
    }

    /// Enqueues a streamed signal (`ListBatch`, `WalkBatch`) whose `acquired` bytes the producer took from [`Outbox::flow`].
    #[must_use = "false: the session is closed"]
    pub fn send_streamed(&self, signal: &OutSignal, acquired: usize) -> bool {
        let sent = signal.build().is_ok_and(|message| self.send_message(message, acquired));
        if !sent {
            self.budget.release(acquired);
        }
        sent
    }

    /// [`FlowBudget::acquire`] then [`Outbox::send_streamed`].
    #[must_use = "false: canceled, or the session is closed"]
    pub fn stream(&self, signal: &OutSignal, bytes: usize, cancel: &AtomicBool) -> bool {
        self.budget.acquire(bytes, cancel) && self.send_streamed(signal, bytes)
    }

    /// Closes the connection without sending anything else.
    pub fn close(&self) {
        self.link.close();
    }

    /// Whether the session is closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.link.is_closed()
    }

    pub(crate) fn send_message(&self, message: Message, flow_bytes: usize) -> bool {
        if self.is_closed() {
            return false;
        }
        self.link.queued_add();
        if self.tx.send(Outgoing { message, flow_bytes }).is_err() {
            self.link.queued_sub();
            return false;
        }
        true
    }
}

pub(crate) fn outbox(
    sid: SessionId,
    link: Arc<Link>,
    limit: usize,
) -> (Outbox, mpsc::UnboundedReceiver<Outgoing>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (Outbox { sid, tx, budget: Arc::new(FlowBudget::new(limit)), link }, rx)
}

pub(crate) const SESSION_FLOW_LIMIT: usize = FLOW_LIMIT;

pub(crate) async fn run_writer(
    conn: zbus::Connection,
    mut rx: mpsc::UnboundedReceiver<Outgoing>,
    link: Arc<Link>,
    budget: Arc<FlowBudget>,
) {
    loop {
        let next = tokio::select! {
            biased;
            () = link.wait_closed() => None,
            out = rx.recv() => out,
        };
        let Some(out) = next else { break };
        let sent = tokio::select! {
            biased;
            () = link.wait_closed() => false,
            r = conn.send(&out.message) => r.is_ok(),
        };
        budget.release(out.flow_bytes);
        link.queued_sub();
        if !sent {
            break;
        }
    }
    link.close();
    budget.close();
    rx.close();
    while let Ok(out) = rx.try_recv() {
        budget.release(out.flow_bytes);
        link.queued_sub();
    }
}

#[cfg(test)]
#[path = "flow_tests.rs"]
mod tests;
