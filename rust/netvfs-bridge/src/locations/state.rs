// SPDX-License-Identifier: LGPL-2.1-or-later
//! The connection state of a location (`state` and `stateError` of `ListLocations`): what the connections of its pool are doing now, as their workers report it.
//!
//! The pools live in the consumer's bridge process, shared by all its sessions, so a state is the consumer's, the same for each session.
//! Each worker has a [`Phase`]; the pool's [`StateTracker`], shared with its workers, holds the outcome of the last connect attempt and raises the [`StateSignal`] when either changes.
//! Only the pool's live connections count: one being closed (`Disconnect`, idle, evicted) is not established any more, and its failure says nothing about the server. `CopyAcross` connects outside the pools and is not counted.

use crate::Status;
use netvfs_bridge_proto::ErrorName;
use netvfs_bridge_proto::location_state;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long a refused sign-in answers further requests, so a changed password never adds up to a lock-out.
pub const REFUSED_SIGN_IN_HOLD: Duration = Duration::from_mins(1);
/// How long any other failed attempt to connect does: requests already waiting, and the next ones a consumer sends on an answer.
pub const FAILED_CONNECT_HOLD: Duration = Duration::from_secs(2);

/// What `ListLocations` says of a location's connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConnectionState {
    /// None is established or being established.
    #[default]
    Disconnected,
    /// None is established, at least one is being established (connect, identity, sign-in, a question to the consumer).
    Connecting,
    /// At least one is established (connected and authenticated).
    Connected,
    /// As `Disconnected`, but the last attempt to connect failed, with this error.
    Failed(ErrorName),
}

impl ConnectionState {
    /// The value of `state`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => location_state::DISCONNECTED,
            Self::Connecting => location_state::CONNECTING,
            Self::Connected => location_state::CONNECTED,
            Self::Failed(_) => location_state::FAILED,
        }
    }

    /// The value of `stateError`.
    #[must_use]
    pub const fn error(self) -> Option<ErrorName> {
        match self {
            Self::Failed(name) => Some(name),
            Self::Disconnected | Self::Connecting | Self::Connected => None,
        }
    }
}

/// Where a worker's connection is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Phase {
    /// No connection.
    #[default]
    Closed,
    /// Being created and established.
    Connecting,
    /// Established.
    Established,
}

struct Signal {
    raised: AtomicBool,
    wake: Box<dyn Fn() + Send + Sync>,
}

/// Tells the core, once until it takes the signal, that a connection state may have changed or a connection turned idle.
#[derive(Clone)]
pub struct StateSignal(Arc<Signal>);

impl fmt::Debug for StateSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateSignal").field("raised", &self.0.raised.load(Ordering::Acquire)).finish()
    }
}

impl Default for StateSignal {
    fn default() -> Self {
        Self::new(|| {})
    }
}

impl StateSignal {
    /// Calls `wake` on a change.
    pub fn new(wake: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Arc::new(Signal { raised: AtomicBool::new(false), wake: Box::new(wake) }))
    }

    /// A state may have changed.
    pub fn raise(&self) {
        if !self.0.raised.swap(true, Ordering::AcqRel) {
            (self.0.wake)();
        }
    }

    /// The core looks at the states now.
    #[must_use]
    pub fn take(&self) -> bool {
        self.0.raised.swap(false, Ordering::AcqRel)
    }
}

#[derive(Debug, Default)]
struct LastAttempt {
    failure: Option<ErrorName>,
    held: Option<(Status, Instant)>,
}

/// The outcome of a pool's last attempt to connect, shared by the pool and its workers, and the signal of its changes and theirs.
#[derive(Debug, Default)]
pub struct StateTracker {
    last: Mutex<LastAttempt>,
    signal: StateSignal,
}

impl StateTracker {
    /// No attempt yet.
    #[must_use]
    pub fn new(signal: StateSignal) -> Arc<Self> {
        Arc::new(Self { last: Mutex::default(), signal })
    }

    /// The error of the last attempt if it failed.
    #[must_use]
    pub fn failure(&self) -> Option<ErrorName> {
        self.lock().failure
    }

    /// The failure that answers a request at `now` in place of another attempt.
    #[must_use]
    pub fn held(&self, now: Instant) -> Option<Status> {
        self.lock().held.as_ref().filter(|(_, until)| now < *until).map(|(status, _)| status.clone())
    }

    fn lock(&self) -> MutexGuard<'_, LastAttempt> {
        self.last.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, last: LastAttempt) {
        let failure = last.failure;
        let before = std::mem::replace(&mut *self.lock(), last);
        if before.failure != failure {
            self.changed();
        }
    }

    /// An attempt failed at `now` with `status`.
    pub fn failed(&self, status: &Status, now: Instant) {
        let hold = match status.name {
            ErrorName::AuthFailed => REFUSED_SIGN_IN_HOLD,
            _ => FAILED_CONNECT_HOLD,
        };
        let held = now.checked_add(hold).map(|until| (status.clone(), until));
        self.set(LastAttempt { failure: Some(status.name), held });
    }

    /// An attempt succeeded, the user disconnected, or the account was put right.
    pub fn clear(&self) {
        self.set(LastAttempt::default());
    }

    #[cfg(test)]
    pub(crate) fn expire(&self) {
        self.lock().held = None;
    }

    /// A connection of the pool changed its phase, or went.
    pub fn changed(&self) {
        self.signal.raise();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn counting() -> (Arc<AtomicUsize>, StateSignal) {
        let woken = Arc::new(AtomicUsize::new(0));
        let theirs = Arc::clone(&woken);
        let signal = StateSignal::new(move || {
            theirs.fetch_add(1, Ordering::AcqRel);
        });
        (woken, signal)
    }

    #[test]
    fn states_on_the_wire() {
        assert_eq!(ConnectionState::default(), ConnectionState::Disconnected);
        let all = [
            (ConnectionState::Disconnected, "disconnected", None),
            (ConnectionState::Connecting, "connecting", None),
            (ConnectionState::Connected, "connected", None),
            (ConnectionState::Failed(ErrorName::Timeout), "failed", Some(ErrorName::Timeout)),
        ];
        for (state, name, error) in all {
            assert_eq!((state.as_str(), state.error()), (name, error), "{state:?}");
        }
        assert_eq!(location_state::KEY, "state");
        assert_eq!(location_state::ERROR_KEY, "stateError");
        assert_eq!(Phase::default(), Phase::Closed);
    }

    #[test]
    fn a_burst_of_changes_wakes_once_until_taken() {
        let (woken, signal) = counting();
        assert!(!signal.take());
        signal.raise();
        let clone = signal.clone();
        clone.raise();
        assert_eq!(woken.load(Ordering::Acquire), 1);
        assert!(format!("{signal:?}").contains("raised: true"));
        assert!(signal.take());
        assert!(!signal.take());
        signal.raise();
        assert_eq!(woken.load(Ordering::Acquire), 2);
        StateSignal::default().raise();
    }

    #[test]
    fn the_tracker_raises_on_a_change_only() {
        let (woken, signal) = counting();
        let tracker = StateTracker::new(signal.clone());
        assert_eq!(tracker.failure(), None);
        tracker.clear();
        assert_eq!(woken.load(Ordering::Acquire), 0);
        let now = Instant::now();
        tracker.failed(&Status::new(ErrorName::AuthFailed, ""), now);
        assert_eq!(tracker.failure(), Some(ErrorName::AuthFailed));
        assert!(signal.take());
        tracker.failed(&Status::new(ErrorName::AuthFailed, ""), now);
        assert!(!signal.take(), "the same failure again is no change");
        tracker.failed(&Status::new(ErrorName::Timeout, ""), now);
        assert_eq!(tracker.failure(), Some(ErrorName::Timeout));
        assert!(signal.take());
        tracker.clear();
        assert_eq!(tracker.failure(), None);
        assert!(signal.take());
        tracker.changed();
        assert!(signal.take());
        assert_eq!(woken.load(Ordering::Acquire), 4);
    }

    #[test]
    fn a_failure_is_held_for_a_while() {
        let tracker = StateTracker::new(StateSignal::default());
        let now = Instant::now();
        assert_eq!(tracker.held(now), None);
        for (name, hold) in [
            (ErrorName::AuthFailed, Duration::from_mins(1)),
            (ErrorName::Timeout, Duration::from_secs(2)),
            (ErrorName::ServerIdentityChanged, Duration::from_secs(2)),
        ] {
            let status = Status::new(name, "why").with_detail("detail");
            tracker.failed(&status, now);
            assert_eq!(tracker.held(now), Some(status.clone()), "{name:?}");
            assert_eq!(
                tracker.held(now + hold.saturating_sub(Duration::from_millis(1))),
                Some(status),
                "{name:?}"
            );
            assert_eq!(tracker.held(now + hold), None, "{name:?}");
            assert_eq!(tracker.failure(), Some(name));
        }
        tracker.failed(&Status::new(ErrorName::AuthFailed, ""), now);
        tracker.clear();
        assert_eq!(tracker.held(now), None);
    }
}
