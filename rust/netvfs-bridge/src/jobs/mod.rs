// SPDX-License-Identifier: LGPL-2.1-or-later
//! Bodies of requests and jobs that run on a worker thread with the worker's connection, and the checks and local I/O of transferred descriptors.
//!
//! The core submits a body as a [`Work`](crate::locations::worker::Work) item; the body streams `ListBatch` / `WalkBatch` to the session's outbox under its flow budget ([`batch`]), reports progress through a [`progress::JobProgress`] and returns a [`JobOutcome`] for `ListDone` / `JobFinished`, which the core sends.

pub mod batch;
pub mod check;
pub mod fd;
pub mod fdio;
pub mod progress;
pub mod remove;
pub mod search;
pub mod transfer;
pub mod walk;

use crate::locations::CancelToken;
use crate::locations::worker::{Attempted, Attempts, Backend, Turn};
use crate::status::Status;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use zbus::wire::OwnedVariant;

/// The `extra` of `JobFinished`.
pub type Extra = HashMap<String, OwnedVariant>;

/// How a job ended.
#[derive(Debug, PartialEq)]
pub struct JobOutcome {
    /// The result.
    pub result: Result<(), Status>,
    /// What `JobFinished` carries besides the result.
    pub extra: Extra,
}

impl JobOutcome {
    /// An outcome without extra values (a job that could not start).
    #[must_use]
    pub fn failed(status: Status) -> Self {
        Self { result: Err(status), extra: Extra::new() }
    }

    /// The outcome, `Canceled` if the job failed while `canceled`.
    #[must_use]
    pub fn settle(self, canceled: bool) -> Self {
        Self { result: settle(self.result, canceled), extra: self.extra }
    }
}

impl Attempted for JobOutcome {
    fn failure(&self) -> Option<&Status> {
        self.result.as_ref().err()
    }
}

/// The attempt of a read-only job: `body` runs with the connection, `cancel` and a flag it sets through [`noting`] once a batch reached the consumer; only an attempt that sent nothing may run again.
pub fn read_job<B: Backend>(
    cancel: CancelToken,
    body: impl Fn(&mut B::Conn, &AtomicBool, &mut bool) -> JobOutcome + Send + Sync + 'static,
) -> Attempts<B, JobOutcome> {
    Arc::new(move |turn: Turn<'_, B>| {
        let mut sent = false;
        let outcome = match turn.ready {
            Ok(conn) => body(conn, &cancel, &mut sent),
            Err(status) => JobOutcome::failed(status),
        };
        (outcome, !sent)
    })
}

/// `emit`, setting `sent` on each batch it is given.
pub fn noting<'a, T, E: FnMut(T, usize) -> bool + 'a>(
    sent: &'a mut bool,
    mut emit: E,
) -> impl FnMut(T, usize) -> bool + 'a {
    move |batch, bytes| {
        *sent = true;
        emit(batch, bytes)
    }
}

/// `result`, or `Canceled` when it failed while `canceled` was set.
///
/// # Errors
/// `result`'s failure, or `Canceled`.
pub fn settle(result: Result<(), Status>, canceled: bool) -> Result<(), Status> {
    match result {
        Err(_) if canceled => Err(crate::locations::canceled()),
        other => other,
    }
}

fn count(n: i64) -> OwnedVariant {
    OwnedVariant::from(n)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::assertions_on_result_states)]
    use super::*;
    use crate::locations::mock::{Mock, MockConn, Seen, recv, reporting, spec, task};
    use crate::locations::state::StateSignal;
    use crate::locations::worker::{Worker, retrying};
    use netvfs_bridge_proto::{ErrorName, Lane};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn settle_turns_failures_of_canceled_jobs_into_canceled() {
        let lost = || Err(Status::new(ErrorName::ConnectionLost, "x"));
        assert_eq!(settle(lost(), false), lost());
        assert_eq!(settle(lost(), true), Err(crate::locations::canceled()));
        assert_eq!(settle(Ok(()), true), Ok(()));
        let mut extra = Extra::new();
        extra.insert("bytes".into(), count(3));
        let outcome = JobOutcome { result: lost(), extra: extra.clone() }.settle(true);
        assert_eq!(outcome, JobOutcome { result: Err(crate::locations::canceled()), extra });
        let failed = JobOutcome::failed(Status::new(ErrorName::NotFound, "n"));
        assert!(failed.extra.is_empty());
        assert_eq!(failed.result.unwrap_err().name, ErrorName::NotFound);
    }

    fn reused(mock: &Arc<Mock>) -> Worker<Mock> {
        let w = Worker::start(
            Arc::clone(mock),
            spec("account:1", "h"),
            Lane::Bulk,
            Arc::default(),
            StateSignal::default(),
        )
        .unwrap();
        let (tx, rx) = mpsc::channel();
        w.post(task(), reporting(&tx, Ok(())));
        assert_eq!(recv(&rx), Seen::Conn(1));
        w
    }

    fn run_read_job(
        mock: &Arc<Mock>,
        body: impl Fn(&mut MockConn, &AtomicBool, &mut bool) -> JobOutcome + Send + Sync + 'static,
    ) -> Option<ErrorName> {
        let w = reused(mock);
        let (tx, rx) = mpsc::channel();
        let finish = Box::new(move |outcome: JobOutcome| {
            drop(tx.send(outcome.result.clone()));
            outcome.result
        });
        w.post(task(), retrying(read_job::<Mock>(Arc::default(), body), finish));
        rx.recv_timeout(Duration::from_secs(10)).unwrap().err().map(|s| s.name)
    }

    fn lost() -> JobOutcome {
        JobOutcome::failed(Status::new(ErrorName::ConnectionLost, "lost"))
    }

    #[test]
    fn a_read_job_lost_before_sending_runs_once_more_on_a_new_connection() {
        let mock = Mock::new();
        let tries = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&tries);
        let result = run_read_job(&mock, move |conn, _, sent| {
            counted.fetch_add(1, Ordering::AcqRel);
            if conn.id == 1 {
                return lost();
            }
            assert!(noting(sent, |(), _| true)((), 0));
            JobOutcome { result: Ok(()), extra: Extra::new() }
        });
        assert_eq!(result, None);
        assert_eq!(tries.load(Ordering::Acquire), 2);
        assert_eq!(mock.count("create"), 2);
    }

    #[test]
    fn a_read_job_lost_after_sending_a_batch_is_not_run_again() {
        let mock = Mock::new();
        let tries = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&tries);
        let emitted = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&emitted);
        let result = run_read_job(&mock, move |_, _, sent| {
            counted.fetch_add(1, Ordering::AcqRel);
            let mut emit = noting(sent, |(), _| seen.fetch_add(1, Ordering::AcqRel) == 0);
            assert!(emit((), 0));
            lost()
        });
        assert_eq!(result, Some(ErrorName::ConnectionLost));
        assert_eq!((tries.load(Ordering::Acquire), emitted.load(Ordering::Acquire)), (1, 1));
        assert_eq!(mock.count("create"), 1);
    }
}
