// SPDX-License-Identifier: LGPL-2.1-or-later

use futures_lite::StreamExt as _;
use netvfs_bridge_proto::{Signal, SignalStream};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Key {
    Request(u32),
    Job(u32),
}

pub fn key_of(signal: &Signal) -> Option<(Key, bool)> {
    match signal {
        Signal::ListBatch { req, .. } => Some((Key::Request(*req), false)),
        Signal::ListDone { req, .. } => Some((Key::Request(*req), true)),
        Signal::JobProgress { job, .. } | Signal::WalkBatch { job, .. } | Signal::CheckBatch { job, .. } => {
            Some((Key::Job(*job), false))
        }
        Signal::JobFinished { job, .. } => Some((Key::Job(*job), true)),
        _ => None,
    }
}

#[derive(Debug)]
enum Slot {
    Buffered(Vec<Signal>),
    Waiting(UnboundedSender<Signal>),
}

#[derive(Debug, Default)]
struct Table {
    slots: HashMap<Key, Slot>,
    closed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Router(Arc<Mutex<Table>>);

impl Router {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn route(&self, signal: Signal) {
        let Some((key, last)) = key_of(&signal) else { return };
        let mut table = self.table();
        match table.slots.remove(&key) {
            Some(Slot::Waiting(tx)) => {
                if tx.send(signal).is_ok() && !last {
                    table.slots.insert(key, Slot::Waiting(tx));
                }
            }
            Some(Slot::Buffered(mut held)) => {
                held.push(signal);
                table.slots.insert(key, Slot::Buffered(held));
            }
            None => {
                table.slots.insert(key, Slot::Buffered(vec![signal]));
            }
        }
    }

    pub fn close(&self) {
        let mut table = self.table();
        table.closed = true;
        table.slots.retain(|_, slot| matches!(slot, Slot::Buffered(_)));
    }

    pub fn take(&self, key: Key) -> Waiter {
        let (tx, rx) = unbounded_channel();
        let mut table = self.table();
        let mut finished = false;
        if let Some(Slot::Buffered(held)) = table.slots.remove(&key) {
            for signal in held {
                finished = finished || key_of(&signal).is_some_and(|(_, last)| last);
                tx.send(signal).ok();
            }
        }
        if !finished && !table.closed {
            table.slots.insert(key, Slot::Waiting(tx));
        }
        drop(table);
        Waiter(rx)
    }

    #[cfg(test)]
    pub fn pending(&self) -> usize {
        self.table().slots.len()
    }

    pub fn spawn(signals: SignalStream) -> Self {
        let router = Self::default();
        let feeder = router.clone();
        tokio::spawn(async move {
            let mut signals = signals;
            while let Some(Ok(signal)) = signals.next().await {
                feeder.route(signal);
            }
            feeder.close();
        });
        router
    }
}

#[derive(Debug)]
pub struct Waiter(UnboundedReceiver<Signal>);

#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    Closed,
    Hang,
}

impl Waiter {
    pub async fn next(&mut self, guard: Duration) -> Result<Signal, Next> {
        match tokio::time::timeout(guard, self.0.recv()).await {
            Ok(Some(signal)) => Ok(signal),
            Ok(None) => Err(Next::Closed),
            Err(_) => Err(Next::Hang),
        }
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, reason = "tests")]
mod tests {
    use super::*;

    const GUARD: Duration = Duration::from_secs(10);

    fn progress(job: u32, done: i64) -> Signal {
        Signal::JobProgress { job, done, total: -1 }
    }

    fn finished(job: u32) -> Signal {
        Signal::JobFinished { job, error: String::new(), message: String::new(), extra: HashMap::new() }
    }

    fn done_of(signal: &Signal) -> i64 {
        match signal {
            Signal::JobProgress { done, .. } => *done,
            Signal::JobFinished { .. } => -100,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn keys() {
        assert_eq!(key_of(&progress(4, 0)), Some((Key::Job(4), false)));
        assert_eq!(key_of(&finished(4)), Some((Key::Job(4), true)));
        assert_eq!(key_of(&Signal::WalkBatch { job: 5, entries: Vec::new() }), Some((Key::Job(5), false)));
        assert_eq!(key_of(&Signal::CheckBatch { job: 6, results: Vec::new() }), Some((Key::Job(6), false)));
        assert_eq!(
            key_of(&Signal::ListBatch { req: 4, entries: Vec::new() }),
            Some((Key::Request(4), false))
        );
        assert_eq!(
            key_of(&Signal::ListDone { req: 4, error: String::new(), message: String::new() }),
            Some((Key::Request(4), true))
        );
        assert_eq!(key_of(&Signal::LocationsChanged), None);
    }

    #[tokio::test]
    async fn signals_before_and_after_take_arrive_in_order() {
        let r = Router::default();
        r.route(progress(1, 10));
        r.route(progress(2, 99));
        r.route(Signal::LocationsChanged);
        let mut w = r.take(Key::Job(1));
        r.route(progress(1, 20));
        r.route(finished(1));
        r.route(progress(1, 30));
        let got: Vec<i64> = [w.next(GUARD).await, w.next(GUARD).await, w.next(GUARD).await]
            .into_iter()
            .map(|s| done_of(&s.unwrap()))
            .collect();
        assert_eq!(got, [10, 20, -100]);
        assert_eq!(w.next(GUARD).await.unwrap_err(), Next::Closed);
        assert_eq!(r.pending(), 2, "job 2 waits, job 1's late signal is held");
    }

    #[tokio::test]
    async fn a_finished_job_taken_late_is_complete_and_forgotten() {
        let r = Router::default();
        r.route(progress(3, 1));
        r.route(finished(3));
        let mut w = r.take(Key::Job(3));
        assert_eq!(done_of(&w.next(GUARD).await.unwrap()), 1);
        assert_eq!(done_of(&w.next(GUARD).await.unwrap()), -100);
        assert_eq!(w.next(GUARD).await.unwrap_err(), Next::Closed);
        assert_eq!(r.pending(), 0);
    }

    #[tokio::test]
    async fn requests_and_jobs_with_one_number_stay_apart() {
        let r = Router::default();
        let mut job = r.take(Key::Job(7));
        let mut list = r.take(Key::Request(7));
        r.route(Signal::ListDone { req: 7, error: "NotFound".to_owned(), message: String::new() });
        r.route(finished(7));
        assert!(matches!(list.next(GUARD).await, Ok(Signal::ListDone { req: 7, .. })));
        assert!(matches!(job.next(GUARD).await, Ok(Signal::JobFinished { job: 7, .. })));
        assert_eq!(r.pending(), 0);
    }

    #[tokio::test]
    async fn closing_ends_waiters_and_later_takes() {
        let r = Router::default();
        let mut w = r.take(Key::Job(1));
        r.route(progress(2, 5));
        r.close();
        assert_eq!(w.next(GUARD).await.unwrap_err(), Next::Closed);
        let mut late = r.take(Key::Job(2));
        assert_eq!(done_of(&late.next(GUARD).await.unwrap()), 5);
        assert_eq!(late.next(GUARD).await.unwrap_err(), Next::Closed);
        assert_eq!(r.take(Key::Job(9)).next(GUARD).await.unwrap_err(), Next::Closed);
    }

    #[tokio::test]
    async fn a_dropped_waiter_does_not_keep_its_slot() {
        let r = Router::default();
        drop(r.take(Key::Job(1)));
        r.route(progress(1, 5));
        assert_eq!(r.pending(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_job_is_a_hang() {
        let r = Router::default();
        let mut w = r.take(Key::Job(1));
        assert_eq!(w.next(Duration::from_mins(1)).await.unwrap_err(), Next::Hang);
    }
}
