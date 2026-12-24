// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(clippy::assertions_on_result_states, clippy::arithmetic_side_effects)]

use super::{
    Arc, AtomicUsize, Attempts, ErrorName, Handles, Lane, Ordering, Phase, Probing, StateTracker,
    THREAD_NAME, Turn, Work, Worker, drops_connection, retrying,
};
use crate::Status;
use crate::locations::mock::{Mock, MockHandle, Seen, blocking, recv, reporting, spec, status, task};
use crate::locations::state::{SLOW_ATTEMPT, StateSignal};
use crate::server::FlowBudget;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn worker(mock: &Arc<Mock>) -> Worker<Mock> {
    Worker::start(
        Arc::clone(mock),
        spec("account:1", "h"),
        Lane::Bulk,
        Arc::default(),
        StateSignal::default(),
    )
    .unwrap()
}

fn tracked(mock: &Arc<Mock>) -> (Worker<Mock>, Arc<StateTracker>, StateSignal) {
    let signal = StateSignal::default();
    let tracker = StateTracker::new(signal.clone());
    let w = Worker::start(
        Arc::clone(mock),
        spec("account:1", "h"),
        Lane::Bulk,
        Arc::clone(&tracker),
        StateSignal::default(),
    )
    .unwrap();
    (w, tracker, signal)
}

fn probing(mock: &Arc<Mock>, limit: Duration) -> Worker<Mock> {
    Worker::start_probing(
        Arc::clone(mock),
        spec("account:1", "h"),
        Lane::Bulk,
        (Arc::default(), StateSignal::default()),
        Probing { after: Duration::ZERO, limit },
    )
    .unwrap()
}

fn wait_signal(signal: &StateSignal) {
    crate::testwait::thread::eventually("a signalled change", || signal.take());
}

fn wait_finished(w: &Worker<Mock>) {
    crate::testwait::thread::eventually("the worker to finish", || w.finished());
}

fn wait_idle(w: &Worker<Mock>) {
    crate::testwait::thread::eventually("the worker to turn idle", || w.idle_since().is_some());
}

#[test]
fn lazy_connection_in_order_and_reset_after_each_item() {
    let mock = Mock::new();
    let w = worker(&mock);
    assert_eq!(w.lane(), Lane::Bulk);
    assert!(w.idle_since().is_some());
    assert_eq!(mock.count("create"), 0);
    let (tx, rx) = mpsc::channel();
    for _ in 0..3 {
        w.post(task(), reporting(&tx, Ok(())));
    }
    assert_eq!([recv(&rx), recv(&rx), recv(&rx)], [Seen::Conn(1), Seen::Conn(1), Seen::Conn(1)]);
    wait_idle(&w);
    assert_eq!(mock.log(), ["create 1 account:1", "establish 1 s0", "reset 1", "reset 1", "reset 1"]);
    drop(w);
    assert_eq!(mock.log().last().map(String::as_str), Some("free 1"));
    assert_eq!(mock.live(), 0);
}

#[test]
fn the_idle_signal_rises_only_when_the_queue_runs_empty() {
    let mock = Mock::new();
    let (wake_tx, wake) = mpsc::channel();
    let idle = StateSignal::new(move || {
        let _sent = wake_tx.send(());
    });
    let w =
        Worker::start(Arc::clone(&mock), spec("account:1", "h"), Lane::Bulk, Arc::default(), idle.clone())
            .unwrap();
    let (tx, rx) = mpsc::channel();
    let (first, wait_first) = mpsc::channel();
    let (second, wait_second) = mpsc::channel();
    w.post(task(), blocking(&tx, wait_first, Ok(())));
    w.post(task(), blocking(&tx, wait_second, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(1));
    first.send(()).unwrap();
    assert_eq!(recv(&rx), Seen::Conn(1));
    assert!(!idle.take());
    second.send(()).unwrap();
    wake.recv_timeout(Duration::from_secs(10)).expect("the queue ran empty");
}

#[test]
fn which_results_drop_the_connection() {
    let mock = Mock::new();
    let w = worker(&mock);
    let (tx, rx) = mpsc::channel();
    w.post(task(), reporting(&tx, Err(status(ErrorName::NotFound))));
    assert_eq!(recv(&rx), Seen::Conn(1));
    let drops =
        [ErrorName::Canceled, ErrorName::ConnectionLost, ErrorName::Timeout, ErrorName::NetworkUnreachable];
    for (next, name) in (1..).zip(drops) {
        w.post(task(), reporting(&tx, Err(status(name))));
        assert_eq!(recv(&rx), Seen::Conn(next), "{name:?}");
        mock.wait_for("free", usize::try_from(next).unwrap());
    }
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(5));
    wait_idle(&w);
    assert_eq!(mock.count("create"), 5);
    assert_eq!(mock.count("reset 1"), 1);
    assert_eq!(mock.count("reset 5"), 1);
    assert_eq!(mock.live(), 1);
    assert!(drops_connection(&Err(status(ErrorName::Timeout))));
    assert!(!drops_connection(&Err(status(ErrorName::AuthFailed))));
    assert!(!drops_connection(&Ok(())));
}

#[test]
fn a_canceled_item_drops_the_connection_even_when_it_succeeds() {
    let mock = Mock::new();
    let w = worker(&mock);
    let (tx, rx) = mpsc::channel();
    let t = task();
    let flag = Arc::clone(&t.cancel);
    let work: Work<Mock> = Box::new(move |turn: Turn<'_, Mock>| {
        flag.store(true, Ordering::Release);
        tx.send(turn.ready.map(|c| c.id).ok()).unwrap();
        Ok(())
    });
    w.post(t, work);
    assert_eq!(rx.recv().unwrap(), Some(1));
    mock.wait_for("free 1", 1);
    wait_idle(&w);
    assert_eq!(mock.count("reset"), 0);
}

#[test]
fn canceled_while_queued_never_connects() {
    let mock = Mock::new();
    let w = worker(&mock);
    let (tx, rx) = mpsc::channel();
    let t = task();
    t.cancel.store(true, Ordering::Release);
    w.post(t, reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::Canceled));
    wait_idle(&w);
    assert_eq!(mock.count("create"), 0);
    let (htx, hrx) = mpsc::channel();
    let t = task();
    t.cancel.store(true, Ordering::Release);
    let work: Work<Mock> = Box::new(move |turn: Turn<'_, Mock>| {
        htx.send((turn.handles.is_some(), turn.worker)).unwrap();
        Ok(())
    });
    w.post(t, work);
    assert_eq!(hrx.recv().unwrap(), (true, Some(w.id())));
}

#[test]
fn establish_and_create_failures_reach_the_item() {
    let mock = Mock::new();
    let (w, tracker, _signal) = tracked(&mock);
    let (tx, rx) = mpsc::channel();
    mock.fail_establish(status(ErrorName::AuthFailed));
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::AuthFailed));
    mock.wait_for("free 1", 1);
    tracker.expire();
    mock.fail_create(status(ErrorName::Unsupported));
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::Unsupported));
    tracker.expire();
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(2));
    wait_idle(&w);
    assert_eq!(mock.count("create"), 2);
    assert_eq!(mock.count("reset"), 1);
}

#[test]
fn stop_cancels_the_running_item_and_drains_the_queue() {
    let mock = Mock::new();
    let w = worker(&mock);
    let (tx, rx) = mpsc::channel();
    let (_go, wait) = mpsc::channel();
    let running = task();
    let flag = Arc::clone(&running.cancel);
    w.post(running, blocking(&tx, wait, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(1));
    w.post(task(), reporting(&tx, Ok(())));
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(w.load(), 3);
    assert!(w.idle_since().is_none());
    assert!(!w.finished());
    w.stop();
    assert!(flag.load(Ordering::Acquire));
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::Canceled));
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::Canceled));
    wait_finished(&w);
    assert_eq!(mock.count("cancel 1"), 1);
    assert_eq!(mock.count("free 1"), 1);
    assert_eq!(mock.count("create"), 1);
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(w.load(), 1);
    drop(w);
    assert_eq!(recv(&rx), Seen::Pending(ErrorName::Canceled));
}

#[test]
fn stop_wakes_an_item_waiting_for_flow_budget() {
    let mock = Mock::new();
    let w = worker(&mock);
    let budget = Arc::new(FlowBudget::new(0));
    assert!(budget.acquire(1, &AtomicBool::new(false)));
    let running = task();
    let flag = Arc::clone(&running.cancel);
    let (tx, rx) = mpsc::channel();
    let waiting = Arc::clone(&budget);
    w.post(
        running,
        Box::new(move |_turn: Turn<'_, Mock>| {
            assert!(tx.send(None).is_ok());
            assert!(tx.send(Some(waiting.acquire(1, &flag))).is_ok());
            Ok(())
        }),
    );
    assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(None));
    w.stop();
    assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(Some(false)), "the waiting item gave up");
    assert_eq!(budget.in_flight(), 1);
}

#[test]
fn stop_while_establishing_cancels_the_connection() {
    let mock = Mock::new();
    let w = worker(&mock);
    let (tx, rx) = mpsc::channel();
    mock.hold_establish(true);
    w.post(task(), reporting(&tx, Ok(())));
    mock.wait_for("establish 1", 1);
    w.stop();
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::Canceled));
    wait_finished(&w);
    assert_eq!(mock.count("cancel 1"), 1);
    assert_eq!(mock.count("free 1"), 1);
}

#[test]
fn a_connection_created_for_a_canceled_request_is_canceled_at_once() {
    let mock = Mock::new();
    let w = worker(&mock);
    let (tx, rx) = mpsc::channel();
    mock.hold_create(true);
    let t = task();
    let flag = Arc::clone(&t.cancel);
    w.post(t, reporting(&tx, Ok(())));
    mock.wait_for("creating", 1);
    flag.store(true, Ordering::Release);
    mock.hold_create(false);
    assert_eq!(recv(&rx), Seen::Conn(1));
    let log = mock.log();
    let cancel = log.iter().position(|l| l == "cancel 1").expect("canceled");
    let establish = log.iter().position(|l| l == "establish 1 s0").expect("established");
    assert!(cancel < establish, "{log:?}");
    wait_idle(&w);
    let mock = Mock::new();
    let w2 = worker(&mock);
    mock.hold_create(true);
    w2.post(task(), reporting(&tx, Ok(())));
    mock.wait_for("creating", 1);
    w2.stop();
    mock.hold_create(false);
    assert_eq!(recv(&rx), Seen::Conn(1));
    wait_finished(&w2);
    let log = mock.log();
    let cancel = log.iter().position(|l| l == "cancel 1").expect("canceled");
    assert!(cancel < log.iter().position(|l| l.starts_with("establish 1")).unwrap(), "{log:?}");
    assert_eq!(mock.count("free 1"), 1);
}

#[test]
fn kick_cancels_only_a_canceled_running_item() {
    let mock = Mock::new();
    let w = worker(&mock);
    w.kick();
    let (tx, rx) = mpsc::channel();
    let (go, wait) = mpsc::channel();
    let running = task();
    let flag = Arc::clone(&running.cancel);
    w.post(running, blocking(&tx, wait, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(1));
    w.kick();
    assert_eq!(mock.count("cancel"), 0);
    flag.store(true, Ordering::Release);
    w.kick();
    mock.wait_for("cancel 1", 1);
    wait_idle(&w);
    assert_eq!(mock.count("free 1"), 1);
    drop(go);
    let (go, wait) = mpsc::channel();
    w.post(task(), blocking(&tx, wait, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(2));
    w.kick();
    go.send(()).unwrap();
    wait_idle(&w);
    assert_eq!(mock.count("cancel"), 1);
}

#[test]
fn a_cancel_that_comes_after_its_item_ended_leaves_the_next_item_alone() {
    let mock = Mock::new();
    let w = worker(&mock);
    let (tx, rx) = mpsc::channel();
    let ended = task();
    let flag = Arc::clone(&ended.cancel);
    mock.hold_reset(true);
    w.post(ended, reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(1));
    mock.wait_for("reset 1", 1);
    flag.store(true, Ordering::Release);
    w.kick();
    mock.hold_reset(false);
    let (seen, canceled) = mpsc::channel();
    w.post(
        task(),
        Box::new(move |turn: Turn<'_, Mock>| {
            seen.send(turn.ready.as_ref().map(|c| (c.id, c.canceled())).ok()).unwrap();
            Ok(())
        }),
    );
    assert_eq!(canceled.recv_timeout(Duration::from_secs(10)).unwrap(), Some((1, false)));
    wait_idle(&w);
    assert_eq!(mock.count("cancel"), 0, "{:?}", mock.log());
}

#[test]
fn handles_live_with_their_connection() {
    let mock = Mock::new();
    let w = worker(&mock);
    let (tx, rx) = mpsc::channel();
    let m = Arc::clone(&mock);
    let tx2 = tx.clone();
    let open: Work<Mock> = Box::new(move |turn: Turn<'_, Mock>| {
        let handles = turn.handles.unwrap();
        let a = handles.add(MockHandle::new(&m, "a"));
        let b = handles.add(MockHandle::new(&m, "b"));
        tx2.send(Seen::Conn(u64::from(a) * 10 + u64::from(b))).unwrap();
        Ok(())
    });
    w.post(task(), open);
    assert_eq!(recv(&rx), Seen::Conn(12));
    wait_idle(&w);
    assert_eq!(w.open_handles(), 2);
    let since = w.idle_since().unwrap();
    w.post(task(), reporting(&tx, Err(status(ErrorName::ConnectionLost))));
    assert_eq!(recv(&rx), Seen::Conn(1));
    mock.wait_for("free 1", 1);
    wait_idle(&w);
    assert!(w.idle_since().unwrap() >= since);
    assert_eq!(w.open_handles(), 0);
    let log = mock.log();
    let free = log.iter().position(|l| l == "free 1").unwrap();
    assert!(log.iter().position(|l| l == "close a").unwrap() < free);
    assert!(log.iter().position(|l| l == "close b").unwrap() < free);
}

#[test]
fn handles_table() {
    let count = Arc::new(AtomicUsize::new(9));
    let mut handles: Handles<&str> = Handles::new(Arc::clone(&count));
    assert_eq!(count.load(Ordering::Acquire), 0);
    assert!(handles.is_empty());
    assert_eq!(handles.add("a"), 1);
    assert_eq!(handles.add("b"), 2);
    assert_eq!((handles.len(), count.load(Ordering::Acquire)), (2, 2));
    assert_eq!(handles.get_mut(2).map(|h| *h), Some("b"));
    assert_eq!(handles.get_mut(3), None);
    assert_eq!(handles.remove(1), Some("a"));
    assert_eq!(handles.remove(1), None);
    assert_eq!(count.load(Ordering::Acquire), 1);
    assert!(!handles.is_empty());
    assert_eq!(handles.add("c"), 3);
    handles.clear();
    assert_eq!((handles.len(), count.load(Ordering::Acquire)), (0, 0));
    assert!(format!("{handles:?}").contains("next: 4"));
}

#[test]
fn ids_debug_and_failed_turns() {
    let mock = Mock::new();
    let (a, b) = (worker(&mock), worker(&mock));
    assert_ne!(a.id(), b.id());
    assert!(format!("{a:?}").contains("Bulk"));
    let turn: Turn<'_, Mock> = Turn::failed(status(ErrorName::Canceled));
    assert!(turn.handles.is_none() && turn.worker.is_none());
    assert!(format!("{turn:?}").contains("Err"));
    assert_eq!(THREAD_NAME, "nvb-w");
    let (tx, rx) = mpsc::channel();
    let named: Work<Mock> = Box::new(move |_turn: Turn<'_, Mock>| {
        tx.send(std::thread::current().name().map(str::to_owned)).unwrap();
        Ok(())
    });
    a.post(task(), named);
    assert_eq!(rx.recv().unwrap().as_deref(), Some("nvb-w"));
}

#[test]
fn the_phase_follows_the_connection_and_is_signalled() {
    let mock = Mock::new();
    let (w, tracker, signal) = tracked(&mock);
    assert_eq!(w.phase(), Phase::Closed);
    assert!(!signal.take());
    let (tx, rx) = mpsc::channel();
    mock.hold_establish(true);
    w.post(task(), reporting(&tx, Ok(())));
    mock.wait_for("establish 1", 1);
    assert_eq!(w.phase(), Phase::Connecting);
    assert!(signal.take());
    mock.hold_establish(false);
    assert_eq!(recv(&rx), Seen::Conn(1));
    assert_eq!(w.phase(), Phase::Established);
    assert!(signal.take());
    w.post(task(), reporting(&tx, Err(status(ErrorName::NotFound))));
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!([recv(&rx), recv(&rx)], [Seen::Conn(1), Seen::Conn(1)]);
    wait_idle(&w);
    assert_eq!(w.phase(), Phase::Established);
    assert!(!signal.take(), "no change, no signal");
    w.post(task(), reporting(&tx, Err(status(ErrorName::ConnectionLost))));
    assert_eq!(recv(&rx), Seen::Conn(1));
    wait_signal(&signal);
    assert_eq!(w.phase(), Phase::Closed);
    assert_eq!(mock.count("free 1"), 1);
    assert_eq!(tracker.failure(), None);
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(2));
    assert!(signal.take());
    w.stop();
    wait_finished(&w);
    assert_eq!(w.phase(), Phase::Closed);
    assert!(signal.take());
    assert_eq!(tracker.failure(), None);
}

#[test]
fn a_failed_attempt_is_recorded_until_one_succeeds() {
    let mock = Mock::new();
    let (w, tracker, signal) = tracked(&mock);
    let (tx, rx) = mpsc::channel();
    mock.fail_establish(status(ErrorName::AuthFailed));
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::AuthFailed));
    assert_eq!((tracker.failure(), w.phase()), (Some(ErrorName::AuthFailed), Phase::Closed));
    assert!(signal.take());
    tracker.expire();
    mock.fail_create(status(ErrorName::Unsupported));
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::Unsupported));
    assert_eq!((tracker.failure(), w.phase()), (Some(ErrorName::Unsupported), Phase::Closed));
    tracker.expire();
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(2));
    assert_eq!((tracker.failure(), w.phase()), (None, Phase::Established));
    tracker.failed(&status(ErrorName::Timeout), Instant::now(), Instant::now());
    w.post(task(), reporting(&tx, Err(status(ErrorName::AuthFailed))));
    assert_eq!(recv(&rx), Seen::Conn(2));
    wait_idle(&w);
    assert_eq!(tracker.failure(), Some(ErrorName::Timeout));
}

#[test]
fn a_canceled_attempt_is_no_failure() {
    let mock = Mock::new();
    let (w, tracker, _signal) = tracked(&mock);
    tracker.failed(&status(ErrorName::NetworkUnreachable), Instant::now(), Instant::now());
    let (tx, rx) = mpsc::channel();
    mock.fail_establish(status(ErrorName::Canceled));
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::Canceled));
    assert_eq!(tracker.failure(), Some(ErrorName::NetworkUnreachable));
    mock.hold_establish(true);
    let t = task();
    let flag = Arc::clone(&t.cancel);
    w.post(t, reporting(&tx, Ok(())));
    mock.wait_for("establish 2", 1);
    flag.store(true, Ordering::Release);
    mock.queue_establish(Err(status(ErrorName::Timeout)));
    mock.hold_establish(false);
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::Timeout));
    assert_eq!(tracker.failure(), Some(ErrorName::NetworkUnreachable));
    mock.hold_establish(true);
    w.post(task(), reporting(&tx, Ok(())));
    mock.wait_for("establish 3", 1);
    assert_eq!(w.phase(), Phase::Connecting);
    w.stop();
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::Canceled));
    wait_finished(&w);
    assert_eq!((tracker.failure(), w.phase()), (Some(ErrorName::NetworkUnreachable), Phase::Closed));
}

#[test]
fn a_connection_the_server_closed_is_replaced_before_the_next_item() {
    let mock = Mock::new();
    let w = worker(&mock);
    let (tx, rx) = mpsc::channel();
    w.post(
        task(),
        Box::new(|turn: Turn<'_, Mock>| {
            turn.handles.unwrap().add(MockHandle::new(&Mock::default(), "h"));
            Ok(())
        }),
    );
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(1));
    wait_idle(&w);
    assert_eq!(w.open_handles(), 1);
    mock.restart_server();
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(2));
    wait_idle(&w);
    assert_eq!(w.open_handles(), 0);
    assert_eq!(
        mock.log(),
        [
            "create 1 account:1",
            "establish 1 s0",
            "reset 1",
            "reset 1",
            "free 1",
            "create 2 account:1",
            "establish 2 s0",
            "reset 2"
        ]
    );
}

#[test]
fn one_refused_sign_in_answers_every_waiting_item_and_the_next_ones() {
    let mock = Mock::new();
    let (w, tracker, _signal) = tracked(&mock);
    let (tx, rx) = mpsc::channel();
    mock.hold_establish(true);
    mock.fail_establish(Status::new(ErrorName::AuthFailed, "refused"));
    for _ in 0..20 {
        w.post(task(), reporting(&tx, Ok(())));
    }
    mock.wait_for("establish 1", 1);
    mock.hold_establish(false);
    for _ in 0..20 {
        assert_eq!(recv(&rx), Seen::Failed(ErrorName::AuthFailed));
    }
    let (message, refused) = mpsc::channel();
    w.post(
        task(),
        Box::new(move |turn: Turn<'_, Mock>| {
            message.send(turn.ready.map(|_| ()).unwrap_err().message).unwrap();
            Ok(())
        }),
    );
    assert_eq!(refused.recv_timeout(Duration::from_secs(10)).unwrap(), "refused");
    assert_eq!(mock.count("create"), 1);
    assert_eq!(w.phase(), Phase::Closed);
    tracker.clear();
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(2));
    w.post(task(), reporting(&tx, Err(status(ErrorName::ConnectionLost))));
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(
        [recv(&rx), recv(&rx)],
        [Seen::Conn(2), Seen::Conn(3)],
        "a lost connection is no failed attempt"
    );
}

#[test]
fn a_slow_failed_attempt_is_held_and_a_quick_one_is_not() {
    let mock = Mock::new();
    let (w, tracker, _signal) = tracked(&mock);
    let (tx, rx) = mpsc::channel();
    mock.hold_establish(true);
    mock.fail_establish(status(ErrorName::Timeout));
    w.post(task(), reporting(&tx, Ok(())));
    mock.wait_for("establish 1", 1);
    std::thread::sleep(SLOW_ATTEMPT);
    let released = Instant::now();
    mock.hold_establish(false);
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::Timeout));
    assert_eq!(
        tracker.held(released + Duration::from_millis(1500)).map(|status| status.name),
        Some(ErrorName::Timeout)
    );
    tracker.expire();
    mock.fail_establish(status(ErrorName::NetworkUnreachable));
    w.post(task(), reporting(&tx, Ok(())));
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!([recv(&rx), recv(&rx)], [Seen::Failed(ErrorName::NetworkUnreachable), Seen::Conn(3)]);
}

#[test]
fn a_connection_is_asked_once_it_was_unused_for_the_whole_time() {
    let probing = Probing { after: Duration::from_secs(5), limit: Duration::from_secs(1) };
    let asked = [4999, 5000, 5001].map(|ms| probing.due(Duration::from_millis(ms)));
    assert_eq!(asked, [false, true, true]);
}

#[test]
fn an_unused_connection_that_answers_is_kept() {
    let mock = Mock::new();
    let w = probing(&mock, Duration::from_mins(1));
    let (tx, rx) = mpsc::channel();
    w.post(task(), reporting(&tx, Ok(())));
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!([recv(&rx), recv(&rx)], [Seen::Conn(1), Seen::Conn(1)]);
    wait_idle(&w);
    assert_eq!(mock.log(), ["create 1 account:1", "establish 1 s0", "reset 1", "probe 1", "reset 1"]);
}

#[test]
fn an_unused_connection_without_an_answer_is_replaced_before_the_next_item() {
    let mock = Mock::new();
    let w = probing(&mock, Duration::from_millis(50));
    let (tx, rx) = mpsc::channel();
    mock.silence(true);
    w.post(task(), reporting(&tx, Ok(())));
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!([recv(&rx), recv(&rx)], [Seen::Conn(1), Seen::Conn(2)]);
    wait_idle(&w);
    assert_eq!(
        mock.log(),
        [
            "create 1 account:1",
            "establish 1 s0",
            "reset 1",
            "probe 1",
            "cancel 1",
            "free 1",
            "create 2 account:1",
            "establish 2 s0",
            "reset 2"
        ]
    );
    w.post_on_handle(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::ConnectionLost));
    assert_eq!(mock.count("create"), 2);
}

#[test]
fn an_item_canceled_while_its_connection_is_asked_never_connects() {
    let mock = Mock::new();
    let w = probing(&mock, Duration::from_mins(1));
    let (tx, rx) = mpsc::channel();
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(1));
    mock.silence(true);
    let t = task();
    let flag = Arc::clone(&t.cancel);
    w.post(t, reporting(&tx, Ok(())));
    mock.wait_for("probe 1", 1);
    flag.store(true, Ordering::Release);
    w.kick();
    assert_eq!(recv(&rx), Seen::Failed(ErrorName::Canceled));
    wait_idle(&w);
    assert_eq!(mock.count("create"), 1);
    assert_eq!(mock.live(), 0);
}

type Finished = mpsc::Receiver<Result<(), Status>>;

fn read(
    seen: &mpsc::Sender<Seen>,
    answer: impl Fn(u64) -> (Result<(), Status>, bool) + Send + Sync + 'static,
) -> (Work<Mock>, Finished) {
    let seen = seen.clone();
    let attempt: Attempts<Mock, Result<(), Status>> = Arc::new(move |turn: Turn<'_, Mock>| {
        let id = turn.ready.as_ref().map_or(0, |conn| conn.id);
        drop(seen.send(match &turn.ready {
            Ok(_) => Seen::Conn(id),
            Err(status) => Seen::Failed(status.name),
        }));
        match turn.ready {
            Ok(_) => answer(id),
            Err(status) => (Err(status), true),
        }
    });
    let (done, finished) = mpsc::channel();
    let finish = Box::new(move |result: Result<(), Status>| {
        drop(done.send(result.clone()));
        result
    });
    (retrying(attempt, finish), finished)
}

fn lost_on(first: u64) -> impl Fn(u64) -> (Result<(), Status>, bool) + Send + Sync + 'static {
    move |id| if id == first { (Err(status(ErrorName::ConnectionLost)), true) } else { (Ok(()), true) }
}

fn finished(rx: &Finished) -> Option<ErrorName> {
    rx.recv_timeout(Duration::from_secs(10)).expect("the read finished").err().map(|s| s.name)
}

fn with_reused_connection(mock: &Arc<Mock>) -> (Worker<Mock>, mpsc::Sender<Seen>, mpsc::Receiver<Seen>) {
    let w = worker(mock);
    let (tx, rx) = mpsc::channel();
    w.post(task(), reporting(&tx, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(1));
    (w, tx, rx)
}

#[test]
fn a_read_lost_on_a_reused_connection_runs_once_more_on_a_new_one() {
    let mock = Mock::new();
    let (w, tx, rx) = with_reused_connection(&mock);
    let (work, done) = read(&tx, lost_on(1));
    w.post(task(), work);
    assert_eq!([recv(&rx), recv(&rx)], [Seen::Conn(1), Seen::Conn(2)]);
    assert_eq!(finished(&done), None);
    wait_idle(&w);
    assert!(rx.try_recv().is_err());
    assert!(done.try_recv().is_err());
    assert_eq!(mock.count("free 1"), 1);
    assert_eq!(mock.count("create"), 2);
}

#[test]
fn a_read_lost_twice_fails_after_the_second_try() {
    let mock = Mock::new();
    let (w, tx, rx) = with_reused_connection(&mock);
    let (work, done) = read(&tx, |_| (Err(status(ErrorName::ConnectionLost)), true));
    w.post(task(), work);
    assert_eq!([recv(&rx), recv(&rx)], [Seen::Conn(1), Seen::Conn(2)]);
    assert_eq!(finished(&done), Some(ErrorName::ConnectionLost));
    wait_idle(&w);
    assert!(rx.try_recv().is_err());
    assert_eq!(mock.count("create"), 2);
}

#[test]
fn a_read_lost_on_a_new_connection_is_not_run_again() {
    let mock = Mock::new();
    let w = worker(&mock);
    let (tx, rx) = mpsc::channel();
    let (work, done) = read(&tx, lost_on(1));
    w.post(task(), work);
    assert_eq!(recv(&rx), Seen::Conn(1));
    assert_eq!(finished(&done), Some(ErrorName::ConnectionLost));
    wait_idle(&w);
    assert!(rx.try_recv().is_err());
    assert_eq!(mock.count("create"), 1);
}

#[test]
fn a_read_that_already_reached_the_consumer_is_not_run_again() {
    let mock = Mock::new();
    let (w, tx, rx) = with_reused_connection(&mock);
    let (work, done) = read(&tx, |_| (Err(status(ErrorName::ConnectionLost)), false));
    w.post(task(), work);
    assert_eq!(recv(&rx), Seen::Conn(1));
    assert_eq!(finished(&done), Some(ErrorName::ConnectionLost));
    wait_idle(&w);
    assert!(rx.try_recv().is_err());
    assert_eq!(mock.count("create"), 1);
}

#[test]
fn a_read_failing_otherwise_than_connection_lost_is_not_run_again() {
    let mock = Mock::new();
    let (w, tx, rx) = with_reused_connection(&mock);
    let (work, done) = read(&tx, |_| (Err(status(ErrorName::Timeout)), true));
    w.post(task(), work);
    assert_eq!(recv(&rx), Seen::Conn(1));
    assert_eq!(finished(&done), Some(ErrorName::Timeout));
    wait_idle(&w);
    assert!(rx.try_recv().is_err());
    assert_eq!(mock.count("create"), 1);
}

#[test]
fn a_read_canceled_while_lost_is_not_run_again() {
    let mock = Mock::new();
    let (w, tx, rx) = with_reused_connection(&mock);
    let t = task();
    let flag = Arc::clone(&t.cancel);
    let (work, done) = read(&tx, move |_| {
        flag.store(true, Ordering::Release);
        (Err(status(ErrorName::ConnectionLost)), true)
    });
    w.post(t, work);
    assert_eq!([recv(&rx), recv(&rx)], [Seen::Conn(1), Seen::Failed(ErrorName::Canceled)]);
    assert_eq!(finished(&done), Some(ErrorName::Canceled));
    wait_idle(&w);
    assert_eq!(mock.count("create"), 1);
}

#[test]
fn a_canceled_item_waiting_behind_another_ends_at_once() {
    let mock = Mock::new();
    let w = worker(&mock);
    let (tx, rx) = mpsc::channel();
    let (go, wait) = mpsc::channel();
    w.post(task(), blocking(&tx, wait, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(1));
    let queued = task();
    let flag = Arc::clone(&queued.cancel);
    let (qtx, qrx) = mpsc::channel();
    w.post(queued, reporting(&qtx, Ok(())));
    let (ktx, krx) = mpsc::channel();
    w.post(task(), reporting(&ktx, Ok(())));
    flag.store(true, Ordering::Release);
    w.kick();
    let ended = qrx.recv_timeout(Duration::from_secs(10));
    let load = w.load();
    go.send(()).unwrap();
    assert_eq!(ended, Ok(Seen::Pending(ErrorName::Canceled)));
    assert_eq!(load, 2, "the running item and the one not canceled stay");
    assert_eq!(recv(&krx), Seen::Conn(1));
}

#[test]
fn kick_raises_the_idle_signal_only_when_it_empties_the_queue() {
    let mock = Mock::new();
    let idle = StateSignal::default();
    let w =
        Worker::start(Arc::clone(&mock), spec("account:1", "h"), Lane::Bulk, Arc::default(), idle.clone())
            .unwrap();
    let (tx, rx) = mpsc::channel();
    let (go, wait) = mpsc::channel();
    w.post(task(), blocking(&tx, wait, Ok(())));
    assert_eq!(recv(&rx), Seen::Conn(1));
    let (first, second) = (task(), task());
    let (first_flag, second_flag) = (Arc::clone(&first.cancel), Arc::clone(&second.cancel));
    let (qtx, qrx) = mpsc::channel();
    w.post(first, reporting(&qtx, Ok(())));
    w.post(second, reporting(&qtx, Ok(())));
    w.kick();
    assert!(!idle.take(), "nothing was canceled");
    first_flag.store(true, Ordering::Release);
    w.kick();
    assert!(!idle.take(), "one item is still queued");
    second_flag.store(true, Ordering::Release);
    w.kick();
    assert!(idle.take(), "the queue is empty now");
    w.kick();
    assert!(!idle.take(), "nothing more was canceled");
    let ended = (qrx.try_recv(), qrx.try_recv());
    go.send(()).unwrap();
    assert_eq!(ended, (Ok(Seen::Pending(ErrorName::Canceled)), Ok(Seen::Pending(ErrorName::Canceled))));
}
