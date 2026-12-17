// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(dead_code, unused_imports)]

pub mod thread;

use std::time::{Duration, Instant};

pub use thread::{HANG_GUARD, POLL, QUIET};

pub async fn wait_for(timeout: Duration, mut done: impl FnMut() -> bool) -> bool {
    let started = Instant::now();
    while !done() {
        if started.elapsed() >= timeout {
            return false;
        }
        tokio::time::sleep(POLL).await;
    }
    true
}

pub async fn eventually(what: &str, done: impl FnMut() -> bool) {
    assert!(wait_for(HANG_GUARD, done).await, "timed out waiting for {what}");
}

pub async fn wait_for_async(timeout: Duration, mut done: impl AsyncFnMut() -> bool) -> bool {
    let started = Instant::now();
    while !done().await {
        if started.elapsed() >= timeout {
            return false;
        }
        tokio::time::sleep(POLL).await;
    }
    true
}

pub async fn eventually_async(what: &str, done: impl AsyncFnMut() -> bool) {
    assert!(wait_for_async(HANG_GUARD, done).await, "timed out waiting for {what}");
}

pub async fn stays_unfinished<T>(task: &tokio::task::JoinHandle<T>, window: Duration) {
    tokio::time::sleep(window).await;
    assert!(!task.is_finished(), "the task ended although nothing let it");
}
