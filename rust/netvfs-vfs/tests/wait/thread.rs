// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(dead_code, clippy::disallowed_methods)]

use std::time::{Duration, Instant};

pub const HANG_GUARD: Duration = Duration::from_secs(30);
pub const POLL: Duration = Duration::from_millis(2);
pub const QUIET: Duration = Duration::from_millis(50);

pub fn wait_for(timeout: Duration, mut done: impl FnMut() -> bool) -> bool {
    let started = Instant::now();
    while !done() {
        if started.elapsed() >= timeout {
            return false;
        }
        std::thread::sleep(POLL);
    }
    true
}

pub fn eventually(what: &str, done: impl FnMut() -> bool) {
    assert!(wait_for(HANG_GUARD, done), "timed out waiting for {what}");
}
