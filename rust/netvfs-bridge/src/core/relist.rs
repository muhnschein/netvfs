// SPDX-License-Identifier: LGPL-2.1-or-later
//! When to list the accounts again after a listing failed: until then the last list stands, so an account switched off could stay usable. A few tries with growing pauses ([`RELIST_PAUSES`]), none left after the last; a new change of the accounts starts over.

use std::time::Duration;
use tokio::time::Instant;

/// The pauses before the tries that follow a failed listing.
pub const RELIST_PAUSES: [Duration; 4] =
    [Duration::from_secs(1), Duration::from_secs(4), Duration::from_secs(16), Duration::from_secs(64)];

/// The tries since the last change of the accounts.
#[derive(Debug, Default)]
pub struct Relist {
    failed: usize,
    due: Option<Instant>,
}

impl Relist {
    /// A listing failed at `now`.
    pub fn failed(&mut self, now: Instant) {
        self.due = RELIST_PAUSES.get(self.failed).and_then(|pause| now.checked_add(*pause));
        self.failed = self.failed.saturating_add(1);
    }

    /// When the next try is due.
    #[must_use]
    pub const fn due(&self) -> Option<Instant> {
        self.due
    }

    /// The next try has begun.
    pub const fn begun(&mut self) {
        self.due = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pauses_grow_and_end() {
        let mut relist = Relist::default();
        assert_eq!(relist.due(), None);
        let now = Instant::now();
        for seconds in [1, 4, 16, 64] {
            relist.failed(now);
            assert_eq!(relist.due(), now.checked_add(Duration::from_secs(seconds)));
            relist.begun();
            assert_eq!(relist.due(), None);
        }
        for _ in 0..2 {
            relist.failed(now);
            assert_eq!(relist.due(), None, "tries never end");
        }
    }
}
