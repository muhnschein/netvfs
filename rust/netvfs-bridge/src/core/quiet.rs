// SPDX-License-Identifier: LGPL-2.1-or-later

use super::Core;
use crate::locations::pool::Pool;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Load {
    jobs: usize,
    requests: usize,
    handles: usize,
    copying: bool,
    closing: usize,
    connections: usize,
    pending: usize,
}

impl Load {
    pub(super) const fn is_quiet(self) -> bool {
        self.jobs == 0
            && self.requests == 0
            && self.handles == 0
            && !self.copying
            && self.closing == 0
            && self.connections == 0
            && self.pending == 0
    }
}

impl Core {
    pub(super) fn load(&self) -> Load {
        let pools = self.book.pools();
        Load {
            jobs: self.quota.running_jobs(),
            requests: self.quota.active_requests(),
            handles: self.quota.open_handles(),
            copying: !self.copy_jobs.is_idle(),
            closing: pools.closing(),
            connections: pools.iter().map(Pool::connection_count).sum(),
            pending: pools.iter().map(Pool::pending_count).sum(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Load;

    #[test]
    fn quiet_only_with_nothing_running_open_closing_or_waiting() {
        let none = Load::default();
        assert!(none.is_quiet());
        let busy = [
            Load { jobs: 1, ..none },
            Load { requests: 1, ..none },
            Load { handles: 1, ..none },
            Load { copying: true, ..none },
            Load { closing: 1, ..none },
            Load { connections: 1, ..none },
            Load { pending: 1, ..none },
        ];
        for load in busy {
            assert!(!load.is_quiet(), "{load:?}");
        }
    }
}
