// SPDX-License-Identifier: LGPL-2.1-or-later

use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Usage {
    pub rss_kib: u64,
    pub hwm_kib: u64,
    pub threads: u64,
    pub fds: u64,
}

fn field(status: &str, name: &str) -> Option<u64> {
    status.lines().find_map(|line| {
        let value = line.strip_prefix(name)?.strip_prefix(':')?;
        value.split_whitespace().next()?.parse().ok()
    })
}

pub fn parse_status(status: &str) -> Option<(u64, u64, u64)> {
    Some((field(status, "VmRSS")?, field(status, "VmHWM")?, field(status, "Threads")?))
}

#[derive(Debug, Clone)]
pub struct Process {
    dir: PathBuf,
}

impl Process {
    pub fn new(proc_root: &Path, pid: u32) -> Self {
        Self { dir: proc_root.join(pid.to_string()) }
    }

    pub fn usage(&self) -> io::Result<Usage> {
        let status = std::fs::read_to_string(self.dir.join("status"))?;
        let (rss_kib, hwm_kib, threads) = parse_status(&status).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "status without VmRSS, VmHWM, Threads")
        })?;
        let fds = std::fs::read_dir(self.dir.join("fd"))?.count();
        Ok(Usage { rss_kib, hwm_kib, threads, fds: u64::try_from(fds).unwrap_or(u64::MAX) })
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, reason = "tests")]
mod tests {
    use super::*;

    const STATUS: &str = "Name:\tnetvfs-bridge\nVmPeak:\t  900 kB\nVmHWM:\t   12345 kB\n\
                          VmRSS:\t   10240 kB\nRssAnon:\t 5000 kB\nThreads:\t7\nVmRSSX:\t1 kB\n";

    #[test]
    fn status_fields() {
        assert_eq!(parse_status(STATUS), Some((10240, 12345, 7)));
        assert_eq!(parse_status("VmRSS:\t1 kB\nVmHWM:\t2 kB\n"), None);
        assert_eq!(parse_status("VmHWM:\t2 kB\nThreads:\t3\n"), None);
        assert_eq!(parse_status("VmRSS:\t1 kB\nThreads:\t3\n"), None);
        assert_eq!(parse_status("VmRSS:\tx kB\nVmHWM:\t2 kB\nThreads:\t3\n"), None);
        assert_eq!(parse_status("VmRSSX:\t1 kB\nVmHWM:\t2 kB\nThreads:\t3\n"), None);
    }

    #[test]
    fn this_process() {
        let me = Process::new(Path::new("/proc"), std::process::id());
        let before = me.usage().unwrap();
        assert!(before.rss_kib > 0 && before.hwm_kib >= before.rss_kib && before.threads >= 1);
        let extra: Vec<std::fs::File> = (0..5).map(|_| std::fs::File::open("/dev/null").unwrap()).collect();
        let after = me.usage().unwrap();
        assert!(after.fds >= before.fds + 5, "{before:?} {after:?}");
        drop(extra);
        let gone = Process::new(Path::new("/proc"), u32::MAX);
        gone.usage().unwrap_err();
    }

    #[test]
    fn a_status_without_the_fields_is_an_error() {
        let dir = std::env::temp_dir().join(format!("netvfs-soak-procfs-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("7/fd")).unwrap();
        std::fs::write(dir.join("7/status"), "Name:\tx\n").unwrap();
        let error = Process::new(&dir, 7).usage().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        std::fs::write(dir.join("7/status"), STATUS).unwrap();
        std::fs::write(dir.join("7/fd/0"), "").unwrap();
        std::fs::write(dir.join("7/fd/1"), "").unwrap();
        assert_eq!(
            Process::new(&dir, 7).usage().unwrap(),
            Usage { rss_kib: 10240, hwm_kib: 12345, threads: 7, fds: 2 }
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
