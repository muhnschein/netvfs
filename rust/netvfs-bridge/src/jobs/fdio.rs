// SPDX-License-Identifier: LGPL-2.1-or-later
//! Local side of `Upload` and `Download`: [`FdDevice`] reads and writes a checked descriptor for the C++ `CallbackDevice` (`nvb_io`), through [`ReadAt`] and [`WriteAt`].
//!
//! Regular files are random access within `[offset, offset + length)`, mapped to device positions `[0, length)`, with `pread`/`pwrite`: the consumer's file offset is neither used nor moved.
//! FIFOs are sequential; reads stop after `length` bytes when a length is given. Every FIFO wait polls at most [`POLL_SLICE_MS`] at a time and gives up once the cancel flag is set.

use super::fd::FdInfo;
use crate::ffi::{ReadAt, WriteAt};
use crate::sys::fd::{self, Ready};
use std::io;
use std::os::fd::BorrowedFd;
use std::sync::atomic::{AtomicBool, Ordering};

/// The longest a FIFO wait goes without looking at the cancel flag.
pub const POLL_SLICE_MS: i32 = 200;
const MAX_CHUNK: usize = 0x7fff_ffff;

/// A checked descriptor as a transfer's local side.
#[derive(Debug)]
pub struct FdDevice<'a> {
    fd: BorrowedFd<'a>,
    info: FdInfo,
    offset: i64,
    length: i64,
    stream_pos: i64,
    transferred: i64,
    write_error: Option<i32>,
    cancel: &'a AtomicBool,
}

impl<'a> FdDevice<'a> {
    /// A device over `fd` (checked with [`check_transfer_fd`](super::fd::check_transfer_fd), which gave `info`).
    #[must_use]
    pub const fn new(
        fd: BorrowedFd<'a>,
        info: FdInfo,
        offset: i64,
        length: i64,
        cancel: &'a AtomicBool,
    ) -> Self {
        Self { fd, info, offset, length, stream_pos: 0, transferred: 0, write_error: None, cancel }
    }

    /// A FIFO.
    #[must_use]
    pub const fn is_sequential(&self) -> bool {
        self.info.fifo
    }

    /// The bytes in range.
    #[must_use]
    pub fn size(&self) -> i64 {
        if self.length >= 0 {
            return self.length;
        }
        if self.info.fifo {
            return 0;
        }
        fd::stat(std::os::fd::AsRawFd::as_raw_fd(&self.fd))
            .map_or(0, |st| st.size.saturating_sub(self.offset).max(0))
    }

    /// Bytes read or written so far.
    #[must_use]
    pub const fn transferred(&self) -> i64 {
        self.transferred
    }

    /// `errno` of the last failed write to a file.
    #[must_use]
    pub const fn write_error(&self) -> Option<i32> {
        self.write_error
    }

    fn canceled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }

    fn wait_for(&self, ready: Ready) -> bool {
        loop {
            if self.canceled() {
                return false;
            }
            match fd::poll(self.fd, ready, POLL_SLICE_MS) {
                Ok(true) => return true,
                Ok(false) => {}
                Err(_) => return false,
            }
        }
    }

    fn write_fifo(&mut self, data: &[u8]) -> Option<usize> {
        let mut written = 0;
        while written < data.len() {
            if !self.wait_for(Ready::Write) {
                break;
            }
            let end = written.saturating_add(libc::PIPE_BUF).min(data.len());
            match fd::write(self.fd, data.get(written..end)?) {
                Ok(n) if n > 0 => written = written.saturating_add(self.moved(n)),
                _ => break,
            }
        }
        (written > 0 || data.is_empty()).then_some(written)
    }

    fn moved(&mut self, n: usize) -> usize {
        let bytes = i64::try_from(n).unwrap_or(i64::MAX);
        self.stream_pos = self.stream_pos.saturating_add(bytes);
        self.transferred = self.transferred.saturating_add(bytes);
        n
    }
}

impl ReadAt for FdDevice<'_> {
    fn read_at(&mut self, pos: i64, buf: &mut [u8]) -> Option<usize> {
        if self.canceled() {
            return None;
        }
        let position = if self.info.fifo { self.stream_pos } else { pos };
        let mut want = buf.len().min(MAX_CHUNK);
        if self.length >= 0 {
            let left = self.length.saturating_sub(position);
            if left <= 0 {
                return Some(0);
            }
            want = want.min(usize::try_from(left).unwrap_or(usize::MAX));
        }
        let buf = buf.get_mut(..want)?;
        if buf.is_empty() {
            return Some(0);
        }
        let n = if self.info.fifo {
            if !self.wait_for(Ready::Read) {
                return None;
            }
            fd::read(self.fd, buf)
        } else {
            fd::pread(self.fd, buf, self.offset.saturating_add(position))
        };
        n.ok().map(|n| self.moved(n))
    }
}

impl WriteAt for FdDevice<'_> {
    fn write_at(&mut self, pos: i64, data: &[u8]) -> Option<usize> {
        if self.canceled() {
            return None;
        }
        if self.info.fifo {
            return self.write_fifo(data);
        }
        let fd = self.fd;
        let start = self.offset.saturating_add(pos);
        let written = write_chunks(data, start, |chunk, at| {
            fd::pwrite(fd, chunk, at).inspect_err(|e| self.write_error = e.raw_os_error())
        })?;
        self.transferred = self.transferred.saturating_add(i64::try_from(written).ok()?);
        Some(written)
    }
}

fn write_chunks(
    data: &[u8],
    start: i64,
    mut put: impl FnMut(&[u8], i64) -> io::Result<usize>,
) -> Option<usize> {
    let mut written = 0;
    while written < data.len() {
        let end = written.saturating_add(MAX_CHUNK).min(data.len());
        let at = start.saturating_add(i64::try_from(written).ok()?);
        match put(data.get(written..end)?, at) {
            Ok(n) if n > 0 => written = written.saturating_add(n),
            _ if written > 0 => break,
            _ => return None,
        }
    }
    Some(written)
}

#[cfg(test)]
#[allow(clippy::assertions_on_result_states, reason = "tests")]
mod tests {
    use super::*;
    use crate::jobs::fd::{FdAccess, check_transfer_fd};
    use crate::test_support::write_file;
    use crate::testutil::TempDir;
    use std::fs::{File, OpenOptions};
    use std::io::{Seek as _, SeekFrom, Write as _};
    use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    const HANG_GUARD: Duration = Duration::from_secs(10);

    fn stays_blocked_until_canceled<T: Send>(canceled: &AtomicBool, call: impl FnOnce() -> T + Send) -> T {
        thread::scope(|s| {
            let (entered, entering) = mpsc::channel();
            let call = s.spawn(move || {
                entered.send(()).unwrap();
                call()
            });
            entering.recv().unwrap();
            thread::sleep(Duration::from_millis(u64::from(POLL_SLICE_MS.unsigned_abs()) * 2));
            let blocked = !call.is_finished();
            canceled.store(true, Ordering::Release);
            let r = call.join().unwrap();
            assert!(blocked, "returned before the cancel");
            r
        })
    }

    fn wait_until(what: &str, done: impl FnMut() -> bool) {
        crate::testwait::thread::eventually(what, done);
    }

    fn pipe() -> (File, File) {
        let (r, w) = io::pipe().unwrap();
        (File::from(OwnedFd::from(r)), File::from(OwnedFd::from(w)))
    }

    fn fifo() -> FdInfo {
        FdInfo { fifo: true, size: -1 }
    }

    #[test]
    fn a_write_cut_short_reports_what_went() {
        let mut calls = Vec::new();
        let written = write_chunks(b"abcdef", 10, |chunk, at| {
            calls.push((chunk.to_vec(), at));
            if calls.len() == 1 { Ok(4) } else { Err(io::Error::from_raw_os_error(libc::ENOSPC)) }
        });
        assert_eq!(written, Some(4));
        assert_eq!(calls, [(b"abcdef".to_vec(), 10), (b"ef".to_vec(), 14)]);
        assert_eq!(write_chunks(b"ab", 0, |_, _| Ok(0)), None);
        assert_eq!(write_chunks(b"ab", 0, |_, _| Err(io::Error::from_raw_os_error(libc::EIO))), None);
        assert_eq!(write_chunks(b"", 0, |_, _| Err(io::Error::from_raw_os_error(libc::EIO))), Some(0));
    }

    #[test]
    fn offsets_and_fifo_cancel() {
        let dir = TempDir::new();
        let path = dir.path().join("f");
        write_file(&path, b"0123456789");
        let mut file = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        file.seek(SeekFrom::Start(3)).unwrap();
        let info = check_transfer_fd(file.as_raw_fd(), FdAccess::Read).unwrap();
        let canceled = AtomicBool::new(false);
        {
            let mut input = FdDevice::new(file.as_fd(), info, 4, 3, &canceled);
            assert!(!input.is_sequential());
            assert_eq!(input.size(), 3);
            let mut buf = [0u8; 16];
            assert_eq!(input.read_at(0, &mut buf), Some(3));
            assert_eq!(&buf[..3], b"456");
            assert_eq!(input.read_at(3, &mut buf), Some(0));
            assert_eq!(input.read_at(1, &mut buf[..1]), Some(1));
            assert_eq!(&buf[..1], b"5");
            assert_eq!(input.read_at(2, &mut buf), Some(1));
            assert_eq!(&buf[..1], b"6");
            assert_eq!(input.transferred(), 5);
        }
        {
            let mut out = FdDevice::new(file.as_fd(), info, 8, -1, &canceled);
            assert_eq!(out.write_at(0, b"ABCD"), Some(4));
            assert_eq!(out.transferred(), 4);
            assert_eq!(out.size(), 4);
            assert_eq!(out.write_at(2, b"x"), Some(1));
            assert_eq!(out.transferred(), 5);
            assert_eq!(out.write_at(0, b""), Some(0));
        }
        assert_eq!(file.stream_position().unwrap(), 3);
        drop(file);
        assert_eq!(std::fs::read(&path).unwrap(), b"01234567ABxD");

        let (r, _w) = pipe();
        let info = check_transfer_fd(r.as_raw_fd(), FdAccess::Read).unwrap();
        let canceled = AtomicBool::new(false);
        let mut device = FdDevice::new(r.as_fd(), info, 0, -1, &canceled);
        assert!(device.is_sequential());
        assert_eq!(device.size(), 0);
        let mut c = [0u8; 1];
        let (got, mut device) =
            stays_blocked_until_canceled(&canceled, || (device.read_at(0, &mut c), device));
        assert_eq!(got, None);
        assert_eq!(device.read_at(0, &mut c), None);
    }

    #[test]
    fn fifo_reads_stop_after_the_length() {
        let (r, mut w) = pipe();
        w.write_all(b"abcdef").unwrap();
        drop(w);
        let canceled = AtomicBool::new(false);
        let mut device = FdDevice::new(r.as_fd(), fifo(), 99, 4, &canceled);
        assert_eq!(device.size(), 4);
        let mut buf = [0u8; 3];
        assert_eq!(device.read_at(77, &mut buf), Some(3));
        assert_eq!(&buf, b"abc");
        assert_eq!(device.read_at(0, &mut buf), Some(1));
        assert_eq!(&buf[..1], b"d");
        assert_eq!(device.read_at(0, &mut buf), Some(0));
        assert_eq!(device.transferred(), 4);
        let mut rest = FdDevice::new(r.as_fd(), fifo(), 0, -1, &canceled);
        assert_eq!(rest.read_at(0, &mut buf), Some(2));
        assert_eq!(&buf[..2], b"ef");
        assert_eq!(rest.read_at(0, &mut buf), Some(0));
        assert_eq!(rest.transferred(), 2);
        assert_eq!(rest.read_at(0, &mut []), Some(0));
    }

    #[test]
    fn fifo_writes_a_pipe_buf_at_a_time() {
        let (mut r, w) = pipe();
        let reader = thread::spawn(move || {
            let mut got = Vec::new();
            io::Read::read_to_end(&mut r, &mut got).unwrap();
            got
        });
        let canceled = AtomicBool::new(false);
        let mut device = FdDevice::new(w.as_fd(), fifo(), 5, -1, &canceled);
        let data = vec![7u8; libc::PIPE_BUF * 2 + 1];
        assert_eq!(device.write_at(0, &data), Some(data.len()));
        assert_eq!(device.write_at(0, b"xy"), Some(2));
        assert_eq!(device.write_at(0, b""), Some(0));
        assert_eq!(device.transferred(), i64::try_from(data.len() + 2).unwrap());
        drop(w);
        let got = reader.join().unwrap();
        assert_eq!(got.len(), data.len() + 2);
        assert_eq!(&got[data.len()..], b"xy");
    }

    #[test]
    fn fifo_write_reports_what_went_before_a_cancel() {
        let (mut r, w) = pipe();
        let fill = vec![0u8; libc::PIPE_BUF];
        while fd::poll(w.as_fd(), Ready::Write, 0).unwrap() {
            assert_eq!(fd::write(w.as_fd(), &fill).unwrap(), libc::PIPE_BUF);
        }
        io::Read::read_exact(&mut r, &mut vec![0u8; libc::PIPE_BUF]).unwrap();
        let canceled = AtomicBool::new(false);
        assert!(fd::poll(w.as_fd(), Ready::Write, 0).unwrap());
        let mut device = FdDevice::new(w.as_fd(), fifo(), 0, -1, &canceled);
        let data = vec![1u8; libc::PIPE_BUF * 2];
        let written = thread::scope(|s| {
            let writer = s.spawn(|| device.write_at(0, &data));
            wait_until("the first piece never went", || !fd::poll(w.as_fd(), Ready::Write, 0).unwrap());
            canceled.store(true, Ordering::Release);
            writer.join().unwrap()
        });
        assert_eq!(written, Some(libc::PIPE_BUF));
        assert_eq!(device.transferred(), i64::try_from(libc::PIPE_BUF).unwrap());
    }

    #[test]
    fn a_fifo_write_that_fills_the_pipe_returns_at_once() {
        let (mut r, w) = pipe();
        let fill = vec![0u8; libc::PIPE_BUF];
        while fd::poll(w.as_fd(), Ready::Write, 0).unwrap() {
            assert_eq!(fd::write(w.as_fd(), &fill).unwrap(), libc::PIPE_BUF);
        }
        io::Read::read_exact(&mut r, &mut vec![0u8; libc::PIPE_BUF]).unwrap();
        let canceled = AtomicBool::new(false);
        let mut device = FdDevice::new(w.as_fd(), fifo(), 0, -1, &canceled);
        let (returned, guard_tripped) = thread::scope(|s| {
            let (done, finished) = mpsc::channel();
            let canceled = &canceled;
            let guard = s.spawn(move || {
                let tripped = finished.recv_timeout(HANG_GUARD).is_err();
                canceled.store(true, Ordering::Release);
                tripped
            });
            let returned = device.write_at(0, &fill);
            done.send(()).ok();
            (returned, guard.join().unwrap())
        });
        assert_eq!(returned, Some(libc::PIPE_BUF));
        assert!(!guard_tripped, "the write waited for room it did not need");
    }

    #[test]
    fn fifo_write_gives_up_when_canceled_or_broken() {
        let (r, w) = pipe();
        let fill = vec![0u8; 1 << 20];
        let mut filled = 0;
        while fd::poll(w.as_fd(), Ready::Write, 0).unwrap() {
            filled += fd::write(w.as_fd(), &fill[..libc::PIPE_BUF]).unwrap();
        }
        assert!(filled > 0);
        let canceled = AtomicBool::new(false);
        let mut device = FdDevice::new(w.as_fd(), fifo(), 0, -1, &canceled);
        let (written, mut device) =
            stays_blocked_until_canceled(&canceled, || (device.write_at(0, b"x"), device));
        assert_eq!(written, None);
        assert_eq!(device.write_at(0, b"x"), None);
        drop(r);
        let not_canceled = AtomicBool::new(false);
        let mut broken = FdDevice::new(w.as_fd(), fifo(), 0, -1, &not_canceled);
        assert_eq!(broken.write_at(0, b"x"), None);
        assert_eq!(broken.transferred(), 0);
    }

    #[test]
    fn regular_file_edges() {
        let dir = TempDir::new();
        let path = dir.path().join("f");
        write_file(&path, b"0123456789");
        let rw = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        let info = FdInfo { fifo: false, size: 10 };
        let canceled = AtomicBool::new(false);
        let mut all = FdDevice::new(rw.as_fd(), info, 6, -1, &canceled);
        assert_eq!(all.size(), 4);
        let mut buf = [0u8; 16];
        assert_eq!(all.read_at(0, &mut buf), Some(4));
        assert_eq!(&buf[..4], b"6789");
        assert_eq!(all.read_at(4, &mut buf), Some(0));
        let past = FdDevice::new(rw.as_fd(), info, 20, -1, &canceled);
        assert_eq!(past.size(), 0);
        assert_eq!(all.read_at(-7, &mut buf), None);
        assert_eq!(all.write_at(-7, b"x"), None);
        assert_eq!(all.write_error(), Some(libc::EINVAL));
        let full = OpenOptions::new().write(true).open("/dev/full").unwrap();
        let mut full = FdDevice::new(full.as_fd(), info, 0, -1, &canceled);
        assert_eq!(full.write_error(), None);
        assert_eq!((full.write_at(0, b"x"), full.write_error()), (None, Some(libc::ENOSPC)));
        let ro = File::open(&path).unwrap();
        let mut device = FdDevice::new(ro.as_fd(), info, 0, -1, &canceled);
        assert_eq!(device.write_at(0, b"x"), None);
        assert_eq!(device.transferred(), 0);
        canceled.store(true, Ordering::Release);
        assert_eq!(all.read_at(0, &mut buf), None);
        assert_eq!(all.write_at(0, b"x"), None);
        assert_eq!(std::fs::read(&path).unwrap(), b"0123456789");
    }
}
