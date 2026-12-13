// SPDX-License-Identifier: LGPL-2.1-or-later

use super::check;
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};

const SCM_MAX_FD: usize = 253;
const FD_BYTES: usize = size_of::<RawFd>();

fn control_len(fds: usize) -> io::Result<u32> {
    let data = u32::try_from(fds.saturating_mul(FD_BYTES)).map_err(|_e| too_many())?;
    // SAFETY: pure arithmetic on its argument.
    Ok(unsafe { libc::CMSG_SPACE(data) })
}

fn control_buffer(fds: usize) -> io::Result<Vec<u64>> {
    let bytes = usize::try_from(control_len(fds)?).map_err(|_e| too_many())?;
    Ok(vec![0; bytes.div_ceil(size_of::<u64>())])
}

fn too_many() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "too many file descriptors")
}

pub fn recv_with_fds(socket: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    recv_with_control(socket, buf, &mut control_buffer(SCM_MAX_FD)?)
}

fn recv_with_control(
    socket: BorrowedFd<'_>,
    buf: &mut [u8],
    control: &mut [u64],
) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    // SAFETY: all-zero is a valid `msghdr`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(control);
    // SAFETY: `socket` valid and borrowed; `msg` points at `iov` (over `buf`) and `control`, live buffers of the sizes it announces.
    let read = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    let read = usize::try_from(read).map_err(|_e| io::Error::last_os_error())?;
    let mut fds = Vec::new();
    // SAFETY: `msg` was filled by `recvmsg`; its control pointer and length describe `control`.
    let mut header = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    while !header.is_null() {
        // SAFETY: non-null header inside `control`, as `CMSG_FIRSTHDR`/`CMSG_NXTHDR` returned it.
        let cmsg = unsafe { &*header };
        if cmsg.cmsg_level == libc::SOL_SOCKET && cmsg.cmsg_type == libc::SCM_RIGHTS {
            // SAFETY: pure arithmetic on its argument.
            let empty = usize::try_from(unsafe { libc::CMSG_LEN(0) }).unwrap_or(usize::MAX);
            let count = cmsg.cmsg_len.saturating_sub(empty) / FD_BYTES;
            // SAFETY: `header` is an `SCM_RIGHTS` message inside `control`; its data holds `count` descriptors.
            let data = unsafe { libc::CMSG_DATA(header) };
            for i in 0..count {
                // SAFETY: `i < count`, inside the message's data; unaligned read as the data need not be aligned.
                let raw = unsafe { data.add(i.saturating_mul(FD_BYTES)).cast::<RawFd>().read_unaligned() };
                // SAFETY: the kernel just installed `raw` in this process for this message; nothing else owns it.
                fds.push(unsafe { OwnedFd::from_raw_fd(raw) });
            }
        }
        // SAFETY: `msg` and `header` as above.
        header = unsafe { libc::CMSG_NXTHDR(&raw const msg, header) };
    }
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file descriptors cut off"));
    }
    Ok((read, fds))
}

pub fn send_with_fds(socket: BorrowedFd<'_>, data: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<usize> {
    if fds.len() > SCM_MAX_FD {
        return Err(too_many());
    }
    let mut control: Vec<u64>;
    let mut iov = libc::iovec { iov_base: data.as_ptr().cast_mut().cast(), iov_len: data.len() };
    // SAFETY: all-zero is a valid `msghdr`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        let space = usize::try_from(control_len(fds.len())?).map_err(|_e| too_many())?;
        control = control_buffer(fds.len())?;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space;
        // SAFETY: `msg` announces `space` bytes of `control`, enough for one header with `fds.len()` descriptors.
        let header = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
        // SAFETY: as above, `header` is the first header slot inside `control`.
        let cmsg = unsafe { &mut *header };
        cmsg.cmsg_level = libc::SOL_SOCKET;
        cmsg.cmsg_type = libc::SCM_RIGHTS;
        let bytes = u32::try_from(fds.len().saturating_mul(FD_BYTES)).map_err(|_e| too_many())?;
        // SAFETY: pure arithmetic on its argument.
        cmsg.cmsg_len = usize::try_from(unsafe { libc::CMSG_LEN(bytes) }).map_err(|_e| too_many())?;
        // SAFETY: `header` is inside `control`, its data has room for `fds.len()` descriptors.
        let out = unsafe { libc::CMSG_DATA(header) };
        for (i, fd) in fds.iter().enumerate() {
            // SAFETY: `i < fds.len()`, inside the message's data; unaligned write as the data need not be aligned.
            unsafe { out.add(i.saturating_mul(FD_BYTES)).cast::<RawFd>().write_unaligned(fd.as_raw_fd()) };
        }
    }
    // SAFETY: `socket` valid and borrowed; `msg` points at `iov` (over `data`) and `control`, live locals of the sizes it announces.
    let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &raw const msg, libc::MSG_NOSIGNAL) };
    usize::try_from(sent).map_err(|_e| io::Error::last_os_error())
}

pub fn shutdown_write(socket: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: `socket` valid and borrowed; no memory passed.
    check(unsafe { libc::shutdown(socket.as_raw_fd(), libc::SHUT_WR) }).map(drop)
}

#[cfg(test)]
#[allow(clippy::assertions_on_result_states, clippy::indexing_slicing, reason = "tests")]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;

    fn received(socket: &UnixStream) -> (Vec<u8>, Vec<OwnedFd>) {
        let mut buf = [0_u8; 64];
        let (n, fds) = recv_with_fds(socket.as_fd(), &mut buf).unwrap();
        (buf[..n].to_vec(), fds)
    }

    #[test]
    fn passes_bytes_and_working_descriptors() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut first, first_end) = io::pipe().unwrap();
        let (mut second, second_end) = io::pipe().unwrap();
        assert_eq!(send_with_fds(a.as_fd(), b"hello", &[first_end.as_fd(), second_end.as_fd()]).unwrap(), 5);
        let (bytes, fds) = received(&b);
        assert_eq!(bytes, b"hello");
        let [one, two]: [OwnedFd; 2] = fds.try_into().unwrap();
        std::fs::File::from(one).write_all(b"one").unwrap();
        std::fs::File::from(two).write_all(b"two").unwrap();
        let mut got = [0_u8; 3];
        first.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"one");
        second.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"two");
    }

    #[test]
    fn plain_bytes_carry_no_descriptors() {
        let (a, b) = UnixStream::pair().unwrap();
        assert_eq!(send_with_fds(a.as_fd(), b"abc", &[]).unwrap(), 3);
        let (bytes, fds) = received(&b);
        assert_eq!(bytes, b"abc");
        assert!(fds.is_empty());
    }

    #[test]
    fn received_descriptors_close_on_exec() {
        let (a, b) = UnixStream::pair().unwrap();
        let (_read, write) = io::pipe().unwrap();
        send_with_fds(a.as_fd(), b"x", &[write.as_fd()]).unwrap();
        let (_, fds) = received(&b);
        // SAFETY: `fds[0]` is an open descriptor this test owns.
        let flags = unsafe { libc::fcntl(fds[0].as_raw_fd(), libc::F_GETFD) };
        assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
    }

    #[test]
    fn credentials_are_not_taken_for_descriptors() {
        let (a, b) = UnixStream::pair().unwrap();
        let on: libc::c_int = 1;
        let len = libc::socklen_t::try_from(size_of::<libc::c_int>()).unwrap();
        // SAFETY: `b` open; `on` is a live `c_int` of the announced size.
        let set = unsafe {
            libc::setsockopt(b.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PASSCRED, (&raw const on).cast(), len)
        };
        check(set).unwrap();
        let (_read, write) = io::pipe().unwrap();
        send_with_fds(a.as_fd(), b"x", &[write.as_fd()]).unwrap();
        let (_, fds) = received(&b);
        assert_eq!(fds.len(), 1);
    }

    #[test]
    fn cut_off_descriptors_are_an_error() {
        let (a, b) = UnixStream::pair().unwrap();
        let (_read, write) = io::pipe().unwrap();
        send_with_fds(a.as_fd(), b"x", &[write.as_fd(), write.as_fd(), write.as_fd()]).unwrap();
        let mut control = [0_u64; (size_of::<libc::cmsghdr>() + FD_BYTES).div_ceil(8)];
        let error = recv_with_control(b.as_fd(), &mut [0_u8; 8], &mut control).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn one_message_carries_at_most_253_descriptors() {
        let (a, b) = UnixStream::pair().unwrap();
        let (_read, write) = io::pipe().unwrap();
        let most = vec![write.as_fd(); SCM_MAX_FD];
        send_with_fds(a.as_fd(), b"x", &most).unwrap();
        assert_eq!(received(&b).1.len(), SCM_MAX_FD);
        let one_more = vec![write.as_fd(); SCM_MAX_FD + 1];
        assert_eq!(
            send_with_fds(a.as_fd(), b"x", &one_more).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn shutdown_ends_the_peer_stream() {
        let (a, b) = UnixStream::pair().unwrap();
        shutdown_write(a.as_fd()).unwrap();
        let (bytes, fds) = received(&b);
        assert!(bytes.is_empty() && fds.is_empty());
        assert_eq!(send_with_fds(a.as_fd(), b"x", &[]).unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn non_sockets_are_errors() {
        let (read, write) = io::pipe().unwrap();
        assert!(recv_with_fds(read.as_fd(), &mut [0_u8; 4]).is_err());
        assert!(send_with_fds(write.as_fd(), b"x", &[]).is_err());
        assert!(shutdown_write(write.as_fd()).is_err());
    }
}
