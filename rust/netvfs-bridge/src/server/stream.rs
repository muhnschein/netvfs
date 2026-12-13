// SPDX-License-Identifier: LGPL-2.1-or-later
//! The two halves zbus reads and writes a consumer's socket through: bytes and descriptors in one `recvmsg` or `sendmsg`, on the tokio runtime of the session.

use crate::sys::socket::{recv_with_fds, send_with_fds, shutdown_write};
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::sync::Arc;
use tokio::io::Interest;
use tokio::net::UnixStream;
use zbus::connection::socket::{ReadHalf, WriteHalf};
use zbus::export::async_trait::async_trait;
use zbus::fdo::ConnectionCredentials;

/// Receiving half of a consumer's socket.
#[derive(Debug)]
pub struct SocketRead(Arc<UnixStream>);

/// Sending half of a consumer's socket.
#[derive(Debug)]
pub struct SocketWrite(Arc<UnixStream>);

fn credentials(stream: &UnixStream) -> io::Result<ConnectionCredentials> {
    let peer = crate::sys::peer::credentials(stream.as_fd())?;
    let found = ConnectionCredentials::default().set_unix_user_id(peer.uid);
    Ok(match u32::try_from(peer.pid) {
        Ok(pid) if pid != 0 => found.set_process_id(pid),
        _ => found,
    })
}

/// Splits `stream` into the halves zbus takes.
#[must_use]
pub fn split(stream: UnixStream) -> (SocketRead, SocketWrite) {
    let stream = Arc::new(stream);
    (SocketRead(Arc::clone(&stream)), SocketWrite(stream))
}

#[async_trait]
impl ReadHalf for SocketRead {
    async fn recvmsg(&mut self, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
        let stream = &self.0;
        stream.async_io(Interest::READABLE, || recv_with_fds(stream.as_fd(), buf)).await
    }

    fn can_pass_unix_fd(&self) -> bool {
        true
    }

    async fn peer_credentials(&mut self) -> io::Result<ConnectionCredentials> {
        credentials(&self.0)
    }
}

#[async_trait]
impl WriteHalf for SocketWrite {
    async fn sendmsg(&mut self, buffer: &[u8], fds: &[BorrowedFd<'_>]) -> io::Result<usize> {
        let stream = &self.0;
        stream.async_io(Interest::WRITABLE, || send_with_fds(stream.as_fd(), buffer, fds)).await
    }

    async fn close(&mut self) -> io::Result<()> {
        shutdown_write(self.0.as_fd())
    }

    fn can_pass_unix_fd(&self) -> bool {
        true
    }

    async fn peer_credentials(&mut self) -> io::Result<ConnectionCredentials> {
        credentials(&self.0)
    }

    fn can_resume_writes(&self) -> bool {
        true
    }
}

#[cfg(test)]
#[path = "stream_tests.rs"]
mod tests;
