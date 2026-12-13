// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::{ReadHalf, WriteHalf, split};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use tokio::net::UnixStream;

fn pair() -> ((super::SocketRead, super::SocketWrite), (super::SocketRead, super::SocketWrite)) {
    let (a, b) = UnixStream::pair().unwrap();
    (split(a), split(b))
}

#[tokio::test]
async fn passes_bytes_and_descriptors_when_they_arrive() {
    let ((_, mut write), (mut read, _)) = pair();
    let receiver = tokio::spawn(async move {
        let mut buf = [0_u8; 16];
        let (n, fds) = read.recvmsg(&mut buf).await.unwrap();
        (buf[..n].to_vec(), fds)
    });
    let (mut pipe, end) = std::io::pipe().unwrap();
    assert_eq!(write.sendmsg(b"hi", &[end.as_fd()]).await.unwrap(), 2);
    drop(end);
    let (bytes, fds) = receiver.await.unwrap();
    assert_eq!(bytes, b"hi");
    let [fd]: [OwnedFd; 1] = fds.try_into().unwrap();
    std::fs::File::from(fd).write_all(b"ok").unwrap();
    let mut got = [0_u8; 2];
    pipe.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ok");
}

#[tokio::test]
async fn sends_more_than_the_socket_buffer_holds() {
    let ((_, mut write), (mut read, _)) = pair();
    let total = 8 << 20;
    let sender = tokio::spawn(async move {
        let data = vec![7_u8; total];
        let mut sent = 0;
        while sent < total {
            sent += write.sendmsg(&data[sent..], &[]).await.unwrap();
        }
        write
    });
    let mut received = 0;
    let mut buf = vec![0_u8; 1 << 16];
    while received < total {
        let (n, _) = read.recvmsg(&mut buf).await.unwrap();
        assert_ne!(n, 0);
        received += n;
    }
    drop(sender.await.unwrap());
    assert_eq!(received, total);
}

#[tokio::test]
async fn close_ends_the_peer_stream() {
    let ((_read_a, mut write), (mut read, _write_b)) = pair();
    write.close().await.unwrap();
    let (n, fds) = read.recvmsg(&mut [0_u8; 4]).await.unwrap();
    assert_eq!((n, fds.len()), (0, 0));
}

#[tokio::test]
async fn both_halves_pass_descriptors_and_know_the_peer() {
    let ((mut read, mut write), _peer) = pair();
    let me = Some(crate::sys::peer::effective_uid());
    assert!(read.can_pass_unix_fd());
    assert!(write.can_pass_unix_fd());
    assert!(write.can_resume_writes());
    let pid = Some(std::process::id());
    let read = read.peer_credentials().await.unwrap();
    let write = write.peer_credentials().await.unwrap();
    assert_eq!((read.unix_user_id(), read.process_id()), (me, pid));
    assert_eq!((write.unix_user_id(), write.process_id()), (me, pid));
}
