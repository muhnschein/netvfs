// SPDX-License-Identifier: LGPL-2.1-or-later
//! Name lookup, `.local` names over mDNS too, and TCP connect over all addresses of a server, as RFC 8305 starts them: the next address when the attempts before
//! it failed or after [`ATTEMPT_DELAY`], first connection wins.

mod mdns;

use std::future::{Future, poll_fn};
use std::io;
use std::net::SocketAddr;
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;
use tokio::net::TcpStream;

/// The addresses of `host` from the system's resolver; a `.local` name is also asked for over mDNS, which Sailfish OS's resolver does not do.
///
/// # Errors
/// The system resolver's failure when nobody knows the name.
pub async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let system = async { Ok(tokio::net::lookup_host((host, port)).await?.collect()) };
    match mdns::question(host) {
        Some(question) => first_to_know(system, Box::pin(mdns::resolve(&question, port))).await,
        None => system.await,
    }
}

async fn first_to_know(
    system: impl Future<Output = io::Result<Vec<SocketAddr>>>,
    network: impl Future<Output = io::Result<Vec<SocketAddr>>>,
) -> io::Result<Vec<SocketAddr>> {
    let (mut system, mut network) = (pin!(system), pin!(network));
    tokio::select! {
        known = &mut system => match known {
            Ok(known) if !known.is_empty() => Ok(known),
            unknown => match network.await {
                Ok(known) if !known.is_empty() => Ok(known),
                _ => unknown,
            },
        },
        known = &mut network => match known {
            Ok(known) if !known.is_empty() => Ok(known),
            _ => system.await,
        },
    }
}

/// Wait before the next address while earlier attempts are on their way (RFC 8305 "Connection Attempt Delay").
pub const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// A TCP connection to the first of `addrs` to answer, and its address. The caller's timeout bounds the whole.
///
/// # Errors
/// The last failure; `NotFound` without an address.
pub async fn connect_tcp(addrs: &[SocketAddr]) -> io::Result<(TcpStream, SocketAddr)> {
    first_to_connect(addrs, ATTEMPT_DELAY, TcpStream::connect).await
}

/// What `connect` makes of the first of `addrs` to answer, and its address: attempts start in order, each when the
/// ones before it failed or `delay` after the last one started; the others are dropped.
///
/// # Errors
/// The last failure; `NotFound` without an address.
pub async fn first_to_connect<T, F, Fut>(
    addrs: &[SocketAddr],
    delay: Duration,
    connect: F,
) -> io::Result<(T, SocketAddr)>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let connect = &connect;
    let start = |addr: SocketAddr| Box::pin(async move { (addr, connect(addr).await) });
    let mut waiting = addrs.iter().copied();
    let mut attempts = Vec::new();
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address");
    loop {
        if let Some(addr) = waiting.next() {
            attempts.push(start(addr));
        }
        if attempts.is_empty() {
            return Err(last);
        }
        let more = waiting.len() > 0;
        let mut timer = pin!(tokio::time::sleep(delay));
        let ended = poll_fn(|cx| {
            for (at, attempt) in attempts.iter_mut().enumerate() {
                if let Poll::Ready(outcome) = attempt.as_mut().poll(cx) {
                    return Poll::Ready(Some((at, outcome)));
                }
            }
            if more && timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            Poll::Pending
        })
        .await;
        match ended {
            None => {}
            Some((_, (addr, Ok(connected)))) => return Ok((connected, addr)),
            Some((at, (_, Err(e)))) => {
                drop(attempts.swap_remove(at));
                last = e;
            }
        }
    }
}

#[cfg(test)]
mod tests;
