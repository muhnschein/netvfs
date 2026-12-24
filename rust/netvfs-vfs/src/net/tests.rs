// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(clippy::arithmetic_side_effects, reason = "tests")]

use super::*;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::time::Instant;

#[derive(Clone, Copy)]
enum Answer {
    Never,
    Refuse,
    After(u64),
}

async fn delayed(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

struct Server {
    began: Instant,
    answers: Vec<Answer>,
    started: Mutex<Vec<(u16, Duration)>>,
    polls: AtomicUsize,
}

impl Server {
    fn new(answers: &[Answer]) -> Self {
        Self {
            began: Instant::now(),
            answers: answers.to_vec(),
            started: Mutex::new(Vec::new()),
            polls: AtomicUsize::new(0),
        }
    }

    fn addrs(&self) -> Vec<SocketAddr> {
        (1..=self.answers.len()).map(|port| addr(u16::try_from(port).unwrap())).collect()
    }

    async fn connect(&self, to: SocketAddr) -> io::Result<u16> {
        self.started.lock().unwrap().push((to.port(), self.began.elapsed()));
        match self.answers[usize::from(to.port()) - 1] {
            Answer::Never => {
                poll_fn(|_| {
                    self.polls.fetch_add(1, Ordering::Relaxed);
                    Poll::Pending
                })
                .await
            }
            Answer::Refuse => {
                Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("{} refused", to.port())))
            }
            Answer::After(ms) => {
                delayed(ms).await;
                Ok(to.port())
            }
        }
    }

    async fn run(&self) -> io::Result<(u16, SocketAddr, Duration)> {
        let addrs = self.addrs();
        let connecting = first_to_connect(&addrs, ATTEMPT_DELAY, |to| self.connect(to));
        let (port, at) =
            tokio::time::timeout(Duration::from_secs(30), connecting).await.expect("an answer")?;
        Ok((port, at, self.began.elapsed()))
    }

    fn started(&self) -> Vec<(u16, Duration)> {
        self.started.lock().unwrap().clone()
    }

    fn polls(&self) -> usize {
        self.polls.load(Ordering::Relaxed)
    }
}

const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[tokio::test(start_paused = true)]
async fn an_address_that_never_answers_gets_the_next_one_tried_after_the_delay() {
    let server = Server::new(&[Answer::Never, Answer::After(0)]);
    assert_eq!(server.run().await.unwrap(), (2, addr(2), ATTEMPT_DELAY));
    assert_eq!(server.started(), [(1, ms(0)), (2, ATTEMPT_DELAY)]);
}

#[tokio::test(start_paused = true)]
async fn a_refused_address_gets_the_next_one_tried_at_once() {
    let server = Server::new(&[Answer::Refuse, Answer::After(10)]);
    assert_eq!(server.run().await.unwrap(), (2, addr(2), ms(10)));
    assert_eq!(server.started(), [(1, ms(0)), (2, ms(0))]);
}

#[tokio::test(start_paused = true)]
async fn the_first_connection_wins_and_the_later_attempts_go() {
    let server = Server::new(&[Answer::After(400), Answer::After(300), Answer::After(0)]);
    assert_eq!(server.run().await.unwrap(), (1, addr(1), ms(400)));
    assert_eq!(server.started(), [(1, ms(0)), (2, ms(250))]);
}

#[tokio::test(start_paused = true)]
async fn attempts_start_one_delay_apart_while_none_answers() {
    let server = Server::new(&[Answer::Never, Answer::Never, Answer::Never]);
    tokio::time::timeout(ms(600), server.run()).await.unwrap_err();
    assert_eq!(server.started(), [(1, ms(0)), (2, ms(250)), (3, ms(500))]);
}

#[tokio::test(start_paused = true)]
async fn nothing_wakes_the_last_attempt_while_it_waits() {
    let server = Server::new(&[Answer::Never]);
    tokio::select! {
        biased;
        () = tokio::time::sleep(Duration::from_secs(10)) => {}
        outcome = server.run() => panic!("a connect that never answers ended: {outcome:?}"),
    }
    assert_eq!(server.polls(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_failure_while_others_are_on_their_way_starts_the_next_at_once() {
    let server = Server::new(&[Answer::Never, Answer::Refuse, Answer::Never, Answer::After(0)]);
    assert_eq!(server.run().await.unwrap(), (4, addr(4), ms(500)));
    assert_eq!(server.started(), [(1, ms(0)), (2, ms(250)), (3, ms(250)), (4, ms(500))]);
}

#[tokio::test(start_paused = true)]
async fn when_every_address_fails_the_last_failure_is_the_answer() {
    let server = Server::new(&[Answer::Refuse, Answer::Refuse]);
    assert_eq!(server.run().await.unwrap_err().to_string(), "2 refused");
    let none = first_to_connect(&[], ATTEMPT_DELAY, |to| async move { Ok(to) }).await.unwrap_err();
    assert_eq!(none.kind(), io::ErrorKind::NotFound);
}

#[tokio::test]
async fn real_sockets_connect_to_the_first_address_that_listens() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let live = listener.local_addr().unwrap();
    let closed = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let refused = closed.local_addr().unwrap();
    drop(closed);
    let (stream, at) = connect_tcp(&[refused, live]).await.unwrap();
    assert_eq!((stream.peer_addr().unwrap(), at), (live, live));
}

async fn known(ms: u64, port: Option<u16>) -> io::Result<Vec<SocketAddr>> {
    delayed(ms).await;
    match port {
        Some(0) => Ok(Vec::new()),
        Some(port) => Ok(vec![addr(port)]),
        None => Err(io::Error::other(ms.to_string())),
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_lookup_with_an_address_wins() {
    for (system, network, wanted, at) in [
        ((10, Some(1)), (20, Some(2)), 1, 10),
        ((20, Some(1)), (10, Some(2)), 2, 10),
        ((10, None), (20, Some(2)), 2, 20),
        ((10, Some(0)), (20, Some(2)), 2, 20),
        ((20, Some(1)), (10, None), 1, 20),
        ((20, Some(1)), (10, Some(0)), 1, 20),
    ] {
        let began = Instant::now();
        let found = first_to_know(known(system.0, system.1), known(network.0, network.1)).await;
        assert_eq!(found.unwrap(), [addr(wanted)], "{system:?} {network:?}");
        assert_eq!(began.elapsed(), Duration::from_millis(at), "{system:?} {network:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_unknown_name_fails_with_the_system_error() {
    for (system, network) in [(10, 20), (20, 10)] {
        for port in [None, Some(0)] {
            let failed = first_to_know(known(system, None), known(network, port)).await;
            assert_eq!(failed.unwrap_err().to_string(), system.to_string());
        }
    }
}

#[tokio::test]
async fn names_and_addresses_go_to_the_system_resolver() {
    assert_eq!(resolve("127.0.0.1", 22).await.unwrap(), [addr(22)]);
    assert!(resolve("localhost", 22).await.unwrap().iter().all(|a| a.ip().is_loopback()));
}
