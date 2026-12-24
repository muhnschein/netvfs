// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing, reason = "tests")]

use super::*;
use tokio::time::Instant;

const FOUND: [u8; 4] = [192, 0, 2, 7];

fn asked(host: &str) -> Question {
    question(host).unwrap()
}

fn answer(question: &Question, flags: u16, ttl: u32) -> Vec<u8> {
    let name = &question.packet[dns::HEADER_SIZE..question.packet.len() - 4];
    let mut packet = vec![0, 0];
    packet.extend_from_slice(&flags.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]);
    packet.extend_from_slice(name);
    packet.extend_from_slice(&dns::TYPE_A.to_be_bytes());
    packet.extend_from_slice(&0x8001_u16.to_be_bytes());
    packet.extend_from_slice(&ttl.to_be_bytes());
    packet.extend_from_slice(&4_u16.to_be_bytes());
    packet.extend_from_slice(&FOUND);
    packet
}

async fn local() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
}

#[test]
fn only_local_names_are_asked_for() {
    for host in ["nas", "nas.home", "192.0.2.7", "local", ".local", "a..local", "nas.local.home", ""] {
        assert_eq!(question(host), None, "{host}");
    }
    let q = asked("My-NAS.Local.");
    assert_eq!(q.name, "my-nas.local");
    let message = dns::decode(&q.packet).unwrap();
    assert_eq!((message.id, message.flags, message.records.len()), (0, 0, 1));
    let record = &message.records[0];
    assert_eq!((record.section, record.rtype, record.class), (Section::Question, dns::TYPE_A, CLASS_IN));
    assert_eq!((record.name.as_slice(), record.top_bit), (&b"my-nas.local"[..], false));
}

#[test]
fn names_too_long_for_dns_are_not_asked_for() {
    let label = "a".repeat(63);
    assert!(question(&format!("{label}.local")).is_some());
    assert_eq!(question(&format!("{label}a.local")), None);
    let full = format!("{label}.{label}.{label}.{}.local", "b".repeat(55));
    assert_eq!(asked(&full).packet.len(), dns::HEADER_SIZE + dns::MAX_NAME_LENGTH + 4);
    assert_eq!(dns::decode(&asked(&full).packet).unwrap().records.len(), 1);
    assert_eq!(question(&format!("b{full}")), None);
}

#[test]
fn only_answers_with_the_name_count() {
    let q = asked("nas.local");
    assert_eq!(answers(&answer(&asked("NAS.local"), RESPONSE, 120), &q.name), [Ipv4Addr::from(FOUND)]);
    assert!(answers(&answer(&q, RESPONSE, 0), &q.name).is_empty());
    assert!(answers(&answer(&q, 0, 120), &q.name).is_empty());
    assert!(answers(&answer(&asked("other.local"), RESPONSE, 120), &q.name).is_empty());
    assert!(answers(&q.packet, &q.name).is_empty());
    assert!(answers(b"junk", &q.name).is_empty());
}

#[tokio::test]
async fn the_answer_comes_from_the_port_asked() {
    let (client, server, stranger) = (local().await, local().await, local().await);
    let (q, to) = (asked("nas.local"), server.local_addr().unwrap());
    let replying = async {
        let mut packet = [0; 512];
        let (length, from) = server.recv_from(&mut packet).await.unwrap();
        assert_eq!(packet[..length], q.packet);
        let mut wrong = answer(&q, RESPONSE, 120);
        let last = wrong.len() - 1;
        wrong[last] = 99;
        stranger.send_to(&wrong, from).await.unwrap();
        server.send_to(&answer(&asked("other.local"), RESPONSE, 120), from).await.unwrap();
        server.send_to(&answer(&q, RESPONSE, 120), from).await.unwrap();
        std::future::pending::<()>().await;
    };
    let found = tokio::select! {
        found = ask(&client, to, &q) => found,
        () = replying => unreachable!(),
    };
    assert_eq!(found.unwrap(), [Ipv4Addr::from(FOUND)]);
}

#[tokio::test(start_paused = true)]
async fn a_silent_network_is_asked_each_second_and_given_up() {
    let (client, server) = (local().await, local().await);
    let began = Instant::now();
    let error = ask(&client, server.local_addr().unwrap(), &asked("nas.local")).await.unwrap_err();
    assert_eq!((error.kind(), began.elapsed()), (io::ErrorKind::TimedOut, PATIENCE));
    let mut packet = [0; 512];
    let mut questions = 0;
    while server.try_recv_from(&mut packet).is_ok() {
        questions += 1;
    }
    assert!((3..=4).contains(&questions), "{questions}");
}

#[tokio::test]
async fn a_server_on_the_network_answers() {
    let q = asked(&format!("nvtest-{}.local", std::process::id()));
    let server = match socket() {
        Ok(server) => server,
        Err(e) if e.raw_os_error() == Some(19) => {
            println!("skipped: no network that carries multicast");
            return;
        }
        Err(e) => panic!("{e}"),
    };
    let replying = async {
        let mut packet = [0; 9000];
        loop {
            let (length, _) = server.recv_from(&mut packet).await.unwrap();
            if packet[..length] == q.packet {
                server.send_to(&answer(&q, RESPONSE, 120), (GROUP, PORT)).await.unwrap();
            }
        }
    };
    let found = tokio::select! {
        found = crate::net::resolve(&q.name, 445) => found,
        () = replying => unreachable!(),
    };
    assert_eq!(found.unwrap(), [SocketAddr::from((FOUND, 445))]);
}
