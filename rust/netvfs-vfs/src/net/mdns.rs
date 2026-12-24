// SPDX-License-Identifier: LGPL-2.1-or-later

use crate::dns::{self, Data, Section};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const PORT: u16 = 5353;
const SUFFIX: &str = ".local";
const MAX_LABEL: usize = 63;
const CLASS_IN: u16 = 1;
const RESPONSE: u16 = 0x8000;
const PATIENCE: Duration = Duration::from_secs(3);
const ASK_AGAIN: Duration = Duration::from_secs(1);

#[derive(Debug, PartialEq, Eq)]
pub struct Question {
    name: String,
    packet: Vec<u8>,
}

pub fn question(host: &str) -> Option<Question> {
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    if !name.ends_with(SUFFIX) {
        return None;
    }
    let mut packet = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        let length = u8::try_from(label.len()).ok().filter(|n| (1..=MAX_LABEL).contains(&usize::from(*n)))?;
        packet.push(length);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    if packet.len().saturating_sub(dns::HEADER_SIZE) > dns::MAX_NAME_LENGTH {
        return None;
    }
    packet.extend_from_slice(&dns::TYPE_A.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(Question { name, packet })
}

pub async fn resolve(question: &Question, port: u16) -> io::Result<Vec<SocketAddr>> {
    let addresses = ask(&socket()?, SocketAddr::from((GROUP, PORT)), question).await?;
    Ok(addresses.into_iter().map(|ip| SocketAddr::from((ip, port))).collect())
}

fn socket() -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(SocketAddr::from((Ipv4Addr::UNSPECIFIED, PORT))))?;
    socket.join_multicast_v4(&GROUP, &Ipv4Addr::UNSPECIFIED)?;
    UdpSocket::from_std(socket.into())
}

async fn ask(socket: &UdpSocket, server: SocketAddr, question: &Question) -> io::Result<Vec<Ipv4Addr>> {
    let asking = async {
        loop {
            socket.send_to(&question.packet, server).await?;
            sleep(ASK_AGAIN).await;
        }
    };
    let answer = async {
        let mut packet = vec![0; dns::MAX_PACKET_SIZE];
        loop {
            let (length, sender) = socket.recv_from(&mut packet).await?;
            let addresses = answers(packet.get(..length).unwrap_or_default(), &question.name);
            if sender.port() == server.port() && !addresses.is_empty() {
                return Ok(addresses);
            }
        }
    };
    let either = async {
        tokio::select! {
            failed = asking => failed,
            answer = answer => answer,
        }
    };
    timeout(PATIENCE, either).await?
}

fn answers(packet: &[u8], name: &str) -> Vec<Ipv4Addr> {
    let Ok(message) = dns::decode(packet) else { return Vec::new() };
    if message.flags & RESPONSE == 0 {
        return Vec::new();
    }
    let ours = message.records.iter().filter(|r| {
        r.section != Section::Question && r.ttl > 0 && r.name.eq_ignore_ascii_case(name.as_bytes())
    });
    ours.filter_map(|r| if let Data::A(bytes) = r.data { Some(bytes.into()) } else { None }).collect()
}

#[cfg(test)]
mod tests;
