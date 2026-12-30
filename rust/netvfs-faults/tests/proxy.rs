// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use netvfs_faults::{Action, Fault, Pace, Proxy, Side, Totals};
use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

const HANG: Duration = Duration::from_secs(10);

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from((i * 31 + i / 251) % 256).unwrap()).collect()
}

fn upstream(serve: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let serve = Arc::new(serve);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { break };
            let serve = Arc::clone(&serve);
            thread::spawn(move || serve(stream));
        }
    });
    addr
}

fn echo() -> SocketAddr {
    upstream(|mut stream| {
        let mut buffer = [0_u8; 4096];
        while let Ok(n) = stream.read(&mut buffer) {
            if n == 0 || stream.write_all(&buffer[..n]).is_err() {
                break;
            }
        }
    })
}

fn sender(len: usize) -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
    let (heard, received) = mpsc::channel();
    let addr = upstream(move |mut stream| {
        if stream.write_all(&pattern(len)).is_err() {
            return;
        }
        let mut all = Vec::new();
        let mut buffer = [0_u8; 4096];
        while let Ok(n) = stream.read(&mut buffer) {
            if n == 0 {
                break;
            }
            all.extend_from_slice(&buffer[..n]);
            heard.send(buffer[..n].to_vec()).unwrap();
        }
        heard.send(Vec::new()).unwrap();
    });
    (addr, received)
}

fn answerer(len: usize) -> SocketAddr {
    upstream(move |mut stream| {
        let mut request = [0_u8; 1];
        if stream.read_exact(&mut request).is_ok() {
            drop(stream.write_all(&pattern(len)));
        }
    })
}

fn request(stream: &mut TcpStream) {
    stream.write_all(b"?").unwrap();
}

fn client(proxy: &Proxy) -> TcpStream {
    let stream = TcpStream::connect(proxy.addr()).unwrap();
    stream.set_read_timeout(Some(HANG)).unwrap();
    stream.set_write_timeout(Some(HANG)).unwrap();
    stream
}

fn read_some(stream: &mut TcpStream, len: usize) -> Vec<u8> {
    let mut data = vec![0_u8; len];
    stream.read_exact(&mut data).unwrap();
    data
}

fn read_to_the_end(stream: &mut TcpStream) -> (Vec<u8>, Option<ErrorKind>) {
    let mut data = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => return (data, None),
            Ok(n) => data.extend_from_slice(&buffer[..n]),
            Err(e) => return (data, Some(e.kind())),
        }
    }
}

fn fault(side: Side, after: u64, action: Action) -> Fault {
    Fault { side, after, action, every: false }
}

#[test]
fn bytes_pass_unchanged_both_ways_and_the_end_of_the_stream_too() {
    let proxy = Proxy::start(echo()).unwrap();
    let sent = pattern(300_000);
    let mut stream = client(&proxy);
    let mut writer = stream.try_clone().unwrap();
    let copy = sent.clone();
    let writing = thread::spawn(move || {
        writer.write_all(&copy).unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
    });
    let (back, error) = read_to_the_end(&mut stream);
    writing.join().unwrap();
    assert_eq!(error, None);
    assert!(back == sent, "{} bytes came back", back.len());
    let totals = proxy.totals();
    assert_eq!(
        (totals.connections, totals.tripped, totals.to_server, totals.to_client),
        (1, 0, 300_000, 300_000)
    );
}

#[test]
fn a_stall_holds_one_direction_after_its_count_until_it_is_cleared() {
    let (addr, hears) = sender(10_000);
    let proxy = Proxy::start(addr).unwrap();
    proxy.arm(fault(Side::ToClient, 4000, Action::Stall));
    let mut stream = client(&proxy);
    let mut got = read_some(&mut stream, 4000);
    assert!(proxy.wait_tripped(1, HANG));
    assert_eq!(proxy.totals().to_client, 4000);
    stream.write_all(b"ping").unwrap();
    assert_eq!(hears.recv_timeout(HANG).unwrap(), b"ping");
    assert_eq!(proxy.totals().to_client, 4000);
    proxy.clear();
    got.extend(read_some(&mut stream, 6000));
    assert!(got == pattern(10_000));
    assert_eq!(proxy.totals().tripped, 1);
}

#[test]
fn a_reset_cuts_the_first_connection_after_its_count_and_spares_the_next() {
    let (addr, hears) = sender(10_000);
    let proxy = Proxy::start(addr).unwrap();
    proxy.arm(fault(Side::ToClient, 4000, Action::Reset));
    let mut stream = client(&proxy);
    let (got, error) = read_to_the_end(&mut stream);
    assert_eq!(error, Some(ErrorKind::ConnectionReset));
    assert!(got.len() <= 4000 && got == pattern(10_000)[..got.len()], "{} bytes", got.len());
    assert_eq!(hears.recv_timeout(HANG).unwrap(), b"");
    assert_eq!((proxy.totals().to_client, proxy.totals().tripped), (4000, 1));

    let mut stream = client(&proxy);
    assert!(read_some(&mut stream, 10_000) == pattern(10_000));
    assert_eq!(proxy.totals().tripped, 1);
}

#[test]
fn a_fault_for_every_connection_cuts_each_at_its_own_count() {
    let addr = answerer(10_000);
    let proxy = Proxy::start(addr).unwrap();
    proxy.arm(Fault { side: Side::ToClient, after: 2500, action: Action::Reset, every: true });
    for round in 1..=3 {
        let mut stream = client(&proxy);
        request(&mut stream);
        let (got, error) = read_to_the_end(&mut stream);
        assert_eq!(error, Some(ErrorKind::ConnectionReset));
        assert!(got.len() <= 2500);
        assert_eq!((proxy.totals().to_client, proxy.totals().tripped), (2500 * round, round));
    }
    proxy.clear();
    let mut stream = client(&proxy);
    request(&mut stream);
    assert!(read_some(&mut stream, 10_000) == pattern(10_000));
}

#[test]
fn a_half_close_to_the_client_ends_its_reading_only() {
    let (addr, hears) = sender(10_000);
    let proxy = Proxy::start(addr).unwrap();
    proxy.arm(fault(Side::ToClient, 4000, Action::HalfClose));
    let mut stream = client(&proxy);
    let (got, error) = read_to_the_end(&mut stream);
    assert_eq!(error, None);
    assert!(got == pattern(10_000)[..4000], "{} bytes", got.len());
    stream.write_all(b"still here").unwrap();
    assert_eq!(hears.recv_timeout(HANG).unwrap(), b"still here");
    assert_eq!(proxy.totals().tripped, 1);
}

#[test]
fn a_half_close_to_the_server_ends_its_reading_only() {
    let addr = upstream(|mut stream| {
        let mut heard = Vec::new();
        stream.read_to_end(&mut heard).unwrap();
        stream.write_all(b"heard ").unwrap();
        stream.write_all(&heard).unwrap();
    });
    let proxy = Proxy::start(addr).unwrap();
    proxy.arm(fault(Side::ToServer, 5, Action::HalfClose));
    let mut stream = client(&proxy);
    stream.write_all(b"hello world").unwrap();
    let (got, error) = read_to_the_end(&mut stream);
    assert_eq!(error, None);
    assert_eq!(got, b"heard hello");
    assert_eq!((proxy.totals().to_server, proxy.totals().tripped), (5, 1));
}

#[test]
fn a_fault_counts_from_the_moment_it_is_armed() {
    let proxy = Proxy::start(echo()).unwrap();
    let mut stream = client(&proxy);
    stream.write_all(&pattern(3000)).unwrap();
    assert!(read_some(&mut stream, 3000) == pattern(3000));
    proxy.arm(fault(Side::ToClient, 1000, Action::HalfClose));
    stream.write_all(&pattern(5000)).unwrap();
    let (got, error) = read_to_the_end(&mut stream);
    assert_eq!(error, None);
    assert!(got == pattern(5000)[..1000], "{} bytes", got.len());
    assert_eq!(proxy.totals().to_client, 4000);
}

#[test]
fn a_fault_armed_in_place_of_another_counts_anew() {
    let proxy = Proxy::start(echo()).unwrap();
    let mut stream = client(&proxy);
    proxy.arm(fault(Side::ToClient, 4000, Action::Stall));
    stream.write_all(&pattern(3000)).unwrap();
    assert!(read_some(&mut stream, 3000) == pattern(3000));
    proxy.arm(fault(Side::ToClient, 2000, Action::Stall));
    stream.write_all(&pattern(3000)).unwrap();
    assert!(proxy.wait_tripped(1, HANG));
    assert_eq!(proxy.totals().to_client, 5000);
    assert!(read_some(&mut stream, 2000) == pattern(3000)[..2000]);
}

#[test]
fn a_fault_of_the_other_direction_lets_bytes_through() {
    let proxy = Proxy::start(echo()).unwrap();
    proxy.arm(fault(Side::ToServer, 6000, Action::Stall));
    let mut stream = client(&proxy);
    stream.write_all(&pattern(5000)).unwrap();
    assert!(read_some(&mut stream, 5000) == pattern(5000));
    assert_eq!(proxy.totals().tripped, 0);
    stream.write_all(&pattern(5000)).unwrap();
    assert!(proxy.wait_tripped(1, HANG));
    assert_eq!(proxy.totals().to_server, 6000);
    assert!(read_some(&mut stream, 1000) == pattern(5000)[..1000]);
}

#[test]
fn a_pace_relays_one_chunk_and_then_pauses() {
    let proxy = Proxy::start(echo()).unwrap();
    proxy.pace(Some(Pace { chunk: 100, pause: Duration::from_hours(1) }));
    let mut stream = client(&proxy);
    stream.write_all(&pattern(1000)).unwrap();
    assert!(proxy.wait(HANG, |t| t.to_client >= 1));
    let paused = proxy.totals();
    assert_eq!((paused.to_server, paused.to_client, paused.writes), (100, 100, 2));
    proxy.pace(Some(Pace { chunk: 100, pause: Duration::ZERO }));
    assert!(read_some(&mut stream, 1000) == pattern(1000));
    assert!(proxy.wait(HANG, |t| t.to_client == 1000));
    let paced = proxy.totals().writes;
    assert!(paced >= 20, "{paced} writes");
    proxy.pace(None);
    stream.write_all(&pattern(100)).unwrap();
    assert!(read_some(&mut stream, 100) == pattern(100));
    assert!(proxy.wait(HANG, |t| t.to_client == 1100));
    assert_eq!(proxy.totals().writes, paced + 2);
}

#[test]
fn new_connections_follow_a_new_upstream() {
    let first = upstream(|mut stream| stream.write_all(b"first").unwrap());
    let second = upstream(|mut stream| stream.write_all(b"second").unwrap());
    let proxy = Proxy::start(first).unwrap();
    assert_eq!(read_to_the_end(&mut client(&proxy)), (b"first".to_vec(), None));
    proxy.retarget(second);
    assert_eq!(read_to_the_end(&mut client(&proxy)), (b"second".to_vec(), None));
    assert_eq!(proxy.totals().connections, 2);
}

#[test]
fn a_dead_upstream_resets_the_client() {
    let held = tokio::net::TcpSocket::new_v4().unwrap();
    held.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let gone = held.local_addr().unwrap();
    let proxy = Proxy::start(gone).unwrap();
    assert_eq!(proxy.port(), proxy.addr().port());
    let (got, error) = match TcpStream::connect(proxy.addr()) {
        Ok(mut stream) => {
            stream.set_read_timeout(Some(HANG)).unwrap();
            read_to_the_end(&mut stream)
        }
        Err(e) => (Vec::new(), Some(e.kind())),
    };
    assert_eq!((got, error), (Vec::new(), Some(ErrorKind::ConnectionReset)));
}

#[test]
fn an_upstream_that_resets_resets_the_client() {
    let addr = upstream(|mut stream| {
        stream.write_all(b"bye").unwrap();
        let mut buffer = [0_u8; 1];
        stream.read_exact(&mut buffer).unwrap();
        socket_reset(stream);
    });
    let proxy = Proxy::start(addr).unwrap();
    let mut stream = client(&proxy);
    assert_eq!(read_some(&mut stream, 3), b"bye");
    stream.write_all(b"x").unwrap();
    assert_eq!(read_to_the_end(&mut stream), (Vec::new(), Some(ErrorKind::ConnectionReset)));
}

fn socket_reset(stream: TcpStream) {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        stream.set_nonblocking(true).unwrap();
        tokio::net::TcpStream::from_std(stream).unwrap().set_zero_linger().unwrap();
    });
}

fn our_listeners_on(at: SocketAddr) -> HashSet<String> {
    let ours: HashSet<String> = fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|entry| fs::read_link(entry.ok()?.path()).ok())
        .filter_map(|link| Some(link.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.to_owned()))
        .collect();
    let port = format!("{:04X}", at.port());
    fs::read_to_string("/proc/self/net/tcp")
        .unwrap()
        .lines()
        .skip(1)
        .filter_map(|row| {
            let fields: Vec<&str> = row.split_whitespace().collect();
            let listens = fields[1].rsplit(':').next() == Some(port.as_str()) && fields[3] == "0A";
            (listens && ours.contains(fields[9])).then(|| fields[9].to_owned())
        })
        .collect()
}

#[test]
fn dropping_the_proxy_closes_its_connections_and_its_port() {
    let (addr, hears) = sender(10);
    let proxy = Proxy::start(addr).unwrap();
    let at = proxy.addr();
    let mut stream = client(&proxy);
    assert!(read_some(&mut stream, 10) == pattern(10));
    let listener = our_listeners_on(at);
    assert_eq!(listener.len(), 1);
    drop(proxy);
    assert!(our_listeners_on(at).is_disjoint(&listener));
    let (got, _) = read_to_the_end(&mut stream);
    assert_eq!(got, b"");
    assert_eq!(hears.recv_timeout(HANG).unwrap(), b"");
}

#[test]
fn a_dropped_proxy_has_closed_its_port_by_the_time_drop_returns() {
    let upstream = echo();
    for _ in 0..50 {
        let proxy = Proxy::start(upstream).unwrap();
        let at = proxy.addr();
        let listener = our_listeners_on(at);
        assert_eq!(listener.len(), 1);
        drop(proxy);
        assert!(our_listeners_on(at).is_disjoint(&listener));
    }
}

#[test]
fn a_wait_gives_up_when_nothing_trips_for_its_whole_limit() {
    let proxy = Proxy::start(echo()).unwrap();
    assert!(!proxy.wait_tripped(1, Duration::from_millis(200)));
    assert!(proxy.wait(Duration::ZERO, |t| *t == Totals::default()));
}

#[tokio::test]
async fn an_awaited_condition_ends_once_the_totals_meet_it_and_not_before() {
    let proxy = Proxy::start(echo()).unwrap();
    proxy.arm(Fault { side: Side::ToServer, after: 0, action: Action::Stall, every: false });
    let mut client = TcpStream::connect(proxy.addr()).unwrap();
    let mut tripped = std::pin::pin!(proxy.until(|t| t.tripped == 1));
    tokio::select! {
        biased;
        () = &mut tripped => panic!("nothing was sent yet"),
        () = tokio::task::yield_now() => {}
    }
    client.write_all(b"held").unwrap();
    tokio::time::timeout(HANG, tripped).await.unwrap();
    assert_eq!(proxy.totals().tripped, 1);
}
