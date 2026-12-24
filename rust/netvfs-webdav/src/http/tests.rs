// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(clippy::arithmetic_side_effects, reason = "tests")]
use super::*;
use crate::backend::MAX_ERROR_BODY;
use crate::fake::{CA, Cert, Fake, acceptor};
use crate::testwait::eventually;
use http::StatusCode;
use netvfs_tls::Anchors;
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;

const LONG: Duration = Duration::from_secs(20);

fn http_to(addr: SocketAddr, request_timeout: Duration, stale_after: Duration) -> Http {
    let mut store = RootCertStore::empty();
    store.add(CertificateDer::from(CA.to_vec())).unwrap();
    let tls = Tls::new("localhost", &[ALPN], &Anchors::Custom(Arc::new(store))).unwrap();
    let target = Target {
        host: "localhost".into(),
        port: addr.port(),
        connect_timeout: LONG,
        request_timeout,
        stale_after,
    };
    Http::new(tls, target).unwrap()
}

#[tokio::test(start_paused = true)]
async fn name_lookup_uses_the_connect_timeout() {
    let mut http = http_to("127.0.0.1:443".parse().unwrap(), LONG, STALE_AFTER);
    let stalled = http.open_with(async |_, _| std::future::pending().await);
    let e = tokio::time::timeout(LONG * 2, stalled).await.unwrap().unwrap_err();
    assert_eq!(e.name, ErrorName::Timeout);
}

fn connections(fake: &Fake) -> usize {
    fake.state.lock().unwrap().connections
}

async fn round_trip(http: &mut Http, req: Req) -> StatusCode {
    let (head, body) = http.send(req).await.unwrap().into_parts();
    http.discard(body, MAX_ERROR_BODY).await;
    head.status
}

fn options() -> Req {
    Req::new(Method::OPTIONS, b"/".to_vec())
}

fn stream_put(path: &[u8]) -> Req {
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(Bytes::from_static(b"data")).unwrap();
    Req::new(Method::PUT, path.to_vec()).body(Body::Stream(rx, Some(4)))
}

#[tokio::test]
async fn only_reads_go_on_a_connection_idle_past_stale_after() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = http_to(fake.addr, LONG, Duration::ZERO);
    round_trip(&mut http, options()).await;
    for method in ["GET", "HEAD", "OPTIONS", "PROPFIND", "SEARCH"] {
        round_trip(&mut http, Req::new(Method::from_bytes(method.as_bytes()).unwrap(), b"/".to_vec())).await;
        assert_eq!(connections(&fake), 1, "{method} goes on an idle connection");
    }
    for (n, method) in ["PUT", "DELETE", "MKCOL", "MOVE", "COPY", "PROPPATCH"].into_iter().enumerate() {
        round_trip(&mut http, Req::new(Method::from_bytes(method.as_bytes()).unwrap(), b"/x".to_vec())).await;
        assert_eq!(connections(&fake), n + 2, "{method} does not");
    }
    assert_eq!(round_trip(&mut http, stream_put(b"/a")).await, StatusCode::CREATED);
    assert_eq!(connections(&fake), 8, "nor a stream");
    let mut http = http_to(fake.addr, LONG, Duration::from_hours(1));
    round_trip(&mut http, options()).await;
    assert_eq!(round_trip(&mut http, stream_put(b"/b")).await, StatusCode::CREATED);
    assert_eq!(connections(&fake), 9, "a stream goes on a connection idle shorter than stale_after");
}

#[tokio::test]
async fn empty_bodies_have_a_length_except_on_get_and_options() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = http_to(fake.addr, LONG, STALE_AFTER);
    for method in [Method::GET, Method::OPTIONS, Method::DELETE] {
        round_trip(&mut http, Req::new(method, b"/".to_vec())).await;
    }
    let lengths: Vec<_> = fake.seen().iter().map(|s| s.headers.get(CONTENT_LENGTH).cloned()).collect();
    assert_eq!(lengths, [None, None, Some(HeaderValue::from_static("0"))]);
}

#[tokio::test]
async fn error_pages_up_to_64_kib_are_read_to_keep_the_connection() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = http_to(fake.addr, LONG, STALE_AFTER);
    round_trip(&mut http, options()).await;
    for (size, kept) in [(65_536, true), (65_537, false)] {
        let before = connections(&fake);
        fake.with(|s| s.canned.push((Method::GET, StatusCode::FORBIDDEN, vec![], "x".repeat(size).into())));
        assert_eq!(round_trip(&mut http, Req::new(Method::GET, b"/".to_vec())).await, StatusCode::FORBIDDEN);
        round_trip(&mut http, options()).await;
        assert_eq!(connections(&fake) == before, kept, "{size} bytes");
    }
}

#[tokio::test]
async fn an_error_page_keeps_its_first_4_kib_and_the_connection() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = http_to(fake.addr, LONG, STALE_AFTER);
    round_trip(&mut http, options()).await;
    let before = connections(&fake);
    let page: String = (0..60_000).map(|i| char::from(b'a' + u8::try_from(i % 26).unwrap())).collect();
    fake.with(|s| s.canned.push((Method::GET, StatusCode::BAD_REQUEST, vec![], page.clone().into())));
    let (head, body) = http.send(Req::new(Method::GET, b"/".to_vec())).await.unwrap().into_parts();
    assert_eq!(head.status, StatusCode::BAD_REQUEST);
    assert_eq!(http.error_page(body, MAX_ERROR_BODY).await, page.as_bytes()[..ERROR_PAGE_KEPT]);
    round_trip(&mut http, options()).await;
    assert_eq!(connections(&fake), before);
    fake.with(|s| s.canned.push((Method::GET, StatusCode::BAD_REQUEST, vec![], "short page".into())));
    let (_, body) = http.send(Req::new(Method::GET, b"/".to_vec())).await.unwrap().into_parts();
    assert_eq!(http.error_page(body, MAX_ERROR_BODY).await, b"short page");
}

const CAP: usize = 1024 * 1024;

async fn read_body(http: &mut Http, cap: usize) -> Result<Vec<u8>, Status> {
    let (_, body) = http.send(Req::new(Method::GET, b"/".to_vec())).await?.into_parts();
    let mut reader = BodyReader::new(http, body, cap);
    let mut out = Vec::new();
    let read = reader.read_to_end(&mut out).await.map(|_| out).map_err(|e| Status::internal(e.to_string()));
    reader.finish(read)
}

#[tokio::test]
async fn a_body_up_to_its_cap_is_read_whole_and_keeps_the_connection() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = http_to(fake.addr, LONG, STALE_AFTER);
    round_trip(&mut http, options()).await;
    fake.with(|s| s.canned.push((Method::GET, StatusCode::OK, vec![], "x".repeat(CAP).into())));
    assert_eq!(read_body(&mut http, CAP).await.unwrap().len(), CAP);
    round_trip(&mut http, options()).await;
    assert_eq!(connections(&fake), 1);
}

#[tokio::test]
async fn a_body_one_byte_over_its_cap_is_too_large_and_drops_the_connection() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = http_to(fake.addr, LONG, STALE_AFTER);
    fake.with(|s| s.canned.push((Method::GET, StatusCode::OK, vec![], "x".repeat(CAP + 1).into())));
    let e = read_body(&mut http, CAP).await.unwrap_err();
    assert_eq!((e.name, e.detail.as_str()), (ErrorName::ProtocolError, "more than 1048576 bytes"));
    round_trip(&mut http, options()).await;
    assert_eq!(connections(&fake), 2);
}

#[tokio::test]
async fn a_body_left_unread_drops_the_connection() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = http_to(fake.addr, LONG, STALE_AFTER);
    fake.with(|s| s.canned.push((Method::GET, StatusCode::OK, vec![], "unread".into())));
    let (_, body) = http.send(Req::new(Method::GET, b"/".to_vec())).await.unwrap().into_parts();
    BodyReader::new(&mut http, body, CAP).finish(Ok(())).unwrap();
    round_trip(&mut http, options()).await;
    assert_eq!(connections(&fake), 2);
}

async fn trickled(parts: Vec<&'static [u8]>, gap: Duration, request_timeout: Duration) -> Http {
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    let (sender, conn) = http1::handshake::<_, Outgoing>(TokioIo::new(client)).await.unwrap();
    let task = tokio::spawn(async move { drop(conn.await) }).abort_handle();
    tokio::spawn(async move {
        let mut head = Vec::new();
        let mut buf = vec![0u8; 4096];
        while !head.ends_with(b"\r\n\r\n") {
            let got = server.read(&mut buf).await.unwrap();
            head.extend_from_slice(&buf[..got]);
        }
        for part in parts {
            server.write_all(part).await.unwrap();
            tokio::time::sleep(gap).await;
        }
        while server.read(&mut buf).await.is_ok_and(|got| got > 0) {}
    });
    let mut http = http_to(SocketAddr::from((Ipv4Addr::LOCALHOST, 9)), request_timeout, STALE_AFTER);
    http.conn = Some(Conn::new(sender, task));
    http
}

#[test]
fn connection_close_in_any_case_or_list_ends_the_connection() {
    let with = |values: &[&'static str]| {
        let mut b = Response::builder();
        for v in values {
            b = b.header(CONNECTION, *v);
        }
        ends_connection(&b.body(()).unwrap())
    };
    assert!(
        with(&["close"]) && with(&["Close"]) && with(&["keep-alive, CLOSE"]) && with(&["upgrade", "close"])
    );
    assert!(!with(&[]) && !with(&["keep-alive"]) && !with(&["closed"]));
}

#[tokio::test]
async fn an_answer_that_says_connection_close_is_the_connections_last_use() {
    for (head, last) in [
        (&b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"[..], false),
        (b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok", true),
    ] {
        let mut http = trickled(vec![head], Duration::ZERO, LONG).await;
        assert_eq!(read_body(&mut http, CAP).await.unwrap(), b"ok");
        assert_eq!(http.conn.as_ref().map(|c| c.last), Some(last), "{}", String::from_utf8_lossy(head));
    }
}

#[tokio::test]
async fn a_connection_at_its_last_use_carries_no_more_requests() {
    let mut http = trickled(Vec::new(), Duration::ZERO, LONG).await;
    assert!(http.usable(false) && http.usable(true));
    http.conn.as_mut().unwrap().last = true;
    assert!(!http.usable(false) && !http.usable(true));
}

const TRICKLE: &[&[u8]] = &[b"HTTP/1.1 200 OK\r\ncontent-length: 12\r\n\r\nabcd", b"efgh", b"ijkl"];

#[tokio::test(start_paused = true)]
async fn a_body_whose_every_chunk_comes_in_time_is_read_however_long_it_takes() {
    let mut http = trickled(TRICKLE.to_vec(), Duration::from_secs(40), Duration::from_mins(1)).await;
    assert_eq!(read_body(&mut http, CAP).await.unwrap(), b"abcdefghijkl");
}

#[tokio::test(start_paused = true)]
async fn a_body_that_stalls_times_out_and_drops_the_connection() {
    let mut http = trickled(TRICKLE.to_vec(), Duration::from_mins(2), Duration::from_mins(1)).await;
    assert_eq!(read_body(&mut http, CAP).await.unwrap_err().name, ErrorName::Timeout);
    assert!(http.conn.is_none());
}

#[tokio::test]
async fn a_body_cut_short_is_a_lost_connection() {
    let (addr, _) =
        scripted(vec![(vec![b"HTTP/1.1 200 OK\r\ncontent-length: 12\r\n\r\nabcd"], Then::Close)]).await;
    let mut http = http_to(addr, LONG, STALE_AFTER);
    assert_eq!(read_body(&mut http, CAP).await.unwrap_err().name, ErrorName::ConnectionLost);
    assert!(http.conn.is_none());
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Then {
    Close,
    AwaitClose,
}

async fn scripted(script: Vec<(Vec<&'static [u8]>, Then)>) -> (SocketAddr, mpsc::UnboundedReceiver<usize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (closed, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        for (n, (answers, then)) in script.into_iter().enumerate() {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor(Cert::Trusted).accept(tcp).await.unwrap();
            let mut buf = vec![0u8; 4096];
            for answer in answers {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let got = tls.read(&mut buf).await.unwrap();
                    assert!(got > 0, "the client closed before its request");
                    head.extend_from_slice(&buf[..got]);
                }
                tls.write_all(answer).await.unwrap();
                tls.flush().await.unwrap();
            }
            if then == Then::AwaitClose {
                while tls.read(&mut buf).await.is_ok_and(|got| got > 0) {}
                closed.send(n).unwrap();
            }
        }
    });
    (addr, rx)
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";

#[tokio::test]
async fn an_answer_cut_short_on_a_reused_connection_is_sent_again() {
    let (addr, _) =
        scripted(vec![(vec![OK, b"HTTP/1.1 200 OK\r\n"], Then::Close), (vec![OK], Then::Close)]).await;
    let mut http = http_to(addr, LONG, STALE_AFTER);
    assert_eq!(round_trip(&mut http, options()).await, StatusCode::OK);
    assert_eq!(round_trip(&mut http, options()).await, StatusCode::OK);
}

#[tokio::test]
async fn a_garbled_answer_is_not_sent_again() {
    let (addr, _) =
        scripted(vec![(vec![OK, b"garbage\r\n\r\n"], Then::Close), (vec![OK], Then::Close)]).await;
    let mut http = http_to(addr, LONG, STALE_AFTER);
    assert_eq!(round_trip(&mut http, options()).await, StatusCode::OK);
    assert_eq!(http.send(options()).await.unwrap_err().name, ErrorName::ConnectionLost);
}

#[tokio::test]
async fn a_request_that_times_out_closes_its_connection() {
    let (addr, mut closed) = scripted(vec![(vec![OK], Then::AwaitClose)]).await;
    let mut http = http_to(addr, Duration::from_millis(100), STALE_AFTER);
    round_trip(&mut http, options()).await;
    let started = http.send(options());
    assert_eq!(started.await.unwrap_err().name, ErrorName::Timeout);
    let seen = tokio::time::timeout(LONG, closed.recv()).await;
    assert_eq!(seen.ok().flatten(), Some(0));
}

#[tokio::test]
async fn closed_and_canceled_count_as_dropped_unanswered() {
    let (client, _server) = tokio::io::duplex(64);
    let (mut sender, conn) = http1::handshake::<_, Outgoing>(TokioIo::new(client)).await.unwrap();
    drop(conn);
    let e = std::future::poll_fn(|cx| sender.poll_ready(cx)).await.unwrap_err();
    assert!(e.is_closed() && !e.is_canceled() && !e.is_incomplete_message(), "{e:?}");
    assert!(dropped_unanswered(&e));
    let e = sender
        .send_request(Request::new(Outgoing::new(Body::Empty, HandedOver::now(true))))
        .await
        .unwrap_err();
    assert!(e.is_canceled() && !e.is_closed() && !e.is_incomplete_message(), "{e:?}");
    assert!(dropped_unanswered(&e));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Upload {
    Answered,
    AnsweredAfter(Duration),
    Unanswered,
    Unread,
}

async fn created_after_stall(io: &mut DuplexStream, wait: Duration) {
    tokio::time::sleep(wait).await;
    io.write_all(b"HTTP/1.1 201 Created\r\ncontent-length: 0\r\n\r\n").await.unwrap();
}

async fn upload_to(server: Upload, body_len: usize, request_timeout: Duration) -> Http {
    let (client, mut io) = tokio::io::duplex(1024);
    let (sender, conn) = http1::handshake::<_, Outgoing>(TokioIo::new(client)).await.unwrap();
    let task = tokio::spawn(async move { drop(conn.await) }).abort_handle();
    tokio::spawn(async move {
        let mut seen = Vec::new();
        let mut buf = vec![0u8; 4096];
        let head_end = loop {
            if let Some(at) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            let got = io.read(&mut buf).await.unwrap();
            assert!(got > 0, "the client closed before its request");
            seen.extend_from_slice(&buf[..got]);
        };
        if server == Upload::Unread {
            std::future::pending::<()>().await;
        }
        while seen.len() < head_end + body_len {
            let got = io.read(&mut buf).await.unwrap();
            assert!(got > 0, "the client closed before its body ended");
            seen.extend_from_slice(&buf[..got]);
        }
        match server {
            Upload::Answered => created_after_stall(&mut io, Duration::ZERO).await,
            Upload::AnsweredAfter(wait) => created_after_stall(&mut io, wait).await,
            Upload::Unanswered | Upload::Unread => {}
        }
        while io.read(&mut buf).await.is_ok_and(|got| got > 0) {}
    });
    let mut http = http_to(SocketAddr::from((Ipv4Addr::LOCALHOST, 9)), request_timeout, STALE_AFTER);
    http.conn = Some(Conn::new(sender, task));
    http
}

fn paced(gaps: &[Duration], chunk: &'static [u8]) -> (Req, usize) {
    let (tx, rx) = mpsc::channel(1);
    let gaps = gaps.to_vec();
    let len = gaps.len() * chunk.len();
    tokio::spawn(async move {
        for gap in gaps {
            tokio::time::sleep(gap).await;
            if tx.send(Bytes::from_static(chunk)).await.is_err() {
                return;
            }
        }
    });
    (Req::new(Method::PUT, b"/up".to_vec()).body(Body::Stream(rx, Some(len as u64))), len)
}

const GAP: Duration = Duration::from_secs(40);

#[tokio::test(start_paused = true)]
async fn an_upload_whose_every_chunk_is_taken_in_time_finishes_however_long_it_takes() {
    let (put, len) = paced(&[GAP; 4], b"data");
    let mut http = upload_to(Upload::Answered, len, Duration::from_mins(1)).await;
    assert_eq!(round_trip(&mut http, put).await, StatusCode::CREATED);
}

#[tokio::test(start_paused = true)]
async fn an_upload_with_one_gap_over_the_request_timeout_times_out_and_drops_the_connection() {
    let (put, len) = paced(&[GAP, GAP, Duration::from_secs(90), GAP], b"data");
    let mut http = upload_to(Upload::Answered, len, Duration::from_mins(1)).await;
    assert_eq!(http.send(put).await.unwrap_err().name, ErrorName::Timeout);
    assert!(http.conn.is_none());
}

#[tokio::test(start_paused = true)]
async fn an_upload_the_server_never_answers_times_out() {
    let (put, len) = paced(&[GAP; 4], b"data");
    let mut http = upload_to(Upload::Unanswered, len, Duration::from_mins(1)).await;
    assert_eq!(http.send(put).await.unwrap_err().name, ErrorName::Timeout);
}

async fn answered_after(wait: Duration, patience: Duration) -> Result<StatusCode, ErrorName> {
    let head = b"HTTP/1.1 201 Created\r\ncontent-length: 0\r\n\r\n";
    let mut http = trickled(vec![b"", head], wait, Duration::from_mins(1)).await;
    let req = Req::new(Method::from_bytes(b"MOVE").unwrap(), b"/f".to_vec()).patience(patience);
    http.send(req).await.map(|a| a.status()).map_err(|e| e.name)
}

#[tokio::test(start_paused = true)]
async fn a_request_with_patience_waits_that_much_longer_for_its_answer() {
    let (late, patience) = (Duration::from_secs(90), Duration::from_secs(40));
    assert_eq!(answered_after(late, patience).await, Ok(StatusCode::CREATED));
    assert_eq!(answered_after(late, Duration::ZERO).await, Err(ErrorName::Timeout));
    assert_eq!(answered_after(Duration::from_secs(110), patience).await, Err(ErrorName::Timeout));
}

async fn upload_answered_after(gap: Duration, wait: Duration, sized: bool) -> Result<StatusCode, ErrorName> {
    let (put, len) = paced(&[gap; 2], b"data");
    let (put, len) = if sized { (put, len) } else { (unsized_body(put), len + 2 * 5 + 5) };
    let mut http = upload_to(Upload::AnsweredAfter(wait), len, Duration::from_mins(1)).await;
    let patience = Duration::from_secs(40);
    http.send(put.patience(patience)).await.map(|a| a.status()).map_err(|e| e.name)
}

fn unsized_body(mut put: Req) -> Req {
    if let Body::Stream(_, size) = &mut put.body {
        *size = None;
    }
    put
}

#[tokio::test(start_paused = true)]
async fn an_uploads_patience_counts_only_once_its_whole_body_is_on_its_way() {
    for sized in [true, false] {
        let after = async |gap, wait| {
            upload_answered_after(Duration::from_secs(gap), Duration::from_secs(wait), sized).await
        };
        assert_eq!(after(1, 90).await, Ok(StatusCode::CREATED), "{sized}");
        assert_eq!(after(1, 110).await, Err(ErrorName::Timeout), "{sized}");
        assert_eq!(after(90, 1).await, Err(ErrorName::Timeout), "{sized}: a gap in the body");
    }
}

#[tokio::test]
async fn a_call_cut_before_its_answer_closes_the_connection_to_a_stalled_server() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (asked, mut heard) = mpsc::channel(1);
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor(Cert::Trusted).accept(tcp).await.unwrap();
        let mut start = [0u8; 4];
        tls.read_exact(&mut start).await.unwrap();
        asked.send(()).await.unwrap();
        tls
    });
    let mut http = http_to(addr, LONG, STALE_AFTER);
    http.open().await.unwrap();
    let task = http.conn.as_ref().unwrap().task.clone();
    let (tx, rx) = mpsc::channel(1);
    let put = Req::new(Method::PUT, b"/up".to_vec()).body(Body::Stream(rx, None));
    let feed = async { while tx.send(Bytes::from_static(&BLOCK)).await.is_ok() {} };
    tokio::select! {
        _ = http.send(put) => panic!("answered"),
        () = feed => panic!("the body was dropped"),
        _ = heard.recv() => {}
    }
    assert!(http.conn.is_none());
    eventually("the connection's task ends", || task.is_finished()).await;
    drop(server.await.unwrap());
}

static BLOCK: [u8; 64 * 1024] = [0; 64 * 1024];

#[tokio::test(start_paused = true)]
async fn an_upload_the_server_stops_reading_times_out() {
    let (put, len) = paced(&[Duration::ZERO; 64], &BLOCK);
    let mut http = upload_to(Upload::Unread, len, Duration::from_mins(1)).await;
    assert_eq!(http.send(put).await.unwrap_err().name, ErrorName::Timeout);
}

fn cookie_sent(fake: &Fake) -> Option<String> {
    fake.seen().last().and_then(|s| s.headers.get(COOKIE)).map(|v| v.to_str().unwrap().to_owned())
}

#[tokio::test]
async fn the_servers_cookies_go_back_on_later_requests_and_on_new_connections() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = http_to(fake.addr, LONG, STALE_AFTER);
    fake.with(|s| {
        s.canned.push((
            Method::OPTIONS,
            StatusCode::OK,
            vec![("set-cookie", "oc1=s1; path=/; secure; HttpOnly"), ("set-cookie", "nc_token=t; path=/")],
            "".into(),
        ));
    });
    round_trip(&mut http, options()).await;
    assert_eq!(cookie_sent(&fake), None);
    round_trip(&mut http, options()).await;
    assert_eq!(cookie_sent(&fake).as_deref(), Some("oc1=s1; nc_token=t"));
    http.close();
    round_trip(&mut http, Req::new(Method::DELETE, b"/x".to_vec())).await;
    assert_eq!(cookie_sent(&fake).as_deref(), Some("oc1=s1; nc_token=t"));
    assert_eq!(connections(&fake), 2);
}

#[tokio::test]
async fn a_401_drops_every_cookie_and_keeps_none_it_sets() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = http_to(fake.addr, LONG, STALE_AFTER);
    fake.with(|s| {
        s.canned.push((Method::OPTIONS, StatusCode::OK, vec![("set-cookie", "oc1=s1")], "".into()));
        s.canned.push((Method::GET, StatusCode::UNAUTHORIZED, vec![("set-cookie", "oc1=s2")], "".into()));
    });
    round_trip(&mut http, options()).await;
    assert_eq!(round_trip(&mut http, Req::new(Method::GET, b"/".to_vec())).await, StatusCode::UNAUTHORIZED);
    assert_eq!(cookie_sent(&fake).as_deref(), Some("oc1=s1"));
    round_trip(&mut http, options()).await;
    assert_eq!(cookie_sent(&fake), None);
}

#[tokio::test]
async fn new_credentials_drop_the_cookies() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = http_to(fake.addr, LONG, STALE_AFTER);
    fake.with(|s| {
        s.canned.push((Method::OPTIONS, StatusCode::OK, vec![("set-cookie", "oc1=s1")], "".into()));
    });
    round_trip(&mut http, options()).await;
    http.set_auth(HeaderValue::from_static("Basic b3RoZXI6dXNlcg=="));
    round_trip(&mut http, options()).await;
    assert_eq!(cookie_sent(&fake), None);
}

fn signed_in_fake_http(fake: &Fake) -> Http {
    let mut http = http_to(fake.addr, LONG, STALE_AFTER);
    http.set_auth(HeaderValue::from_static("Basic dTpw"));
    fake.with(|s| {
        s.auth = Some("Basic dTpw".into());
        s.session = Some("sid=1");
    });
    http
}

fn sent(fake: &Fake) -> Vec<(String, bool, Option<String>)> {
    fake.seen()
        .iter()
        .map(|s| {
            let cookie = s.headers.get(COOKIE).map(|v| v.to_str().unwrap().to_owned());
            (s.method.to_string(), s.headers.contains_key(AUTHORIZATION), cookie)
        })
        .collect()
}

fn with_auth(method: &str, cookie: Option<&str>) -> (String, bool, Option<String>) {
    (method.to_owned(), true, cookie.map(str::to_owned))
}

fn on_cookie(method: &str) -> (String, bool, Option<String>) {
    (method.to_owned(), false, Some("sid=1".to_owned()))
}

#[tokio::test]
async fn once_the_server_took_its_cookie_with_the_credentials_the_cookie_alone_goes() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = signed_in_fake_http(&fake);
    for _ in 0..3 {
        assert_eq!(round_trip(&mut http, options()).await, StatusCode::OK);
    }
    assert_eq!(round_trip(&mut http, Req::new(Method::DELETE, b"/x".to_vec())).await, StatusCode::NOT_FOUND);
    assert_eq!(
        sent(&fake),
        [
            with_auth("OPTIONS", None),
            with_auth("OPTIONS", Some("sid=1")),
            on_cookie("OPTIONS"),
            on_cookie("DELETE")
        ]
    );
}

#[tokio::test]
async fn a_request_the_cookie_alone_gets_refused_goes_once_more_with_the_credentials_which_go_along_from_then_on()
 {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = signed_in_fake_http(&fake);
    round_trip(&mut http, options()).await;
    round_trip(&mut http, options()).await;
    fake.with(|s| s.session = Some("sid=2"));
    fake.clear_seen();
    assert_eq!(round_trip(&mut http, Req::new(Method::DELETE, b"/x".to_vec())).await, StatusCode::NOT_FOUND);
    round_trip(&mut http, options()).await;
    round_trip(&mut http, options()).await;
    assert_eq!(
        sent(&fake),
        [
            on_cookie("DELETE"),
            with_auth("DELETE", None),
            with_auth("OPTIONS", Some("sid=2")),
            with_auth("OPTIONS", Some("sid=2"))
        ]
    );
}

#[tokio::test]
async fn a_streamed_body_goes_on_the_cookie_alone_only_once_it_passed_on_that_connection() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = signed_in_fake_http(&fake);
    round_trip(&mut http, options()).await;
    round_trip(&mut http, options()).await;
    http.close();
    fake.clear_seen();
    round_trip(&mut http, stream_put(b"/a")).await;
    round_trip(&mut http, stream_put(b"/b")).await;
    assert_eq!(sent(&fake), [with_auth("PUT", Some("sid=1")), on_cookie("PUT")]);
}

#[tokio::test]
async fn a_streamed_body_the_cookie_alone_gets_refused_is_unauthorized_and_goes_once() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = signed_in_fake_http(&fake);
    round_trip(&mut http, options()).await;
    round_trip(&mut http, options()).await;
    fake.with(|s| s.session = Some("sid=2"));
    fake.clear_seen();
    assert_eq!(round_trip(&mut http, stream_put(b"/a")).await, StatusCode::UNAUTHORIZED);
    assert_eq!(sent(&fake), [on_cookie("PUT")]);
    assert!(fake.state.lock().unwrap().tree.keys().all(|k| !k.ends_with(b"a")));
}

#[tokio::test]
async fn a_refused_requests_error_page_up_to_64_kib_keeps_the_connection_for_the_second_try() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = signed_in_fake_http(&fake);
    round_trip(&mut http, options()).await;
    round_trip(&mut http, options()).await;
    fake.with(|s| {
        s.canned.push((Method::DELETE, StatusCode::UNAUTHORIZED, vec![], Bytes::from(vec![b'x'; 60 * 1024])));
    });
    assert_eq!(round_trip(&mut http, Req::new(Method::DELETE, b"/x".to_vec())).await, StatusCode::NOT_FOUND);
    assert_eq!(connections(&fake), 1);
}

#[tokio::test]
async fn cookies_that_all_expired_are_signed_out_and_new_ones_go_along_with_the_credentials() {
    let fake = Fake::start(Cert::Trusted).await;
    let mut http = signed_in_fake_http(&fake);
    round_trip(&mut http, options()).await;
    round_trip(&mut http, options()).await;
    fake.with(|s| {
        s.session = None;
        s.canned.push((Method::OPTIONS, StatusCode::OK, vec![("set-cookie", "sid=1; Max-Age=0")], "".into()));
    });
    round_trip(&mut http, options()).await;
    fake.with(|s| s.session = Some("sid=2"));
    fake.clear_seen();
    round_trip(&mut http, options()).await;
    round_trip(&mut http, options()).await;
    assert_eq!(sent(&fake), [with_auth("OPTIONS", None), with_auth("OPTIONS", Some("sid=2"))]);
}
