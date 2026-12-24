// SPDX-License-Identifier: LGPL-2.1-or-later
//! The control connection (explicit TLS: `AUTH TLS` on the plain greeting, RFC 4217) and its protected data
//! connections (`EPSV`, RFC 2428; TLS 1.3, resuming the control connection's session as servers demand).

use crate::reply::{self, Reply, lost};
use netvfs_tls::{Client as Tls, TlsStream};
use netvfs_vfs::{CancelToken, ErrorName, Status, Zeroizing};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// Where to connect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Name or address, no brackets.
    pub host: String,
    /// Control port.
    pub port: u16,
    /// For TCP and TLS set-up.
    pub connect_timeout: Duration,
    /// For each reply and each data read or write.
    pub request_timeout: Duration,
}

const EPSV_TRIES: usize = 3;
const PROBE_EVERY: Duration = Duration::from_mins(1);

/// A protected data connection.
pub type Data = TlsStream<TcpStream>;

/// A path argument: protocol bytes without line breaks, NUL or Telnet IAC; empty is `.`, the login folder.
///
/// # Errors
/// `InvalidName` for a byte a command line cannot carry.
pub fn arg(path: &[u8]) -> Result<&[u8], Status> {
    if path.iter().any(|b| matches!(b, b'\r' | b'\n' | 0 | 0xff)) {
        return Err(Status::invalid_name("FTP cannot carry this name"));
    }
    Ok(if path.is_empty() { b"." } else { path })
}

async fn timed<T>(
    limit: Duration,
    what: &str,
    work: impl Future<Output = Result<T, Status>>,
) -> Result<T, Status> {
    tokio::time::timeout(limit, work).await.map_err(|_elapsed| {
        Status::new(ErrorName::Timeout, format!("The server did not answer in time ({what})"))
    })?
}

async fn send(w: &mut (impl AsyncWrite + Unpin), line: &[u8]) -> Result<(), Status> {
    let mut out = Zeroizing::new(Vec::with_capacity(line.len().saturating_add(2)));
    out.extend_from_slice(line);
    out.extend_from_slice(b"\r\n");
    w.write_all(&out).await.map_err(|e| lost(&e.to_string()))?;
    w.flush().await.map_err(|e| lost(&e.to_string()))
}

async fn greeting(r: &mut (impl AsyncBufRead + Unpin)) -> Result<(), Status> {
    loop {
        let r = reply::read(r).await?;
        match r.code {
            120 => {}
            220 => return Ok(()),
            _ => return Err(reply::error(&r, "Connecting")),
        }
    }
}

async fn owed(r: &mut (impl AsyncBufRead + Unpin), torn: &mut bool) -> Result<Reply, Status> {
    r.fill_buf().await.map_err(|e| lost(&e.to_string()))?;
    *torn = true;
    let reply = reply::read(r).await?;
    *torn = reply.code == 421;
    Ok(reply)
}

#[derive(Debug)]
enum Unfinished {
    Abort(Data),
    Close(Data),
}

/// A signed-out control connection, TLS from `AUTH TLS` on.
#[derive(Debug)]
pub struct Session {
    ctrl: BufReader<Data>,
    tls: Tls,
    peer: SocketAddr,
    target: Target,
    pending: u32,
    torn: bool,
    unfinished: Option<Box<Unfinished>>,
    login_folder: Option<Vec<u8>>,
    elsewhere: bool,
}

impl Session {
    /// Connects, reads the greeting, switches to TLS.
    ///
    /// # Errors
    /// Network and TLS errors; `SecurityPolicy` when the server refuses `AUTH TLS`.
    pub async fn open(tls: Tls, target: Target) -> Result<Self, Status> {
        let limit = target.connect_timeout;
        let (stream, peer) = timed(limit, "connecting", async {
            let addrs = netvfs_tls::resolve(&target.host, target.port).await?;
            let tcp = netvfs_tls::connect_tcp(&addrs, limit).await?;
            netvfs_tls::keep_alive(&tcp, PROBE_EVERY)?;
            let peer = tcp.peer_addr().map_err(|e| lost(&e.to_string()))?;
            let mut plain = BufReader::new(tcp);
            greeting(&mut plain).await?;
            send(plain.get_mut(), b"AUTH TLS").await?;
            let auth = reply::read(&mut plain).await?;
            if auth.code != 234 {
                return Err(Status::new(ErrorName::SecurityPolicy, "The server does not offer FTP over TLS")
                    .with_detail(auth.text()));
            }
            if !plain.buffer().is_empty() {
                return Err(Status::new(
                    ErrorName::ProtocolError,
                    "The server sent data before the TLS handshake",
                ));
            }
            Ok((tls.handshake(plain.into_inner(), limit).await?, peer))
        })
        .await?;
        Ok(Self {
            ctrl: BufReader::new(stream),
            tls,
            peer,
            target,
            pending: 0,
            torn: false,
            unfinished: None,
            login_folder: None,
            elsewhere: false,
        })
    }

    /// The TLS client: its last certificate and pin policy.
    #[must_use]
    pub const fn tls(&self) -> &Tls {
        &self.tls
    }

    /// Sends `line`, returns the reply.
    ///
    /// # Errors
    /// `ConnectionLost` on a torn or failed connection; `Timeout`; reply errors.
    pub async fn cmd(&mut self, line: &[u8]) -> Result<Reply, Status> {
        self.ready().await?;
        self.exchange(line).await
    }

    async fn ready(&mut self) -> Result<(), Status> {
        self.settle().await;
        if !self.elsewhere {
            return Ok(());
        }
        let back = [b"CWD ", self.login_folder.as_deref().unwrap_or(b".")].concat();
        if self.exchange(&back).await?.class() != 2 {
            self.torn = true;
            return Err(lost("the login folder cannot be entered again"));
        }
        self.elsewhere = false;
        Ok(())
    }

    /// Whether `change` (`CWD <path>`) enters a folder; `false` where `PWD` does not name the login folder. The
    /// next command first goes back to the login folder, also when this call was dropped.
    ///
    /// # Errors
    /// As `cmd`.
    pub async fn enters(&mut self, change: &[u8]) -> Result<bool, Status> {
        if self.login_folder.is_none() {
            self.login_folder = quoted_folder(&self.cmd(b"PWD").await?);
            if self.login_folder.is_none() {
                return Ok(false);
            }
        }
        self.ready().await?;
        self.elsewhere = true;
        self.elsewhere = self.exchange(change).await?.class() == 2;
        Ok(self.elsewhere)
    }

    async fn exchange(&mut self, line: &[u8]) -> Result<Reply, Status> {
        while self.pending > 0 {
            self.next().await?;
        }
        if self.torn {
            return Err(lost("an earlier command did not finish"));
        }
        self.torn = true;
        send(self.ctrl.get_mut(), line).await?;
        self.torn = false;
        self.pending = 1;
        self.next().await
    }

    /// `cmd`, then any code but `ok` is the error of `what`.
    ///
    /// # Errors
    /// As `cmd`; the reply's error.
    pub async fn expect(&mut self, line: &[u8], ok: &[u16], what: &str) -> Result<Reply, Status> {
        let r = self.cmd(line).await?;
        if ok.contains(&r.code) { Ok(r) } else { Err(reply::error(&r, what)) }
    }

    /// Whether the control connection is known gone: torn, closed or failed, or the server spoke unasked (`421`); polls once, never waits. Call inside the runtime.
    pub fn closed(&mut self) -> bool {
        if self.torn {
            return true;
        }
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(&mut self.ctrl).poll_fill_buf(&mut cx) {
            Poll::Pending => false,
            Poll::Ready(Ok(buf)) => buf.is_empty() || self.pending == 0,
            Poll::Ready(Err(_)) => true,
        }
    }

    async fn next(&mut self) -> Result<Reply, Status> {
        if self.torn {
            return Err(lost("an earlier command did not finish"));
        }
        let read = owed(&mut self.ctrl, &mut self.torn);
        let r = timed(self.target.request_timeout, "reply", read).await.inspect_err(|_| self.torn = true)?;
        if r.class() != 1 {
            self.pending = self.pending.saturating_sub(1);
        }
        Ok(r)
    }

    /// A data connection for `line` (`MLSD`, `RETR`, `STOR`): `EPSV` (sent again on 425, 3 tries at most), TCP, `REST` if `restart`, `line`, its preliminary reply, TLS.
    ///
    /// # Errors
    /// `Unsupported` without `EPSV`; network and TLS errors; the `EPSV` or `line` reply's error of `what`, the `REST` reply's error of "Reading from an offset".
    pub async fn data(&mut self, line: &[u8], restart: Option<u64>, what: &str) -> Result<Data, Status> {
        let mut epsv = self.cmd(b"EPSV").await?;
        for _ in 1..EPSV_TRIES {
            if epsv.code != 425 {
                break;
            }
            epsv = self.cmd(b"EPSV").await?;
        }
        match epsv.code {
            229 => {}
            500 | 502 => {
                return Err(Status::unsupported("The server does not offer extended passive mode (EPSV)")
                    .with_detail(epsv.text()));
            }
            _ => return Err(reply::error(&epsv, what)),
        }
        let port = epsv_port(&epsv)?;
        let tcp = netvfs_tls::connect_tcp(&[data_addr(self.peer, port)], self.target.connect_timeout).await?;
        if let Some(offset) = restart {
            self.expect(format!("REST {offset}").as_bytes(), &[350], "Reading from an offset").await?;
        }
        let started = self.cmd(line).await?;
        if started.class() != 1 {
            return Err(reply::error(&started, what));
        }
        let stream = self.tls.handshake(tcp, self.target.connect_timeout).await?;
        Ok(stream)
    }

    /// The reply ending a transfer.
    ///
    /// # Errors
    /// `Timeout`, `ConnectionLost`; the reply's error of `what`.
    pub async fn finish(&mut self, what: &str) -> Result<Reply, Status> {
        let r = self.next().await?;
        if r.class() == 2 { Ok(r) } else { Err(reply::error(&r, what)) }
    }

    /// Reads `data` to its end within `cap` bytes, then the reply ending the transfer; both.
    ///
    /// # Errors
    /// `ProtocolError` past `cap`; transfer errors.
    pub async fn read_all(
        &mut self,
        mut data: Data,
        cap: usize,
        what: &str,
    ) -> Result<(Vec<u8>, Reply), Status> {
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = self.read(&mut data, &mut buf, &CancelToken::new()).await?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > cap {
                return Err(Status::new(ErrorName::ProtocolError, format!("{what}: more than {cap} bytes")));
            }
            out.extend_from_slice(buf.get(..n).unwrap_or_default());
        }
        drop(self.close_data(data).await);
        let end = self.finish(what).await?;
        Ok((out, end))
    }

    /// One read of a data connection; ends early on `cancel`.
    ///
    /// # Errors
    /// `Timeout`, `ConnectionLost`, `Canceled`.
    pub async fn read(&self, data: &mut Data, buf: &mut [u8], cancel: &CancelToken) -> Result<usize, Status> {
        let read = async { data.read(buf).await.map_err(|e| lost(&e.to_string())) };
        tokio::select! {
            r = timed(self.target.request_timeout, "data", read) => r,
            () = cancel.canceled() => Err(Status::canceled()),
        }
    }

    /// One write to a data connection; ends early on `cancel`.
    ///
    /// # Errors
    /// `Timeout`, `ConnectionLost`, `Canceled`.
    pub async fn write(&self, data: &mut Data, buf: &[u8], cancel: &CancelToken) -> Result<(), Status> {
        let write = async { data.write_all(buf).await.map_err(|e| lost(&e.to_string())) };
        tokio::select! {
            r = timed(self.target.request_timeout, "data", write) => r,
            () = cancel.canceled() => Err(Status::canceled()),
        }
    }

    /// Stops a transfer with `ABOR` (RFC 959) and a TLS close, reads `data` until the server closes it, then reads
    /// replies up to the 200 of a `NOOP`: transfer and `ABOR` get one to three replies, by server and timing.
    /// Dropping a protected data connection instead makes proftpd end the session.
    ///
    /// # Errors
    /// `Timeout`, `ConnectionLost`.
    pub async fn abort(&mut self, mut data: Data) -> Result<(), Status> {
        self.torn = true;
        send(self.ctrl.get_mut(), b"ABOR").await?;
        let drain = async {
            drop(data.shutdown().await);
            let mut sink = vec![0u8; 64 * 1024];
            while matches!(data.read(&mut sink).await, Ok(n) if n > 0) {}
        };
        drop(tokio::time::timeout(self.target.request_timeout, drain).await);
        drop(data);
        send(self.ctrl.get_mut(), b"NOOP").await?;
        let ctrl = &mut self.ctrl;
        let sync = async {
            loop {
                let r = reply::read(ctrl).await?;
                if r.code == 421 {
                    return Err(reply::error(&r, "Stopping the transfer"));
                }
                if r.code == 200 {
                    return Ok(());
                }
            }
        };
        timed(self.target.request_timeout, "reply", sync).await?;
        self.torn = false;
        self.pending = 0;
        Ok(())
    }

    /// Leaves `data` to be stopped with `abort` before the next command.
    pub fn abort_later(&mut self, data: Data) {
        self.unfinished = Some(Box::new(Unfinished::Abort(data)));
    }

    /// Leaves `data` to be ended with `close_left`, now or before the next command.
    pub fn close_later(&mut self, data: Data) {
        self.unfinished = Some(Box::new(Unfinished::Close(data)));
    }

    /// `close_data` of the data connection `close_later` left; it stays left until the close is done or failed.
    ///
    /// # Errors
    /// `Timeout`, `ConnectionLost`.
    pub async fn close_left(&mut self) -> Result<(), Status> {
        let Some(Unfinished::Close(data)) = self.unfinished.as_deref_mut() else { return Ok(()) };
        let shut = async {
            data.shutdown().await.map_err(|e| lost(&e.to_string()))?;
            let mut sink = [0u8; 512];
            while matches!(data.read(&mut sink).await, Ok(n) if n > 0) {}
            Ok(())
        };
        let closed = timed(self.target.request_timeout, "data", shut).await;
        self.unfinished = None;
        closed
    }

    async fn settle(&mut self) {
        if matches!(self.unfinished.as_deref(), Some(Unfinished::Close(_))) {
            drop(self.close_left().await);
        } else if let Some(Unfinished::Abort(data)) = self.unfinished.take().map(|left| *left) {
            drop(self.abort(data).await);
        }
    }

    /// Ends a data connection with a TLS close, then waits for the server's close. Upload: the close tells the
    /// file is whole; closing with unread data (session tickets) resets the connection, losing the file's tail.
    /// Without a TLS close proftpd ends the session.
    ///
    /// # Errors
    /// `Timeout`, `ConnectionLost`.
    pub async fn close_data(&self, mut data: Data) -> Result<(), Status> {
        let shut = async {
            data.shutdown().await.map_err(|e| lost(&e.to_string()))?;
            let mut sink = [0u8; 512];
            while matches!(data.read(&mut sink).await, Ok(n) if n > 0) {}
            Ok(())
        };
        timed(self.target.request_timeout, "data", shut).await
    }

    /// `QUIT`, best effort; the connection is torn then.
    pub async fn quit(&mut self) {
        if !self.torn && self.unfinished.is_none() {
            let bye = async {
                send(self.ctrl.get_mut(), b"QUIT").await?;
                reply::read(&mut self.ctrl).await
            };
            drop(tokio::time::timeout(Duration::from_secs(2), bye).await);
        }
        self.torn = true;
        drop(tokio::time::timeout(Duration::from_secs(2), self.ctrl.get_mut().shutdown()).await);
    }

    /// `quit`, then waits for the server's close: until then it may count this connection.
    pub async fn leave(&mut self) {
        self.quit().await;
        let mut sink = [0u8; 512];
        let gone = async { while matches!(self.ctrl.read(&mut sink).await, Ok(n) if n > 0) {} };
        drop(tokio::time::timeout(self.target.request_timeout, gone).await);
    }
}

const fn data_addr(mut control: SocketAddr, port: u16) -> SocketAddr {
    control.set_port(port);
    control
}

/// The folder a 257 reply names in quotes, a quote in it doubled (RFC 959 appendix II); `None` for anything else.
#[must_use]
pub fn quoted_folder(r: &Reply) -> Option<Vec<u8>> {
    let mut rest = r.lines.first().filter(|_| r.code == 257)?.strip_prefix(b"\"")?;
    let mut folder = Vec::new();
    loop {
        let at = rest.iter().position(|b| *b == b'"')?;
        folder.extend_from_slice(rest.get(..at)?);
        rest = rest.get(at.saturating_add(1)..)?;
        let Some(more) = rest.strip_prefix(b"\"") else { break };
        folder.push(b'"');
        rest = more;
    }
    (!folder.is_empty() && arg(&folder).is_ok()).then_some(folder)
}

/// The port of a 229 reply: `(|||port|)`, any delimiter.
///
/// # Errors
/// `ProtocolError` for anything else.
pub fn epsv_port(r: &Reply) -> Result<u16, Status> {
    let bad = || Status::new(ErrorName::ProtocolError, "Unreadable passive mode reply").with_detail(r.text());
    let text = r.lines.first().ok_or_else(bad)?;
    let open = text.iter().position(|b| *b == b'(').ok_or_else(bad)?;
    let inner = text.get(open.saturating_add(1)..).ok_or_else(bad)?;
    let close = inner.iter().position(|b| *b == b')').ok_or_else(bad)?;
    let inner = inner.get(..close).ok_or_else(bad)?;
    let d = *inner.first().ok_or_else(bad)?;
    let parts: Vec<&[u8]> = inner.split(|b| *b == d).collect();
    let [empty_a, empty_b, empty_c, port, tail] = parts.as_slice() else {
        return Err(bad());
    };
    let framed = empty_a.is_empty() && empty_b.is_empty() && empty_c.is_empty() && tail.is_empty();
    if !framed || !port.iter().all(u8::is_ascii_digit) {
        return Err(bad());
    }
    let port: u16 = std::str::from_utf8(port).ok().and_then(|p| p.parse().ok()).ok_or_else(bad)?;
    if port == 0 { Err(bad()) } else { Ok(port) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r229(text: &[u8]) -> Reply {
        Reply { code: 229, lines: vec![text.to_vec()] }
    }

    #[test]
    fn passive_ports() {
        assert_eq!(epsv_port(&r229(b"Entering Extended Passive Mode (|||6446|)")), Ok(6446));
        assert_eq!(epsv_port(&r229(b"Entering (!!!65535!)")), Ok(65535));
        for bad in [
            &b"no parens"[..],
            b"(|||0|)",
            b"(|||65536|)",
            b"(||1|2|)",
            b"(|||12a|)",
            b"(||||)",
            b"(|||123456|)",
            b"(|||1||)",
            b"(|||1|",
            b"(|||+12|)",
            b"()",
        ] {
            assert_eq!(epsv_port(&r229(bad)).unwrap_err().name, ErrorName::ProtocolError, "{bad:?}");
        }
        epsv_port(&Reply { code: 229, lines: vec![] }).unwrap_err();
    }

    #[test]
    fn the_folder_of_a_257_reply() {
        let of = |code, text: &[u8]| quoted_folder(&Reply { code, lines: vec![text.to_vec()] });
        assert_eq!(of(257, b"\"/home/alice\" is the current directory").unwrap(), b"/home/alice");
        assert_eq!(of(257, b"\"/\"").unwrap(), b"/");
        assert_eq!(of(257, b"\"/a \"\"b\"\"\" is \"it\"").unwrap(), b"/a \"b\"");
        for bad in [&b"/home/alice"[..], b"", b"\"", b"\"/a", b"\"\"", b"\"/a\"\"", b"\"/a\0\""] {
            assert_eq!(of(257, bad), None, "{bad:?}");
        }
        assert_eq!(of(250, b"\"/a\""), None);
        assert_eq!(quoted_folder(&Reply { code: 257, lines: vec![] }), None);
    }

    fn poll_once<T>(work: Pin<&mut impl Future<Output = T>>) -> Poll<T> {
        work.poll(&mut Context::from_waker(Waker::noop()))
    }

    #[tokio::test]
    async fn a_reply_wait_dropped_before_any_byte_leaves_the_reply_owed() {
        let (mut server, client) = tokio::io::duplex(1024);
        let mut r = BufReader::new(client);
        let mut torn = false;
        assert!(poll_once(std::pin::pin!(owed(&mut r, &mut torn))).is_pending());
        assert!(!torn);
        server.write_all(b"250-Listing\r\n x\r\n250 End\r\n").await.unwrap();
        let reply = owed(&mut r, &mut torn).await.unwrap();
        assert_eq!((reply.code, reply.lines.len(), torn), (250, 3, false));
        server.write_all(b"421 Bye\r\n").await.unwrap();
        assert_eq!(owed(&mut r, &mut torn).await.unwrap().code, 421);
        assert!(torn);
    }

    #[tokio::test]
    async fn a_reply_wait_dropped_after_part_of_the_reply_tears_the_connection() {
        for part in [&b"2"[..], b"250-Listing\r\n", b"250-Listing\r\n x\r\n"] {
            let (mut server, client) = tokio::io::duplex(1024);
            let mut r = BufReader::new(client);
            let mut torn = false;
            server.write_all(part).await.unwrap();
            assert!(poll_once(std::pin::pin!(owed(&mut r, &mut torn))).is_pending());
            assert!(torn, "{part:?}");
        }
    }

    #[tokio::test]
    async fn a_closed_or_garbled_control_connection_tears_it() {
        for input in [&b""[..], b"hello\r\n"] {
            let mut torn = false;
            owed(&mut BufReader::new(input), &mut torn).await.unwrap_err();
            assert!(torn, "{input:?}");
        }
    }

    #[tokio::test]
    async fn the_control_connection_is_probed_every_minute() {
        use crate::fake::Fake;
        use netvfs_tls::testing::Cert;
        let fake = Fake::start(Cert::SelfSigned).await;
        let limit = Duration::from_secs(20);
        let target = Target {
            host: "localhost".into(),
            port: fake.addr.port(),
            connect_timeout: limit,
            request_timeout: limit,
        };
        let tls = Tls::new("localhost", &[], &netvfs_tls::Anchors::System).unwrap();
        let session = Session::open(tls, target).await.unwrap();
        let socket = socket2::SockRef::from(session.ctrl.get_ref().get_ref().0);
        assert!(socket.keepalive().unwrap());
        assert_eq!(socket.tcp_keepalive_time().unwrap(), Duration::from_mins(1));
        assert_eq!(socket.tcp_keepalive_interval().unwrap(), Duration::from_mins(1));
    }

    #[test]
    fn data_connections_go_to_the_control_peer_with_its_ipv6_scope() {
        use std::net::{Ipv4Addr, SocketAddrV6};
        let scoped = SocketAddrV6::new("fe80::1".parse().unwrap(), 21, 7, 3);
        assert_eq!(
            data_addr(SocketAddr::V6(scoped), 6446),
            SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 6446, 7, 3))
        );
        assert_eq!(
            data_addr(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 21)), 6446),
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 6446))
        );
    }

    #[test]
    fn arguments_carry_no_line_breaks() {
        assert_eq!(arg(b"").unwrap(), b".");
        assert_eq!(arg(b"/a b/c").unwrap(), b"/a b/c");
        for bad in [&b"/a\rb"[..], b"/a\nb", b"/a\0b", b"/a\xffb"] {
            assert_eq!(arg(bad).unwrap_err().name, ErrorName::InvalidName);
        }
    }
}
