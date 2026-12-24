// SPDX-License-Identifier: LGPL-2.1-or-later
//! One HTTP/1.1 connection over TLS, reopened when the server closes it. Each reopening is a new TLS
//! handshake that must pass the identity settled at connect (`netvfs_tls::Client`).

use bytes::{Buf, Bytes};
use http::header::{AUTHORIZATION, CONNECTION, CONTENT_LENGTH, COOKIE, HOST, SET_COOKIE, USER_AGENT};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body::{Body as HttpBody, Frame, SizeHint};
use hyper::body::Incoming;
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use netvfs_tls::Client as Tls;
use netvfs_vfs::{ErrorName, Status};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncBufRead, AsyncRead, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::AbortHandle;
use tokio::time::Sleep;

use crate::cookies::Jar;
use crate::paths::encode;

/// Default of [`Target::stale_after`].
pub const STALE_AFTER: Duration = Duration::from_secs(1);
/// HTTP/1.1 for ALPN.
pub const ALPN: &[u8] = b"http/1.1";
/// Bytes of an error page kept for [`crate::status::error`] to read.
pub const ERROR_PAGE_KEPT: usize = 4096;

const KEEP_ALIVE: Duration = Duration::from_secs(30);
const REFUSAL_BODY: usize = 64 * 1024;
const AGENT: &str = concat!("netvfs/", env!("CARGO_PKG_VERSION"));

/// A request body.
#[derive(Debug)]
pub enum Body {
    /// None.
    Empty,
    /// These bytes; `None` once sent.
    Full(Option<Bytes>),
    /// Chunks from a channel, with the total when known.
    Stream(mpsc::Receiver<Bytes>, Option<u64>),
}

impl Body {
    fn take(&mut self) -> Self {
        match self {
            Self::Empty => Self::Empty,
            Self::Full(b) => Self::Full(b.clone()),
            Self::Stream(..) => std::mem::replace(self, Self::Empty),
        }
    }
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match &mut *self {
            Self::Empty => Poll::Ready(None),
            Self::Full(b) => Poll::Ready(b.take().map(|b| Ok(Frame::data(b)))),
            Self::Stream(rx, _) => rx.poll_recv(cx).map(|c| c.map(|b| Ok(Frame::data(b)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Full(b) => b.is_none(),
            Self::Stream(..) => false,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Empty => SizeHint::with_exact(0),
            Self::Full(b) => SizeHint::with_exact(b.as_ref().map_or(0, |b| b.len() as u64)),
            Self::Stream(_, Some(n)) => SizeHint::with_exact(*n),
            Self::Stream(_, None) => SizeHint::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sent {
    at: tokio::time::Instant,
    whole: bool,
}

#[derive(Debug, Clone)]
struct HandedOver(Arc<Mutex<Sent>>);

impl HandedOver {
    fn now(whole: bool) -> Self {
        Self(Arc::new(Mutex::new(Sent { at: tokio::time::Instant::now(), whole })))
    }

    fn last(&self) -> Sent {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn touch(&self, whole: bool) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) =
            Sent { at: tokio::time::Instant::now(), whole };
    }

    async fn within<F: Future>(&self, limit: Duration, patience: Duration, work: F) -> Option<F::Output> {
        let mut work = pin!(work);
        loop {
            let last = self.last();
            let limit = if last.whole { limit.saturating_add(patience) } else { limit };
            let left = limit.saturating_sub(last.at.elapsed());
            match tokio::time::timeout(left, &mut work).await {
                Ok(done) => return Some(done),
                Err(_elapsed) if self.last() == last => return None,
                Err(_elapsed) => {}
            }
        }
    }
}

#[derive(Debug)]
struct Outgoing {
    body: Body,
    left: Option<u64>,
    handed: HandedOver,
}

impl Outgoing {
    fn new(body: Body, handed: HandedOver) -> Self {
        Self { left: body.size_hint().exact(), body, handed }
    }
}

impl HttpBody for Outgoing {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        let frame = ready!(Pin::new(&mut this.body).poll_frame(cx));
        let len = frame.as_ref().and_then(|f| f.as_ref().ok()?.data_ref()).map_or(0, |d| d.len() as u64);
        this.left = this.left.map(|left| left.saturating_sub(len));
        this.handed.touch(frame.is_none() || this.left == Some(0));
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// One request: method, decoded server path, extra headers, body.
#[derive(Debug)]
pub struct Req {
    /// The method.
    pub method: Method,
    /// The decoded server path.
    pub path: Vec<u8>,
    /// More headers.
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// The body.
    pub body: Body,
    /// How much longer than the request timeout the answer may take once the whole body is on its way.
    pub patience: Duration,
}

impl Req {
    fn replayable(&self) -> bool {
        self.resendable()
            && matches!(self.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "PROPFIND" | "SEARCH")
    }

    const fn resendable(&self) -> bool {
        !matches!(self.body, Body::Stream(..))
    }

    /// `method` on `path`, no body.
    #[must_use]
    pub const fn new(method: Method, path: Vec<u8>) -> Self {
        Self { method, path, headers: Vec::new(), body: Body::Empty, patience: Duration::ZERO }
    }

    /// With a header.
    #[must_use]
    pub fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.push((name, value));
        self
    }

    /// With `body`.
    #[must_use]
    pub fn body(mut self, body: Body) -> Self {
        self.body = body;
        self
    }

    /// With `patience`.
    #[must_use]
    pub const fn patience(mut self, patience: Duration) -> Self {
        self.patience = patience;
        self
    }
}

/// Where to connect and how long to wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// Host name or address (IPv6 without brackets).
    pub host: String,
    /// Port.
    pub port: u16,
    /// Bound of lookup, TCP connect and TLS handshake.
    pub connect_timeout: Duration,
    /// Bound of each wait for the server: answer head, each body chunk.
    pub request_timeout: Duration,
    /// A connection idle this long is reopened before a request that cannot be sent twice.
    pub stale_after: Duration,
}

impl Target {
    /// `host[:port]` for `Host`, brackets around IPv6, no port for 443.
    #[must_use]
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == 443 { host } else { format!("{host}:{}", self.port) }
    }
}

#[derive(Debug)]
struct Conn {
    sender: SendRequest<Outgoing>,
    task: AbortHandle,
    busy: bool,
    last: bool,
    idle_since: Instant,
    cookie_passed: bool,
}

impl Conn {
    fn new(sender: SendRequest<Outgoing>, task: AbortHandle) -> Self {
        Self { sender, task, busy: false, last: false, idle_since: Instant::now(), cookie_passed: false }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        if self.busy {
            self.task.abort();
        }
    }
}

struct InFlight<'a> {
    conn: &'a mut Option<Conn>,
    answered: bool,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if !self.answered {
            *self.conn = None;
        }
    }
}

/// The connection.
#[derive(Debug)]
pub struct Http {
    tls: Tls,
    target: Target,
    host: HeaderValue,
    auth: Option<HeaderValue>,
    jar: Jar,
    cookie_signed_in: bool,
    cookie_refused: bool,
    conn: Option<Conn>,
    ended: bool,
}

/// A dropped connection.
#[must_use]
pub fn lost(detail: impl Into<String>) -> Status {
    Status::new(ErrorName::ConnectionLost, "The connection to the server dropped").with_detail(detail)
}

fn dropped_unanswered(e: &hyper::Error) -> bool {
    if e.is_canceled() || e.is_closed() || e.is_incomplete_message() {
        return true;
    }
    let mut source = std::error::Error::source(e);
    while let Some(s) = source {
        if let Some(io) = s.downcast_ref::<std::io::Error>() {
            return matches!(
                io.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            );
        }
        source = s.source();
    }
    false
}

fn ends_connection<B>(response: &Response<B>) -> bool {
    response
        .headers()
        .get_all(CONNECTION)
        .iter()
        .any(|v| v.to_str().is_ok_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close"))))
}

fn timed_out() -> Status {
    Status::new(ErrorName::Timeout, "The server did not answer in time")
}

impl Http {
    /// Unconnected.
    ///
    /// # Errors
    /// `InvalidName` for a host that does not fit in `Host`.
    pub fn new(tls: Tls, target: Target) -> Result<Self, Status> {
        let host = HeaderValue::from_str(&target.authority())
            .map_err(|_bad| Status::invalid_name(format!("Not a host name: {}", target.host)))?;
        Ok(Self {
            tls,
            target,
            host,
            auth: None,
            jar: Jar::default(),
            cookie_signed_in: false,
            cookie_refused: false,
            conn: None,
            ended: false,
        })
    }

    /// The TLS side.
    #[must_use]
    pub const fn tls(&self) -> &Tls {
        &self.tls
    }

    /// The target.
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Sets the `Authorization` value of later requests; forgets the server's cookies.
    pub fn set_auth(&mut self, mut value: HeaderValue) {
        value.set_sensitive(true);
        self.auth = Some(value);
        self.jar.clear();
        self.cookie_signed_in = false;
        self.cookie_refused = false;
    }

    fn keep_cookies<B>(&mut self, response: &Response<B>, carried: bool, on_cookie: bool) {
        if response.status() == StatusCode::UNAUTHORIZED {
            self.jar.clear();
            self.cookie_signed_in = false;
            self.cookie_refused |= on_cookie;
            return;
        }
        self.cookie_signed_in |= carried && !on_cookie;
        let now = SystemTime::now();
        for value in response.headers().get_all(SET_COOKIE) {
            self.jar.take(value.as_bytes(), now);
        }
        self.cookie_signed_in &= !self.jar.is_empty();
    }

    /// Opens a new connection, dropping any old one.
    ///
    /// # Errors
    /// From name lookup, TCP, TLS (`ServerIdentityChanged`, `SecurityPolicy`) and the HTTP handshake.
    pub async fn open(&mut self) -> Result<(), Status> {
        self.open_with(netvfs_tls::resolve).await
    }

    async fn open_with(
        &mut self,
        resolve: impl AsyncFnOnce(&str, u16) -> Result<Vec<SocketAddr>, Status>,
    ) -> Result<(), Status> {
        self.conn = None;
        let t = &self.target;
        let tls = tokio::time::timeout(t.connect_timeout, async {
            let addrs = resolve(&t.host, t.port).await?;
            let tcp = netvfs_tls::connect_tcp(&addrs, t.connect_timeout).await?;
            netvfs_tls::keep_alive(&tcp, KEEP_ALIVE)?;
            self.tls.handshake(tcp, t.connect_timeout).await
        })
        .await
        .map_err(|_elapsed| timed_out())??;
        let (sender, conn) = http1::handshake(TokioIo::new(tls)).await.map_err(|e| lost(e.to_string()))?;
        let task = tokio::spawn(async move { drop(conn.await) }).abort_handle();
        self.conn = Some(Conn::new(sender, task));
        Ok(())
    }

    /// Drops the connection.
    pub fn close(&mut self) {
        self.conn = None;
    }

    /// Drops the connection for good: later requests are `ConnectionLost`.
    pub fn end(&mut self) {
        self.conn = None;
        self.ended = true;
    }

    /// The answer was read to the end: the connection may carry the next request.
    pub fn done(&mut self) {
        if let Some(c) = &mut self.conn {
            c.busy = false;
            c.idle_since = Instant::now();
        }
    }

    fn on_cookie(&self, resendable: bool) -> bool {
        self.auth.is_some()
            && self.cookie_signed_in
            && !self.cookie_refused
            && !self.jar.is_empty()
            && (resendable || self.conn.as_ref().is_some_and(|c| c.cookie_passed))
    }

    fn usable(&self, once_only: bool) -> bool {
        self.conn.as_ref().is_some_and(|c| {
            !c.busy
                && !c.last
                && !c.sender.is_closed()
                && (!once_only || c.idle_since.elapsed() < self.target.stale_after)
        })
    }

    fn build(
        &self,
        req: &mut Req,
        handed: &HandedOver,
        on_cookie: bool,
    ) -> Result<Request<Outgoing>, Status> {
        let mut b = Request::builder().method(req.method.clone()).uri(encode(&req.path));
        b = b.header(HOST, self.host.clone()).header(USER_AGENT, HeaderValue::from_static(AGENT));
        if let Some(auth) = self.auth.as_ref().filter(|_| !on_cookie) {
            b = b.header(AUTHORIZATION, auth.clone());
        }
        if let Some(cookies) = self.jar.header() {
            b = b.header(COOKIE, cookies);
        }
        if matches!(req.body, Body::Empty) && !matches!(req.method, Method::GET | Method::OPTIONS) {
            b = b.header(CONTENT_LENGTH, HeaderValue::from_static("0"));
        }
        for (name, value) in &req.headers {
            b = b.header(name, value);
        }
        b.body(Outgoing::new(req.body.take(), handed.clone()))
            .map_err(|e| Status::internal(format!("Cannot build the request: {e}")))
    }

    /// Sends `req` and returns the answer head; the body is the caller's to read, then [`done`](Self::done).
    /// The request timeout bounds each wait: for the connection and the first body chunk, between body chunks
    /// handed over, for the answer head after the body (there [`Req::patience`] comes on top). Dropped before the
    /// answer, it drops the connection.
    /// A read (`GET`, `HEAD`, `OPTIONS`, `PROPFIND`, `SEARCH`) without a streamed body that fails on a reused
    /// connection before any answer is sent once more on a new one; a write never is.
    /// Once the server took its cookies along with the credentials, the cookies stand in for the credentials;
    /// on a streamed body only once they passed on the same connection. A request without a streamed body
    /// that the cookies alone get refused (401) goes once more with the credentials; from then on the
    /// credentials go along again.
    ///
    /// # Errors
    /// `Timeout`, `ConnectionLost`, and what [`open`](Self::open) gives.
    pub async fn send(&mut self, mut req: Req) -> Result<Response<Incoming>, Status> {
        if self.ended {
            return Err(lost("the connection was closed"));
        }
        let replayable = req.replayable();
        let resendable = req.resendable();
        let mut fresh = !self.usable(!replayable);
        if fresh {
            self.open().await?;
        }
        loop {
            let whole = req.body.size_hint().exact() == Some(0);
            let handed = HandedOver::now(whole);
            let on_cookie = self.on_cookie(resendable);
            let carried = !self.jar.is_empty();
            let request = self.build(&mut req, &handed, on_cookie)?;
            let mut flight = InFlight { conn: &mut self.conn, answered: false };
            let conn = flight.conn.as_mut().ok_or_else(|| lost("no connection"))?;
            conn.busy = true;
            let sent = handed
                .within(self.target.request_timeout, req.patience, async {
                    conn.sender.ready().await?;
                    conn.sender.send_request(request).await
                })
                .await;
            flight.answered = matches!(sent, Some(Ok(_)));
            drop(flight);
            match sent {
                Some(Ok(response)) => {
                    let conn = self.conn.as_mut().ok_or_else(|| lost("no connection"))?;
                    conn.last = ends_connection(&response);
                    let refused = response.status() == StatusCode::UNAUTHORIZED;
                    conn.cookie_passed = !refused;
                    self.keep_cookies(&response, carried, on_cookie);
                    if on_cookie && resendable && refused {
                        self.discard(response.into_body(), REFUSAL_BODY).await;
                        if !self.usable(false) {
                            self.open().await?;
                        }
                        continue;
                    }
                    return Ok(response);
                }
                Some(Err(e)) if !fresh && replayable && dropped_unanswered(&e) => {
                    self.open().await?;
                    fresh = true;
                }
                Some(Err(e)) => return Err(lost(e.to_string())),
                None => return Err(timed_out()),
            }
        }
    }

    /// The next chunk of `body`, `None` at its end, each within the request timeout.
    ///
    /// # Errors
    /// `Timeout`, `ConnectionLost`; the connection is dropped.
    pub async fn chunk(&mut self, body: &mut Incoming) -> Result<Option<Bytes>, Status> {
        use http_body_util::BodyExt;
        loop {
            let frame = tokio::time::timeout(self.target.request_timeout, body.frame()).await;
            match frame {
                Ok(None) => return Ok(None),
                Ok(Some(Ok(f))) => {
                    if let Ok(data) = f.into_data() {
                        return Ok(Some(data));
                    }
                }
                Ok(Some(Err(e))) => {
                    self.conn = None;
                    return Err(lost(e.to_string()));
                }
                Err(_elapsed) => {
                    self.conn = None;
                    return Err(timed_out());
                }
            }
        }
    }

    /// Reads and drops the body (an error page, say) up to `cap`; drops the connection beyond.
    pub async fn discard(&mut self, body: Incoming, cap: usize) {
        self.drain(body, cap, 0).await;
    }

    /// As [`Http::discard`]; returns the body's first [`ERROR_PAGE_KEPT`] bytes.
    pub async fn error_page(&mut self, body: Incoming, cap: usize) -> Vec<u8> {
        self.drain(body, cap, ERROR_PAGE_KEPT).await
    }

    async fn drain(&mut self, mut body: Incoming, cap: usize, keep: usize) -> Vec<u8> {
        let mut seen = 0usize;
        let mut kept = Vec::new();
        loop {
            match self.chunk(&mut body).await {
                Ok(Some(c)) => {
                    seen = seen.saturating_add(c.len());
                    if seen > cap {
                        self.conn = None;
                        return kept;
                    }
                    let room = keep.saturating_sub(kept.len()).min(c.len());
                    kept.extend_from_slice(c.get(..room).unwrap_or_default());
                }
                Ok(None) => {
                    self.done();
                    return kept;
                }
                Err(_) => return kept,
            }
        }
    }
}

/// An answer body read as it arrives: at most `cap` bytes, each chunk within the request timeout of the last, then
/// [`Http::done`]. Over `cap`, failed or not read to the end, the connection is dropped.
#[derive(Debug)]
pub struct BodyReader<'a> {
    http: &'a mut Http,
    body: Incoming,
    chunk: Bytes,
    seen: usize,
    cap: usize,
    deadline: Pin<Box<Sleep>>,
    ended: bool,
    failed: Option<Status>,
}

impl<'a> BodyReader<'a> {
    /// Reads `body` of the answer `http` sent.
    pub fn new(http: &'a mut Http, body: Incoming, cap: usize) -> Self {
        let deadline = Box::pin(tokio::time::sleep(http.target.request_timeout));
        Self { http, body, chunk: Bytes::new(), seen: 0, cap, deadline, ended: false, failed: None }
    }

    /// `result` of reading, unless the body failed first: then why it failed.
    ///
    /// # Errors
    /// `ProtocolError` above `cap`, `Timeout`, `ConnectionLost`; `result`'s error.
    pub fn finish<T>(self, result: Result<T, Status>) -> Result<T, Status> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if !self.ended {
            self.http.conn = None;
        }
        result
    }

    fn fail(&mut self, e: Status) -> Poll<std::io::Result<&[u8]>> {
        self.http.conn = None;
        let io = std::io::Error::other(e.message.clone());
        self.failed = Some(e);
        Poll::Ready(Err(io))
    }
}

impl AsyncBufRead for BodyReader<'_> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<&[u8]>> {
        let this = self.get_mut();
        while this.chunk.is_empty() && !this.ended {
            match Pin::new(&mut this.body).poll_frame(cx) {
                Poll::Ready(None) => {
                    this.ended = true;
                    this.http.done();
                }
                Poll::Ready(Some(Ok(frame))) => {
                    this.deadline = Box::pin(tokio::time::sleep(this.http.target.request_timeout));
                    if let Ok(data) = frame.into_data() {
                        this.seen = this.seen.saturating_add(data.len());
                        if this.seen > this.cap {
                            let cap = this.cap;
                            return this.fail(
                                Status::new(ErrorName::ProtocolError, "The server's answer is too large")
                                    .with_detail(format!("more than {cap} bytes")),
                            );
                        }
                        this.chunk = data;
                    }
                }
                Poll::Ready(Some(Err(e))) => return this.fail(lost(e.to_string())),
                Poll::Pending => {
                    if this.deadline.as_mut().poll(cx).is_ready() {
                        return this.fail(timed_out());
                    }
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(&this.chunk))
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        self.get_mut().chunk.advance(amt);
    }
}

impl AsyncRead for BodyReader<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        read_buffered(self, cx, buf)
    }
}

/// `poll_read` of a reader that `poll_fill_buf` already fills.
///
/// # Errors
/// As `poll_fill_buf` fails.
pub fn read_buffered<R: AsyncBufRead + Unpin>(
    reader: Pin<&mut R>,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<std::io::Result<()>> {
    let this = reader.get_mut();
    let data = ready!(Pin::new(&mut *this).poll_fill_buf(cx))?;
    let n = data.len().min(buf.remaining());
    buf.put_slice(data.get(..n).unwrap_or_default());
    Pin::new(this).consume(n);
    Poll::Ready(Ok(()))
}

#[cfg(test)]
mod tests;
