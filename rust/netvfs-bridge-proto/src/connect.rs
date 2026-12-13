// SPDX-License-Identifier: LGPL-2.1-or-later
//! Client side of the peer-to-peer connection: a unix socket with fd passing, no bus daemon.

use crate::errors::BridgeError;
use crate::proxy::Bridge1Proxy;
use crate::signals::{Signal, decode_signal};
use futures_lite::{Stream, StreamExt as _};
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::net::UnixStream;

/// A connected bridge: the zbus connection and its proxy.
#[derive(Clone)]
pub struct Connection {
    conn: zbus::Connection,
    proxy: Bridge1Proxy<'static>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Connection")
    }
}

/// Connects to the bridge socket.
///
/// # Errors
/// [`BridgeError::Disconnected`] when the socket cannot be reached or the
/// handshake fails.
pub async fn connect(socket_path: &Path) -> Result<Connection, BridgeError> {
    let stream = UnixStream::connect(socket_path).await?;
    Connection::from_stream(stream).await
}

impl Connection {
    /// Runs the client handshake over a connected stream. Used by [`connect`] and the fake bridge.
    ///
    /// # Errors
    /// [`BridgeError::Disconnected`] when the handshake fails.
    pub async fn from_stream(stream: UnixStream) -> Result<Self, BridgeError> {
        let conn = zbus::connection::Builder::unix_stream(stream.into_std()?).p2p().build().await?;
        let proxy = Bridge1Proxy::builder(&conn).build().await?;
        Ok(Self { conn, proxy })
    }

    /// The `org.netvfs.Bridge1` proxy.
    #[must_use]
    pub fn proxy(&self) -> &Bridge1Proxy<'static> {
        &self.proxy
    }

    /// The underlying zbus connection.
    #[must_use = "the connection is only borrowed"]
    pub fn zbus(&self) -> &zbus::Connection {
        &self.conn
    }

    /// Closes the socket; calls and signals end with a disconnect.
    pub async fn close(&self) {
        self.conn.clone().close().await.ok();
    }

    /// All signals in arrival order. The stream ends when the socket closes.
    /// Create it before the first call so that no signal is missed.
    #[must_use]
    pub fn signals(&self) -> SignalStream {
        SignalStream { inner: zbus::MessageStream::from(&self.conn), done: false }
    }
}

/// Ordered stream of decoded signals.
#[derive(Debug)]
pub struct SignalStream {
    inner: zbus::MessageStream,
    done: bool,
}

impl Stream for SignalStream {
    type Item = Result<Signal, BridgeError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            if self.done {
                return Poll::Ready(None);
            }
            match self.inner.poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.done = true;
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(Err(e))) => {
                    self.done = true;
                    return Poll::Ready(Some(Err(BridgeError::from(e))));
                }
                Poll::Ready(Some(Ok(msg))) => match decode_signal(&msg) {
                    Ok(Some(signal)) => return Poll::Ready(Some(Ok(signal))),
                    Ok(None) => {}
                    Err(e) => return Poll::Ready(Some(Err(e))),
                },
            }
        }
    }
}
