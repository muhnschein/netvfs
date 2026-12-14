// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::large_futures,
    clippy::print_stderr,
    clippy::indexing_slicing
)]

use netvfs_faults::Proxy;
use netvfs_faults::matrix::{self, Subject, Trouble};
use netvfs_sftp::backend::Sftp;
use netvfs_vfs::{Backend, CancelToken, Credentials, Params, Status, Value, Zeroizing};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};

const LOST: [&str; 6] = [
    "Connect: NetworkUnreachable",
    "SignIn: ConnectionLost",
    "List: ConnectionLost, then ConnectionLost",
    "Read: ConnectionLost, then ConnectionLost",
    "Write: ConnectionLost, then ConnectionLost",
    "Rename: ConnectionLost, then ConnectionLost",
];

static NEXT: AtomicU32 = AtomicU32::new(0);

struct Server {
    upstream: SocketAddr,
    password: String,
    folder: String,
}

impl Server {
    async fn get() -> Option<(Self, Proxy)> {
        let Some(path) = std::env::var_os("NETVFS_SFTP_INTEROP_CONFIG") else {
            eprintln!("skipped: NETVFS_SFTP_INTEROP_CONFIG is not set (tests/interop/sftp/run.sh sets it)");
            return None;
        };
        let config: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let port = config["servers"]["o103"]["ports"]["default"].as_u64().unwrap();
        let upstream = SocketAddr::from((Ipv4Addr::LOCALHOST, u16::try_from(port).unwrap()));
        let password = config["password"].as_str().unwrap().to_owned();
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let folder = format!(
            "netvfs-rs-faults-{}-{stamp}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let server = Self { upstream, password, folder };
        let quiet = CancelToken::new();
        let mut sftp = server.connect(upstream.port(), &quiet).await.unwrap();
        server.sign_in(&mut sftp, &quiet).await.unwrap();
        sftp.make_dir(server.folder.as_bytes(), true, &quiet).await.unwrap();
        sftp.disconnect().await;
        let proxy = Proxy::start(upstream).unwrap();
        Some((server, proxy))
    }

    async fn done(self) {
        let quiet = CancelToken::new();
        let mut sftp = self.connect(self.upstream.port(), &quiet).await.unwrap();
        self.sign_in(&mut sftp, &quiet).await.unwrap();
        sftp.remove_dir(self.folder.as_bytes(), &quiet).await.unwrap();
        sftp.disconnect().await;
    }
}

impl Subject for Server {
    type Backend = Sftp;

    async fn connect(&self, port: u16, cancel: &CancelToken) -> Result<Sftp, Status> {
        let mut params = Params {
            provider: "sftp".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: i32::from(port),
            username: "alice".to_owned(),
            connect_timeout_ms: 20_000,
            request_timeout_ms: 30_000,
            ..Params::default()
        };
        let mut sftp = Sftp::new();
        let identity = sftp.connect(&params, cancel).await?.expect("an identity");
        let pin = format!("{} {}", identity.algorithm, data_encoding::BASE64.encode(&identity.public_key));
        params.options.insert("host_key".to_owned(), Value::Str(pin));
        sftp.connect(&params, cancel).await?;
        Ok(sftp)
    }

    async fn sign_in(&self, sftp: &mut Sftp, cancel: &CancelToken) -> Result<(), Status> {
        let credentials = Credentials {
            user: "alice".to_owned(),
            secret: Zeroizing::new(self.password.clone().into_bytes()),
            ..Credentials::default()
        };
        sftp.authenticate(&credentials, None, cancel).await
    }

    fn folder(&self) -> Vec<u8> {
        self.folder.clone().into_bytes()
    }
}

async fn rows(trouble: Trouble) -> Option<Vec<String>> {
    let (server, proxy) = Server::get().await?;
    let rows = matrix::rows(&server, &proxy, trouble).await.unwrap();
    server.done().await;
    Some(rows)
}

#[tokio::test]
async fn a_canceled_call_ends_while_the_server_is_silent() {
    let Some(rows) = rows(Trouble::Stall).await else { return };
    assert_eq!(
        rows,
        [
            "Connect: Canceled",
            "SignIn: Canceled",
            "List: Canceled, then Ok",
            "Read: Canceled, then Ok",
            "Write: Canceled, then Ok",
            "Rename: Canceled, then Ok",
        ]
    );
}

#[tokio::test]
async fn a_reset_connection_is_reported_as_lost() {
    let Some(rows) = rows(Trouble::Reset).await else { return };
    assert_eq!(rows, LOST);
}

#[tokio::test]
async fn a_stream_that_ends_early_is_reported_as_lost() {
    let Some(rows) = rows(Trouble::HalfClose).await else { return };
    assert_eq!(rows, LOST);
}

#[tokio::test]
async fn a_slow_link_changes_no_result_and_no_byte() {
    let Some(rows) = rows(Trouble::Slow).await else { return };
    assert_eq!(
        rows,
        [
            "Connect: Ok",
            "SignIn: Ok",
            "List: Ok, then Ok",
            "Read: Ok, then Ok",
            "Write: Ok, then Ok",
            "Rename: Ok, then Ok",
        ]
    );
}
