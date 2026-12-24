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
use netvfs_faults::kit::{credentials, params, unique};
use netvfs_faults::matrix::{self, Subject, Trouble};
use netvfs_sftp::backend::Sftp;
use netvfs_vfs::{Backend, CancelToken, Status, Value};
use std::net::{Ipv4Addr, SocketAddr};

const LOST: [&str; 6] = [
    "Connect: NetworkUnreachable",
    "SignIn: ConnectionLost",
    "List: ConnectionLost, then ConnectionLost",
    "Read: ConnectionLost, then ConnectionLost",
    "Write: ConnectionLost, then ConnectionLost",
    "Rename: ConnectionLost, then ConnectionLost",
];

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
        let folder = unique("netvfs-rs-faults");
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
        let mut params = params("sftp", "127.0.0.1", i32::from(port), "alice", &[]);
        let mut sftp = Sftp::new();
        let identity = sftp.connect(&params, cancel).await?.expect("an identity");
        let pin = format!("{} {}", identity.algorithm, data_encoding::BASE64.encode(&identity.public_key));
        params.options.insert("host_key".to_owned(), Value::Str(pin));
        sftp.connect(&params, cancel).await?;
        Ok(sftp)
    }

    async fn sign_in(&self, sftp: &mut Sftp, cancel: &CancelToken) -> Result<(), Status> {
        sftp.authenticate(&credentials("alice", &self.password), None, cancel).await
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
