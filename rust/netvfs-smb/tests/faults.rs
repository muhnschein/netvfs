// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use netvfs_faults::Proxy;
use netvfs_faults::kit::{credentials, params, unique};
use netvfs_faults::matrix::{self, Stage, Subject, Trouble};
use netvfs_smb::backend::Smb;
use netvfs_vfs::{Backend, CancelToken, Status};
use std::net::{IpAddr, SocketAddr};

const LOST: [&str; 5] = [
    "SignIn: SecurityPolicy",
    "List: ConnectionLost, then ConnectionLost",
    "Read: ConnectionLost, then ConnectionLost",
    "Write: ConnectionLost, then ConnectionLost",
    "Rename: ConnectionLost, then ConnectionLost",
];

struct Server {
    password: String,
    folder: String,
}

impl Server {
    async fn get() -> Option<(Self, Proxy)> {
        let password = match std::env::var("NETVFS_INTEROP_SMB_PASSWORD") {
            Ok(password) if !password.is_empty() => password,
            _ => {
                eprintln!("skipped: NETVFS_INTEROP_SMB_* not set (tests/interop/smb/run.sh sets them)");
                return None;
            }
        };
        let host: IpAddr = std::env::var("NETVFS_INTEROP_SMB_STRICT").unwrap().parse().unwrap();
        let upstream = SocketAddr::from((host, 445));
        let folder = unique("rs-faults");
        let proxy = Proxy::start(upstream).unwrap();
        let server = Self { password, folder };
        let quiet = CancelToken::new();
        let mut smb = server.signed_in(&proxy).await;
        smb.make_dir(server.folder.as_bytes(), true, &quiet).await.unwrap();
        smb.disconnect().await;
        Some((server, proxy))
    }

    async fn signed_in(&self, proxy: &Proxy) -> Smb {
        let quiet = CancelToken::new();
        let mut smb = self.connect(proxy.port(), &quiet).await.unwrap();
        self.sign_in(&mut smb, &quiet).await.unwrap();
        smb
    }

    async fn done(self, proxy: &Proxy) {
        let mut smb = self.signed_in(proxy).await;
        smb.remove_dir(self.folder.as_bytes(), &CancelToken::new()).await.unwrap();
        smb.disconnect().await;
    }
}

impl Subject for Server {
    type Backend = Smb;

    async fn connect(&self, port: u16, cancel: &CancelToken) -> Result<Smb, Status> {
        let params = params("smb", "127.0.0.1", i32::from(port), "backup", &[("share", "backup")]);
        let mut smb = Smb::new();
        smb.connect(&params, cancel).await?;
        Ok(smb)
    }

    async fn sign_in(&self, smb: &mut Smb, cancel: &CancelToken) -> Result<(), Status> {
        smb.authenticate(&credentials("backup", &self.password), None, cancel).await
    }

    fn folder(&self) -> Vec<u8> {
        self.folder.clone().into_bytes()
    }

    fn stages(&self) -> Vec<Stage> {
        Stage::ALL.into_iter().filter(|stage| *stage != Stage::Connect).collect()
    }
}

async fn rows(trouble: Trouble) -> Option<Vec<String>> {
    let (server, proxy) = Server::get().await?;
    let rows = matrix::rows(&server, &proxy, trouble).await.unwrap();
    server.done(&proxy).await;
    Some(rows)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_canceled_call_ends_while_the_server_is_silent() {
    let Some(rows) = rows(Trouble::Stall).await else { return };
    assert_eq!(
        rows,
        [
            "SignIn: Canceled",
            "List: Canceled, then Ok",
            "Read: Canceled, then Ok",
            "Write: Canceled, then Ok",
            "Rename: Canceled, then Ok",
        ]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reset_connection_is_reported_as_lost() {
    let Some(rows) = rows(Trouble::Reset).await else { return };
    assert_eq!(rows, LOST);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stream_that_ends_early_is_reported_as_lost() {
    let Some(rows) = rows(Trouble::HalfClose).await else { return };
    assert_eq!(rows, LOST);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_link_changes_no_result_and_no_byte() {
    let Some(rows) = rows(Trouble::Slow).await else { return };
    assert_eq!(
        rows,
        ["SignIn: Ok", "List: Ok, then Ok", "Read: Ok, then Ok", "Write: Ok, then Ok", "Rename: Ok, then Ok"]
    );
}
