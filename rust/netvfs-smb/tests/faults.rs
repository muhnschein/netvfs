// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use netvfs_faults::Proxy;
use netvfs_faults::matrix::{self, Stage, Subject, Trouble};
use netvfs_smb::backend::Smb;
use netvfs_vfs::{Backend, CancelToken, Credentials, Params, Status, Value, Zeroizing};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};

const LOST: [&str; 5] = [
    "SignIn: SecurityPolicy",
    "List: ConnectionLost, then ConnectionLost",
    "Read: ConnectionLost, then ConnectionLost",
    "Write: ConnectionLost, then ConnectionLost",
    "Rename: ConnectionLost, then ConnectionLost",
];

static NEXT: AtomicU32 = AtomicU32::new(0);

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
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let folder =
            format!("rs-faults-{}-{stamp}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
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
        let params = Params {
            provider: "smb".to_owned(),
            host: "127.0.0.1".to_owned(),
            port: i32::from(port),
            username: "backup".to_owned(),
            options: [("share".to_owned(), Value::Str("backup".to_owned()))].into(),
            ..Params::default()
        };
        let mut smb = Smb::new();
        smb.connect(&params, cancel).await?;
        Ok(smb)
    }

    async fn sign_in(&self, smb: &mut Smb, cancel: &CancelToken) -> Result<(), Status> {
        let credentials = Credentials {
            user: "backup".to_owned(),
            secret: Zeroizing::new(self.password.clone().into_bytes()),
            domain: String::new(),
        };
        smb.authenticate(&credentials, None, cancel).await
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
            "Write: Canceled (cut), then Ok",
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
