// SPDX-License-Identifier: LGPL-2.1-or-later
use super::*;
use netvfs_faults::Proxy;
use netvfs_faults::matrix::{self, Subject, Trouble};

struct Ftp {
    fake: Fake,
    data: Arc<Proxy>,
}

impl Subject for Ftp {
    type Backend = Ftps;

    async fn connect(&self, port: u16, cancel: &CancelToken) -> Result<Ftps, Status> {
        let mut f = Ftps::with_anchors(anchors());
        let p = Params { port: i32::from(port), ..params(&self.fake, &[]) };
        f.connect(&p, cancel).await?;
        Ok(f)
    }

    async fn sign_in(&self, f: &mut Ftps, cancel: &CancelToken) -> Result<(), Status> {
        f.authenticate(&creds(USER, PASSWORD), None, cancel).await
    }

    fn folder(&self) -> Vec<u8> {
        b"/".to_vec()
    }

    fn transfers(&self) -> Option<&Proxy> {
        Some(&self.data)
    }
}

async fn rows(trouble: Trouble) -> Vec<String> {
    let fake = Fake::start(Cert::Trusted).await;
    let data = Arc::new(Proxy::start(fake.addr).unwrap());
    fake.with(|s| s.data_via = Some(Arc::clone(&data)));
    let proxy = Proxy::start(fake.addr).unwrap();
    matrix::rows(&Ftp { fake, data }, &proxy, trouble).await.unwrap()
}

#[tokio::test]
async fn a_canceled_call_ends_while_the_server_is_silent() {
    assert_eq!(
        rows(Trouble::Stall).await,
        [
            "Connect: Canceled",
            "SignIn: Canceled",
            "List: Canceled, then ConnectionLost",
            "Read: Canceled (cut), then ConnectionLost",
            "Write: Canceled (cut), then Ok",
            "Rename: Canceled, then ConnectionLost",
        ]
    );
}

#[tokio::test]
async fn a_reset_connection_is_reported_as_lost() {
    assert_eq!(
        rows(Trouble::Reset).await,
        [
            "Connect: ConnectionLost",
            "SignIn: ConnectionLost",
            "List: ConnectionLost, then ConnectionLost",
            "Read: ConnectionLost, then ConnectionLost",
            "Write: ConnectionLost, then Ok",
            "Rename: ConnectionLost, then ConnectionLost",
        ]
    );
}

#[tokio::test]
async fn a_stream_that_ends_early_is_reported_as_lost() {
    assert_eq!(
        rows(Trouble::HalfClose).await,
        [
            "Connect: ConnectionLost",
            "SignIn: ConnectionLost",
            "List: ConnectionLost, then ConnectionLost",
            "Read: ConnectionLost, then Ok",
            "Write: ConnectionLost, then Ok",
            "Rename: ConnectionLost, then ConnectionLost",
        ]
    );
}

#[tokio::test]
async fn a_slow_link_changes_no_result_and_no_byte() {
    assert_eq!(
        rows(Trouble::Slow).await,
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
