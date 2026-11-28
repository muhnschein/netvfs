// SPDX-License-Identifier: LGPL-2.1-or-later
use super::*;
use netvfs_faults::Proxy;
use netvfs_faults::matrix::{self, Subject, Trouble};

struct Dav {
    fake: Fake,
}

impl Subject for Dav {
    type Backend = Webdav;

    async fn connect(&self, port: u16, cancel: &CancelToken) -> Result<Webdav, Status> {
        let mut w = Webdav::with_anchors(anchors());
        let p = Params { port: i32::from(port), ..params(&self.fake, &[]) };
        w.connect(&p, cancel).await?;
        Ok(w)
    }

    async fn sign_in(&self, w: &mut Webdav, cancel: &CancelToken) -> Result<(), Status> {
        w.authenticate(&creds("alice", "secret"), None, cancel).await
    }

    fn folder(&self) -> Vec<u8> {
        b"/".to_vec()
    }
}

async fn rows(trouble: Trouble) -> Vec<String> {
    let dav = Dav { fake: server(Cert::Trusted).await };
    let proxy = Proxy::start(dav.fake.addr).unwrap();
    matrix::rows(&dav, &proxy, trouble).await.unwrap()
}

#[tokio::test]
async fn a_canceled_call_ends_while_the_server_is_silent() {
    assert_eq!(
        rows(Trouble::Stall).await,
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
    assert_eq!(
        rows(Trouble::Reset).await,
        [
            "Connect: ConnectionLost",
            "SignIn: ConnectionLost",
            "List: ConnectionLost, then Ok",
            "Read: ConnectionLost, then Ok",
            "Write: ConnectionLost, then Ok",
            "Rename: ConnectionLost, then Ok",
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
            "List: ConnectionLost, then Ok",
            "Read: ConnectionLost, then Ok",
            "Write: ProtocolError, then Ok",
            "Rename: ConnectionLost, then Ok",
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

#[tokio::test]
async fn a_password_changed_on_the_server_fails_each_call_after_one_request_and_changes_nothing() {
    let fake = server(Cert::Trusted).await;
    fake.put("/d", Node::Dir);
    fake.put("/d/f", file(b"kept"));
    let mut w = signed_in(&fake, "").await;
    let c = CancelToken::new();
    let before = fake.state.lock().unwrap().tree.clone();
    fake.with(|s| s.auth = Some("Basic changed".to_owned()));
    fake.clear_seen();

    let options = WriteOptions { disposition: Disposition::Truncate, ..WriteOptions::default() };
    let mut names = Vec::new();
    names.push(w.stat(b"/d/f", false, &c).await.map(drop));
    names.push(w.list(b"/d", ListOptions::default(), &mut Collect::default(), &c).await);
    names.push(w.download(b"/d/f", 0, None, &mut Out::default(), &mut Moves::quiet(), &c).await);
    names.push(
        w.upload(b"/d/f", &options, &mut Data(b"new".to_vec(), 0, true), &mut Moves::quiet(), &c).await,
    );
    names.push(
        w.upload(b"/d/g", &options, &mut Data(b"new".to_vec(), 0, false), &mut Moves::quiet(), &c).await,
    );
    names.push(w.rename(b"/d/f", b"/d/g", RenameMode::NoReplace, &c).await);
    names.push(w.make_dir(b"/d/e", true, &c).await);
    names.push(w.remove_file(b"/d/f", &c).await);
    names.push(w.remove_dir(b"/d", &c).await);
    let names: Vec<ErrorName> = names.into_iter().map(|r| r.unwrap_err().name).collect();

    assert_eq!(names, [ErrorName::AuthFailed; 9]);
    assert_eq!(
        fake.methods(),
        ["PROPFIND", "PROPFIND", "PROPFIND", "PUT", "PUT", "PROPFIND", "MKCOL", "PROPFIND", "PROPFIND"]
    );
    assert_eq!(fake.state.lock().unwrap().tree, before);
    fake.with(|s| s.auth = Some(AUTH.to_owned()));
    assert_eq!(w.stat(b"/d/f", false, &c).await.map(|entry| entry.size), Ok(Some(4)));
}
