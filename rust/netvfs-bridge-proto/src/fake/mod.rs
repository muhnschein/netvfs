// SPDX-License-Identifier: LGPL-2.1-or-later
//! In-process fake bridge (tests only): serves `org.netvfs.Bridge1` over a unix socket pair (or
//! socket path) with an in-memory tree per location, configurable consent, locations, capabilities,
//! latency, failures and disconnects. Also replays the shared contract sequences ([`replay`]).

mod args;
mod fail;
mod iface;
pub mod replay;
mod state;
mod transfer;
mod tree;

pub use state::{CallRecord, Consent, Failure, FakeDrive, InfoValue, JobFailure};

use crate::access::Level;
use crate::connect::Connection;
use crate::errors::BridgeError;
use crate::methods::OBJECT_PATH;
use crate::wire::{WireCapabilities, WireLocation, WireNearby};
use futures_lite::StreamExt as _;
use state::{Shared, State};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};
use tokio::time::Instant;

/// Default capability set of a fake location.
pub const DEFAULT_CAPS: &[&str] = &[
    "Symlinks",
    "Hardlinks",
    "PosixModes",
    "SetModified",
    "ReadHandles",
    "EfficientRanges",
    "WriteResume",
    "AtomicReplace",
    "ServerCopy",
    "SpaceInfo",
    "Checksums",
    "Search",
];

/// A fake bridge. Cheap to clone; clones share all state.
#[derive(Clone)]
pub struct FakeBridge {
    shared: Arc<Shared>,
    _owner: Arc<Owner>,
}

struct Owner(Arc<Shared>);

impl Drop for Owner {
    fn drop(&mut self) {
        for session in self.0.take_sessions() {
            session.shut();
            drop(session.take_conn());
        }
    }
}

impl std::fmt::Debug for FakeBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeBridge")
    }
}

impl Default for FakeBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeBridge {
    /// A bridge with every account `full` and no locations.
    #[must_use]
    pub fn new() -> Self {
        let shared = Arc::new(Shared::new(State::default()));
        Self { _owner: Arc::new(Owner(Arc::clone(&shared))), shared }
    }

    /// A client connection to a fresh in-process session over a socket pair.
    ///
    /// # Errors
    /// The handshake failed.
    pub async fn connect(&self) -> Result<Connection, BridgeError> {
        let (client, server) = UnixStream::pair()?;
        let serving = self.serve_stream(server);
        let connecting = Connection::from_stream(client);
        let (handshake, connected) = futures_lite::future::zip(serving, connecting).await;
        handshake?;
        connected
    }

    /// Serves one client on `stream` (the server handshake).
    ///
    /// # Errors
    /// The handshake failed.
    pub async fn serve_stream(&self, stream: UnixStream) -> Result<(), BridgeError> {
        let session = self.shared.new_session();
        let conn = self.serve_session(stream, &session).await?;
        let mut messages = zbus::MessageStream::from(&conn);
        session.set_conn(conn);
        let shared = Arc::clone(&self.shared);
        tokio::spawn(async move {
            while let Some(Ok(_)) = messages.next().await {}
            shared.end_session(&session);
        });
        Ok(())
    }

    async fn serve_session(
        &self,
        stream: UnixStream,
        session: &Arc<state::Session>,
    ) -> Result<zbus::Connection, BridgeError> {
        let guid = zbus::Guid::generate();
        Ok(zbus::connection::Builder::unix_stream(stream.into_std()?)
            .server(guid)
            .p2p()
            .serve_at(OBJECT_PATH, iface::Checked::new(Arc::clone(&self.shared), Arc::clone(session)))
            .build()
            .await?)
    }

    /// Listens on a socket path like the bridge's socket-activated unit.
    ///
    /// # Errors
    /// The socket cannot be created.
    pub fn listen(&self, path: &Path) -> std::io::Result<Listener> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::remove_file(path).ok();
        let listener = UnixListener::bind(path)?;
        let me = self.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                me.shared.record_accept();
                if !me.shared.accepting() {
                    drop(stream);
                    continue;
                }
                let serving = me.clone();
                tokio::spawn(async move {
                    serving.serve_stream(stream).await.ok();
                });
            }
        });
        Ok(Listener { path: path.to_path_buf(), task })
    }

    /// While `false`, connections are accepted and closed at once (a bridge that
    /// keeps crashing), so reconnect attempts can be counted.
    pub fn set_accepting(&self, accepting: bool) {
        self.shared.with(|s| s.accepting = accepting);
    }

    /// Times at which connections reached the listener.
    #[must_use]
    pub fn accept_times(&self) -> Vec<Instant> {
        self.shared.with(|s| s.accepts.clone())
    }

    /// Closes every client connection (the client sees EOF).
    pub async fn disconnect_clients(&self) {
        for session in self.shared.take_sessions() {
            session.shut();
            if let Some(conn) = session.take_conn() {
                conn.close().await.ok();
            }
        }
    }

    /// Clients connected now.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.shared.with(|s| s.sessions.len())
    }

    /// What `Hello` answers (the bridge version).
    pub fn set_hello(&self, version: &str) {
        self.shared.with(|s| version.clone_into(&mut s.bridge_version));
    }

    /// The consent now.
    #[must_use]
    pub fn consent(&self) -> Consent {
        self.shared.with(|s| s.consent)
    }

    /// Changes what the user decided for this app, as the bridge does: `ConsentChanged` when `GetConsent` would say otherwise; when any location allows less, every client is disconnected, else `LocationsChanged`.
    pub async fn set_consent(&self, consent: Consent) {
        self.shared.decide(|s| s.consent = consent).await;
    }

    /// Location `id` at `level` (`None`: not allowed) instead of what [`FakeBridge::set_consent`] says; as there.
    pub async fn set_access(&self, id: &str, level: Option<Level>) {
        self.shared
            .decide(|s| {
                s.access.insert(id.to_owned(), level);
            })
            .await;
    }

    /// How often the user was asked (first `Hello` while `unknown`,
    /// `RequestConsent`).
    #[must_use]
    pub fn consent_requests(&self) -> u32 {
        self.shared.with(|s| s.consent_requests)
    }

    /// The user decides at once in Settings when asked.
    pub fn auto_consent(&self, answer: Option<Consent>) {
        self.shared.with(|s| s.auto_consent = answer);
    }

    /// An account location `account:<n>` (netvfs info keys `kind`, `host`,
    /// `accountId`, `path`, and `state` disconnected).
    pub async fn add_account(&self, n: i32, provider: &str, name: &str, host: &str) -> String {
        let id = format!("account:{n}");
        let info = vec![
            ("kind".to_owned(), InfoValue::Str("account".into())),
            ("host".to_owned(), InfoValue::Str(host.into())),
            ("path".to_owned(), InfoValue::Bytes(Vec::new())),
            ("accountId".to_owned(), InfoValue::Int(n)),
        ];
        self.add_location(&id, provider, name, info).await;
        id
    }

    /// Adds a location and tells every client (`LocationsChanged`).
    pub async fn add_location(&self, id: &str, provider: &str, name: &str, info: Vec<(String, InfoValue)>) {
        self.shared.with(|s| s.add_location(id, provider, name, info));
        self.shared.broadcast_locations().await;
    }

    /// Removes a location and tells every client.
    pub async fn remove_location(&self, id: &str) {
        self.shared.with(|s| s.remove_location(id));
        self.shared.broadcast_locations().await;
    }

    /// Sets or clears the `attention` info key (`auth-failed`,
    /// `server-identity-changed`).
    pub async fn set_attention(&self, id: &str, attention: Option<&str>) {
        self.shared.with(|s| {
            if let Some(rec) = s.locations.get_mut(id) {
                rec.info.retain(|(k, _)| k != "attention");
                if let Some(a) = attention {
                    rec.info.push(("attention".to_owned(), InfoValue::Str(a.to_owned())));
                }
            }
        });
        self.shared.broadcast_locations().await;
    }

    /// Sets the connection state of `id` (`state`: `disconnected`, `connecting`, `connected` or
    /// `failed`, `error` the name of a failure); tells every client if it changed. Unprompted, a
    /// location shows disconnected until a call needs a connection, and again after `Disconnect`.
    pub async fn set_state(&self, id: &str, state: &str, error: Option<&str>) {
        if self.shared.with(|s| s.set_state(id, state, error)) {
            self.shared.broadcast_locations().await;
        }
    }

    /// The `ListLocations` result as sent now.
    #[must_use]
    pub fn locations(&self) -> Vec<WireLocation> {
        self.shared.with(|s| s.wire_locations())
    }

    /// What `Capabilities` answers for `loc` (default: [`DEFAULT_CAPS`],
    /// `sha256`, 255).
    pub fn set_capabilities(
        &self,
        loc: &str,
        flags: &[&str],
        checksum_algorithms: &[&str],
        max_name_bytes: i64,
    ) {
        self.shared.with(|s| {
            s.caps.insert(
                loc.to_owned(),
                WireCapabilities {
                    flags: flags.iter().map(|f| (*f).to_owned()).collect(),
                    checksum_algorithms: checksum_algorithms.iter().map(|f| (*f).to_owned()).collect(),
                    max_name_bytes,
                },
            );
        });
    }

    /// The total space `SpaceInfo` reports for `loc`.
    pub fn set_space(&self, loc: &str, total: i64) {
        self.shared.with(|s| {
            s.space_total.insert(loc.to_owned(), total);
        });
    }

    /// Replaces the discovery result and notifies clients that asked for it.
    pub async fn set_nearby(&self, nearby: Vec<WireNearby>) {
        self.shared.with(|s| s.nearby = nearby);
        self.shared.broadcast_nearby().await;
    }

    /// A file on the fake server, with missing parent folders.
    pub fn put_file(&self, loc: &str, path: &[u8], data: &[u8]) {
        self.shared.with(|s| s.tree_mut(loc).put_file(path, data));
    }

    /// A folder on the fake server, with missing parent folders.
    pub fn put_dir(&self, loc: &str, path: &[u8]) {
        self.shared.with(|s| s.tree_mut(loc).put_dirs(path));
    }

    /// A symbolic link on the fake server.
    pub fn put_symlink(&self, loc: &str, path: &[u8], target: &[u8]) {
        self.shared.with(|s| s.tree_mut(loc).put_symlink(path, target));
    }

    /// A special file (FIFO, socket, device) on the fake server, with missing parent folders.
    pub fn put_special(&self, loc: &str, path: &[u8]) {
        self.shared.with(|s| s.tree_mut(loc).put_special(path));
    }

    /// Contents of a file on the fake server.
    #[must_use]
    pub fn file(&self, loc: &str, path: &[u8]) -> Option<Vec<u8>> {
        self.shared.with(|s| s.trees.get(loc).and_then(|t| t.file_data(path).ok().map(<[u8]>::to_vec)))
    }

    /// Whether `path` exists on the fake server of `loc`.
    #[must_use]
    pub fn exists(&self, loc: &str, path: &[u8]) -> bool {
        self.shared.with(|s| s.trees.get(loc).is_some_and(|t| t.node(path).is_some()))
    }

    /// While `held`, calls that take a request slot (not `List` or jobs) wait before they answer, holding it.
    pub fn hold_calls(&self, held: bool) {
        self.shared.with(|s| s.hold.send_replace(held));
    }

    /// Every call takes at least `latency` (virtual time under a paused clock).
    pub fn set_latency(&self, latency: Duration) {
        self.shared.with(|s| s.latency = latency);
    }

    /// When consent narrows, sends `LocationsChanged` and waits `stall` before it disconnects every client.
    pub fn stall_narrowing(&self, stall: Duration) {
        self.shared.with(|s| s.narrowing_stall = stall);
    }

    /// Bytes per transfer step; progress is sent after each step.
    pub fn set_chunk_size(&self, bytes: usize) {
        self.shared.with(|s| s.chunk = bytes.max(1));
    }

    /// Fails matching calls with `org.netvfs.Error.<name>`.
    pub fn fail(&self, failure: Failure) {
        self.shared.with(|s| s.failures.push(failure));
    }

    /// Fails the next call of `method` once.
    pub fn fail_next(&self, method: &str, name: &str, message: &str) {
        self.fail(Failure::new(method, name, message).times(1));
    }

    /// Makes jobs end with an error in `JobFinished` after some bytes.
    pub fn fail_job(&self, failure: JobFailure) {
        self.shared.with(|s| s.job_failures.push(failure));
    }

    /// Drops the scripted call and job failures.
    pub fn clear_failures(&self) {
        self.shared.with(|s| {
            s.failures.clear();
            s.job_failures.clear();
        });
    }

    /// Calls received, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<CallRecord> {
        self.shared.with(|s| s.calls.clone())
    }

    /// Calls of `method` received, in order.
    #[must_use]
    pub fn calls_of(&self, method: &str) -> Vec<CallRecord> {
        self.calls().into_iter().filter(|c| c.method == method).collect()
    }

    /// `Cancel` calls that stopped a running job.
    #[must_use]
    pub fn jobs_canceled(&self) -> usize {
        self.shared.with(|s| s.jobs_canceled)
    }

    /// `ListLocations` answers sent; each answers with the locations as they were when the call came.
    #[must_use]
    pub fn location_replies(&self) -> usize {
        self.shared.with(|s| s.location_replies)
    }

    /// Forgets the calls received so far.
    pub fn clear_calls(&self) {
        self.shared.with(|s| s.calls.clear());
    }

    /// What `GetFeatures` answers; by default every feature. `None`: a bridge without `GetFeatures`.
    pub fn set_features(&self, features: Option<&[&str]>) {
        self.shared.with(|s| s.features = features.map(|f| f.iter().map(|n| (*n).to_owned()).collect()));
    }

    /// What `GetNetwork` answers (`wifi` at first); tells every client (`NetworkChanged`).
    pub async fn set_network(&self, kind: &str) {
        self.shared.with(|s| kind.clone_into(&mut s.network));
        self.shared.broadcast_network().await;
    }

    /// The fake's clock for `loc`: new items get this date, and `Check` takes it for now.
    pub fn set_now_ms(&self, loc: &str, now_ms: i64) {
        self.shared.with(|s| s.tree_mut(loc).now_ms = now_ms);
    }

    /// Whether folders of `loc` carry an etag that changes with anything below them, as Nextcloud's do.
    pub fn set_deep_etags(&self, loc: &str, on: bool) {
        self.shared.with(|s| s.tree_mut(loc).deep_etags = on);
    }

    /// Sets the modification time of an item of `loc`.
    pub fn set_mtime(&self, loc: &str, path: &[u8], mtime_ms: i64) {
        self.shared.with(|s| drop(s.tree_mut(loc).set_attributes(path, None, Some(mtime_ms))));
    }

    /// Replaces the drives `ListDrives` lists and tells every client
    /// (`DrivesChanged`).
    pub async fn set_drives(&self, drives: Vec<FakeDrive>) {
        self.shared.with(|s| s.drives = drives);
        self.shared.broadcast_drives().await;
    }

    /// The drives, as mounted and unmounted.
    #[must_use]
    pub fn drives(&self) -> Vec<FakeDrive> {
        self.shared.with(|s| s.drives.clone())
    }

    /// `Some`: `Mount` mounts under `root` and creates the folder, `Unmount` removes it. `None`:
    /// under `/run/media/user`, nothing on disk.
    pub fn set_mount_root(&self, root: Option<&Path>) {
        self.shared.with(|s| s.mount_root = root.map(Path::to_path_buf));
    }

    /// `settings:<loc>`, `add:<provider>` and `storage` handoffs.
    #[must_use]
    pub fn handoffs(&self) -> Vec<String> {
        self.shared.with(|s| s.handoffs.clone())
    }

    /// The bridge lost its server connections: every read handle open now answers `ConnectionLost`.
    pub fn lose_server_connections(&self) {
        for session in self.shared.sessions_snapshot() {
            session.lose_handles();
        }
    }

    /// Read handles open in all sessions.
    #[must_use]
    pub fn open_handles(&self) -> usize {
        self.shared.sessions_snapshot().iter().map(|s| s.open_handles()).sum()
    }

    /// Jobs running in all sessions, as the bridge counts them against `MAX_JOBS`.
    #[must_use]
    pub fn running_jobs(&self) -> usize {
        self.shared.with(|s| s.jobs)
    }

    /// Requests in flight in all sessions (calls and listings), as the bridge counts them against `MAX_REQUESTS`.
    #[must_use]
    pub fn active_requests(&self) -> usize {
        self.shared.with(|s| s.requests)
    }
}

/// A listening socket of the fake; dropping it closes and removes the socket
/// (the bridge is gone).
#[derive(Debug)]
pub struct Listener {
    path: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Listener {
    /// The socket path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
        std::fs::remove_file(&self.path).ok();
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn temp_path(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("netvfs-bridge-proto-{}-{tag}-{n}", std::process::id()))
    }

    #[tokio::test]
    async fn locations_files_and_scripts_are_visible_to_the_test() {
        let fake = FakeBridge::new();
        let id = fake.add_account(7, "sftp", "NAS", "nas.local").await;
        assert_eq!(id, "account:7");
        fake.put_file(&id, b"d/f", b"data");
        fake.put_dir(&id, b"e");
        fake.put_symlink(&id, b"ln", b"d/f");
        assert_eq!(fake.file(&id, b"d/f").unwrap(), b"data");
        assert!(fake.exists(&id, b"e") && fake.exists(&id, b"ln"));
        assert!(!fake.exists(&id, b"nope") && !fake.exists("account:9", b"d"));
        assert_eq!(fake.locations().len(), 1);

        fake.set_attention(&id, Some("auth-failed")).await;
        let attention = crate::wire::value_str(&fake.locations()[0].info["attention"]);
        assert_eq!(attention.as_deref(), Some("auth-failed"));
        fake.set_attention(&id, None).await;
        assert!(!fake.locations()[0].info.contains_key("attention"));

        fake.remove_location(&id).await;
        assert!(fake.locations().is_empty());
        fake.set_consent(Consent::Unknown).await;
        assert_eq!(fake.consent(), Consent::Unknown);
        assert_eq!(fake.consent_requests(), 0);
        assert_eq!(fake.session_count(), 0);
        assert!(fake.calls().is_empty() && fake.handoffs().is_empty());
    }

    #[tokio::test]
    async fn a_client_that_called_hears_later_signals_even_if_its_connection_was_not_stored_yet() {
        let fake = FakeBridge::new();
        let (client, server) = UnixStream::pair().unwrap();
        let session = fake.shared.new_session();
        let (session_end, conn) =
            futures_lite::future::zip(fake.serve_session(server, &session), Connection::from_stream(client))
                .await;
        let (_served, conn) = (session_end.unwrap(), conn.unwrap());
        let mut signals = conn.signals();
        conn.proxy().hello("test").await.unwrap();
        fake.set_network("cellular").await;
        let heard = tokio::time::timeout(Duration::from_secs(30), signals.next()).await;
        let Ok(Some(Ok(crate::signals::Signal::NetworkChanged(network)))) = heard else {
            panic!("no NetworkChanged: {heard:?}");
        };
        assert_eq!(network, "cellular");
    }

    #[tokio::test]
    async fn the_listener_creates_and_removes_its_socket() {
        let dir = temp_path("listener");
        let path = dir.join("a/b/bridge.sock");
        let fake = FakeBridge::new();
        let listener = fake.listen(&path).unwrap();
        assert_eq!(listener.path(), path);
        assert!(path.exists());
        drop(listener);
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
