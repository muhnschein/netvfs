// SPDX-License-Identifier: LGPL-2.1-or-later
//! The WebDAV [`Backend`] (provider `webdav`): HTTPS only, Basic auth only over TLS.
//!
//! Options: `base_path` (the account's folder on the server), `host_key` (pinned TLS key). No credentials go
//! out before the identity check: `connect` only shakes hands, `authenticate` sends the first request.

use crate::http::{ALPN, Body, BodyReader, Http, Req, STALE_AFTER, Target};
use crate::io::{self, WebdavRead, X_OC_MTIME};
use crate::paths::{Base, below, child_name, encode, last_name, same};
use crate::status::{
    self, Op, error, member_failed, moved, proxy_gave_up, refuses_destination, stopped_halfway, unresolved,
};
use crate::xml::{self, PROPFIND_ENTRY, PROPFIND_QUOTA, Props, Response};
use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderName};
use http::{HeaderValue, Method, StatusCode};
use netvfs_tls::{Anchors, Client as Tls};
use netvfs_vfs::{
    Backend, CancelToken, Capabilities, Capability, Credentials, Entry, EntryFlags, EntryType, ErrorName,
    ListOptions, ListSink, NoHandle, Params, Progress, Prompter, RenameMode, ServerIdentity, Sink, Source,
    SpaceInfo, Status, WriteOptions, Zeroizing,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Mutex;

/// HTTPS.
pub const DEFAULT_PORT: u16 = 443;
/// Connect timeout when the caller gives none.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Request timeout when the caller gives none.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_mins(1);
/// Largest multistatus read, as it arrives: room for [`xml::MAX_RESPONSES`] of some 600 bytes.
pub const MAX_MULTISTATUS: usize = 128 * 1024 * 1024;
/// Largest error page read before the connection is dropped instead.
pub const MAX_ERROR_BODY: usize = 64 * 1024;

const DEPTH: HeaderName = HeaderName::from_static("depth");
const DESTINATION: HeaderName = HeaderName::from_static("destination");
const IF: HeaderName = HeaderName::from_static("if");
const OVERWRITE: HeaderName = HeaderName::from_static("overwrite");
const OC_TOTAL_LENGTH: HeaderName = HeaderName::from_static("oc-total-length");
const ASSEMBLED: &[u8] = b"/.file";
const STORED_PER_SECOND: u64 = 5_000_000;
const MAX_STORING: Duration = Duration::from_mins(30);
const REMOVING_A_TREE: Duration = Duration::from_mins(10);
const DASL: HeaderName = HeaderName::from_static("dasl");
const BASIC_SEARCH: &str = "DAV:basicsearch";
const MULTI_STATUS: u16 = 207;
const FIRST_PROCESSING_WAIT: Duration = Duration::from_millis(100);
const MAX_PROCESSING_WAIT: Duration = Duration::from_secs(2);
/// Entries per batch `search` hands on.
pub const SEARCH_BATCH: usize = 256;

/// What `connect` takes from the parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Where to connect.
    pub target: Target,
    /// The account's folder.
    pub base: Base,
    /// The user name when the credentials name none.
    pub username: String,
    /// `host_key`: the pinned key, `tls-spki-sha256 <base64>`.
    pub pin: Option<String>,
}

impl Settings {
    /// The settings of `params`.
    ///
    /// # Errors
    /// `Internal` for an empty host or one holding `@` or `/`, or a port out of range; `InvalidName` for a bad
    /// `base_path`.
    pub fn of(params: &Params) -> Result<Self, Status> {
        let (host, port) = netvfs_tls::host_port(params, DEFAULT_PORT)?;
        Ok(Self {
            target: Target {
                host,
                port,
                connect_timeout: netvfs_tls::timeout_or(params.connect_timeout_ms, DEFAULT_CONNECT_TIMEOUT),
                request_timeout: netvfs_tls::timeout_or(params.request_timeout_ms, DEFAULT_REQUEST_TIMEOUT),
                stale_after: STALE_AFTER,
            },
            base: Base::new(&params.option("base_path").unwrap_or_default())?,
            username: params.username.clone(),
            pin: params.option("host_key").filter(|p| !p.is_empty()),
        })
    }
}

/// The `Authorization` value of `user` and `secret`; `None` for neither.
///
/// # Errors
/// `AuthFailed` for a user name with `:` (Basic cannot carry it) or bytes a header cannot hold.
pub fn basic(user: &str, secret: &[u8]) -> Result<Option<HeaderValue>, Status> {
    if user.is_empty() && secret.is_empty() {
        return Ok(None);
    }
    if user.contains(':') {
        return Err(Status::new(ErrorName::AuthFailed, "A user name with ':' cannot sign in to WebDAV"));
    }
    let mut pair =
        Zeroizing::new(Vec::with_capacity(user.len().saturating_add(secret.len()).saturating_add(1)));
    pair.extend_from_slice(user.as_bytes());
    pair.push(b':');
    pair.extend_from_slice(secret);
    let mut value = Zeroizing::new(String::from("Basic "));
    data_encoding::BASE64.encode_append(&pair, &mut value);
    let mut header = HeaderValue::from_str(&value)
        .map_err(|_bad| Status::new(ErrorName::AuthFailed, "Unusable credentials"))?;
    header.set_sensitive(true);
    Ok(Some(header))
}

/// The entry of `name` with `props`.
#[must_use]
pub fn entry(name: &[u8], props: &Props) -> Entry {
    Entry {
        name: name.to_vec(),
        flags: if std::str::from_utf8(name).is_ok() { EntryFlags::NONE } else { EntryFlags::NAME_NOT_UTF8 },
        kind: if props.collection { EntryType::Directory } else { EntryType::File },
        size: if props.collection { None } else { props.length },
        mtime_ms: props.modified_ms,
        etag: props.etag.clone(),
        content_type: props.content_type.clone(),
        ..Entry::default()
    }
}

/// The file operations of a signed-in connection.
#[derive(Debug)]
pub struct Dav {
    /// The connection, shared with read handles.
    pub http: Arc<Mutex<Http>>,
    /// The account's folder.
    pub base: Base,
    /// Whether the account's folder reported a quota at sign-in (`SpaceInfo`).
    pub quota: bool,
    /// Whether the server is ownCloud or Nextcloud: a folder's etag changes with anything below it (`DeepETags`).
    pub owncloud: bool,
    /// The DAV root, when the server offers `SEARCH` with `basicsearch` there (`Search`).
    pub search_root: Option<Vec<u8>>,
    /// Where uploads are assembled before they replace a file, on Nextcloud (`AtomicPut`).
    pub uploads: Option<Vec<u8>>,
    /// Whether the server took a `Destination` only as `http://`: it speaks plain HTTP behind the proxy that ends TLS.
    pub plain_destination: AtomicBool,
    /// How long a file the server is still processing is waited for: the request timeout.
    pub patience: Duration,
}

/// What a folder's listing says beside its entries.
#[derive(Debug, Default)]
pub struct Listing {
    /// The folder's own properties, when the server answered with them.
    pub own: Option<Props>,
    /// Responses left out that may be entries of the folder.
    pub hidden: usize,
}

fn propfind_req(path: Vec<u8>, depth: &'static str, body: &'static str) -> Result<Req, Status> {
    Ok(Req::new(Method::from_bytes(b"PROPFIND").map_err(|e| Status::internal(e.to_string()))?, path)
        .header(DEPTH, HeaderValue::from_static(depth))
        .header(CONTENT_TYPE, HeaderValue::from_static("application/xml; charset=utf-8"))
        .body(Body::Full(Some(Bytes::from_static(body.as_bytes())))))
}

/// Sends `req` and reads the multistatus it is answered with.
///
/// # Errors
/// The answer's error; `ProtocolError` for anything but a multistatus.
pub async fn multistatus(http: &mut Http, req: Req) -> Result<Vec<Response>, Status> {
    let mut all = Vec::new();
    each_response(
        http,
        req,
        |r| {
            all.push(r);
            Ok(())
        },
        |_| {},
    )
    .await?;
    Ok(all)
}

/// Sends `req` and hands each response of the multistatus it is answered with to `on` as it arrives, and those
/// left out to `hidden` (as [`xml::read`]).
///
/// # Errors
/// The answer's error; `ProtocolError` for anything but a multistatus; the first error of `on`.
pub async fn each_response(
    http: &mut Http,
    req: Req,
    on: impl FnMut(Response) -> Result<(), Status>,
    hidden: impl FnMut(Option<&[u8]>),
) -> Result<(), Status> {
    let answer = http.send(req).await?;
    let (head, body) = answer.into_parts();
    if head.status.as_u16() != MULTI_STATUS {
        let page = http.error_page(body, MAX_ERROR_BODY).await;
        return Err(if head.status.is_success() {
            Status::new(ErrorName::ProtocolError, "The server does not speak WebDAV at this address")
                .with_detail(format!("HTTP {}", head.status))
        } else {
            error(head.status, Op::Other, &head.headers, &page, SystemTime::now())
        });
    }
    let mut reader = BodyReader::new(http, body, MAX_MULTISTATUS);
    let read = xml::read(&mut reader, on, hidden).await;
    reader.finish(read)
}

/// A request without body whose answer only counts by its status. A multistatus answer counts by its members: the
/// first failed one is the error, and one that cannot be read is a `ProtocolError`.
///
/// # Errors
/// The answer's error.
pub async fn simple(http: &mut Http, req: Req, op: Op) -> Result<StatusCode, Status> {
    let answer = http.send(req).await?;
    let (head, body) = answer.into_parts();
    if head.status.as_u16() == MULTI_STATUS {
        let mut reader = BodyReader::new(http, body, MAX_MULTISTATUS);
        let read = xml::first_failure(&mut reader).await;
        return match reader.finish(read)? {
            Some(code) => Err(error(
                StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                op,
                &head.headers,
                &[],
                SystemTime::now(),
            )
            .with_detail(format!("HTTP {MULTI_STATUS}, an item HTTP {code}"))),
            None => Ok(head.status),
        };
    }
    let page = http.error_page(body, MAX_ERROR_BODY).await;
    if head.status.is_success() {
        Ok(head.status)
    } else {
        Err(error(head.status, op, &head.headers, &page, SystemTime::now()))
    }
}

fn only_if(dst: &[u8], etag: &[u8]) -> Result<HeaderValue, Status> {
    let condition = [b"<", encode(dst).as_bytes(), b"> ([", etag, b"])"].concat();
    HeaderValue::from_bytes(&condition).map_err(|_bad| Status::invalid_args("Unusable etag"))
}

pub(crate) fn target_changed(gone: bool) -> Status {
    let (message, detail) = if gone {
        ("The file is gone from the server", "deleted")
    } else {
        ("The file changed on the server", "changed")
    };
    Status::new(ErrorName::TargetChanged, message).with_detail(detail)
}

fn not_replaced(e: Status) -> Status {
    match e.name {
        ErrorName::AlreadyExists => target_changed(false),
        ErrorName::NotFound => target_changed(true),
        _ => e,
    }
}

fn overwrite(replace: bool) -> HeaderValue {
    HeaderValue::from_static(if replace { "T" } else { "F" })
}

/// How much longer than the request timeout a server may take to store `bytes` (`None`: any amount).
#[must_use]
pub fn storing(bytes: Option<u64>) -> Duration {
    bytes.map_or(MAX_STORING, |b| Duration::from_secs(b / STORED_PER_SECOND)).min(MAX_STORING)
}

async fn search_offered(http: &mut Http, dav_root: Vec<u8>) -> bool {
    let Ok(answer) = http.send(Req::new(Method::OPTIONS, dav_root)).await else { return false };
    let (head, body) = answer.into_parts();
    http.discard(body, MAX_ERROR_BODY).await;
    head.status.is_success()
        && head.headers.get_all(DASL).iter().any(|v| v.to_str().is_ok_and(|v| v.contains(BASIC_SEARCH)))
}

impl Dav {
    /// The entry at location path `path`.
    ///
    /// # Errors
    /// `NotFound`; `Locked` when the server is still processing it once the request timeout runs out; `ProtocolError` when the server answered for it in a way that cannot be read; request errors.
    pub async fn stat(&self, path: &[u8]) -> Result<Entry, Status> {
        self.stat_until(path, Instant::now()).await
    }

    async fn stat_until(&self, path: &[u8], since: Instant) -> Result<Entry, Status> {
        let mut wait = FIRST_PROCESSING_WAIT;
        loop {
            let props = self.props(path).await?;
            if !props.processing {
                return Ok(entry(last_name(path), &props));
            }
            let left = self.patience.saturating_sub(since.elapsed());
            if left.is_zero() {
                return Err(status::processing());
            }
            tokio::time::sleep(wait.min(left)).await;
            wait = wait.saturating_mul(2).min(MAX_PROCESSING_WAIT);
        }
    }

    pub(crate) async fn exists(&self, path: &[u8]) -> Result<bool, Status> {
        match self.props(path).await {
            Ok(_) => Ok(true),
            Err(e) if e.name == ErrorName::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn found(&self, path: &[u8]) -> Result<Option<Entry>, Status> {
        match self.stat(path).await {
            Ok(there) => Ok(Some(there)),
            Err(e) if e.name == ErrorName::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(crate) async fn replaceable(&self, path: &[u8]) -> Result<Option<Entry>, Status> {
        let there = self.found(path).await?;
        if there.as_ref().is_some_and(|e| e.kind == EntryType::Directory) {
            return Err(Status::new(ErrorName::IsADirectory, "A folder has this name"));
        }
        Ok(there)
    }

    pub(crate) async fn still(&self, path: &[u8], known: Option<&Entry>) -> Result<(), Status> {
        match self.found(path).await?.zip(known) {
            Some((now, known)) if (now.size, now.mtime_ms) != (known.size, known.mtime_ms) => {
                Err(target_changed(false))
            }
            _ => Ok(()),
        }
    }

    async fn describe(
        &self,
        path: Vec<u8>,
        depth: &'static str,
        body: &'static str,
        mut on: impl FnMut(Response) -> Result<(), Status>,
        mut hidden: impl FnMut(Option<&[u8]>),
    ) -> Result<(), Status> {
        let http = &mut *self.http.lock().await;
        let answer =
            each_response(http, propfind_req(path.clone(), depth, body)?, &mut on, &mut hidden).await;
        match answer {
            Err(e) if moved(&e) && !path.ends_with(b"/") => {
                let folder = [path.as_slice(), b"/"].concat();
                each_response(http, propfind_req(folder, depth, body)?, on, hidden).await
            }
            other => other,
        }
    }

    async fn own_props(&self, path: Vec<u8>, body: &'static str) -> Result<Option<Props>, Status> {
        let mut own = None;
        self.describe(
            path,
            "0",
            body,
            |r| {
                own.get_or_insert(r.props);
                Ok(())
            },
            |_| {},
        )
        .await?;
        Ok(own)
    }

    async fn props(&self, path: &[u8]) -> Result<Props, Status> {
        let decoded = self.base.resolve(path, false)?;
        let mut first = None;
        let mut hidden = false;
        let answer = self
            .describe(
                decoded.clone(),
                "0",
                PROPFIND_ENTRY,
                |r| {
                    first.get_or_insert(r.props);
                    Ok(())
                },
                |p| hidden |= p.is_none_or(|p| same(p, &decoded)),
            )
            .await;
        if let Err(e) = answer {
            return Err(self.explain(path, e).await);
        }
        match first {
            Some(props) => Ok(props),
            None if hidden => {
                Err(Status::new(ErrorName::ProtocolError, "The server described the entry unreadably"))
            }
            None => Err(Status::new(ErrorName::NotFound, "No such file or folder")),
        }
    }

    /// The entries of folder `dir`.
    ///
    /// # Errors
    /// `NotADirectory` for a file, and request errors.
    pub async fn entries(&self, dir: &[u8], body: &'static str) -> Result<(Listing, Vec<Entry>), Status> {
        let mut entries = Vec::new();
        let listing = self
            .each_entry(dir, body, |e| {
                entries.push(e);
                Ok(())
            })
            .await?;
        Ok((listing, entries))
    }

    /// Hands each entry of folder `dir` to `on` as it arrives.
    ///
    /// # Errors
    /// `NotADirectory` for a file, request errors, and the first error of `on`.
    pub async fn each_entry(
        &self,
        dir: &[u8],
        body: &'static str,
        mut on: impl FnMut(Entry) -> Result<(), Status>,
    ) -> Result<Listing, Status> {
        let target = self.base.resolve(dir, false)?;
        let decoded = self.base.resolve(dir, true)?;
        let mut listing = Listing::default();
        let answer = self
            .describe(
                target,
                "1",
                body,
                |r| {
                    if same(&r.path, &decoded) {
                        if !r.props.collection {
                            return Err(Status::new(ErrorName::NotADirectory, "Not a folder"));
                        }
                        listing.own = Some(r.props);
                    } else if let Some(name) = child_name(&decoded, &r.path) {
                        on(entry(name, &r.props))?;
                    }
                    Ok(())
                },
                |path| {
                    if path.is_none_or(|p| child_name(&decoded, p).is_some()) {
                        listing.hidden = listing.hidden.saturating_add(1);
                    }
                },
            )
            .await;
        match answer {
            Ok(()) => Ok(listing),
            Err(e) => Err(self.explain(dir, e).await),
        }
    }

    async fn folder(&self) -> Result<Option<Props>, Status> {
        let decoded = self.base.resolve(b"", false)?;
        let own = self.own_props(decoded, PROPFIND_QUOTA).await?;
        if own.as_ref().is_some_and(|p| !p.collection) {
            return Err(Status::new(ErrorName::NotADirectory, "Not a folder"));
        }
        Ok(own)
    }

    async fn offers_search(&self) -> Option<Vec<u8>> {
        let root = self.base.dav_root()?;
        let target = [root.as_slice(), b"/"].concat();
        let offered = {
            let mut http = self.http.lock().await;
            search_offered(&mut http, target).await
        };
        offered.then_some(root)
    }

    /// The entries below folder `root` whose name holds `text`, `limit` at most, each named by its path below
    /// `root`.
    ///
    /// # Errors
    /// `Unsupported` without `SEARCH`, and request errors.
    pub async fn search(&self, root: &[u8], text: &str, limit: u32) -> Result<Vec<Entry>, Status> {
        let Some(dav_root) = &self.search_root else {
            return Err(Status::unsupported("The server offers no search"));
        };
        let folder = self.base.resolve(root, true)?;
        let scope = folder.strip_prefix(dav_root.as_slice()).unwrap_or(&folder);
        let scope = scope.strip_suffix(b"/").unwrap_or(scope);
        let body = xml::search_body(&encode(scope), text, limit);
        let req = Req::new(
            Method::from_bytes(b"SEARCH").map_err(|e| Status::internal(e.to_string()))?,
            [dav_root.as_slice(), b"/"].concat(),
        )
        .header(CONTENT_TYPE, HeaderValue::from_static("text/xml; charset=utf-8"))
        .body(Body::Full(Some(Bytes::from(body))));
        let found = {
            let mut http = self.http.lock().await;
            multistatus(&mut http, req).await?
        };
        let most = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(found
            .iter()
            .filter_map(|r| below(&folder, &r.path).map(|path| entry(path, &r.props)))
            .take(most)
            .collect())
    }

    async fn make_dir(&self, path: &[u8], exclusive: bool) -> Result<(), Status> {
        let decoded = self.base.resolve(path, true)?;
        let made = {
            let mut http = self.http.lock().await;
            simple(
                &mut http,
                Req::new(Method::from_bytes(b"MKCOL").map_err(|e| Status::internal(e.to_string()))?, decoded),
                Op::MakeDir,
            )
            .await
        };
        match made {
            Err(e) if e.name == ErrorName::AlreadyExists && !exclusive => {
                if self.stat(path).await?.kind == EntryType::Directory { Ok(()) } else { Err(e) }
            }
            Err(e) => Err(self.taken(path, e).await),
            Ok(_) => Ok(()),
        }
    }

    async fn remove_file(&self, path: &[u8]) -> Result<(), Status> {
        if self.stat(path).await?.kind == EntryType::Directory {
            return Err(Status::new(ErrorName::IsADirectory, "Is a folder"));
        }
        let decoded = self.base.resolve(path, false)?;
        let mut http = self.http.lock().await;
        simple(&mut http, Req::new(Method::DELETE, decoded), Op::Other).await.map(drop)
    }

    async fn remove_dir(&self, path: &[u8]) -> Result<(), Status> {
        if last_name(path).is_empty() {
            return Err(Status::permission_denied("Refusing to remove the account's folder"));
        }
        let (listing, entries) = self.entries(path, PROPFIND_ENTRY).await?;
        if listing.own.is_none() {
            return Err(Status::new(ErrorName::NotFound, "No such folder"));
        }
        if !entries.is_empty() {
            return Err(Status::new(ErrorName::DirectoryNotEmpty, "The folder is not empty"));
        }
        if listing.hidden > 0 {
            return Err(Status::new(ErrorName::DirectoryNotEmpty, "The folder is not empty")
                .with_detail("The server listed entries it could not describe"));
        }
        let decoded = self.base.resolve(path, true)?;
        let mut http = self.http.lock().await;
        simple(&mut http, Req::new(Method::DELETE, decoded), Op::Other).await.map(drop)
    }

    async fn remove_tree(&self, path: &[u8]) -> Result<(), Status> {
        if last_name(path).is_empty() {
            return Err(Status::permission_denied("Refusing to remove the account's folder"));
        }
        if self.stat(path).await?.kind != EntryType::Directory {
            return Err(Status::new(ErrorName::NotADirectory, "Not a folder"));
        }
        let req = Req::new(Method::DELETE, self.base.resolve(path, true)?).patience(REMOVING_A_TREE);
        match simple(&mut *self.http.lock().await, req, Op::Other).await {
            Err(e) if member_failed(&e) && e.name == ErrorName::Unsupported => {
                Err(Status::permission_denied("The server refuses to delete a part of this folder")
                    .with_detail(e.detail))
            }
            other => other.map(drop),
        }
    }

    async fn transfer(
        &self,
        method: &'static [u8],
        from: &[u8],
        to: &[u8],
        mode: RenameMode,
        recursive: bool,
    ) -> Result<(), Status> {
        let source = self.stat(from).await?;
        let folder = source.kind == EntryType::Directory;
        if folder && !recursive {
            return Err(Status::new(ErrorName::IsADirectory, "Copying a folder needs a recursive copy"));
        }
        let src = self.base.resolve(from, folder)?;
        let dst = self.base.resolve(to, folder)?;
        if same(&src, &dst) {
            return Ok(());
        }
        let mut target = None;
        if mode == RenameMode::Replace || !folder || method == b"COPY" {
            target = self.found(to).await?;
            if let Some(there) = &target {
                if mode == RenameMode::NoReplace {
                    return Err(Status::new(ErrorName::AlreadyExists, "The name is taken"));
                }
                if folder || there.kind == EntryType::Directory {
                    return Err(Status::new(ErrorName::AlreadyExists, "A folder cannot be replaced"));
                }
            }
        }
        let overwrite = overwrite(mode == RenameMode::Replace);
        let depth = HeaderValue::from_static(if folder || method == b"MOVE" { "infinity" } else { "0" });
        let method = Method::from_bytes(method).map_err(|e| Status::internal(e.to_string()))?;
        let patience = storing(source.size);
        let (witness, before) = if method.as_str() == "COPY" { (to, target) } else { (from, Some(source)) };
        let since = Instant::now();
        let mut again = true;
        loop {
            let order = || {
                Req::new(method.clone(), src.clone())
                    .header(OVERWRITE, overwrite.clone())
                    .header(DEPTH, depth.clone())
                    .patience(patience)
            };
            let e = match self.relocate(order, &dst, witness, before.as_ref()).await {
                Ok(()) => return Ok(()),
                Err(e) if !folder => return Err(self.explain(to, e).await),
                Err(e) => e,
            };
            if method.as_str() != "COPY" || !stopped_halfway(&e) {
                return Err(self.taken(to, e).await);
            }
            self.discard(&dst).await?;
            if !again {
                return Err(self.taken(to, e).await);
            }
            again = false;
            for path in self.processing_inside(from).await? {
                self.stat_until(&path, since).await?;
            }
        }
    }

    async fn relocate(
        &self,
        order: impl Fn() -> Req,
        dst: &[u8],
        witness: &[u8],
        before: Option<&Entry>,
    ) -> Result<(), Status> {
        let plain = self.plain_destination.load(Ordering::Relaxed);
        let since = Instant::now();
        let sent = self.send_to(order(), dst, plain).await;
        let Err(refusal) = sent else { return Ok(()) };
        if self.owncloud || plain || !refuses_destination(&refusal, since.elapsed()) {
            return Err(refusal);
        }
        if !self.found(witness).await.is_ok_and(|now| now.as_ref() == before) {
            return Err(refusal);
        }
        let since = Instant::now();
        match self.send_to(order(), dst, true).await {
            Ok(()) => {
                self.plain_destination.store(true, Ordering::Relaxed);
                Ok(())
            }
            Err(e) if refuses_destination(&e, since.elapsed()) => Err(refusal),
            Err(e) => Err(e),
        }
    }

    async fn send_to(&self, order: Req, dst: &[u8], plain: bool) -> Result<(), Status> {
        let req = order.header(DESTINATION, self.destination(dst, plain).await?);
        simple(&mut *self.http.lock().await, req, Op::Other).await.map(drop)
    }

    async fn destination(&self, decoded: &[u8], plain: bool) -> Result<HeaderValue, Status> {
        let authority = self.http.lock().await.target().authority();
        let scheme = if plain { "http" } else { "https" };
        HeaderValue::from_str(&format!("{scheme}://{authority}{}", encode(decoded)))
            .map_err(|_bad| Status::invalid_name("Unusable target path"))
    }

    pub(crate) async fn make_staging(&self, staging: &[u8]) -> Result<(), Status> {
        let method = Method::from_bytes(b"MKCOL").map_err(|e| Status::internal(e.to_string()))?;
        let req = Req::new(method, [staging, b"/"].concat());
        simple(&mut *self.http.lock().await, req, Op::MakeDir).await.map(drop)
    }

    pub(crate) async fn assemble(
        &self,
        staging: &[u8],
        dst: &[u8],
        replace: bool,
        before: Option<&Entry>,
        (bytes, modified): (u64, Option<i64>),
        if_etag: Option<&[u8]>,
    ) -> Result<(), Status> {
        let method = Method::from_bytes(b"MOVE").map_err(|e| Status::internal(e.to_string()))?;
        let mut req = Req::new(method, [staging, ASSEMBLED].concat())
            .header(DESTINATION, self.destination(dst, false).await?)
            .header(OVERWRITE, overwrite(replace))
            .header(OC_TOTAL_LENGTH, HeaderValue::from(bytes))
            .patience(storing(Some(bytes)));
        if let Some(seconds) = modified {
            req = req.header(X_OC_MTIME, HeaderValue::from(seconds));
        }
        if let Some(etag) = if_etag {
            req = req.header(IF, only_if(dst, etag)?);
        }
        let moved = simple(&mut *self.http.lock().await, req, Op::Other).await;
        match moved {
            Ok(_) => Ok(()),
            Err(e) if proxy_gave_up(&e) => {
                self.assembled_later(staging, dst, before, (bytes, modified), e).await
            }
            Err(e) => {
                let e = self.drop_staging(staging, e).await;
                Err(if if_etag.is_some() { not_replaced(e) } else { e })
            }
        }
    }

    async fn assembled_later(
        &self,
        staging: &[u8],
        dst: &[u8],
        before: Option<&Entry>,
        (bytes, modified): (u64, Option<i64>),
        e: Status,
    ) -> Result<(), Status> {
        let since = Instant::now();
        let patience = self.patience.saturating_add(storing(Some(bytes)));
        let mut wait = FIRST_PROCESSING_WAIT;
        while !patience.saturating_sub(since.elapsed()).is_zero() {
            tokio::time::sleep(wait).await;
            wait = wait.saturating_mul(2).min(MAX_PROCESSING_WAIT);
            match self.own_props([staging, b"/"].concat(), PROPFIND_ENTRY).await {
                Ok(_) => {}
                Err(gone) if gone.name == ErrorName::NotFound => {
                    let there = self.own_props(dst.to_vec(), PROPFIND_ENTRY).await.ok().flatten();
                    let new = |p: Props| {
                        let told_apart =
                            |old: &Entry| !old.etag.is_empty() && !p.etag.is_empty() && old.etag != p.etag;
                        let ours = |ms: i64| Some(ms.div_euclid(1000)) == modified;
                        p.length == Some(bytes)
                            && p.modified_ms.is_some_and(ours)
                            && before.is_none_or(told_apart)
                    };
                    return if there.is_some_and(new) { Ok(()) } else { Err(e) };
                }
                Err(_) => break,
            }
        }
        Err(e)
    }

    pub(crate) async fn drop_staging(&self, staging: &[u8], e: Status) -> Status {
        if e.detail.starts_with("HTTP ") {
            self.discard(staging).await.ok();
        }
        e
    }

    async fn processing_inside(&self, dir: &[u8]) -> Result<Vec<Vec<u8>>, Status> {
        let mut folders = vec![dir.to_vec()];
        let mut busy = Vec::new();
        while let Some(folder) = folders.pop() {
            let decoded = self.base.resolve(&folder, true)?;
            self.describe(
                self.base.resolve(&folder, false)?,
                "1",
                PROPFIND_ENTRY,
                |r| {
                    if let Some(name) = child_name(&decoded, &r.path) {
                        let path = [folder.as_slice(), b"/", name].concat();
                        if r.props.collection {
                            folders.push(path);
                        } else if r.props.processing {
                            busy.push(path);
                        }
                    }
                    Ok(())
                },
                |_| {},
            )
            .await?;
        }
        Ok(busy)
    }

    pub(crate) async fn discard(&self, dst: &[u8]) -> Result<(), Status> {
        let req = Req::new(Method::DELETE, dst.to_vec());
        let removed = simple(&mut *self.http.lock().await, req, Op::Other).await;
        match removed {
            Ok(_) => Ok(()),
            Err(e) if e.name == ErrorName::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn taken(&self, path: &[u8], e: Status) -> Status {
        if unresolved(&e) || e.name == ErrorName::NotFound {
            match self.stat(path).await {
                Ok(found) if unresolved(&e) || found.kind != EntryType::Directory => {
                    return Status::new(ErrorName::AlreadyExists, "The name is taken");
                }
                _ => {}
            }
        }
        self.explain(path, e).await
    }

    pub(crate) async fn explain(&self, path: &[u8], e: Status) -> Status {
        if !unresolved(&e) {
            return e;
        }
        let mut parent = path;
        while let Some(at) = parent.iter().rposition(|b| *b == b'/') {
            parent = parent.get(..at).unwrap_or_default();
            if parent.iter().all(|b| *b == b'/') {
                break;
            }
            let Ok(decoded) = self.base.resolve(parent, false) else { break };
            let answer = self.own_props(decoded, PROPFIND_ENTRY).await;
            match answer.map(|own| own.map(|p| p.collection)) {
                Ok(Some(false)) => return Status::new(ErrorName::NotADirectory, "A file is in the path"),
                Err(found) if found.name == ErrorName::NotFound => {
                    return Status::new(ErrorName::NotFound, "The parent folder does not exist");
                }
                Err(again) if unresolved(&again) => {}
                Ok(Some(true) | None) | Err(_) => break,
            }
        }
        e
    }

    async fn space_info(&self, dir: &[u8]) -> Result<SpaceInfo, Status> {
        let decoded = self.base.resolve(dir, false)?;
        let props = self.own_props(decoded, PROPFIND_QUOTA).await?.unwrap_or_default();
        if props.quota_available.is_none() && props.quota_used.is_none() {
            return Err(Status::unsupported("The server reports no free space"));
        }
        let total = props.quota_available.zip(props.quota_used).and_then(|(a, u)| a.checked_add(u));
        Ok(SpaceInfo { free: props.quota_available, total, used: props.quota_used })
    }

    async fn keep_alive(&self) -> Result<(), Status> {
        let decoded = self.base.resolve(b"", true)?;
        let mut http = self.http.lock().await;
        simple(&mut http, Req::new(Method::OPTIONS, decoded), Op::Other).await.map(drop)
    }
}

#[derive(Debug)]
struct Connected {
    http: Http,
    settings: Settings,
    mismatch: bool,
}

#[derive(Debug, Default)]
enum State {
    #[default]
    Idle,
    Connected(Box<Connected>),
    Ready(Box<Dav>),
}

/// One WebDAV connection.
#[derive(Debug)]
pub struct Webdav {
    state: State,
    anchors: Anchors,
}

impl Default for Webdav {
    fn default() -> Self {
        Self::new()
    }
}

fn not_signed_in() -> Status {
    Status::internal("Not signed in")
}

impl Webdav {
    /// Not connected; system CAs.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_anchors(Anchors::System)
    }

    /// Not connected; `anchors` make a certificate system trusted (tests).
    #[must_use]
    pub const fn with_anchors(anchors: Anchors) -> Self {
        Self { state: State::Idle, anchors }
    }

    async fn close(&mut self) {
        match std::mem::take(&mut self.state) {
            State::Idle => {}
            State::Connected(mut c) => c.http.close(),
            State::Ready(dav) => dav.http.lock().await.end(),
        }
    }

    fn dav(&self, cancel: &CancelToken) -> Result<&Dav, Status> {
        let State::Ready(dav) = &self.state else {
            return Err(not_signed_in());
        };
        cancel.check()?;
        Ok(dav)
    }
}

const fn capabilities() -> [Capability; 13] {
    [
        Capability::AtomicPut,
        Capability::AtomicReplace,
        Capability::ConditionalReplace,
        Capability::DeepETags,
        Capability::SetModifiedOnUpload,
        Capability::Search,
        Capability::ReadHandles,
        Capability::NativeNoReplace,
        Capability::ServerCopy,
        Capability::ServerCopyRecursive,
        Capability::SpaceInfo,
        Capability::ETags,
        Capability::RecursiveDelete,
    ]
}

impl Backend for Webdav {
    type Read = WebdavRead;
    type Write = NoHandle;

    async fn connect(
        &mut self,
        params: &Params,
        cancel: &CancelToken,
    ) -> Result<Option<ServerIdentity>, Status> {
        self.close().await;
        cancel.check()?;
        let settings = Settings::of(params)?;
        let tls = Tls::new(&settings.target.host, &[ALPN], &self.anchors)?;
        let mut http = Http::new(tls, settings.target.clone())?;
        cancel.guard(http.open()).await.map_err(netvfs_tls::connecting)?;
        let identity = http.tls().settle(settings.pin.is_some());
        let mismatch = netvfs_tls::refuses_credentials(settings.pin.as_deref(), http.tls().seen().as_ref());
        self.state = State::Connected(Box::new(Connected { http, settings, mismatch }));
        Ok(identity)
    }

    async fn authenticate(
        &mut self,
        credentials: &Credentials,
        _prompter: Option<&mut dyn Prompter>,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let mut connected = match std::mem::take(&mut self.state) {
            State::Connected(c) => c,
            other => {
                self.state = other;
                return Err(Status::internal("authenticate() needs a fresh connection"));
            }
        };
        if connected.mismatch {
            self.state = State::Connected(connected);
            return Err(netvfs_tls::identity_changed());
        }
        let user = if credentials.user.is_empty() { &connected.settings.username } else { &credentials.user };
        match basic(user, &credentials.secret) {
            Ok(Some(auth)) => connected.http.set_auth(auth),
            Ok(None) => {}
            Err(e) => {
                self.state = State::Connected(connected);
                return Err(e);
            }
        }
        let Connected { http, settings, .. } = *connected;
        let patience = settings.target.request_timeout;
        let mut dav = Dav {
            http: Arc::new(Mutex::new(http)),
            base: settings.base,
            quota: false,
            owncloud: false,
            search_root: None,
            uploads: None,
            plain_destination: AtomicBool::new(false),
            patience,
        };
        let probe = cancel.guard(dav.folder()).await;
        match probe {
            Ok(Some(own)) => {
                dav.quota = own.quota_available.is_some() || own.quota_used.is_some();
                dav.owncloud = own.owncloud;
                if dav.owncloud {
                    dav.search_root = cancel.guard(async { Ok(dav.offers_search().await) }).await?;
                    dav.uploads = dav.search_root.as_ref().and_then(|_| dav.base.uploads());
                }
                self.state = State::Ready(Box::new(dav));
                Ok(())
            }
            Ok(None) => Err(Status::new(ErrorName::ProtocolError, "The server did not describe the folder")),
            Err(e) if e.name == ErrorName::NotFound => {
                Err(Status::new(ErrorName::NotFound, "No WebDAV folder at this address")
                    .with_detail(e.detail))
            }
            Err(e) => Err(e),
        }
    }

    fn capabilities(&self) -> Capabilities {
        match &self.state {
            State::Ready(dav) => Capabilities {
                flags: capabilities()
                    .into_iter()
                    .filter(|c| dav.quota || *c != Capability::SpaceInfo)
                    .filter(|c| {
                        dav.owncloud || !matches!(c, Capability::DeepETags | Capability::SetModifiedOnUpload)
                    })
                    .filter(|c| dav.search_root.is_some() || *c != Capability::Search)
                    .filter(|c| {
                        dav.uploads.is_some()
                            || !matches!(c, Capability::AtomicPut | Capability::ConditionalReplace)
                    })
                    .collect(),
                ..Capabilities::default()
            },
            State::Idle | State::Connected(_) => Capabilities::default(),
        }
    }

    async fn disconnect(&mut self) {
        self.close().await;
    }

    async fn keep_alive(&mut self, cancel: &CancelToken) -> Result<(), Status> {
        let dav = self.dav(cancel)?;
        cancel.guard(dav.keep_alive()).await
    }

    fn alive(&mut self) -> bool {
        matches!(self.state, State::Ready(_))
    }

    async fn stat(&mut self, path: &[u8], _follow: bool, cancel: &CancelToken) -> Result<Entry, Status> {
        let dav = self.dav(cancel)?;
        cancel.guard(dav.stat(path)).await
    }

    async fn list(
        &mut self,
        dir: &[u8],
        options: ListOptions,
        sink: &mut dyn ListSink,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let dav = self.dav(cancel)?;
        let size = options.batch_size.max(1);
        let mut batch = Vec::with_capacity(size);
        let mut handed = false;
        let mut hand_on = |batch: &mut Vec<Entry>| {
            cancel.check()?;
            handed = true;
            let more = sink.entries(batch);
            batch.clear();
            if more { Ok(()) } else { Err(Status::canceled()) }
        };
        let listing = cancel
            .guard(dav.each_entry(dir, PROPFIND_ENTRY, |e| {
                batch.push(e);
                if batch.len() < size { Ok(()) } else { hand_on(&mut batch) }
            }))
            .await?;
        if !batch.is_empty() {
            hand_on(&mut batch)?;
        }
        if listing.own.is_none() && !handed {
            return Err(Status::new(ErrorName::NotFound, "No such folder"));
        }
        Ok(())
    }

    async fn search(
        &mut self,
        root: &[u8],
        text: &str,
        limit: u32,
        sink: &mut dyn ListSink,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let dav = self.dav(cancel)?;
        let found = cancel.guard(dav.search(root, text, limit)).await?;
        for batch in found.chunks(SEARCH_BATCH) {
            cancel.check()?;
            if !sink.entries(batch) {
                return Err(Status::canceled());
            }
        }
        Ok(())
    }

    async fn make_dir(&mut self, path: &[u8], exclusive: bool, cancel: &CancelToken) -> Result<(), Status> {
        let dav = self.dav(cancel)?;
        cancel.guard(dav.make_dir(path, exclusive)).await
    }

    async fn remove_file(&mut self, path: &[u8], cancel: &CancelToken) -> Result<(), Status> {
        let dav = self.dav(cancel)?;
        cancel.guard(dav.remove_file(path)).await
    }

    async fn remove_dir(&mut self, path: &[u8], cancel: &CancelToken) -> Result<(), Status> {
        let dav = self.dav(cancel)?;
        cancel.guard(dav.remove_dir(path)).await
    }

    async fn remove_tree(&mut self, path: &[u8], cancel: &CancelToken) -> Result<(), Status> {
        let dav = self.dav(cancel)?;
        cancel.guard(dav.remove_tree(path)).await
    }

    async fn rename(
        &mut self,
        from: &[u8],
        to: &[u8],
        mode: RenameMode,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let dav = self.dav(cancel)?;
        cancel.guard(dav.transfer(b"MOVE", from, to, mode, true)).await
    }

    async fn copy(
        &mut self,
        from: &[u8],
        to: &[u8],
        recursive: bool,
        mode: RenameMode,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let dav = self.dav(cancel)?;
        cancel.guard(dav.transfer(b"COPY", from, to, mode, recursive)).await
    }

    async fn space_info(&mut self, dir: &[u8], cancel: &CancelToken) -> Result<SpaceInfo, Status> {
        let dav = self.dav(cancel)?;
        cancel.guard(dav.space_info(dir)).await
    }

    async fn open_read(&mut self, path: &[u8], cancel: &CancelToken) -> Result<WebdavRead, Status> {
        let dav = self.dav(cancel)?;
        cancel.guard(io::open_read(dav, path)).await
    }

    async fn upload(
        &mut self,
        path: &[u8],
        options: &WriteOptions,
        source: &mut dyn Source,
        progress: &mut dyn Progress,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let dav = self.dav(cancel)?;
        cancel.guard(io::upload(dav, path, options, source, progress)).await
    }

    async fn download(
        &mut self,
        path: &[u8],
        offset: u64,
        length: Option<u64>,
        sink: &mut dyn Sink,
        progress: &mut dyn Progress,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let dav = self.dav(cancel)?;
        cancel.guard(io::download(dav, path, offset, length, sink, progress)).await
    }
}

#[cfg(test)]
mod tests;
