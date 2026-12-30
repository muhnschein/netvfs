// SPDX-License-Identifier: LGPL-2.1-or-later
//! The FTPS [`Backend`] (provider `ftps`): explicit TLS 1.3 only, protected data only, `MLSD`/`MLST` and
//! `EPSV` only. No plain FTP, no `LIST` parsing, no `PASV`.
//!
//! Options: `host_key` (pinned TLS key). No credentials go out before the identity check: `connect` only
//! shakes hands, `authenticate` sends `USER`.

use crate::ctrl::{Data, Session, Target, arg};
use crate::mlsx::{self, Line, MAX_ENTRIES, MAX_LISTING};
use crate::reply;
use netvfs_tls::{Anchors, Client as Tls};
use netvfs_vfs::{
    Backend, CancelToken, Capabilities, Capability, Credentials, Disposition, Entry, EntryFlags, EntryType,
    ErrorName, ExactSource, ListOptions, ListSink, NoHandle, Params, Progress, Prompter, RenameMode,
    ServerIdentity, Sink, Source, Status, WriteOptions, Zeroizing,
};
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

/// Explicit FTPS shares the FTP port.
pub const DEFAULT_PORT: u16 = 21;
/// Connect timeout when the caller gives none.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Reply timeout when the caller gives none.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_mins(1);
/// Upload and download block.
pub const CHUNK: usize = 256 * 1024;
const MAX_LINK_TARGETS: usize = 128;
const LINK_MODE: u32 = 0o777;
const LISTED_FOR: Duration = Duration::from_secs(5);
const MAX_LINK_TEXT: u64 = 4096;

/// What `connect` takes from the parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Where to connect.
    pub target: Target,
    /// The user name when the credentials name none.
    pub username: String,
    /// `host_key`: the pinned key, `tls-spki-sha256 <base64>`.
    pub pin: Option<String>,
}

impl Settings {
    /// The settings of `params`.
    ///
    /// # Errors
    /// `Internal` for an empty host or one holding `@` or `/`, or a port out of range.
    pub fn of(params: &Params) -> Result<Self, Status> {
        let (host, port) = netvfs_tls::host_port(params, DEFAULT_PORT)?;
        Ok(Self {
            target: Target {
                host,
                port,
                connect_timeout: netvfs_tls::timeout_or(params.connect_timeout_ms, DEFAULT_CONNECT_TIMEOUT),
                request_timeout: netvfs_tls::timeout_or(params.request_timeout_ms, DEFAULT_REQUEST_TIMEOUT),
            },
            username: params.username.clone(),
            pin: params.option("host_key").filter(|p| !p.is_empty()),
        })
    }
}

fn command(verb: &[u8], path: &[u8]) -> Result<Vec<u8>, Status> {
    let path = arg(path)?;
    let mut line = Vec::with_capacity(verb.len().saturating_add(path.len()).saturating_add(1));
    line.extend_from_slice(verb);
    line.push(b' ');
    line.extend_from_slice(path);
    Ok(line)
}

fn parent(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|b| *b == b'/') {
        None => b".",
        Some(0) => b"/",
        Some(at) => path.get(..at).unwrap_or(b"/"),
    }
}

fn name_of(path: &[u8]) -> &[u8] {
    path.rsplit(|b| *b == b'/').next().unwrap_or_default()
}

fn below(dir: &[u8], name: &[u8]) -> Vec<u8> {
    match dir {
        b"" => name.to_vec(),
        _ if dir.ends_with(b"/") => [dir, name].concat(),
        _ => [dir, b"/", name].concat(),
    }
}

fn is_root(path: &[u8]) -> bool {
    path.iter().all(|b| *b == b'/')
}

const fn broken(e: &Status) -> bool {
    matches!(e.name, ErrorName::ConnectionLost | ErrorName::Timeout)
}

fn unless_missing(entry: Result<Entry, Status>) -> Result<Option<Entry>, Status> {
    match entry {
        Ok(e) => Ok(Some(e)),
        Err(e) if e.name == ErrorName::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn not_found() -> Status {
    Status::new(ErrorName::NotFound, "No such file or folder")
}

#[derive(Debug, PartialEq, Eq)]
struct Facts {
    unique: Option<Vec<u8>>,
    mtime_ms: Option<i64>,
}

impl Facts {
    fn of(line: &[u8], entry: &Entry) -> Self {
        Self { unique: mlsx::unique(line).map(<[u8]>::to_vec), mtime_ms: entry.mtime_ms }
    }
}

#[derive(Debug)]
struct Listed {
    dir: Vec<u8>,
    at: Instant,
    folders: HashMap<Vec<u8>, Facts>,
}

impl Listed {
    fn holds(&self, path: &[u8]) -> bool {
        path != self.dir && (is_root(&self.dir) || path.starts_with(&below(&self.dir, b"")))
    }

    fn shows(&self, path: &[u8], now: &Facts) -> bool {
        self.dir == parent(path)
            && !LISTED_FOR.saturating_sub(self.at.elapsed()).is_zero()
            && self.folders.get(name_of(path)).is_some_and(|then| then == now)
    }
}

/// A signed-in connection.
#[derive(Debug)]
pub struct Ftp {
    session: Session,
    login: Login,
    mfmt: bool,
    issues_tickets: bool,
    listed: Vec<Listed>,
}

#[derive(Debug)]
struct Login {
    target: Target,
    user: String,
    secret: Zeroizing<Vec<u8>>,
}

impl Ftp {
    async fn ensure_ticket(&mut self) -> Result<(), Status> {
        if !self.issues_tickets || self.session.tls().tickets() > 0 {
            return Ok(());
        }
        let fresh = match Box::pin(self.fresh_session()).await {
            Err(e) if e.name == ErrorName::TooManyConnections => {
                self.session.leave().await;
                Box::pin(self.fresh_session()).await?
            }
            other => other?,
        };
        std::mem::replace(&mut self.session, fresh).quit().await;
        Ok(())
    }

    async fn fresh_session(&mut self) -> Result<Session, Status> {
        let mut fresh = Session::open(self.session.tls().clone(), self.login.target.clone()).await?;
        self.mfmt = sign_in(&mut fresh, &self.login.user, &self.login.secret)
            .await
            .inspect_err(|_| self.session.tls().forget_tickets())?;
        Ok(fresh)
    }

    /// The entry at `path` (`MLST`; servers differ on whether a link is described or its target); a refusal is
    /// `NotFound`.
    ///
    /// # Errors
    /// `NotFound`, connection errors.
    pub async fn stat(&mut self, path: &[u8]) -> Result<Entry, Status> {
        self.describe(path).await.map(|(entry, _)| entry)
    }

    async fn describe(&mut self, path: &[u8]) -> Result<(Entry, Facts), Status> {
        let r = self.session.cmd(&command(b"MLST", path)?).await?;
        match r.code {
            250 => {}
            450 | 550 => return Err(not_found().with_detail(r.text())),
            _ => return Err(reply::error(&r, "Reading the entry")),
        }
        let line = r.lines.iter().find_map(|l| l.strip_prefix(b" ")).ok_or_else(|| {
            Status::new(ErrorName::ProtocolError, "The server did not describe the entry")
                .with_detail(r.text())
        })?;
        let mut entry = match mlsx::parse(line) {
            Line::Current(e) | Line::Child(e) => e,
            Line::Skip => Entry { kind: EntryType::Directory, ..Entry::default() },
        };
        entry.name = name_of(path).to_vec();
        let facts = Facts::of(line, &entry);
        Ok((entry, facts))
    }

    /// The entry at `path`, never what a link there points to: a folder is looked up in its parent's listing, as
    /// some servers describe the target of a link in `MLST` (`ProFTPD` without `ShowSymlinks`, `SFTPGo`). A listing
    /// less than five seconds old will do while `MLST` gives the facts it gave. A folder the parent does not list may be
    /// a link: `TARGET_UNKNOWN`.
    ///
    /// # Errors
    /// As [`Self::stat`]; connection errors.
    pub async fn lstat(&mut self, path: &[u8]) -> Result<Entry, Status> {
        let (mut entry, facts) = self.describe(path).await?;
        if entry.kind != EntryType::Directory
            || is_root(path)
            || self.listed.iter().any(|l| l.shows(path, &facts))
        {
            return Ok(entry);
        }
        let name = name_of(path);
        let listed = match self.entries(parent(path)).await {
            Ok(listed) => listed.into_iter().find(|e| e.name == name),
            Err(e) if broken(&e) => return Err(e),
            Err(_) => None,
        };
        Ok(listed.unwrap_or_else(|| {
            entry.flags = entry.flags.union(EntryFlags::TARGET_UNKNOWN);
            entry
        }))
    }

    async fn size(&mut self, path: &[u8]) -> Result<Option<u64>, Status> {
        let r = self.session.cmd(&command(b"SIZE", path)?).await?;
        let digits = r.lines.first().filter(|_| r.code == 213).map(|l| l.trim_ascii());
        Ok(digits.and_then(|d| std::str::from_utf8(d).ok()).and_then(|d| d.parse().ok()))
    }

    async fn target(&mut self, link: &[u8]) -> Result<Option<(EntryType, Option<u64>)>, Status> {
        if let Some(size) = self.size(link).await? {
            return Ok(Some((EntryType::File, Some(size))));
        }
        let folder = self.session.enters(&command(b"CWD", link)?).await?;
        Ok(folder.then_some((EntryType::Directory, None)))
    }

    /// What `path` leads to. A link is told by `SIZE` (file) or `CWD` (folder), else stays a link with
    /// `TARGET_UNKNOWN`. A small file of mode 0777 gets its size from `SIZE`: `ProFTPD` without `ShowSymlinks`
    /// describes a linked file with the length of the link's text.
    ///
    /// # Errors
    /// As [`Self::stat`].
    pub async fn follow(&mut self, path: &[u8]) -> Result<Entry, Status> {
        let mut entry = self.stat(path).await?;
        match entry.kind {
            EntryType::Symlink => {
                let target = self.target(path).await?;
                if target.is_none() {
                    entry.flags = entry.flags.union(EntryFlags::TARGET_UNKNOWN);
                }
                (entry.kind, entry.size) = target.unwrap_or((EntryType::Symlink, None));
            }
            EntryType::File if entry.mode == Some(LINK_MODE) && entry.size < Some(MAX_LINK_TEXT) => {
                entry.size = self.size(path).await?.or(entry.size);
            }
            _ => {}
        }
        Ok(entry)
    }

    async fn name_targets(
        &mut self,
        dir: &[u8],
        batch: &mut [Entry],
        budget: &mut usize,
    ) -> Result<(), Status> {
        for link in batch.iter_mut().filter(|e| e.kind == EntryType::Symlink) {
            let target = if *budget > 0 { self.target(&below(dir, &link.name)).await? } else { None };
            *budget = budget.saturating_sub(1);
            match target {
                Some((kind, _)) => link.target_kind = kind,
                None => link.flags = link.flags.union(EntryFlags::TARGET_UNKNOWN),
            }
        }
        Ok(())
    }

    async fn find(&mut self, path: &[u8]) -> Result<Option<Entry>, Status> {
        unless_missing(self.stat(path).await)
    }

    async fn leads_to(&mut self, path: &[u8]) -> Result<Option<Entry>, Status> {
        unless_missing(self.follow(path).await)
    }

    async fn explain(&mut self, path: &[u8], e: Status) -> Status {
        if !matches!(e.name, ErrorName::PermissionDenied | ErrorName::InvalidName | ErrorName::ProtocolError)
        {
            return e;
        }
        match self.leads_to(parent(path)).await {
            Ok(None) => Status::new(ErrorName::NotFound, "The parent folder does not exist"),
            Ok(Some(p)) if p.kind != EntryType::Directory => {
                Status::new(ErrorName::NotADirectory, "A file is in the path")
            }
            _ => e,
        }
    }

    /// The entries of folder `dir`.
    ///
    /// # Errors
    /// `NotFound`, `NotADirectory`, `ProtocolError` over the caps, connection errors.
    pub async fn entries(&mut self, dir: &[u8]) -> Result<Vec<Entry>, Status> {
        let line = command(b"MLSD", dir)?;
        self.ensure_ticket().await?;
        let data = match self.session.data(&line, None, "Listing the folder").await {
            Ok(d) => d,
            Err(e) if matches!(e.name, ErrorName::PermissionDenied | ErrorName::ProtocolError) => {
                return Err(match self.leads_to(dir).await {
                    Ok(None) => not_found(),
                    Ok(Some(d)) if d.kind != EntryType::Directory => {
                        Status::new(ErrorName::NotADirectory, "Not a folder")
                    }
                    _ => e,
                });
            }
            Err(e) => return Err(e),
        };
        let (bytes, end) = self.session.read_all(data, MAX_LISTING, "Listing the folder").await?;
        if end.text().to_ascii_lowercase().contains("truncated") {
            return Err(too_many_entries().with_detail(end.text()));
        }
        let mut out = Vec::new();
        let mut folders = HashMap::new();
        for l in bytes.split(|b| *b == b'\n') {
            let l = l.strip_suffix(b"\r").unwrap_or(l);
            if let Line::Child(e) = mlsx::parse(l) {
                if out.len() >= MAX_ENTRIES {
                    return Err(too_many_entries());
                }
                if e.kind == EntryType::Directory {
                    folders.insert(e.name.clone(), Facts::of(l, &e));
                }
                out.push(e);
            }
        }
        self.listed.retain(|l| l.holds(dir));
        self.listed.push(Listed { dir: dir.to_vec(), at: Instant::now(), folders });
        Ok(out)
    }

    async fn make_dir(&mut self, path: &[u8], exclusive: bool) -> Result<(), Status> {
        if is_root(path) {
            return if exclusive {
                Err(Status::new(ErrorName::AlreadyExists, "The folder exists"))
            } else {
                Ok(())
            };
        }
        let r = self.session.cmd(&command(b"MKD", path)?).await?;
        if r.code == 257 {
            return Ok(());
        }
        let e = reply::error(&r, "Creating the folder");
        match self.leads_to(path).await? {
            Some(d) if d.kind == EntryType::Directory && !exclusive => Ok(()),
            Some(_) => Err(Status::new(ErrorName::AlreadyExists, "The name is taken")),
            None => Err(self.explain(path, e).await),
        }
    }

    async fn remove_file(&mut self, path: &[u8]) -> Result<(), Status> {
        let unseen = match self.lstat(path).await {
            Ok(e) if e.kind == EntryType::Directory => {
                return Err(Status::new(ErrorName::IsADirectory, "Is a folder"));
            }
            Ok(_) => None,
            Err(e) if e.name == ErrorName::NotFound => Some(e),
            Err(e) => return Err(e),
        };
        self.session
            .expect(&command(b"DELE", path)?, &[250, 200], "Removing the file")
            .await
            .map(drop)
            .map_err(|e| unseen.filter(|_| !broken(&e)).unwrap_or(e))
    }

    async fn remove_dir(&mut self, path: &[u8]) -> Result<(), Status> {
        if is_root(path) {
            return Err(Status::permission_denied("Refusing to remove the root folder"));
        }
        if self.stat(path).await?.kind != EntryType::Directory {
            return Err(Status::new(ErrorName::NotADirectory, "Not a folder"));
        }
        if !self.entries(path).await?.is_empty() {
            return Err(Status::new(ErrorName::DirectoryNotEmpty, "The folder is not empty"));
        }
        self.session.expect(&command(b"RMD", path)?, &[250, 200], "Removing the folder").await.map(drop)
    }

    async fn rename(&mut self, from: &[u8], to: &[u8], mode: RenameMode) -> Result<(), Status> {
        let source = self.stat(from).await?;
        if from == to {
            return Ok(());
        }
        if let Some(target) = self.find(to).await? {
            if mode == RenameMode::NoReplace {
                return Err(Status::new(ErrorName::AlreadyExists, "The target exists"));
            }
            if source.kind == EntryType::Directory || target.kind == EntryType::Directory {
                return Err(Status::new(ErrorName::AlreadyExists, "A folder cannot be replaced"));
            }
        }
        self.session.expect(&command(b"RNFR", from)?, &[350], "Renaming").await?;
        let r = self.session.cmd(&command(b"RNTO", to)?).await?;
        if r.code == 250 {
            return Ok(());
        }
        let e = reply::error(&r, "Renaming");
        let e = self.explain(to, e).await;
        if parent(from) == parent(to) || !reply::unexplained(&e) {
            return Err(e);
        }
        if self.find(from).await?.is_some() && self.find(to).await?.is_none() {
            return Err(Status::unsupported("The server cannot move this there").with_detail(e.detail));
        }
        Err(e)
    }

    async fn upload(
        &mut self,
        path: &[u8],
        options: &WriteOptions,
        source: &mut dyn Source,
        progress: &mut dyn Progress,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        match options.disposition {
            Disposition::Resume => return Err(Status::unsupported("Resuming uploads is not supported")),
            Disposition::CreateNew if cancel.guard(self.find(path)).await?.is_some() => {
                return Err(Status::new(ErrorName::AlreadyExists, "The file exists"));
            }
            Disposition::CreateNew | Disposition::Truncate => {}
        }
        let size = source.size();
        let mut source = ExactSource::new(source, options);
        cancel.guard(self.ensure_ticket()).await?;
        let mut data =
            match cancel.guard(self.session.data(&command(b"STOR", path)?, None, "Uploading")).await {
                Ok(d) => d,
                Err(e) => return Err(self.explain(path, e).await),
            };
        let mut sent = 0u64;
        progress.upload_opened();
        let mut buf = vec![0u8; CHUNK];
        let stopped = loop {
            let n = match source.read(&mut buf) {
                Ok(0) => break None,
                Ok(n) => n,
                Err(e) => break Some(e),
            };
            if let Err(e) = self.session.write(&mut data, buf.get(..n).unwrap_or_default(), cancel).await {
                break Some(e);
            }
            sent = sent.saturating_add(n as u64);
            progress.update(sent, size);
            if progress.canceled() {
                break Some(Status::canceled());
            }
        };
        self.session.close_later(data);
        let session = &mut self.session;
        cancel
            .guard(async {
                let closed = session.close_left().await;
                let Some(e) = stopped.or_else(|| closed.err()) else {
                    return session.finish("Uploading").await;
                };
                let ended = session.finish("Uploading").await;
                Err(ended
                    .err()
                    .filter(|said| e.name == ErrorName::ConnectionLost && !broken(said))
                    .unwrap_or(e))
            })
            .await?;
        match options.mtime_ms.and_then(mlsx::time_value) {
            Some(time) if self.mfmt => {
                let mut line = b"MFMT ".to_vec();
                line.extend_from_slice(time.as_bytes());
                line.push(b' ');
                line.extend_from_slice(arg(path)?);
                cancel
                    .guard(self.session.expect(&line, &[213], "Setting the modification time"))
                    .await
                    .map(drop)
            }
            _ => Ok(()),
        }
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
        let entry = cancel.guard(self.follow(path)).await?;
        if entry.kind == EntryType::Directory {
            return Err(Status::new(ErrorName::IsADirectory, "Is a folder"));
        }
        if length == Some(0) || entry.size.is_some_and(|s| offset >= s) {
            return Ok(());
        }
        cancel.guard(self.ensure_ticket()).await?;
        let restart = (offset > 0).then_some(offset);
        let mut data: Data =
            cancel.guard(self.session.data(&command(b"RETR", path)?, restart, "Downloading")).await?;
        let total =
            entry.size.map(|s| s.saturating_sub(offset)).map(|left| length.map_or(left, |l| l.min(left)));
        let mut left = length;
        let mut got = 0u64;
        let mut buf = vec![0u8; CHUNK];
        let stopped = loop {
            if left == Some(0) {
                break Some(None);
            }
            let want = left.map_or(buf.len(), |l| usize::try_from(l).unwrap_or(usize::MAX).min(buf.len()));
            let n = match self.session.read(&mut data, buf.get_mut(..want).unwrap_or_default(), cancel).await
            {
                Ok(0) => break None,
                Ok(n) => n,
                Err(e) => break Some(Some(e)),
            };
            if let Err(e) = sink.write(buf.get(..n).unwrap_or_default()) {
                break Some(Some(e));
            }
            got = got.saturating_add(n as u64);
            left = left.map(|l| l.saturating_sub(n as u64));
            progress.update(got, total);
            if progress.canceled() {
                break Some(Some(Status::canceled()));
            }
        };
        if let Some(e) = stopped {
            if cancel.is_canceled() {
                self.session.abort_later(data);
            } else {
                self.session.abort(data).await?;
            }
            return e.map_or(Ok(()), Err);
        }
        self.session.close_later(data);
        let session = &mut self.session;
        cancel
            .guard(async {
                drop(session.close_left().await);
                session.finish("Downloading").await.map(drop)
            })
            .await
    }
}

#[derive(Debug)]
struct Connected {
    session: Session,
    settings: Settings,
    mismatch: bool,
}

#[derive(Debug, Default)]
enum State {
    #[default]
    Idle,
    Connected(Box<Connected>),
    Ready(Box<Ftp>),
}

/// One FTPS connection.
#[derive(Debug)]
pub struct Ftps {
    state: State,
    anchors: Anchors,
}

impl Default for Ftps {
    fn default() -> Self {
        Self::new()
    }
}

impl Ftps {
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
            State::Connected(mut c) => c.session.quit().await,
            State::Ready(mut f) => f.session.quit().await,
        }
    }

    fn ftp(&mut self, cancel: &CancelToken) -> Result<&mut Ftp, Status> {
        let State::Ready(ftp) = &mut self.state else {
            return Err(Status::internal("Not signed in"));
        };
        cancel.check()?;
        Ok(ftp)
    }
}

async fn sign_in(session: &mut Session, user: &str, secret: &[u8]) -> Result<bool, Status> {
    if user.is_empty() {
        return Err(Status::new(ErrorName::AuthFailed, "FTP needs a user name"));
    }
    let r = session.cmd(&command(b"USER", user.as_bytes())?).await?;
    match r.code {
        230 => {}
        331 => {
            let mut pass = Zeroizing::new(b"PASS ".to_vec());
            if secret.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
                return Err(Status::new(ErrorName::AuthFailed, "Unusable password"));
            }
            pass.extend_from_slice(secret);
            let r = session.cmd(&pass).await?;
            match r.code {
                230 | 202 => {}
                332 => return Err(Status::unsupported("The server asks for an account (ACCT)")),
                _ => return Err(reply::error(&r, "Signing in")),
            }
        }
        332 => return Err(Status::unsupported("The server asks for an account (ACCT)")),
        _ => return Err(reply::error(&r, "Signing in")),
    }
    for line in [&b"PBSZ 0"[..], b"PROT P"] {
        let r = session.cmd(line).await?;
        if r.code != 200 {
            return Err(Status::new(ErrorName::SecurityPolicy, "The server does not protect file transfers")
                .with_detail(r.text()));
        }
    }
    session.expect(b"TYPE I", &[200], "Binary mode").await?;
    let feat = session.cmd(b"FEAT").await?;
    let features: Vec<Vec<u8>> = if feat.code == 211 {
        feat.lines.iter().map(|l| l.trim_ascii().to_ascii_uppercase()).collect()
    } else {
        Vec::new()
    };
    if !features.iter().any(|f| f.starts_with(b"MLST")) {
        return Err(Status::unsupported(
            "The server lists folders only in the old way; it needs MLSD (RFC 3659)",
        )
        .with_detail(feat.text()));
    }
    if features.iter().any(|f| f == b"UTF8") {
        session.cmd(b"OPTS UTF8 ON").await?;
    }
    Ok(features.iter().any(|f| f == b"MFMT"))
}

impl Backend for Ftps {
    type Read = NoHandle;
    type Write = NoHandle;

    async fn connect(
        &mut self,
        params: &Params,
        cancel: &CancelToken,
    ) -> Result<Option<ServerIdentity>, Status> {
        self.close().await;
        cancel.check()?;
        let settings = Settings::of(params)?;
        let tls = Tls::new(&settings.target.host, &[], &self.anchors)?;
        let session = cancel
            .guard(Session::open(tls, settings.target.clone()))
            .await
            .map_err(netvfs_tls::connecting)?;
        let identity = session.tls().settle(settings.pin.is_some());
        let mismatch =
            netvfs_tls::refuses_credentials(settings.pin.as_deref(), session.tls().seen().as_ref());
        self.state = State::Connected(Box::new(Connected { session, settings, mismatch }));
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
        let user = if credentials.user.is_empty() {
            connected.settings.username.clone()
        } else {
            credentials.user.clone()
        };
        let mfmt = cancel.guard(sign_in(&mut connected.session, &user, &credentials.secret)).await?;
        let login = Login {
            target: connected.settings.target.clone(),
            user,
            secret: Zeroizing::new(credentials.secret.to_vec()),
        };
        let issues_tickets = connected.session.tls().tickets() > 0;
        self.state = State::Ready(Box::new(Ftp {
            session: connected.session,
            login,
            mfmt,
            issues_tickets,
            listed: Vec::new(),
        }));
        Ok(())
    }

    fn capabilities(&self) -> Capabilities {
        match &self.state {
            State::Ready(ftp) => {
                let mut flags = BTreeSet::from([Capability::AtomicReplace]);
                if ftp.mfmt {
                    flags.insert(Capability::SetModifiedOnUpload);
                }
                Capabilities { flags, ..Capabilities::default() }
            }
            _ => Capabilities::default(),
        }
    }

    async fn disconnect(&mut self) {
        self.close().await;
    }

    async fn keep_alive(&mut self, cancel: &CancelToken) -> Result<(), Status> {
        let ftp = self.ftp(cancel)?;
        cancel.guard(ftp.session.expect(b"NOOP", &[200], "Keeping the connection")).await.map(drop)
    }

    fn alive(&mut self) -> bool {
        let State::Ready(ftp) = &mut self.state else { return false };
        !ftp.session.closed()
    }

    async fn stat(&mut self, path: &[u8], follow: bool, cancel: &CancelToken) -> Result<Entry, Status> {
        let ftp = self.ftp(cancel)?;
        cancel.guard(async { if follow { ftp.follow(path).await } else { ftp.lstat(path).await } }).await
    }

    async fn list(
        &mut self,
        dir: &[u8],
        options: ListOptions,
        sink: &mut dyn ListSink,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let ftp = self.ftp(cancel)?;
        let mut entries = cancel.guard(ftp.entries(dir)).await?;
        let mut budget = MAX_LINK_TARGETS;
        for batch in entries.chunks_mut(options.batch_size.max(1)) {
            cancel.check()?;
            if options.resolve_symlink_types {
                cancel.guard(ftp.name_targets(dir, batch, &mut budget)).await?;
            }
            if !sink.entries(batch) {
                return Err(Status::canceled());
            }
        }
        Ok(())
    }

    async fn make_dir(&mut self, path: &[u8], exclusive: bool, cancel: &CancelToken) -> Result<(), Status> {
        let ftp = self.ftp(cancel)?;
        cancel.guard(ftp.make_dir(path, exclusive)).await
    }

    async fn remove_file(&mut self, path: &[u8], cancel: &CancelToken) -> Result<(), Status> {
        let ftp = self.ftp(cancel)?;
        cancel.guard(ftp.remove_file(path)).await
    }

    async fn remove_dir(&mut self, path: &[u8], cancel: &CancelToken) -> Result<(), Status> {
        let ftp = self.ftp(cancel)?;
        cancel.guard(ftp.remove_dir(path)).await
    }

    async fn rename(
        &mut self,
        from: &[u8],
        to: &[u8],
        mode: RenameMode,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let ftp = self.ftp(cancel)?;
        cancel.guard(ftp.rename(from, to, mode)).await
    }

    async fn upload(
        &mut self,
        path: &[u8],
        options: &WriteOptions,
        source: &mut dyn Source,
        progress: &mut dyn Progress,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let ftp = self.ftp(cancel)?;
        ftp.upload(path, options, source, progress, cancel).await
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
        let ftp = self.ftp(cancel)?;
        ftp.download(path, offset, length, sink, progress, cancel).await
    }
}

fn too_many_entries() -> Status {
    Status::new(ErrorName::ProtocolError, "The folder has too many entries")
}

#[cfg(test)]
mod tests;
