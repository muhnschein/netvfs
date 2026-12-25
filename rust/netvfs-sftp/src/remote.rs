// SPDX-License-Identifier: LGPL-2.1-or-later
//! File operations over an SFTP [`Client`]: paths against the start folder, entries, the server's extensions, and
//! the checks that turn OpenSSH's plain failures into proper error names (existing target, folder, non-empty folder).

use crate::client::{Client, Field, PathOf, Simple, ok};
use crate::errors::{Failure, not_a_regular_file};
use crate::paths::{display, is_entry_name, join, last_component, resolve};
use crate::proto::{
    Attrs, FX_FAILURE, FXF_CREAT, FXF_EXCL, FXF_READ, FXF_WRITE, Limits, Reply, ServerVersion, Statvfs,
    decode_owner_names,
};
use netvfs_vfs::{
    Attributes, CancelToken, Capabilities, Capability, Entry, EntryFlags, EntryType, ErrorName, ListOptions,
    ListSink, RenameMode, SpaceInfo, Status,
};
use std::collections::{BTreeSet, HashMap};

/// Largest READ or WRITE.
pub const MAX_CHUNK: u32 = 256 * 1024;
/// READ and WRITE size without `limits@openssh.com`.
pub const FALLBACK_CHUNK: u32 = 32 * 1024;
/// Requests in flight per transfer or handle.
pub const WINDOW: usize = 16;
const MAX_SYMLINK_RESOLUTIONS: u32 = 512;
/// Most entries one listing may hold: a folder of 200 000 entries.
pub const MAX_ENTRIES: usize = 200_000;
const MAX_NAMES_WITH_DOTS: usize = MAX_ENTRIES.saturating_add(2);
const MAX_CACHED_NAMES: usize = 4096;
const COPY_PIECE: u64 = 16 * 1024 * 1024;
const TEMPORARY_NAMES: u32 = 10;
/// Mode of a new folder without `dir_mode`.
pub const DEFAULT_DIR_MODE: u32 = 0o777;
/// The permission bits.
pub const MODE_BITS: u32 = 0o7777;

/// The extensions this backend uses, as the server offers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools, reason = "one flag per extension")]
pub struct Extensions {
    /// `posix-rename@openssh.com`.
    pub posix_rename: bool,
    /// `statvfs@openssh.com`.
    pub statvfs: bool,
    /// `fsync@openssh.com`.
    pub fsync: bool,
    /// `hardlink@openssh.com`.
    pub hardlink: bool,
    /// `limits@openssh.com`.
    pub limits: bool,
    /// `users-groups-by-id@openssh.com`.
    pub users_groups: bool,
    /// `copy-data`.
    pub copy_data: bool,
}

impl Extensions {
    /// The extensions of `VERSION`, each with the version it must have.
    #[must_use]
    pub fn of(version: &ServerVersion) -> Self {
        Self {
            posix_rename: version.offers("posix-rename@openssh.com", "1"),
            statvfs: version.offers("statvfs@openssh.com", "2"),
            fsync: version.offers("fsync@openssh.com", "1"),
            hardlink: version.offers("hardlink@openssh.com", "1"),
            limits: version.offers("limits@openssh.com", "1"),
            users_groups: version.offers("users-groups-by-id@openssh.com", "1"),
            copy_data: version.offers("copy-data", "1"),
        }
    }
}

/// READ and WRITE sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunks {
    /// READ length.
    pub read: u32,
    /// WRITE length.
    pub write: u32,
}

/// The limit up to [`MAX_CHUNK`], or [`FALLBACK_CHUNK`] without one.
#[must_use]
pub fn chunk(limit: Option<u64>) -> u32 {
    match limit {
        None | Some(0) => FALLBACK_CHUNK,
        Some(n) => u32::try_from(n.min(u64::from(MAX_CHUNK))).unwrap_or(MAX_CHUNK),
    }
}

#[derive(Debug, Default)]
struct Owners {
    users: HashMap<u32, String>,
    groups: HashMap<u32, String>,
}

fn remember(cache: &mut HashMap<u32, String>, ids: &[u32], names: Vec<Vec<u8>>) {
    if cache.len().saturating_add(ids.len()) > MAX_CACHED_NAMES {
        cache.clear();
    }
    for (id, name) in ids.iter().zip(names) {
        cache.insert(*id, String::from_utf8_lossy(&name).into_owned());
    }
}

/// The type of an entry from its mode (`S_IFMT`).
#[must_use]
pub const fn kind_of(attrs: &Attrs) -> EntryType {
    match attrs.permissions {
        None => EntryType::Unknown,
        Some(mode) => match mode & 0o170_000 {
            0o100_000 => EntryType::File,
            0o040_000 => EntryType::Directory,
            0o120_000 => EntryType::Symlink,
            0 => EntryType::Unknown,
            _ => EntryType::Special,
        },
    }
}

/// An entry named `name` with `attrs`.
#[must_use]
pub fn entry_from(attrs: &Attrs, name: &[u8]) -> Entry {
    let mut entry = Entry {
        name: name.to_vec(),
        kind: kind_of(attrs),
        mode: attrs.permissions.map(|m| m & MODE_BITS),
        size: attrs.size,
        ..Entry::default()
    };
    if let Some((atime, mtime)) = attrs.times {
        entry.mtime_ms = Some(i64::from(mtime).saturating_mul(1000));
        entry.atime_ms = Some(i64::from(atime).saturating_mul(1000));
    }
    if let Some((uid, gid)) = attrs.ids {
        entry.uid = Some(u64::from(uid));
        entry.gid = Some(u64::from(gid));
    }
    if std::str::from_utf8(name).is_err() {
        entry.flags = entry.flags.union(EntryFlags::NAME_NOT_UTF8);
    }
    entry
}

async fn copy_pieces(
    c: &Client,
    read: &[u8],
    write: &[u8],
    size: u64,
    cancel: &CancelToken,
) -> Result<(), Failure> {
    let mut offset = 0;
    loop {
        let length = if size.saturating_sub(offset) > COPY_PIECE { COPY_PIECE } else { 0 };
        let fields =
            [Field::Str(read), Field::U64(offset), Field::U64(length), Field::Str(write), Field::U64(offset)];
        ok(c.extended("copy-data", &fields, cancel).await?)?;
        if length == 0 {
            return Ok(());
        }
        offset = offset.saturating_add(length);
    }
}

fn temporary_name(target: &[u8], n: u32) -> Vec<u8> {
    if n == 0 {
        [target, b".partial"].concat()
    } else {
        [target, format!(".{n}.partial").as_bytes()].concat()
    }
}

fn too_many_entries() -> Status {
    Status::new(ErrorName::ProtocolError, "The folder has too many entries")
}

fn fatal(s: &Status) -> bool {
    matches!(s.name, ErrorName::ConnectionLost | ErrorName::Canceled | ErrorName::Timeout)
}

enum Identity {
    Itself,
    OtherCase,
    Distinct,
}

/// The folder `path` lies in, `.` for a bare name.
#[must_use]
pub fn folder_of(path: &[u8]) -> &[u8] {
    path.strip_suffix(last_component(path)).filter(|f| !f.is_empty()).unwrap_or(b".")
}

fn seconds(ms: i64) -> Option<u32> {
    u32::try_from(ms.checked_div(1000)?).ok()
}

/// The mode and both times fit SFTP v3.
///
/// # Errors
/// `Internal`, before anything changes.
pub fn check_attributes(changes: &Attributes) -> Result<(), Status> {
    if let Some(mode) = changes.mode
        && mode & !MODE_BITS != 0
    {
        return Err(Status::internal(format!("Invalid mode {mode:o}")));
    }
    check_time(changes.mtime_ms)?;
    check_time(changes.atime_ms)
}

/// The time fits SFTP v3.
///
/// # Errors
/// `Internal`, before anything changes.
pub fn check_time(ms: Option<i64>) -> Result<(), Status> {
    if ms.is_some_and(|ms| seconds(ms).is_none()) {
        return Err(Status::internal("SFTP cannot store times before 1970 or after 2106"));
    }
    Ok(())
}

/// The space of `statvfs` in bytes.
#[must_use]
pub fn space_from(s: &Statvfs) -> SpaceInfo {
    let unit = if s.frsize == 0 { s.bsize } else { s.frsize };
    let scaled = |blocks: u64| blocks.saturating_mul(unit).min(i64::MAX.unsigned_abs());
    SpaceInfo {
        free: Some(scaled(s.bavail)),
        total: Some(scaled(s.blocks)),
        used: s.blocks.checked_sub(s.bfree).map(scaled),
    }
}

/// `statvfs@openssh.com` of `remote`.
///
/// # Errors
/// The server's status, or a local failure.
pub async fn statvfs(client: &Client, remote: &[u8], cancel: &CancelToken) -> Result<Statvfs, Failure> {
    match client.extended("statvfs@openssh.com", &[Field::Str(remote)], cancel).await? {
        Reply::Extended(data) => {
            Statvfs::decode(&data).map_err(|e| Failure::Local(crate::errors::malformed(e)))
        }
        other => Err(crate::client::not_ok(other)),
    }
}

async fn space_after(
    client: &Client,
    ext: &Extensions,
    place: &[u8],
    failure: &Failure,
    cancel: &CancelToken,
) -> Option<Statvfs> {
    if failure.code() != Some(FX_FAILURE) || !ext.statvfs || cancel.is_canceled() {
        return None;
    }
    statvfs(client, place, cancel).await.ok()
}

fn read_only(remote: &[u8]) -> Status {
    Status::new(ErrorName::ReadOnlyFilesystem, format!("{}: the file system is read-only", display(remote)))
}

/// The failure of a change of `remote`: `ReadOnlyFilesystem` when the server reports a plain failure and the file
/// system of `place` is read-only.
pub async fn change_failure(
    client: &Client,
    ext: &Extensions,
    remote: &[u8],
    place: &[u8],
    failure: &Failure,
    cancel: &CancelToken,
) -> Status {
    match space_after(client, ext, place, failure, cancel).await {
        Some(s) if s.read_only => read_only(remote),
        _ => failure.status(&display(remote)),
    }
}

/// The failure of a WRITE, CLOSE or fsync of `remote`; after a plain failure of the server `ReadOnlyFilesystem`, or
/// `NoSpace` when its free space is below `attempted` bytes.
pub async fn write_failure(
    client: &Client,
    ext: &Extensions,
    remote: &[u8],
    failure: &Failure,
    attempted: u64,
    cancel: &CancelToken,
) -> Status {
    let status = failure.status(&display(remote));
    match space_after(client, ext, remote, failure, cancel).await {
        Some(s) if s.read_only => read_only(remote),
        Some(s) if space_from(&s).free.is_some_and(|free| free < attempted) => {
            Status::new(ErrorName::NoSpace, format!("The server has no space left for {}", display(remote)))
        }
        Some(_) => Status::new(
            status.name,
            format!(
                "The server could not store {}. A storage quota may be used up, or the file is too large for the \
                 server's disk",
                display(remote)
            ),
        )
        .with_detail(status.message),
        None => status,
    }
}

/// SETSTAT of `remote`: `mode`, and the two times (SFTP v3 sets both
/// together: one not given keeps its value).
///
/// # Errors
/// The status of the STAT or SETSTAT.
pub async fn set_times(
    client: &Client,
    remote: &[u8],
    mtime_ms: Option<i64>,
    atime_ms: Option<i64>,
    mode: Option<u32>,
    cancel: &CancelToken,
) -> Result<(), Status> {
    let mut attrs = Attrs { permissions: mode, ..Attrs::default() };
    if mtime_ms.is_some() || atime_ms.is_some() {
        let current = if mtime_ms.is_none() || atime_ms.is_none() {
            entry_from(&client.stat(remote, true, cancel).await.map_err(|f| f.status(&display(remote)))?, b"")
        } else {
            Entry::default()
        };
        let mtime = mtime_ms.or(current.mtime_ms);
        let atime = atime_ms.or(current.atime_ms);
        let secs = |ms: Option<i64>| ms.and_then(seconds).unwrap_or(0);
        attrs.times = Some((secs(atime.or(mtime)), secs(mtime.or(atime))));
    }
    client.simple(Simple::Setstat(remote, attrs), cancel).await.map_err(|f| f.status(&display(remote)))
}

/// One signed-in SFTP session's file operations.
#[derive(Debug)]
pub struct Remote {
    client: Client,
    home: Vec<u8>,
    ext: Extensions,
    chunks: Chunks,
    dir_mode: u32,
    owners: Option<Owners>,
}

impl Remote {
    /// Learns what the server offers: limits, the start folder, and whether it names owners.
    ///
    /// # Errors
    /// The failure of the limits request.
    pub async fn new(
        client: Client,
        version: &ServerVersion,
        dir_mode: u32,
        cancel: &CancelToken,
    ) -> Result<Self, Status> {
        let ext = Extensions::of(version);
        let limits = if ext.limits {
            match client.extended("limits@openssh.com", &[], cancel).await.map_err(|f| f.status("limits"))? {
                Reply::Extended(data) => Some(Limits::decode(&data).map_err(crate::errors::malformed)?),
                other => return Err(crate::client::not_ok(other).status("limits")),
            }
        } else {
            None
        };
        let chunks =
            Chunks { read: chunk(limits.map(|l| l.max_read)), write: chunk(limits.map(|l| l.max_write)) };
        let home = match client.path_of(PathOf::Realpath(b"."), cancel).await {
            Ok(home) => home,
            Err(Failure::Local(s)) => return Err(s),
            Err(Failure::Server(_)) => Vec::new(),
        };
        let mut remote = Self { client, home, ext, chunks, dir_mode, owners: None };
        remote.detect_owners(cancel).await;
        cancel.check()?;
        Ok(remote)
    }

    /// The client (for handles and transfers).
    #[must_use]
    pub const fn client(&self) -> &Client {
        &self.client
    }

    /// The extensions offered.
    #[must_use]
    pub const fn extensions(&self) -> &Extensions {
        &self.ext
    }

    /// The READ and WRITE sizes.
    #[must_use]
    pub const fn chunks(&self) -> Chunks {
        self.chunks
    }

    /// The start folder.
    #[must_use]
    pub fn home(&self) -> &[u8] {
        &self.home
    }

    /// What this backend implements on this server.
    #[must_use]
    pub fn capabilities(&self) -> Capabilities {
        let mut flags: BTreeSet<Capability> = [
            Capability::ReadHandles,
            Capability::EfficientRanges,
            Capability::WriteResume,
            Capability::PosixModes,
            Capability::SetModified,
            Capability::SetModifiedOnUpload,
            Capability::Symlinks,
            Capability::NativeNoReplace,
        ]
        .into();
        for (offered, capability) in [
            (self.ext.hardlink, Capability::Hardlinks),
            (self.owners.is_some(), Capability::Ownership),
            (self.ext.statvfs, Capability::SpaceInfo),
            (self.ext.posix_rename, Capability::AtomicReplace),
            (self.ext.copy_data, Capability::ServerCopy),
        ] {
            if offered {
                flags.insert(capability);
            }
        }
        Capabilities { flags, ..Capabilities::default() }
    }

    /// The remote path of a caller's path.
    ///
    /// # Errors
    /// `InvalidName`.
    pub fn resolve(&self, path: &[u8]) -> Result<Vec<u8>, Status> {
        resolve(&self.home, path)
    }

    async fn detect_owners(&mut self, cancel: &CancelToken) {
        if !self.ext.users_groups {
            return;
        }
        let home = if self.home.is_empty() { b".".to_vec() } else { self.home.clone() };
        let Ok(Attrs { ids: Some((uid, gid)), .. }) = self.client.stat(&home, true, cancel).await else {
            return;
        };
        let mut owners = Owners::default();
        if let Ok((users, groups)) = self.owner_names(&[uid], &[gid], cancel).await {
            remember(&mut owners.users, &[uid], users);
            remember(&mut owners.groups, &[gid], groups);
            self.owners = Some(owners);
        }
    }

    async fn owner_names(
        &self,
        uids: &[u32],
        gids: &[u32],
        cancel: &CancelToken,
    ) -> Result<(Vec<Vec<u8>>, Vec<Vec<u8>>), Failure> {
        let pack = |ids: &[u32]| ids.iter().flat_map(|id| id.to_be_bytes()).collect::<Vec<u8>>();
        let (users, groups) = (pack(uids), pack(gids));
        let fields = [Field::Str(&users), Field::Str(&groups)];
        match self.client.extended("users-groups-by-id@openssh.com", &fields, cancel).await? {
            Reply::Extended(data) => decode_owner_names(&data, uids.len(), gids.len())
                .map_err(|e| Failure::Local(crate::errors::malformed(e))),
            other => Err(crate::client::not_ok(other)),
        }
    }

    async fn name_owners(&mut self, entries: &mut [Entry], cancel: &CancelToken) {
        let Some(owners) = &self.owners else {
            return;
        };
        let id = |v: Option<u64>| v.and_then(|v| u32::try_from(v).ok());
        let uids: Vec<u32> = entries
            .iter()
            .filter_map(|e| id(e.uid))
            .filter(|u| !owners.users.contains_key(u))
            .collect::<BTreeSet<u32>>()
            .into_iter()
            .collect();
        let gids: Vec<u32> = entries
            .iter()
            .filter_map(|e| id(e.gid))
            .filter(|g| !owners.groups.contains_key(g))
            .collect::<BTreeSet<u32>>()
            .into_iter()
            .collect();
        let answer = if uids.is_empty() && gids.is_empty() {
            None
        } else {
            self.owner_names(&uids, &gids, cancel).await.ok()
        };
        let Some(owners) = self.owners.as_mut() else {
            return;
        };
        if let Some((users, groups)) = answer {
            remember(&mut owners.users, &uids, users);
            remember(&mut owners.groups, &gids, groups);
        }
        for entry in entries {
            if entry.owner.is_empty()
                && let Some(name) = id(entry.uid).and_then(|u| owners.users.get(&u))
            {
                entry.owner.clone_from(name);
            }
            if entry.group.is_empty()
                && let Some(name) = id(entry.gid).and_then(|g| owners.groups.get(&g))
            {
                entry.group.clone_from(name);
            }
        }
    }

    async fn stat_remote(&self, remote: &[u8], follow: bool, cancel: &CancelToken) -> Result<Entry, Status> {
        self.client
            .stat(remote, follow, cancel)
            .await
            .map(|a| entry_from(&a, last_component(remote)))
            .map_err(|f| f.status(&display(remote)))
    }

    /// `stat` (`follow`) or `lstat`.
    ///
    /// # Errors
    /// As the server reports it.
    pub async fn stat(&mut self, path: &[u8], follow: bool, cancel: &CancelToken) -> Result<Entry, Status> {
        let remote = self.resolve(path)?;
        let mut one = [self.stat_remote(&remote, follow, cancel).await?];
        self.name_owners(&mut one, cancel).await;
        let [entry] = one;
        Ok(entry)
    }

    /// Batches of at most `batch_size` entries, one per READDIR reply at least; `.` and `..` dropped; symlink
    /// targets stat'ed on request.
    ///
    /// # Errors
    /// As the server reports it; `Canceled` when the sink stops.
    pub async fn list(
        &mut self,
        dir: &[u8],
        options: ListOptions,
        sink: &mut dyn ListSink,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let remote = self.resolve(dir)?;
        let handle = match self.client.opendir(&remote, cancel).await {
            Ok(handle) => handle,
            Err(f) => {
                let status = f.status(&display(&remote));
                if !fatal(&status)
                    && let Ok(entry) = self.stat_remote(&remote, true, cancel).await
                    && entry.kind != EntryType::Directory
                {
                    return Err(Status::new(
                        ErrorName::NotADirectory,
                        format!("{} is not a folder", display(&remote)),
                    ));
                }
                return Err(status);
            }
        };
        let result = self.read_entries(&handle, &remote, options, sink, cancel).await;
        if result.is_ok() {
            drop(self.client.close(&handle, cancel).await);
        } else {
            self.client.close_detached(&handle);
        }
        result
    }

    async fn read_entries(
        &mut self,
        handle: &[u8],
        remote: &[u8],
        options: ListOptions,
        sink: &mut dyn ListSink,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let batch_size = options.batch_size.max(1);
        let mut budget = MAX_SYMLINK_RESOLUTIONS;
        let mut batch = Vec::new();
        let mut seen: usize = 0;
        loop {
            cancel.check()?;
            let Some(names) =
                self.client.readdir(handle, cancel).await.map_err(|f| f.status(&display(remote)))?
            else {
                return Ok(());
            };
            seen = seen.saturating_add(names.len());
            if seen > MAX_NAMES_WITH_DOTS {
                return Err(too_many_entries());
            }
            for name in names.into_iter().filter(|n| is_entry_name(&n.filename)) {
                let mut entry = entry_from(&name.attrs, &name.filename);
                if options.resolve_symlink_types && entry.kind == EntryType::Symlink {
                    self.resolve_target(remote, &mut entry, &mut budget, cancel).await;
                }
                batch.push(entry);
                if batch.len() >= batch_size {
                    self.deliver(&mut batch, sink, cancel).await?;
                }
            }
            if !batch.is_empty() {
                self.deliver(&mut batch, sink, cancel).await?;
            }
        }
    }

    async fn resolve_target(&self, dir: &[u8], entry: &mut Entry, budget: &mut u32, cancel: &CancelToken) {
        let target = if *budget > 0 {
            self.stat_remote(&join(dir, &entry.name), true, cancel).await.ok()
        } else {
            None
        };
        *budget = budget.saturating_sub(1);
        match target {
            Some(t) => entry.target_kind = t.kind,
            None => entry.flags = entry.flags.union(EntryFlags::TARGET_UNKNOWN),
        }
    }

    async fn deliver(
        &mut self,
        batch: &mut Vec<Entry>,
        sink: &mut dyn ListSink,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        self.name_owners(batch, cancel).await;
        let more = sink.entries(batch);
        batch.clear();
        if more { Ok(()) } else { Err(Status::new(ErrorName::Canceled, "The listing was stopped")) }
    }

    /// MKDIR with the folder mode; an existing folder is success unless `exclusive`.
    ///
    /// # Errors
    /// As the server reports it; `AlreadyExists`.
    pub async fn make_dir(
        &mut self,
        path: &[u8],
        exclusive: bool,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let remote = self.resolve(path)?;
        let attrs = Attrs { permissions: Some(self.dir_mode), ..Attrs::default() };
        let Err(f) = self.client.simple(Simple::Mkdir(&remote, attrs), cancel).await else {
            return Ok(());
        };
        let status = f.status(&display(&remote));
        if fatal(&status) {
            return Err(status);
        }
        let Ok(existing) = self.stat_remote(&remote, true, cancel).await else {
            return Err(self.change_failure(&remote, &f, cancel).await);
        };
        if exclusive {
            return Err(Status::new(ErrorName::AlreadyExists, format!("{} exists", display(&remote))));
        }
        if existing.kind == EntryType::Directory {
            return Ok(());
        }
        Err(Status::new(ErrorName::AlreadyExists, format!("{} exists and is not a folder", display(&remote))))
    }

    /// A folder is `IsADirectory`.
    ///
    /// # Errors
    /// As the server reports it.
    pub async fn remove_file(&mut self, path: &[u8], cancel: &CancelToken) -> Result<(), Status> {
        let remote = self.resolve(path)?;
        let Err(f) = self.client.simple(Simple::Remove(&remote), cancel).await else {
            return Ok(());
        };
        let status = f.status(&display(&remote));
        if !fatal(&status)
            && let Ok(entry) = self.stat_remote(&remote, false, cancel).await
            && entry.kind == EntryType::Directory
        {
            return Err(Status::new(ErrorName::IsADirectory, format!("{} is a folder", display(&remote))));
        }
        Err(self.change_failure(&remote, &f, cancel).await)
    }

    /// A non-empty folder is `DirectoryNotEmpty`.
    ///
    /// # Errors
    /// As the server reports it.
    pub async fn remove_dir(&mut self, path: &[u8], cancel: &CancelToken) -> Result<(), Status> {
        let remote = self.resolve(path)?;
        let Err(f) = self.client.simple(Simple::Rmdir(&remote), cancel).await else {
            return Ok(());
        };
        let status = f.status(&display(&remote));
        if fatal(&status) {
            return Err(status);
        }
        let Ok(entry) = self.stat_remote(&remote, false, cancel).await else {
            return Err(status);
        };
        if entry.kind != EntryType::Directory {
            return Err(Status::new(
                ErrorName::NotADirectory,
                format!("{} is not a folder", display(&remote)),
            ));
        }
        let status = self.change_failure(&remote, &f, cancel).await;
        if !matches!(status.name, ErrorName::PermissionDenied | ErrorName::ReadOnlyFilesystem)
            && self.has_children(&remote, cancel).await
        {
            return Err(Status::new(
                ErrorName::DirectoryNotEmpty,
                format!("{} is not empty", display(&remote)),
            ));
        }
        Err(status)
    }

    async fn has_children(&self, remote: &[u8], cancel: &CancelToken) -> bool {
        let Ok(handle) = self.client.opendir(remote, cancel).await else {
            return false;
        };
        let mut found = false;
        let mut seen: usize = 0;
        while let Ok(Some(names)) = self.client.readdir(&handle, cancel).await {
            if names.iter().any(|n| n.filename != b"." && n.filename != b"..") {
                found = true;
                break;
            }
            seen = seen.saturating_add(names.len());
            if seen > MAX_NAMES_WITH_DOTS {
                break;
            }
        }
        self.client.close_detached(&handle);
        found
    }

    async fn change_failure(&self, remote: &[u8], failure: &Failure, cancel: &CancelToken) -> Status {
        change_failure(&self.client, &self.ext, remote, folder_of(remote), failure, cancel).await
    }

    async fn rename_failure(
        &self,
        source: &[u8],
        target: &[u8],
        failure: &Failure,
        cancel: &CancelToken,
    ) -> Status {
        let place = folder_of(target);
        let status = change_failure(&self.client, &self.ext, source, place, failure, cancel).await;
        if failure.code() != Some(FX_FAILURE)
            || status.name == ErrorName::ReadOnlyFilesystem
            || folder_of(source) == place
        {
            return status;
        }
        Status::unsupported(format!("The server cannot move {} to {}", display(source), display(place)))
            .with_detail(status.message)
    }

    async fn send_rename(
        &self,
        source: &[u8],
        target: &[u8],
        replace: bool,
        cancel: &CancelToken,
    ) -> Result<(), Failure> {
        if !replace {
            return self.client.simple(Simple::Rename(source, target), cancel).await;
        }
        let fields = [Field::Str(source), Field::Str(target)];
        ok(self.client.extended("posix-rename@openssh.com", &fields, cancel).await?)
    }

    async fn exists_as(&self, remote: &[u8], failure: Status, cancel: &CancelToken) -> Status {
        if fatal(&failure) || self.stat_remote(remote, false, cancel).await.is_err() {
            return failure;
        }
        Status::new(ErrorName::AlreadyExists, format!("{} exists", display(remote)))
    }

    /// Renames `from` to `to`; a folder is never replaced.
    ///
    /// # Errors
    /// As the server reports it; `AlreadyExists`.
    pub async fn rename(
        &mut self,
        from: &[u8],
        to: &[u8],
        mode: RenameMode,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let source = self.resolve(from)?;
        let target = self.resolve(to)?;
        match mode {
            RenameMode::NoReplace => self.rename_no_replace(&source, &target, cancel).await,
            RenameMode::Replace => self.rename_replacing(&source, &target, cancel).await,
        }
    }

    async fn rename_no_replace(
        &self,
        source: &[u8],
        target: &[u8],
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let shown = match self.stat_remote(target, false, cancel).await {
            Ok(_) => true,
            Err(s) if s.name == ErrorName::PermissionDenied => return Err(s),
            Err(_) => false,
        };
        if shown && !self.only_case_differs(source, target, cancel).await {
            return Err(Status::new(ErrorName::AlreadyExists, format!("{} exists", display(target))));
        }
        let Err(f) = self.send_rename(source, target, shown && self.ext.posix_rename, cancel).await else {
            return Ok(());
        };
        let status = f.status(&display(source));
        if status.name == ErrorName::NotFound {
            return Err(status);
        }
        let status = self.exists_as(target, status, cancel).await;
        if status.name == ErrorName::AlreadyExists {
            return Err(status);
        }
        Err(self.rename_failure(source, target, &f, cancel).await)
    }

    async fn only_case_differs(&self, source: &[u8], target: &[u8], cancel: &CancelToken) -> bool {
        if String::from_utf8_lossy(source).to_lowercase() != String::from_utf8_lossy(target).to_lowercase() {
            return false;
        }
        let name = last_component(target);
        let Ok(handle) = self.client.opendir(folder_of(target), cancel).await else {
            return false;
        };
        let mut listed = true;
        let mut found = false;
        let mut seen: usize = 0;
        loop {
            match self.client.readdir(&handle, cancel).await {
                Ok(Some(names)) => {
                    if names.iter().any(|n| n.filename == name) {
                        found = true;
                        break;
                    }
                    seen = seen.saturating_add(names.len());
                    if seen > MAX_NAMES_WITH_DOTS {
                        listed = false;
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    listed = false;
                    break;
                }
            }
        }
        drop(self.client.close(&handle, cancel).await);
        listed && !found
    }

    async fn identity_of(
        &self,
        source: &[u8],
        target: &[u8],
        cancel: &CancelToken,
    ) -> Result<Identity, Status> {
        let (source, target) = if folder_of(source) == folder_of(target) {
            (source.to_vec(), target.to_vec())
        } else {
            (self.canonical(source, cancel).await?, self.canonical(target, cancel).await?)
        };
        if source == target {
            Ok(Identity::Itself)
        } else if self.only_case_differs(&source, &target, cancel).await {
            Ok(Identity::OtherCase)
        } else {
            Ok(Identity::Distinct)
        }
    }

    async fn canonical(&self, path: &[u8], cancel: &CancelToken) -> Result<Vec<u8>, Status> {
        let folder = folder_of(path);
        let real = self
            .client
            .path_of(PathOf::Realpath(folder), cancel)
            .await
            .map_err(|f| f.status(&display(folder)))?;
        Ok(join(&real, last_component(path)))
    }

    async fn save_target(&self, target: &[u8], cancel: &CancelToken) -> Result<Vec<u8>, Status> {
        for n in 0..TEMPORARY_NAMES {
            let backup = join(folder_of(target), format!(".netvfs-replaced-{n}").as_bytes());
            match self.stat_remote(&backup, false, cancel).await {
                Ok(_) => continue,
                Err(s) if s.name == ErrorName::NotFound => {}
                Err(s) => return Err(s),
            }
            cancel.check()?;
            self.client
                .simple(Simple::Rename(target, &backup), &CancelToken::new())
                .await
                .map_err(|f| f.status(&format!("{} to {}", display(target), display(&backup))))?;
            return Ok(backup);
        }
        Err(Status::new(ErrorName::AlreadyExists, "No free name for the previous file"))
    }

    async fn replace_nonatomic(
        &self,
        source: &[u8],
        target: &[u8],
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        self.stat_remote(source, false, cancel).await?;
        let backup = self.save_target(target, cancel).await?;
        let finish = CancelToken::new();
        if let Err(f) = self.client.simple(Simple::Rename(source, target), &finish).await {
            let mut error = f.status(&display(source));
            if !matches!(self.stat_remote(target, false, &finish).await, Err(s) if s.name == ErrorName::NotFound)
                || self.client.simple(Simple::Rename(&backup, target), &finish).await.is_err()
            {
                error.message =
                    format!("{}. Check {} for the previous file", error.message, display(&backup));
            }
            return Err(error);
        }
        self.client.simple(Simple::Remove(&backup), &finish).await.map_err(|f| {
            let mut error = f.status(&display(&backup));
            error.message = format!("Replacement succeeded but cleanup failed. {}", error.message);
            error
        })
    }

    async fn rename_replacing(
        &self,
        source: &[u8],
        target: &[u8],
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let mut existing = match self.stat_remote(target, false, cancel).await {
            Ok(entry) => Some(entry),
            Err(s) if s.name == ErrorName::NotFound => None,
            Err(s) => return Err(s),
        };
        if existing.is_some() {
            match self.identity_of(source, target, cancel).await? {
                Identity::Itself => return Ok(()),
                Identity::OtherCase => existing = None,
                Identity::Distinct => {}
            }
        }
        if existing.as_ref().is_some_and(|e| e.kind == EntryType::Directory) {
            return Err(Status::new(ErrorName::AlreadyExists, format!("{} is a folder", display(target))));
        }
        if !self.ext.posix_rename && existing.is_some() {
            return self.replace_nonatomic(source, target, cancel).await;
        }
        if let Err(f) = self.send_rename(source, target, self.ext.posix_rename, cancel).await {
            return Err(self.rename_failure(source, target, &f, cancel).await);
        }
        if self.ext.posix_rename
            && existing.is_some_and(|e| e.kind == EntryType::File)
            && self.stat_remote(source, false, cancel).await.is_ok()
        {
            self.client
                .simple(Simple::Remove(source), cancel)
                .await
                .map_err(|f| f.status(&display(source)))?;
        }
        Ok(())
    }

    /// Every field is checked first.
    ///
    /// # Errors
    /// `Internal` for values SFTP v3 cannot store; as the server reports it.
    pub async fn set_attributes(
        &mut self,
        path: &[u8],
        changes: &Attributes,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        check_attributes(changes)?;
        let remote = self.resolve(path)?;
        if *changes == Attributes::default() {
            return self.stat_remote(&remote, true, cancel).await.map(drop);
        }
        set_times(&self.client, &remote, changes.mtime_ms, changes.atime_ms, changes.mode, cancel).await
    }

    /// The target verbatim.
    ///
    /// # Errors
    /// `InvalidName` for an entry that is no link; as the server reports it.
    pub async fn read_link(&mut self, path: &[u8], cancel: &CancelToken) -> Result<Vec<u8>, Status> {
        let remote = self.resolve(path)?;
        match self.client.path_of(PathOf::Readlink(&remote), cancel).await {
            Ok(target) => Ok(target),
            Err(f) => {
                let status = f.status(&display(&remote));
                if !fatal(&status)
                    && let Ok(entry) = self.stat_remote(&remote, false, cancel).await
                    && entry.kind != EntryType::Symlink
                {
                    return Err(Status::invalid_name(format!("{} is not a symbolic link", display(&remote))));
                }
                Err(status)
            }
        }
    }

    /// Creates a link to `target`, verbatim.
    ///
    /// # Errors
    /// `InvalidName` for an empty target or one with NUL; `AlreadyExists`.
    pub async fn make_symlink(
        &mut self,
        target: &[u8],
        link: &[u8],
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let remote = self.resolve(link)?;
        if target.is_empty() || target.contains(&0) {
            return Err(Status::invalid_name("Invalid link target"));
        }
        let Err(f) = self.client.simple(Simple::Symlink { target, link: &remote }, cancel).await else {
            return Ok(());
        };
        Err(self.exists_as(&remote, f.status(&display(&remote)), cancel).await)
    }

    /// Hard link, with `hardlink@openssh.com`.
    ///
    /// # Errors
    /// `Unsupported` without the extension; `AlreadyExists`.
    pub async fn make_hardlink(
        &mut self,
        existing: &[u8],
        link: &[u8],
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        if !self.ext.hardlink {
            return Err(Status::unsupported("The server cannot create hard links"));
        }
        let source = self.resolve(existing)?;
        let target = self.resolve(link)?;
        let fields = [Field::Str(&source), Field::Str(&target)];
        let result = match self.client.extended("hardlink@openssh.com", &fields, cancel).await {
            Ok(reply) => ok(reply),
            Err(f) => Err(f),
        };
        let Err(f) = result else {
            return Ok(());
        };
        let status = f.status(&display(&target));
        if status.name == ErrorName::NotFound {
            return Err(status);
        }
        Err(self.exists_as(&target, status, cancel).await)
    }

    /// Space info, with `statvfs@openssh.com`.
    ///
    /// # Errors
    /// `Unsupported` without the extension; as the server reports it.
    pub async fn space_info(&mut self, dir: &[u8], cancel: &CancelToken) -> Result<SpaceInfo, Status> {
        if !self.ext.statvfs {
            return Err(Status::unsupported("The server cannot report free space"));
        }
        let remote = self.resolve(dir)?;
        statvfs(&self.client, &remote, cancel)
            .await
            .map(|s| space_from(&s))
            .map_err(|f| f.status(&display(&remote)))
    }

    /// Server-side copy with `copy-data`: a file, never a folder.
    ///
    /// # Errors
    /// `Unsupported` without the extension, for a folder with `recursive` or for a FIFO, socket or device;
    /// `IsADirectory`, `AlreadyExists`, `NotFound`.
    pub async fn copy(
        &mut self,
        from: &[u8],
        to: &[u8],
        recursive: bool,
        mode: RenameMode,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        if !self.ext.copy_data {
            return Err(Status::unsupported("The server cannot copy files"));
        }
        let source = self.resolve(from)?;
        let target = self.resolve(to)?;
        let entry = self.stat_remote(&source, true, cancel).await?;
        if entry.kind == EntryType::Directory {
            if recursive {
                return Err(Status::unsupported("The server cannot copy folders"));
            }
            return Err(Status::new(ErrorName::IsADirectory, format!("{} is a folder", display(&source))));
        }
        if entry.kind == EntryType::Special {
            return Err(not_a_regular_file(&display(&source)));
        }
        if mode == RenameMode::Replace && source == target {
            return Ok(());
        }
        let existing = match self.stat_remote(&target, false, cancel).await {
            Ok(existing) if existing.kind == EntryType::Directory => {
                return Err(Status::new(
                    ErrorName::AlreadyExists,
                    format!("{} is a folder", display(&target)),
                ));
            }
            Ok(_) if mode == RenameMode::NoReplace => {
                return Err(Status::new(ErrorName::AlreadyExists, format!("{} exists", display(&target))));
            }
            Ok(existing) => Some(existing),
            Err(s) if s.name == ErrorName::NotFound => None,
            Err(s) => return Err(s),
        };
        let size = entry.size;
        if mode == RenameMode::NoReplace {
            return self.copy_data(&source, &target, entry.mode, size, cancel).await;
        }
        let kept_mode = existing.filter(|e| e.kind == EntryType::File).and_then(|e| e.mode).or(entry.mode);
        let temporary = self.copy_to_temporary(&source, &target, kept_mode, size, cancel).await?;
        let Err(status) = self.rename_replacing(&temporary, &target, cancel).await else {
            return Ok(());
        };
        if !fatal(&status) {
            drop(self.client.simple(Simple::Remove(&temporary), cancel).await);
        }
        Err(status)
    }

    async fn copy_to_temporary(
        &self,
        source: &[u8],
        target: &[u8],
        mode: Option<u32>,
        size: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<Vec<u8>, Status> {
        let mut taken = None;
        for n in 0..TEMPORARY_NAMES {
            let temporary = temporary_name(target, n);
            match self.copy_data(source, &temporary, mode, size, cancel).await {
                Ok(()) => return Ok(temporary),
                Err(s) if s.name == ErrorName::AlreadyExists => taken = Some(s),
                Err(s) => return Err(s),
            }
        }
        Err(taken.unwrap_or_else(|| Status::internal("no temporary name")))
    }

    async fn copy_data(
        &self,
        source: &[u8],
        target: &[u8],
        mode: Option<u32>,
        size: Option<u64>,
        cancel: &CancelToken,
    ) -> Result<(), Status> {
        let c = &self.client;
        let read = c
            .open(source, FXF_READ, &Attrs::default(), cancel)
            .await
            .map_err(|f| f.status(&display(source)))?;
        let attrs = Attrs { permissions: mode.map(|m| m & 0o777), ..Attrs::default() };
        let write = match c.open(target, FXF_WRITE | FXF_CREAT | FXF_EXCL, &attrs, cancel).await {
            Ok(handle) => handle,
            Err(f) => {
                c.close_detached(&read);
                let status = self.change_failure(target, &f, cancel).await;
                return Err(self.exists_as(target, status, cancel).await);
            }
        };
        let mut result = copy_pieces(c, &read, &write, size.unwrap_or_default(), cancel).await;
        if result.is_ok()
            && let Some(size) = size
        {
            let size = Attrs { size: Some(size), ..Attrs::default() };
            result = c.simple(Simple::Setstat(target, size), cancel).await;
        }
        c.close_detached(&read);
        if result.is_ok() {
            result = c.close(&write, cancel).await;
        } else {
            c.close_detached(&write);
        }
        let Err(f) = result else {
            return Ok(());
        };
        let status = f.status(&display(target));
        if status.name == ErrorName::Canceled || !fatal(&status) {
            drop(c.simple(Simple::Remove(target), cancel).await);
        }
        Err(status)
    }
}

#[cfg(test)]
mod tests;
