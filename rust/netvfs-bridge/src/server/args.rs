// SPDX-License-Identifier: LGPL-2.1-or-later
//! Argument validation: a method call becomes a typed [`Call`]. Paths are normalised ([`super::paths`]), numbers range-checked, strings length- and charset-checked, unknown option keys refused. File descriptors are checked later.
//!
//! Errors: `InvalidName` for paths and link targets, `ProtocolError` for everything else (dispatch replies `org.freedesktop.DBus.Error.InvalidArgs`), `Unsupported` for an unknown method.

use super::paths::{NPath, normalize};
use crate::ffi::Version;
use crate::status::Status;
use crate::sys::fd::{self as sysfd, FileKind};
use netvfs_bridge_proto::limits::{
    DECODE_MAX_DEPTH, DECODE_MAX_ELEMENTS, DEFAULT_LIST_BATCH, MAX_CHECK_ETAG, MAX_CHECK_ITEMS, MAX_ID,
    MAX_LIST_BATCH, MAX_OFFSET, MAX_PATH, MAX_READ, MAX_READ_AHEAD, MAX_SEARCH_RESULTS, MAX_SHORT,
    MAX_TIME_MS, MAX_WALK_DEPTH, MIN_TIME_MS, max_body,
};
use netvfs_bridge_proto::methods::find_method;
use netvfs_bridge_proto::{ErrorName, Lane, MethodInfo, WireCheckItem, drive_info, wire::value_bytes};
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd as _, OwnedFd};
use zbus::Message;
use zbus::Variant;
use zbus::message::Body;
use zbus::wire;

const MAX_TOKEN: usize = 32;
const MAX_MODE: i64 = 0o7777;

/// A validated location id (`account:12`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LocId(String);

impl LocId {
    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `SetAttributes` changes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AttributeChanges {
    /// `mode`.
    pub mode: Option<u32>,
    /// `mtimeMs`, ms since the epoch.
    pub mtime_ms: Option<i64>,
    /// `atimeMs`, ms since the epoch.
    pub atime_ms: Option<i64>,
}

/// `ServerCopy` and `CopyAcross` options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CopyOpts {
    /// Copy folders with their content.
    pub recursive: bool,
    /// Replace an existing target.
    pub replace: bool,
}

/// How `Upload` writes the target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Disposition {
    /// `create`.
    #[default]
    CreateNew,
    /// `truncate`.
    Truncate,
    /// `resume`.
    Resume,
}

/// `Upload` and `Download` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferOpts {
    /// First byte, in the local file and remotely.
    pub offset: i64,
    /// Upload.
    pub size: i64,
    /// Upload only.
    pub disposition: Disposition,
    /// Upload only.
    pub create_mode: Option<u32>,
    /// Upload only.
    pub mtime_ms: Option<i64>,
    /// Upload only, with `Truncate`: the version to replace.
    pub only_if: Option<Version>,
}

impl Default for TransferOpts {
    fn default() -> Self {
        Self {
            offset: 0,
            size: -1,
            disposition: Disposition::CreateNew,
            create_mode: None,
            mtime_ms: None,
            only_if: None,
        }
    }
}

/// `Walk` options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkOpts {
    /// -1: unlimited; 0: the root's children only.
    pub max_depth: i32,
    /// Follow symbolic links to folders.
    pub follow_symlinks: bool,
    /// Accepted and passed on.
    pub post_order: bool,
}

impl Default for WalkOpts {
    fn default() -> Self {
        Self { max_depth: -1, follow_symlinks: false, post_order: false }
    }
}

#[derive(Debug)]
#[allow(missing_docs)]
pub enum Call {
    Hello { client: String },
    GetConsent,
    RequestConsent,
    GetFeatures,
    ListLocations,
    Capabilities { loc: LocId },
    Disconnect { loc: LocId },
    Discover { on: bool },
    List { loc: LocId, dir: NPath, lane: Lane, batch: u32 },
    Stat { loc: LocId, path: NPath, follow: bool, lane: Lane },
    ReadLink { loc: LocId, path: NPath },
    SpaceInfo { loc: LocId, path: NPath },
    Checksum { loc: LocId, path: NPath, algorithm: String },
    MakeDir { loc: LocId, path: NPath, exclusive: bool },
    RemoveFile { loc: LocId, path: NPath },
    RemoveDir { loc: LocId, path: NPath },
    Rename { loc: LocId, from: NPath, to: NPath, replace: bool },
    SetAttributes { loc: LocId, path: NPath, changes: AttributeChanges },
    MakeSymlink { loc: LocId, target: Vec<u8>, link: NPath },
    MakeHardlink { loc: LocId, existing: NPath, link: NPath },
    ServerCopy { loc: LocId, from: NPath, to: NPath, opts: CopyOpts },
    OpenRead { loc: LocId, path: NPath, lane: Lane },
    Read { handle: u32, offset: i64, max: u32 },
    ReadAhead { handle: u32, offset: i64, bytes: i64 },
    Close { handle: u32 },
    Upload { loc: LocId, path: NPath, fd: OwnedFd, opts: TransferOpts, lane: Lane },
    Download { loc: LocId, path: NPath, fd: OwnedFd, opts: TransferOpts, lane: Lane },
    CopyAcross { loc: LocId, path: NPath, dest_loc: LocId, dest_path: NPath, opts: CopyOpts },
    RemoveTree { loc: LocId, path: NPath },
    Walk { loc: LocId, path: NPath, opts: WalkOpts },
    Cancel { id: u32 },
    OpenAccountSettings { loc: LocId },
    AddAccount { provider: String },
    OpenStorageSettings,
    ListDrives,
    Mount { drive: String },
    Unmount { drive: String },
    Check { loc: LocId, items: Vec<CheckItem>, lane: Lane },
    GetNetwork,
    Search { loc: LocId, path: NPath, text: String, limit: u32 },
}

/// A folder of `Check` with the version the consumer knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckItem {
    /// The folder.
    pub path: NPath,
    /// Known etag, empty for none.
    pub etag: Vec<u8>,
    /// Known modification time in ms, `None` for none.
    pub mtime_ms: Option<i64>,
}

impl Call {
    /// The method's name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Hello { .. } => "Hello",
            Self::GetConsent => "GetConsent",
            Self::RequestConsent => "RequestConsent",
            Self::GetFeatures => "GetFeatures",
            Self::ListLocations => "ListLocations",
            Self::Capabilities { .. } => "Capabilities",
            Self::Disconnect { .. } => "Disconnect",
            Self::Discover { .. } => "Discover",
            Self::List { .. } => "List",
            Self::Stat { .. } => "Stat",
            Self::ReadLink { .. } => "ReadLink",
            Self::SpaceInfo { .. } => "SpaceInfo",
            Self::Checksum { .. } => "Checksum",
            Self::MakeDir { .. } => "MakeDir",
            Self::RemoveFile { .. } => "RemoveFile",
            Self::RemoveDir { .. } => "RemoveDir",
            Self::Rename { .. } => "Rename",
            Self::SetAttributes { .. } => "SetAttributes",
            Self::MakeSymlink { .. } => "MakeSymlink",
            Self::MakeHardlink { .. } => "MakeHardlink",
            Self::ServerCopy { .. } => "ServerCopy",
            Self::OpenRead { .. } => "OpenRead",
            Self::Read { .. } => "Read",
            Self::ReadAhead { .. } => "ReadAhead",
            Self::Close { .. } => "Close",
            Self::Upload { .. } => "Upload",
            Self::Download { .. } => "Download",
            Self::CopyAcross { .. } => "CopyAcross",
            Self::RemoveTree { .. } => "RemoveTree",
            Self::Walk { .. } => "Walk",
            Self::Cancel { .. } => "Cancel",
            Self::OpenAccountSettings { .. } => "OpenAccountSettings",
            Self::AddAccount { .. } => "AddAccount",
            Self::OpenStorageSettings => "OpenStorageSettings",
            Self::ListDrives => "ListDrives",
            Self::Mount { .. } => "Mount",
            Self::Unmount { .. } => "Unmount",
            Self::Check { .. } => "Check",
            Self::GetNetwork => "GetNetwork",
            Self::Search { .. } => "Search",
        }
    }

    /// The method's entry of the method table.
    #[must_use]
    pub fn method(&self) -> &'static MethodInfo {
        let name = self.name();
        find_method(name).unwrap_or(&netvfs_bridge_proto::METHODS[0])
    }

    /// The lane the call runs in.
    #[must_use]
    pub fn lane(&self) -> Lane {
        match self {
            Self::List { lane, .. }
            | Self::Stat { lane, .. }
            | Self::OpenRead { lane, .. }
            | Self::Upload { lane, .. }
            | Self::Download { lane, .. }
            | Self::Check { lane, .. } => *lane,
            _ => self.method().lane,
        }
    }

    /// Fails with `PermissionDenied` until the user granted consent.
    #[must_use]
    pub fn needs_consent(&self) -> bool {
        self.method().needs_consent
    }
}

/// Validates a method call of `org.netvfs.Bridge1`: method, signature, then arguments. The caller checked path and interface.
///
/// # Errors
/// `Unsupported` for an unknown method, `ProtocolError` for a wrong
/// signature or argument, `InvalidName` for a bad path.
pub fn decode(msg: &Message) -> Result<Call, Status> {
    let header = msg.header();
    let member = header.member().map_or("", |m| m.as_str());
    let method = find_method(member).ok_or_else(|| Status::new(ErrorName::Unsupported, "No such method"))?;
    if *header.signature() != method.input {
        return Err(Status::invalid_args(format!("{member} takes ({})", method.input)));
    }
    let body = msg.body();
    if body.len() > max_body(method.name) {
        return Err(Status::invalid_args("Arguments too large"));
    }
    decoder(method.name)(&body)
}

type Decoder = fn(&Body) -> Result<Call, Status>;

const DECODERS: [(&str, Decoder); 40] = [
    ("Hello", hello),
    ("GetConsent", |_| Ok(Call::GetConsent)),
    ("RequestConsent", |_| Ok(Call::RequestConsent)),
    ("GetFeatures", |_| Ok(Call::GetFeatures)),
    ("ListLocations", |_| Ok(Call::ListLocations)),
    ("Capabilities", |b| loc_only(b).map(|loc| Call::Capabilities { loc })),
    ("Disconnect", |b| loc_only(b).map(|loc| Call::Disconnect { loc })),
    ("Discover", |b| deserialize::<(bool,)>(b).map(|(on,)| Call::Discover { on })),
    ("List", list),
    ("Stat", stat),
    ("ReadLink", |b| loc_path(b).map(|(loc, path)| Call::ReadLink { loc, path })),
    ("SpaceInfo", |b| loc_path(b).map(|(loc, path)| Call::SpaceInfo { loc, path })),
    ("Checksum", checksum),
    ("MakeDir", make_dir),
    ("RemoveFile", |b| loc_path(b).map(|(loc, path)| Call::RemoveFile { loc, path })),
    ("RemoveDir", |b| loc_path(b).map(|(loc, path)| Call::RemoveDir { loc, path })),
    ("Rename", rename),
    ("SetAttributes", set_attributes),
    ("MakeSymlink", make_symlink),
    ("MakeHardlink", make_hardlink),
    ("ServerCopy", server_copy),
    ("OpenRead", open_read),
    ("Read", read),
    ("ReadAhead", read_ahead),
    ("Close", |b| deserialize::<(u32,)>(b).map(|(handle,)| Call::Close { handle })),
    ("Upload", upload),
    ("Download", download),
    ("CopyAcross", copy_across),
    ("RemoveTree", |b| loc_path(b).map(|(loc, path)| Call::RemoveTree { loc, path })),
    ("Walk", walk),
    ("Cancel", |b| deserialize::<(u32,)>(b).map(|(id,)| Call::Cancel { id })),
    ("OpenAccountSettings", |b| loc_only(b).map(|loc| Call::OpenAccountSettings { loc })),
    ("AddAccount", add_account),
    ("OpenStorageSettings", |_| Ok(Call::OpenStorageSettings)),
    ("ListDrives", |_| Ok(Call::ListDrives)),
    ("Mount", |b| drive_only(b).map(|drive| Call::Mount { drive })),
    ("Unmount", |b| drive_only(b).map(|drive| Call::Unmount { drive })),
    ("Check", check),
    ("GetNetwork", |_| Ok(Call::GetNetwork)),
    ("Search", search),
];

fn decoder(name: &str) -> Decoder {
    DECODERS.iter().find(|(n, _)| *n == name).map_or(unknown, |(_, d)| *d)
}

fn unknown(_: &Body) -> Result<Call, Status> {
    Err(Status::new(ErrorName::Unsupported, "No such method"))
}

fn deserialize<'b, T: wire::DynamicDeserialize<'b>>(body: &'b Body) -> Result<T, Status> {
    body.deserialize::<T>().map_err(|e| Status::invalid_args(format!("Malformed arguments: {e}")))
}

fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

fn short_string(s: String, index: usize, max: usize) -> Result<String, Status> {
    if utf16_len(&s) > max {
        return Err(Status::invalid_args(format!("Argument {index} is too long")));
    }
    Ok(s)
}

/// `[a-z0-9-]{1,max}`.
#[must_use]
pub fn is_valid_token(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// `[a-z0-9:-]{1,64}`.
#[must_use]
pub fn is_valid_location_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID
        && id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b':')
}

fn token(s: String, index: usize) -> Result<String, Status> {
    let s = short_string(s, index, MAX_TOKEN)?;
    if !is_valid_token(&s, MAX_TOKEN) {
        return Err(Status::invalid_args(format!("Argument {index} is not a valid name")));
    }
    Ok(s)
}

/// A location id argument.
///
/// # Errors
/// `ProtocolError` "Invalid location id".
pub fn location_id(s: String) -> Result<LocId, Status> {
    if !is_valid_location_id(&s) {
        return Err(Status::invalid_args("Invalid location id"));
    }
    Ok(LocId(s))
}

/// A lane hint: empty selects `fallback`.
///
/// # Errors
/// `ProtocolError` "Unknown lane".
pub fn lane_hint(hint: &str, fallback: Lane) -> Result<Lane, Status> {
    Lane::from_hint(hint, fallback).ok_or_else(|| Status::invalid_args("Unknown lane"))
}

fn offset(v: i64, index: usize) -> Result<i64, Status> {
    if !(0..=MAX_OFFSET).contains(&v) {
        return Err(Status::invalid_args(format!("Argument {index} is out of range")));
    }
    Ok(v)
}

fn loc_only(body: &Body) -> Result<LocId, Status> {
    let (loc,): (String,) = deserialize(body)?;
    location_id(loc)
}

fn loc_path(body: &Body) -> Result<(LocId, NPath), Status> {
    let (loc, path): (String, Vec<u8>) = deserialize(body)?;
    Ok((location_id(loc)?, normalize(&path)?))
}

fn hello(body: &Body) -> Result<Call, Status> {
    let (client,): (String,) = deserialize(body)?;
    Ok(Call::Hello { client: short_string(client, 1, MAX_SHORT)? })
}

fn list(body: &Body) -> Result<Call, Status> {
    let (loc, dir, lane, batch): (String, Vec<u8>, String, u32) = deserialize(body)?;
    let (loc, dir) = (location_id(loc)?, normalize(&dir)?);
    let lane = lane_hint(&lane, Lane::Interactive)?;
    let batch = if batch == 0 { DEFAULT_LIST_BATCH } else { batch };
    if batch > MAX_LIST_BATCH {
        return Err(Status::invalid_args(format!("Batch size above {MAX_LIST_BATCH}")));
    }
    Ok(Call::List { loc, dir, lane, batch })
}

fn stat(body: &Body) -> Result<Call, Status> {
    let (loc, path, follow, lane): (String, Vec<u8>, bool, String) = deserialize(body)?;
    let (loc, path) = (location_id(loc)?, normalize(&path)?);
    Ok(Call::Stat { loc, path, follow, lane: lane_hint(&lane, Lane::Interactive)? })
}

fn checksum(body: &Body) -> Result<Call, Status> {
    let (loc, path, algorithm): (String, Vec<u8>, String) = deserialize(body)?;
    let (loc, path) = (location_id(loc)?, normalize(&path)?);
    Ok(Call::Checksum { loc, path, algorithm: token(algorithm, 3)? })
}

fn make_dir(body: &Body) -> Result<Call, Status> {
    let (loc, path, exclusive): (String, Vec<u8>, bool) = deserialize(body)?;
    Ok(Call::MakeDir { loc: location_id(loc)?, path: normalize(&path)?, exclusive })
}

fn rename(body: &Body) -> Result<Call, Status> {
    let (loc, from, to, replace): (String, Vec<u8>, Vec<u8>, bool) = deserialize(body)?;
    Ok(Call::Rename { loc: location_id(loc)?, from: normalize(&from)?, to: normalize(&to)?, replace })
}

fn set_attributes(body: &Body) -> Result<Call, Status> {
    let (loc, path, opts): (String, Vec<u8>, Options<'_>) = deserialize(body)?;
    let (loc, path) = (location_id(loc)?, normalize(&path)?);
    let mut changes = AttributeChanges::default();
    each_option(&opts, |key, value| attribute_option(key, value, &mut changes))?;
    Ok(Call::SetAttributes { loc, path, changes })
}

fn make_symlink(body: &Body) -> Result<Call, Status> {
    let (loc, target, link): (String, Vec<u8>, Vec<u8>) = deserialize(body)?;
    let loc = location_id(loc)?;
    if target.is_empty() || target.len() > MAX_PATH || target.contains(&0) {
        return Err(Status::invalid_name("Invalid link target"));
    }
    Ok(Call::MakeSymlink { loc, target, link: normalize(&link)? })
}

fn make_hardlink(body: &Body) -> Result<Call, Status> {
    let (loc, existing, link): (String, Vec<u8>, Vec<u8>) = deserialize(body)?;
    Ok(Call::MakeHardlink {
        loc: location_id(loc)?,
        existing: normalize(&existing)?,
        link: normalize(&link)?,
    })
}

fn server_copy(body: &Body) -> Result<Call, Status> {
    let (loc, from, to, opts): (String, Vec<u8>, Vec<u8>, Options<'_>) = deserialize(body)?;
    let (loc, from, to) = (location_id(loc)?, normalize(&from)?, normalize(&to)?);
    Ok(Call::ServerCopy { loc, from, to, opts: copy_options(&opts)? })
}

fn open_read(body: &Body) -> Result<Call, Status> {
    let (loc, path, lane): (String, Vec<u8>, String) = deserialize(body)?;
    let (loc, path) = (location_id(loc)?, normalize(&path)?);
    Ok(Call::OpenRead { loc, path, lane: lane_hint(&lane, Lane::Stream)? })
}

fn read(body: &Body) -> Result<Call, Status> {
    let (handle, start, max): (u32, i64, u32) = deserialize(body)?;
    let offset = offset(start, 2)?;
    if max > MAX_READ {
        return Err(Status::invalid_args("Read size above 1 MiB"));
    }
    Ok(Call::Read { handle, offset, max })
}

fn read_ahead(body: &Body) -> Result<Call, Status> {
    let (handle, start, bytes): (u32, i64, i64) = deserialize(body)?;
    let offset = offset(start, 2)?;
    let bytes = self::offset(bytes, 3)?.min(MAX_READ_AHEAD);
    Ok(Call::ReadAhead { handle, offset, bytes })
}

fn transfer(body: &Body, upload: bool) -> Result<(LocId, NPath, OwnedFd, TransferOpts, Lane), Status> {
    let (loc, path, fd, opts): (String, Vec<u8>, wire::OwnedFd, Options<'_>) = deserialize(body)?;
    let (loc, path) = (location_id(loc)?, normalize(&path)?);
    let mut parsed = TransferOpts::default();
    let mut lane = Lane::Bulk;
    each_option(&opts, |key, value| transfer_option(key, value, upload, &mut parsed, &mut lane))?;
    if parsed.disposition == Disposition::Resume && parsed.offset == 0 {
        return Err(Status::invalid_args("Resume needs an offset"));
    }
    if let Some(known) = &parsed.only_if {
        if parsed.disposition != Disposition::Truncate {
            return Err(Status::invalid_args("A version needs the disposition truncate"));
        }
        if known.etag.is_empty() && (known.mtime_ms.is_none() || known.size.is_none()) {
            return Err(Status::invalid_args("A version needs ifEtag, or ifMtimeMs and ifSize"));
        }
        if parsed.size < 0 && sysfd::stat(fd.as_raw_fd()).is_ok_and(|st| st.kind == FileKind::Fifo) {
            return Err(Status::invalid_args("A version needs size when the content comes from a pipe"));
        }
    }
    Ok((loc, path, fd.into(), parsed, lane))
}

fn upload(body: &Body) -> Result<Call, Status> {
    let (loc, path, fd, opts, lane) = transfer(body, true)?;
    Ok(Call::Upload { loc, path, fd, opts, lane })
}

fn download(body: &Body) -> Result<Call, Status> {
    let (loc, path, fd, opts, lane) = transfer(body, false)?;
    Ok(Call::Download { loc, path, fd, opts, lane })
}

fn copy_across(body: &Body) -> Result<Call, Status> {
    let (loc, path, dest_loc, dest_path, opts): (String, Vec<u8>, String, Vec<u8>, Options<'_>) =
        deserialize(body)?;
    let (loc, path) = (location_id(loc)?, normalize(&path)?);
    let (dest_loc, dest_path) = (location_id(dest_loc)?, normalize(&dest_path)?);
    Ok(Call::CopyAcross { loc, path, dest_loc, dest_path, opts: copy_options(&opts)? })
}

fn walk(body: &Body) -> Result<Call, Status> {
    let (loc, path, opts): (String, Vec<u8>, Options<'_>) = deserialize(body)?;
    let (loc, path) = (location_id(loc)?, normalize(&path)?);
    let mut parsed = WalkOpts::default();
    each_option(&opts, |key, value| walk_option(key, value, &mut parsed))?;
    Ok(Call::Walk { loc, path, opts: parsed })
}

fn check(body: &Body) -> Result<Call, Status> {
    let (loc, items, lane): (String, Vec<WireCheckItem>, String) = deserialize(body)?;
    let loc = location_id(loc)?;
    if items.is_empty() || items.len() > MAX_CHECK_ITEMS {
        return Err(Status::invalid_args(format!("Check takes 1 to {MAX_CHECK_ITEMS} folders")));
    }
    let items = items
        .into_iter()
        .map(|item| {
            if item.etag.len() > MAX_CHECK_ETAG {
                return Err(Status::invalid_args("Etag too long"));
            }
            let mtime_ms = match item.mtime_ms {
                -1 => None,
                ms if (MIN_TIME_MS..=MAX_TIME_MS).contains(&ms) => Some(ms),
                _ => return Err(Status::invalid_args("Modification time out of range")),
            };
            Ok(CheckItem { path: normalize(&item.path)?, etag: item.etag, mtime_ms })
        })
        .collect::<Result<Vec<_>, Status>>()?;
    Ok(Call::Check { loc, items, lane: lane_hint(&lane, Lane::Bulk)? })
}

fn search(body: &Body) -> Result<Call, Status> {
    let (loc, path, text, opts): (String, Vec<u8>, String, Options<'_>) = deserialize(body)?;
    let (loc, path) = (location_id(loc)?, normalize(&path)?);
    if text.is_empty() {
        return Err(Status::invalid_args("Search needs a text"));
    }
    let text = short_string(text, 2, MAX_SHORT)?;
    let mut limit = MAX_SEARCH_RESULTS;
    each_option(&opts, |key, value| {
        match key {
            "limit" => limit = option_int(key, value, 1, MAX_SEARCH_RESULTS)?,
            _ => return Err(unknown_option(key)),
        }
        Ok(())
    })?;
    Ok(Call::Search { loc, path, text, limit: u32::try_from(limit).ok().ok_or_else(too_complex)? })
}

fn drive_only(body: &Body) -> Result<String, Status> {
    let (drive,): (String,) = deserialize(body)?;
    if !drive_info::is_valid_id(&drive) {
        return Err(Status::invalid_args("Invalid drive id"));
    }
    Ok(drive)
}

fn add_account(body: &Body) -> Result<Call, Status> {
    let (provider,): (String,) = deserialize(body)?;
    Ok(Call::AddAccount { provider: token(provider, 1)? })
}

type Options<'a> = BTreeMap<String, Variant<'a>>;

fn too_complex() -> Status {
    Status::invalid_args("Argument too complex")
}

fn check_value(value: &Variant<'_>, depth: usize) -> Result<(), Status> {
    let deeper = depth.checked_add(1).ok_or_else(too_complex)?;
    let container =
        matches!(value, Variant::Variant(_) | Variant::Array(_) | Variant::Dict(_) | Variant::Structure(_));
    if container && depth >= DECODE_MAX_DEPTH {
        return Err(too_complex());
    }
    match value {
        Variant::Variant(inner) => check_value(inner, deeper),
        Variant::Array(array) if array.element_signature() == "y" => Ok(()),
        Variant::Array(array) => check_items(array.inner().iter(), deeper),
        Variant::Dict(dict) => check_items(dict.iter().map(|(_, v)| v), deeper),
        Variant::Structure(s) => check_items(s.fields().iter(), deeper),
        _ => Ok(()),
    }
}

fn check_items<'v, 'a: 'v>(items: impl Iterator<Item = &'v Variant<'a>>, depth: usize) -> Result<(), Status> {
    for (count, item) in items.enumerate() {
        if count >= DECODE_MAX_ELEMENTS {
            return Err(too_complex());
        }
        check_value(item, depth)?;
    }
    Ok(())
}

fn each_option<'a>(
    opts: &Options<'a>,
    mut handle: impl FnMut(&str, &Variant<'a>) -> Result<(), Status>,
) -> Result<(), Status> {
    if opts.len() > DECODE_MAX_ELEMENTS {
        return Err(too_complex());
    }
    for value in opts.values() {
        check_value(value, 2)?;
    }
    for (key, value) in opts {
        handle(key, unwrap_variant(value))?;
    }
    Ok(())
}

fn unwrap_variant<'v, 'a>(mut value: &'v Variant<'a>) -> &'v Variant<'a> {
    while let Variant::Variant(inner) = value {
        value = inner;
    }
    value
}

fn unknown_option(key: &str) -> Status {
    let shown: String = key.chars().take(MAX_SHORT).collect();
    Status::invalid_args(format!("Unknown option \"{shown}\""))
}

fn as_int(value: &Variant<'_>) -> Option<i64> {
    match value {
        Variant::U8(n) => Some(i64::from(*n)),
        Variant::I16(n) => Some(i64::from(*n)),
        Variant::U16(n) => Some(i64::from(*n)),
        Variant::I32(n) => Some(i64::from(*n)),
        Variant::U32(n) => Some(i64::from(*n)),
        Variant::I64(n) => Some(*n),
        Variant::U64(n) => i64::try_from(*n).ok(),
        _ => None,
    }
}

fn as_str<'v>(value: &'v Variant<'_>) -> Option<&'v str> {
    match value {
        Variant::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn option_bool(key: &str, value: &Variant<'_>) -> Result<bool, Status> {
    match value {
        Variant::Bool(b) => Ok(*b),
        _ => Err(Status::invalid_args(format!("Option \"{key}\" must be a boolean"))),
    }
}

fn option_int(key: &str, value: &Variant<'_>, min: i64, max: i64) -> Result<i64, Status> {
    let v =
        as_int(value).ok_or_else(|| Status::invalid_args(format!("Option \"{key}\" must be an integer")))?;
    if !(min..=max).contains(&v) {
        return Err(Status::invalid_args(format!("Option \"{key}\" is out of range")));
    }
    Ok(v)
}

fn option_mode(key: &str, value: &Variant<'_>) -> Result<u32, Status> {
    let mode = option_int(key, value, 0, MAX_MODE)?;
    u32::try_from(mode).ok().ok_or_else(|| Status::invalid_args(format!("Option \"{key}\" is out of range")))
}

fn option_time(key: &str, value: &Variant<'_>) -> Result<i64, Status> {
    option_int(key, value, MIN_TIME_MS, MAX_TIME_MS)
}

fn option_etag(key: &str, value: &Variant<'_>) -> Result<Vec<u8>, Status> {
    let etag =
        value_bytes(value).ok_or_else(|| Status::invalid_args(format!("Option \"{key}\" must be bytes")))?;
    if etag.len() > MAX_CHECK_ETAG {
        return Err(Status::invalid_args("Etag too long"));
    }
    Ok(etag)
}

fn attribute_option(key: &str, value: &Variant<'_>, changes: &mut AttributeChanges) -> Result<(), Status> {
    match key {
        "mode" => changes.mode = Some(option_mode(key, value)?),
        "mtimeMs" => changes.mtime_ms = Some(option_time(key, value)?),
        "atimeMs" => changes.atime_ms = Some(option_time(key, value)?),
        _ => return Err(unknown_option(key)),
    }
    Ok(())
}

fn copy_options(opts: &Options<'_>) -> Result<CopyOpts, Status> {
    let mut parsed = CopyOpts::default();
    each_option(opts, |key, value| {
        match key {
            "recursive" => parsed.recursive = option_bool(key, value)?,
            "replace" => parsed.replace = option_bool(key, value)?,
            _ => return Err(unknown_option(key)),
        }
        Ok(())
    })?;
    Ok(parsed)
}

fn walk_option(key: &str, value: &Variant<'_>, opts: &mut WalkOpts) -> Result<(), Status> {
    match key {
        "maxDepth" => {
            let depth = option_int(key, value, -1, MAX_WALK_DEPTH)?;
            opts.max_depth = i32::try_from(depth).ok().ok_or_else(too_complex)?;
        }
        "followSymlinks" => opts.follow_symlinks = option_bool(key, value)?,
        "postOrder" => opts.post_order = option_bool(key, value)?,
        _ => return Err(unknown_option(key)),
    }
    Ok(())
}

fn disposition(key: &str, value: &Variant<'_>) -> Result<Disposition, Status> {
    match as_str(value) {
        Some("create") => Ok(Disposition::CreateNew),
        Some("truncate") => Ok(Disposition::Truncate),
        Some("resume") => Ok(Disposition::Resume),
        _ => Err(Status::invalid_args(format!("Option \"{key}\" must be create, truncate or resume"))),
    }
}

fn transfer_option(
    key: &str,
    value: &Variant<'_>,
    upload: bool,
    opts: &mut TransferOpts,
    lane: &mut Lane,
) -> Result<(), Status> {
    match (key, upload) {
        ("offset", _) => opts.offset = option_int(key, value, 0, MAX_OFFSET)?,
        ("size", _) => opts.size = option_int(key, value, -1, MAX_OFFSET)?,
        ("lane", _) => {
            let hint = as_str(value)
                .ok_or_else(|| Status::invalid_args(format!("Option \"{key}\" must be a string")))?;
            *lane = lane_hint(hint, *lane)?;
        }
        ("disposition", true) => opts.disposition = disposition(key, value)?,
        ("createMode", true) => opts.create_mode = Some(option_mode(key, value)?),
        ("mtimeMs", true) => opts.mtime_ms = Some(option_time(key, value)?),
        ("ifEtag", true) => opts.only_if.get_or_insert_default().etag = option_etag(key, value)?,
        ("ifMtimeMs", true) => {
            opts.only_if.get_or_insert_default().mtime_ms =
                Some(option_time(key, value)?).filter(|ms| *ms != -1);
        }
        ("ifSize", true) => {
            opts.only_if.get_or_insert_default().size =
                Some(option_int(key, value, -1, MAX_OFFSET)?).filter(|size| *size != -1);
        }
        _ => return Err(unknown_option(key)),
    }
    Ok(())
}

#[cfg(test)]
#[path = "args_tests.rs"]
mod tests;
