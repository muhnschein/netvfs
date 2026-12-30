// SPDX-License-Identifier: LGPL-2.1-or-later
//! Links to folders on Samba. Samba follows a link inside a share and lists it as the folder it leads to, up to 4.19 also when asked for the link itself. File ids give it away: `..` of a folder has the id of the folder that lists it, `..` of a linked folder another one. A link to a folder of the same listing has the right `..`, but shares its own id.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use netvfs_vfs::CancelToken;
use tokio::time::Instant;

use crate::conn::{Conn, Element, Response, Target};
use crate::error::{Error, Result};
use crate::fs;
use crate::msg::Command;
use crate::msg::file::{self, DirEntry, RELATED_FILE_ID, access, attributes, options};
use crate::names::is_entry_name;
use crate::status::NtStatus;

const DOT: u16 = 0x2E;
const BACKSLASH: u16 = 0x5C;
/// `OutputBufferLength` for `.` and `..` alone.
pub const DOTS_BUFFER: usize = 256;
/// Folders looked into at once.
pub const LOOKS: usize = 64;
/// How long the names and ids of a folder's folders are trusted.
pub const DISTINCT_FOR: Duration = Duration::from_secs(5);
const MAX_DISTINCT: usize = 256;
const MAX_NAMES: usize = 65_536;

#[derive(Debug)]
struct Distinct {
    since: Instant,
    ids: HashMap<Vec<u16>, u64>,
}

/// What is known of one share of a Samba server: folders that held no two names of one folder.
#[derive(Debug, Default)]
pub struct Links {
    distinct: Mutex<HashMap<Vec<u16>, Distinct>>,
}

impl Links {
    fn is_distinct(&self, path: &[u16], id: u64) -> bool {
        let known = self.distinct.lock().unwrap_or_else(PoisonError::into_inner);
        known
            .get(parent(path))
            .is_some_and(|d| d.since.elapsed() < DISTINCT_FOR && d.ids.get(name_of(path)) == Some(&id))
    }

    fn note(&self, dir: &[u16], folders: &[DirEntry]) {
        let ids: HashMap<_, _> = folders.iter().map(|e| (e.name.clone(), e.file_id)).collect();
        let distinct = ids.values().collect::<HashSet<_>>().len() == folders.len();
        let mut known = self.distinct.lock().unwrap_or_else(PoisonError::into_inner);
        known.remove(dir);
        if !distinct || ids.is_empty() {
            return;
        }
        let names = known.values().fold(ids.len(), |sum, d| sum.saturating_add(d.ids.len()));
        if known.len() >= MAX_DISTINCT || names > MAX_NAMES {
            known.clear();
        }
        known.insert(dir.to_vec(), Distinct { since: Instant::now(), ids });
    }
}

/// The share's links when `target` is a share of a Samba server, `None` on any other server.
///
/// # Errors
/// The connection's failures.
pub async fn of_share(conn: &Conn, target: Target, cancel: &CancelToken) -> Result<Option<Links>> {
    let query = file::query_fs_info_request(
        &RELATED_FILE_ID,
        file::FS_OBJECT_ID_INFORMATION,
        file::FS_OBJECT_ID_LEN,
    )?;
    let chain = vec![
        fs::open_existing(&[], access::READ_ATTRIBUTES | access::SYNCHRONIZE, 0)?,
        fs::related(Command::QueryInfo, query).payload(file::FS_OBJECT_ID_LEN),
        fs::close_related(),
    ];
    let responses = conn.compound(target, chain, cancel).await?;
    let samba = responses.get(1).is_some_and(|r| r.ok().is_ok() && file::is_samba_object_id(&r.msg));
    Ok(samba.then(Links::default))
}

/// What a folder the server shows as a plain one is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    /// The folder itself.
    Folder,
    /// A link to a folder.
    Link,
    /// One of several names of one folder; the server does not tell which of them is the folder.
    Either,
    /// A folder that may be a link: the folder that holds it cannot be listed.
    Unsettled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Dots {
    own: u64,
    above: Option<u64>,
}

fn id_of(entries: &[DirEntry], name: &[u16]) -> Option<u64> {
    entries.iter().find(|e| e.name == name).map(|e| e.file_id)
}

/// The id of the folder that lists `entries`, 0 where the server names none.
#[must_use]
pub fn own_id(entries: &[DirEntry]) -> u64 {
    id_of(entries, &[DOT]).unwrap_or_default()
}

/// Whether `entry` is shown as a plain folder, which a link may be behind.
#[must_use]
pub fn shown_as_folder(entry: &DirEntry) -> bool {
    entry.attributes & attributes::DIRECTORY != 0 && entry.attributes & attributes::REPARSE_POINT == 0
}

/// `dir\name`, or `name` in the share root.
#[must_use]
pub fn child(dir: &[u16], name: &[u16]) -> Vec<u16> {
    if dir.is_empty() { name.to_vec() } else { [dir, &[BACKSLASH], name].concat() }
}

fn parent(path: &[u16]) -> &[u16] {
    let end = path.iter().rposition(|u| *u == BACKSLASH).unwrap_or_default();
    path.get(..end).unwrap_or_default()
}

fn name_of(path: &[u16]) -> &[u16] {
    path.rsplit(|u| *u == BACKSLASH).next().unwrap_or_default()
}

fn look(path: &[u16]) -> Result<Vec<Element>> {
    Ok(vec![
        fs::open_existing(
            path,
            access::READ_DATA | access::READ_ATTRIBUTES | access::SYNCHRONIZE,
            options::DIRECTORY,
        )?,
        fs::related(
            Command::QueryDirectory,
            file::query_directory_request(&RELATED_FILE_ID, true, DOTS_BUFFER)?,
        )
        .payload(DOTS_BUFFER),
        fs::close_related(),
    ])
}

async fn look_into(
    conn: &Conn,
    target: Target,
    paths: &[Vec<u16>],
    cancel: &CancelToken,
) -> Result<Vec<Option<Dots>>> {
    let mut seen = Vec::new();
    for some in paths.chunks(LOOKS) {
        let mut sent = Vec::new();
        for path in some {
            sent.push(match look(path) {
                Ok(chain) => conn.send(target, chain, cancel).await?,
                Err(_) => Vec::new(),
            });
        }
        for tickets in sent {
            let mut responses = Vec::new();
            for ticket in tickets {
                responses.push(ticket.wait(cancel).await?);
            }
            seen.push(dots(&responses)?);
        }
    }
    Ok(seen)
}

fn dots(responses: &[Response]) -> Result<Option<Dots>> {
    match responses.get(1) {
        Some(listed) if listed.status() == NtStatus::SUCCESS => {
            let entries = file::query_directory_response(&listed.msg, DOTS_BUFFER)?;
            Ok(Some(Dots { own: own_id(&entries), above: id_of(&entries, &[DOT, DOT]) }))
        }
        _ => Ok(None),
    }
}

fn leads_elsewhere(seen: Option<Dots>, folder: u64) -> bool {
    seen.is_some_and(|dots| {
        folder != 0 && (dots.own == folder || dots.above.is_some_and(|above| above != folder))
    })
}

/// What `folders` are, entries of the folder `dir` with the id `folder`. A link to the share root leads to a folder with the id 0 above it.
///
/// # Errors
/// The connection's failures.
pub async fn among(
    conn: &Conn,
    target: Target,
    links: &Links,
    (dir, folder): (&[u16], u64),
    folders: &[DirEntry],
    cancel: &CancelToken,
) -> Result<Vec<Shown>> {
    let paths: Vec<_> = folders.iter().map(|e| child(dir, &e.name)).collect();
    let seen = look_into(conn, target, &paths, cancel).await?;
    let mut verdicts: Vec<Shown> = seen
        .into_iter()
        .map(|s| if leads_elsewhere(s, folder) { Shown::Link } else { Shown::Folder })
        .collect();
    let mut names: HashMap<u64, Vec<usize>> = HashMap::new();
    for (at, entry) in folders.iter().enumerate().filter(|(_, e)| e.file_id != 0) {
        names.entry(entry.file_id).or_default().push(at);
    }
    names.retain(|_, same| same.len() > 1);
    links.note(dir, folders);
    for same in names.into_values() {
        let mut told = Vec::new();
        for at in &same {
            let path = paths.get(*at).map(Vec::as_slice).unwrap_or_default();
            told.push(fs::is_shown_as_link(conn, target, path, cancel).await?);
        }
        let any = told.contains(&true);
        for (at, link) in same.into_iter().zip(told) {
            if let Some(verdict) = verdicts.get_mut(at).filter(|v| **v == Shown::Folder) {
                *verdict = match (link, any) {
                    (true, _) => Shown::Link,
                    (false, true) => Shown::Folder,
                    (false, false) => Shown::Either,
                };
            }
        }
    }
    Ok(verdicts)
}

/// What the folder at `path` is, which the server shows as a plain one.
///
/// # Errors
/// The connection's failures.
pub async fn shown(
    conn: &Conn,
    target: Target,
    links: &Links,
    path: &[u16],
    cancel: &CancelToken,
) -> Result<Shown> {
    if path.is_empty() {
        return Ok(Shown::Folder);
    }
    let dir = parent(path);
    let seen = look_into(conn, target, &[dir.to_vec(), path.to_vec()], cancel).await?;
    let [above, Some(here)] = *seen else { return Ok(Shown::Folder) };
    let Some(above) = above else { return Ok(Shown::Unsettled) };
    if leads_elsewhere(Some(here), above.own) {
        return Ok(Shown::Link);
    }
    if here.own == 0 || links.is_distinct(path, here.own) {
        return Ok(Shown::Folder);
    }
    let mut folders = Vec::new();
    let mut keep = |entries: Vec<DirEntry>| {
        folders.extend(entries.into_iter().filter(|e| is_entry_name(&e.name) && shown_as_folder(e)));
        Ok(())
    };
    match fs::each_page(conn, target, dir, &mut keep, cancel).await {
        Ok(()) => {}
        Err(Error::Status(_)) => return Ok(Shown::Unsettled),
        Err(e) => return Err(e),
    }
    links.note(dir, &folders);
    folders.retain(|e| e.file_id == here.own);
    if folders.len() < 2 {
        return Ok(Shown::Folder);
    }
    let shown = among(conn, target, links, (dir, above.own), &folders, cancel).await?;
    Ok(if shown.contains(&Shown::Folder) { Shown::Folder } else { Shown::Either })
}

#[cfg(test)]
pub(crate) mod tests;
