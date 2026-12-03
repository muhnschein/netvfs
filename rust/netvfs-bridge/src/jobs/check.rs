// SPDX-License-Identifier: LGPL-2.1-or-later
//! The `Check` body: stats each folder in order and lists it only when it changed. Results stream in `CheckBatch` signals under the flow budget, a listing as it arrives; a long listing spans results with the same index, and a folder that fails after some of them ends with its error result. An error that drops the connection ([`drops_connection_on`]) ends the job. `JobFinished` carries `folders` (checked) and `listed`.

use super::batch::{Batcher, drain, entry_wire_size};
use super::{Extra, JobOutcome, count};
use crate::access::is_folder;
use crate::ffi::Conn;
use crate::locations::canceled;
use crate::locations::worker::drops_connection_on;
use crate::server::args::CheckItem;
use crate::server::encode::OutSignal;
use crate::server::{FlowBudget, Outbox};
use crate::status::Status;
use netvfs_bridge_proto::limits::{MAX_LIST_BATCH, MAX_LIST_BATCH_BYTES};
use netvfs_bridge_proto::{WireCheckResult, WireEntry};
use std::sync::atomic::{AtomicBool, Ordering};

/// Results per `CheckBatch` at most.
pub const MAX_CHECK_RESULTS: usize = 64;
/// Bytes counted for a result besides its entries and path.
pub const RESULT_FIXED_BYTES: usize = 32;

/// What `Check` needs of a connection.
pub trait Folders {
    /// The folder's entry.
    ///
    /// # Errors
    /// The backend's failure.
    fn stat(&mut self, path: &[u8]) -> Result<WireEntry, Status>;
    /// The folder's entries, batch by batch; `sink` returns false to stop.
    ///
    /// # Errors
    /// The backend's failure.
    fn list(&mut self, path: &[u8], sink: &mut dyn FnMut(&[WireEntry]) -> bool) -> Result<(), Status>;
}

impl Folders for Conn {
    fn stat(&mut self, path: &[u8]) -> Result<WireEntry, Status> {
        Self::stat(self, path, false)
    }

    fn list(&mut self, path: &[u8], sink: &mut dyn FnMut(&[WireEntry]) -> bool) -> Result<(), Status> {
        Self::list(self, path, MAX_LIST_BATCH, sink)
    }
}

/// What an app may see of a checked folder: its access level's `Look` and `Browse`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The folder and all its entries.
    Everything,
    /// The folder; of its entries, folders only.
    Subfolders,
    /// The folder only when it is one, else this refusal; of its entries, folders only.
    FoldersOnly(Status),
}

impl Reach {
    const fn subfolders_only(&self) -> bool {
        !matches!(self, Self::Everything)
    }
}

/// Whether `now` differs from what `known` says ([`netvfs_bridge_proto::check_changed`]).
#[must_use]
pub fn changed(known: &CheckItem, now: &WireEntry, now_ms: i64) -> bool {
    netvfs_bridge_proto::check_changed(&known.etag, known.mtime_ms.unwrap_or(-1), now, now_ms)
}

/// The wire size of a result, for the batch byte limit.
#[must_use]
pub fn result_wire_size(r: &WireCheckResult) -> usize {
    r.children
        .iter()
        .map(entry_wire_size)
        .fold(RESULT_FIXED_BYTES, usize::saturating_add)
        .saturating_add(entry_wire_size(&r.entry))
        .saturating_add(r.error.len())
}

/// `folders` and `listed` of `JobFinished`.
#[must_use]
pub fn check_extra(folders: i64, listed: i64) -> Extra {
    let mut extra = Extra::new();
    extra.insert("folders".to_owned(), count(folders));
    extra.insert("listed".to_owned(), count(listed));
    extra
}

fn failed(index: u32, status: &Status) -> WireCheckResult {
    WireCheckResult {
        index,
        error: status.name.as_str().to_owned(),
        entry: WireEntry::default(),
        listed: false,
        children: Vec::new(),
    }
}

fn part(index: u32, entry: &WireEntry, listed: bool, children: Vec<WireEntry>) -> WireCheckResult {
    WireCheckResult { index, error: String::new(), entry: entry.clone(), listed, children }
}

type Results<'a, E> = Batcher<'a, WireCheckResult, E>;

fn added(sent: bool, listed: bool) -> Result<bool, Status> {
    if sent { Ok(listed) } else { Err(canceled()) }
}

fn listing<F: Folders + ?Sized, E: FnMut(Vec<WireCheckResult>, usize) -> bool>(
    folders: &mut F,
    (index, path, entry): (u32, &[u8], &WireEntry),
    folders_only: bool,
    (b, cancel): (&mut Results<'_, E>, &AtomicBool),
) -> Result<bool, Status> {
    let max = usize::try_from(MAX_LIST_BATCH).unwrap_or(usize::MAX);
    let mut chunk: Vec<WireEntry> = Vec::new();
    let mut bytes = 0_usize;
    folders.list(path, &mut |entries| {
        for e in entries.iter().filter(|e| !folders_only || is_folder(e.kind, e.target_kind)) {
            let size = entry_wire_size(e);
            if !chunk.is_empty()
                && (chunk.len() >= max || bytes.saturating_add(size) > MAX_LIST_BATCH_BYTES / 2)
            {
                if !b.add(part(index, entry, true, std::mem::take(&mut chunk))) {
                    return false;
                }
                bytes = 0;
            }
            bytes = bytes.saturating_add(size);
            chunk.push(e.clone());
        }
        !cancel.load(Ordering::Acquire)
    })?;
    added(b.add(part(index, entry, true, chunk)), true)
}

fn check_one<F: Folders + ?Sized, E: FnMut(Vec<WireCheckResult>, usize) -> bool>(
    folders: &mut F,
    (index, item): (u32, &CheckItem),
    (reach, now_ms): (&Reach, i64),
    (b, cancel): (&mut Results<'_, E>, &AtomicBool),
) -> Result<bool, Status> {
    let path = item.path.as_bytes();
    let listed = match folders.stat(path) {
        Ok(entry)
            if !is_folder(entry.kind, entry.target_kind)
                && let Reach::FoldersOnly(refusal) = reach =>
        {
            return added(b.add(failed(index, refusal)), false);
        }
        Ok(entry) if changed(item, &entry, now_ms) => {
            listing(folders, (index, path, &entry), reach.subfolders_only(), (b, cancel))
        }
        Ok(entry) => return added(b.add(part(index, &entry, false, Vec::new())), false),
        Err(status) => Err(status),
    };
    match listed {
        Err(status) if !drops_connection_on(status.name) => added(b.add(failed(index, &status)), false),
        other => other,
    }
}

/// Checks `items` in order and hands every batch of results to `emit` (see [`check_batches`]); each item shows what its `reach` allows.
pub fn check<F: Folders + ?Sized, E: FnMut(Vec<WireCheckResult>, usize) -> bool>(
    folders: &mut F,
    (items, reach, now_ms): (&[CheckItem], &[Reach], i64),
    budget: &FlowBudget,
    cancel: &AtomicBool,
    emit: E,
) -> JobOutcome {
    let (mut checked, mut listed) = (0_i64, 0_i64);
    let mut batcher = Batcher::new(MAX_CHECK_RESULTS, result_wire_size, emit, budget, cancel);
    let result = drain(&mut batcher, |b| {
        for (index, (item, item_reach)) in items.iter().zip(reach).enumerate() {
            let place = (u32::try_from(index).unwrap_or(u32::MAX), item);
            let was_listed = check_one(folders, place, (item_reach, now_ms), (b, cancel))?;
            checked = checked.saturating_add(1);
            listed = listed.saturating_add(i64::from(was_listed));
        }
        Ok(())
    });
    drop(batcher);
    JobOutcome { result, extra: check_extra(checked, listed) }
}

/// An emitter of `CheckBatch` signals of job `job` on `outbox`.
pub fn check_batches(outbox: &Outbox, job: u32) -> impl FnMut(Vec<WireCheckResult>, usize) -> bool + '_ {
    move |results, bytes| outbox.send_streamed(&OutSignal::CheckBatch { job, results }, bytes)
}

#[cfg(test)]
#[path = "check_tests.rs"]
mod tests;
