// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(clippy::assertions_on_result_states, clippy::arithmetic_side_effects, clippy::indexing_slicing)]
use super::{Folders, RESULT_FIXED_BYTES, Reach, changed, check, result_wire_size};
use crate::jobs::JobOutcome;
use crate::jobs::batch::entry_wire_size;
use crate::server::FlowBudget;
use crate::server::args::CheckItem;
use crate::server::paths::normalize;
use crate::status::Status;
use netvfs_bridge_proto::limits::{CHECK_RACY_MS, MAX_LIST_BATCH_BYTES};
use netvfs_bridge_proto::wire::entry_kind;
use netvfs_bridge_proto::{ErrorName, WireCheckResult, WireEntry};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

const NOW: i64 = 1_800_000_000_000;
const OLD: i64 = 1_700_000_000_000;

#[derive(Default)]
struct Tree {
    folders: HashMap<Vec<u8>, (WireEntry, Vec<WireEntry>)>,
    lists: Vec<Vec<u8>>,
}

impl Tree {
    fn folder(mut self, path: &str, etag: &str, mtime_ms: i64, children: usize) -> Self {
        let mut entry =
            WireEntry::unknown(path.rsplit('/').next().unwrap().as_bytes(), entry_kind::DIRECTORY);
        entry.etag = etag.as_bytes().to_vec();
        entry.mtime_ms = mtime_ms;
        let mut kids: Vec<WireEntry> =
            (0..children).map(|i| WireEntry::unknown(format!("f{i}").as_bytes(), entry_kind::FILE)).collect();
        kids.push(WireEntry::unknown(b"sub", entry_kind::DIRECTORY));
        self.folders.insert(path.as_bytes().to_vec(), (entry, kids));
        self
    }
}

impl Folders for Tree {
    fn stat(&mut self, path: &[u8]) -> Result<WireEntry, Status> {
        self.folders.get(path).map(|f| f.0.clone()).ok_or_else(|| Status::new(ErrorName::NotFound, "gone"))
    }

    fn list(&mut self, path: &[u8], sink: &mut dyn FnMut(&[WireEntry]) -> bool) -> Result<(), Status> {
        self.lists.push(path.to_vec());
        let kids = self.folders.get(path).map(|f| f.1.clone()).unwrap_or_default();
        for chunk in kids.chunks(100) {
            if !sink(chunk) {
                return Err(crate::locations::canceled());
            }
        }
        Ok(())
    }
}

fn item(path: &str, etag: &str, mtime_ms: Option<i64>) -> CheckItem {
    CheckItem { path: normalize(path.as_bytes()).unwrap(), etag: etag.as_bytes().to_vec(), mtime_ms }
}

fn run(tree: &mut Tree, items: &[CheckItem], reach: &Reach) -> (JobOutcome, Vec<WireCheckResult>) {
    let budget = FlowBudget::new(usize::MAX);
    let cancel = AtomicBool::new(false);
    let mut results = Vec::new();
    let reach = vec![reach.clone(); items.len()];
    let outcome = check(tree, (items, &reach, NOW), &budget, &cancel, |batch: Vec<WireCheckResult>, _| {
        results.extend(batch);
        true
    });
    (outcome, results)
}

fn extra(outcome: &JobOutcome, key: &str) -> i64 {
    i64::try_from(&outcome.extra[key]).unwrap()
}

#[test]
fn an_etag_decides_when_the_folder_has_one() {
    let entry = |etag: &str, mtime_ms| {
        let mut e = WireEntry::unknown(b"d", entry_kind::DIRECTORY);
        e.etag = etag.as_bytes().to_vec();
        e.mtime_ms = mtime_ms;
        e
    };
    assert!(
        !changed(&item("d", "e1", None), &entry("e1", NOW), NOW),
        "a fresh date does not matter with an etag"
    );
    assert!(changed(&item("d", "e1", Some(OLD)), &entry("e2", OLD), NOW));
    assert!(!changed(&item("d", "", Some(OLD)), &entry("", OLD), NOW));
    assert!(changed(&item("d", "", Some(OLD)), &entry("", OLD + 1), NOW));
    assert!(changed(&item("d", "", None), &entry("", OLD), NOW));
    assert!(changed(&item("d", "", None), &entry("", 1), NOW), "no date known is not the date 1");
    assert!(!changed(&item("d", "", Some(1)), &entry("", 1), NOW));
    assert!(changed(&item("d", "", Some(-1)), &entry("", -1), NOW), "an unknown date is never unchanged");
    let racy = NOW - CHECK_RACY_MS + 1;
    assert!(changed(&item("d", "", Some(racy)), &entry("", racy), NOW), "a date under 2 s old");
    let settled = NOW - CHECK_RACY_MS;
    assert!(!changed(&item("d", "", Some(settled)), &entry("", settled), NOW));
}

#[test]
fn only_changed_folders_are_listed_in_the_order_asked() {
    let mut tree = Tree::default().folder("a", "", OLD, 2).folder("b", "", OLD, 2).folder("c", "x", OLD, 1);
    let items = [item("a", "", Some(OLD)), item("b", "", Some(OLD - 5)), item("c", "x", None)];
    let (outcome, results) = run(&mut tree, &items, &Reach::Everything);
    assert!(outcome.result.is_ok());
    assert_eq!((extra(&outcome, "folders"), extra(&outcome, "listed")), (3, 1));
    assert_eq!(tree.lists, [b"b".to_vec()]);
    let summary: Vec<(u32, bool, usize)> =
        results.iter().map(|r| (r.index, r.listed, r.children.len())).collect();
    assert_eq!(summary, [(0, false, 0), (1, true, 3), (2, false, 0)]);
    assert_eq!(results[1].entry.mtime_ms, OLD);
    assert!(results.iter().all(|r| r.error.is_empty()));
}

#[test]
fn a_missing_folder_is_reported_and_the_rest_checked() {
    let mut tree = Tree::default().folder("b", "", OLD, 0);
    let (outcome, results) =
        run(&mut tree, &[item("gone", "", None), item("b", "", None)], &Reach::Everything);
    assert!(outcome.result.is_ok());
    assert_eq!(extra(&outcome, "folders"), 2);
    assert_eq!((results[0].error.as_str(), results[0].listed), ("NotFound", false));
    assert_eq!((results[1].error.as_str(), results[1].listed), ("", true));
}

#[test]
fn a_long_listing_spans_results_and_add_access_sees_folders_only() {
    let mut tree = Tree::default().folder("big", "", OLD, 1200);
    let (outcome, results) = run(&mut tree, &[item("big", "", None)], &Reach::Everything);
    assert!(outcome.result.is_ok());
    let sizes: Vec<usize> = results.iter().map(|r| r.children.len()).collect();
    assert_eq!(sizes, [512, 512, 177]);
    assert!(results.iter().all(|r| r.index == 0 && r.listed));
    let (_, results) = run(&mut tree, &[item("big", "", None)], &Reach::Subfolders);
    assert_eq!(results.len(), 1);
    let names: Vec<&[u8]> = results[0].children.iter().map(|e| e.name.as_slice()).collect();
    assert_eq!(names, [&b"sub"[..]]);
}

#[test]
fn a_file_is_refused_where_only_folders_may_be_seen() {
    let mut file = WireEntry::unknown(b"f.txt", entry_kind::FILE);
    file.size = 7;
    let mut tree = Tree::default().folder("d", "", OLD, 1);
    tree.folders.insert(b"f.txt".to_vec(), (file, Vec::new()));
    let refusal = Status::new(ErrorName::PermissionDenied, "add only");
    let items = [item("f.txt", "", None), item("d", "", None)];
    let (outcome, results) = run(&mut tree, &items, &Reach::FoldersOnly(refusal));
    assert!(outcome.result.is_ok());
    assert_eq!((extra(&outcome, "folders"), extra(&outcome, "listed")), (2, 1));
    assert_eq!(tree.lists, [b"d".to_vec()]);
    assert_eq!(
        (results[0].index, results[0].error.as_str(), results[0].listed),
        (0, "PermissionDenied", false)
    );
    assert_eq!(results[0].entry, WireEntry::default());
    assert_eq!((results[1].index, results[1].error.as_str()), (1, ""));
    let names: Vec<&[u8]> = results[1].children.iter().map(|e| e.name.as_slice()).collect();
    assert_eq!(names, [&b"sub"[..]]);
    let (_, results) = run(&mut tree, &items[..1], &Reach::Subfolders);
    assert_eq!((results[0].error.as_str(), results[0].entry.size), ("", 7), "the app's own file is shown");
}

#[test]
fn a_listing_of_large_entries_is_cut_by_bytes() {
    let mut tree = Tree::default();
    let kids: Vec<WireEntry> = (0..100)
        .map(|i| {
            let mut e = WireEntry::unknown(format!("e{i:03}").as_bytes(), entry_kind::FILE);
            e.content_type = "t".repeat(8192 - crate::jobs::batch::ENTRY_FIXED_BYTES - 4);
            e
        })
        .collect();
    assert_eq!(entry_wire_size(&kids[0]), 8192);
    tree.folders.insert(b"big".to_vec(), (WireEntry::unknown(b"big", entry_kind::DIRECTORY), kids));
    let (outcome, results) = run(&mut tree, &[item("big", "", None)], &Reach::Everything);
    assert!(outcome.result.is_ok());
    let sizes: Vec<usize> = results.iter().map(|r| r.children.len()).collect();
    assert_eq!(sizes, [64, 36], "half a batch of bytes per result, the limit itself included");
}

#[test]
fn an_empty_changed_folder_still_reports_one_listed_result() {
    let mut tree = Tree::default();
    tree.folders.insert(b"e".to_vec(), (WireEntry::unknown(b"e", entry_kind::DIRECTORY), Vec::new()));
    let (_, results) = run(&mut tree, &[item("e", "", None)], &Reach::Everything);
    assert_eq!(results.len(), 1);
    assert!(results[0].listed && results[0].children.is_empty());
}

#[test]
fn results_go_out_in_batches_and_a_stop_ends_the_job() {
    let mut tree = Tree::default();
    let mut items = Vec::new();
    for i in 0..100 {
        let p = format!("d{i}");
        tree = tree.folder(&p, "", OLD, 0);
        items.push(item(&p, "", Some(OLD)));
    }
    let budget = FlowBudget::new(usize::MAX);
    let cancel = AtomicBool::new(false);
    let mut sizes = Vec::new();
    let outcome = check(
        &mut tree,
        (&items, &vec![Reach::Everything; 100], NOW),
        &budget,
        &cancel,
        |b: Vec<WireCheckResult>, bytes| {
            assert!(bytes >= b.len() * RESULT_FIXED_BYTES);
            sizes.push(b.len());
            true
        },
    );
    assert!(outcome.result.is_ok());
    assert_eq!(sizes, [64, 36]);
    let mut calls = 0;
    let outcome = check(
        &mut tree,
        (&items, &vec![Reach::Everything; 100], NOW),
        &budget,
        &cancel,
        |_: Vec<WireCheckResult>, _| {
            calls += 1;
            false
        },
    );
    assert_eq!(outcome.result.unwrap_err().name, ErrorName::Canceled);
    assert_eq!(calls, 1);
    cancel.store(true, Ordering::Release);
    let outcome = check(
        &mut tree,
        (&items, &vec![Reach::Everything; 100], NOW),
        &budget,
        &cancel,
        |_: Vec<WireCheckResult>, _| true,
    );
    assert_eq!(outcome.result.unwrap_err().name, ErrorName::Canceled);
}

#[test]
fn result_size_counts_path_error_and_every_entry() {
    let e = WireEntry::unknown(b"abc", entry_kind::FILE);
    let r = WireCheckResult {
        index: 0,
        error: "NotFound".to_owned(),
        entry: e.clone(),
        listed: true,
        children: vec![e.clone(), e.clone()],
    };
    assert_eq!(result_wire_size(&r), RESULT_FIXED_BYTES + 3 * entry_wire_size(&e) + 8);
}

#[derive(Default)]
struct Failing {
    stat: Option<ErrorName>,
    list: Option<(usize, ErrorName)>,
    stats: usize,
    lists: usize,
}

impl Folders for Failing {
    fn stat(&mut self, _: &[u8]) -> Result<WireEntry, Status> {
        self.stats += 1;
        if let Some(name) = self.stat {
            return Err(Status::new(name, "failed"));
        }
        let mut entry = WireEntry::unknown(b"d", entry_kind::DIRECTORY);
        entry.etag = b"new".to_vec();
        Ok(entry)
    }

    fn list(&mut self, _: &[u8], sink: &mut dyn FnMut(&[WireEntry]) -> bool) -> Result<(), Status> {
        self.lists += 1;
        let (count, failure) = match self.list {
            Some((count, name)) if self.lists == 1 => (count, Some(name)),
            _ => (1, None),
        };
        let chunk = vec![WireEntry::unknown(b"f", entry_kind::FILE); 100];
        for start in (0..count).step_by(100) {
            if !sink(&chunk[..(count - start).min(100)]) {
                return Err(crate::locations::canceled());
            }
        }
        failure.map_or(Ok(()), |name| Err(Status::new(name, "failed")))
    }
}

fn run_failing(failing: &mut Failing, paths: &[&str]) -> (JobOutcome, Vec<WireCheckResult>) {
    let items: Vec<CheckItem> = paths.iter().map(|p| item(p, "old", None)).collect();
    let budget = FlowBudget::new(usize::MAX);
    let cancel = AtomicBool::new(false);
    let mut results = Vec::new();
    let outcome =
        check(failing, (&items, &vec![Reach::Everything; items.len()], NOW), &budget, &cancel, |batch, _| {
            results.extend(batch);
            true
        });
    (outcome, results)
}

#[test]
fn a_lost_connection_ends_the_check() {
    for name in [ErrorName::ConnectionLost, ErrorName::Timeout, ErrorName::NetworkUnreachable] {
        let mut stat_lost = Failing { stat: Some(name), ..Failing::default() };
        let (outcome, results) = run_failing(&mut stat_lost, &["/a", "/b", "/c"]);
        assert_eq!((stat_lost.stats, outcome.result.map_err(|e| e.name)), (1, Err(name)), "{name:?} in stat");
        assert!(results.is_empty(), "{name:?} in stat");
        let mut list_lost = Failing { list: Some((0, name)), ..Failing::default() };
        let (outcome, results) = run_failing(&mut list_lost, &["/a", "/b", "/c"]);
        assert_eq!(
            (list_lost.stats, list_lost.lists, outcome.result.map_err(|e| e.name)),
            (1, 1, Err(name)),
            "{name:?} in list"
        );
        assert!(results.is_empty(), "{name:?} in list");
    }
}

#[test]
fn a_folder_that_fails_while_listing_fails_alone_after_what_was_sent() {
    let mut failing = Failing { list: Some((600, ErrorName::ProtocolError)), ..Failing::default() };
    let (outcome, results) = run_failing(&mut failing, &["/a", "/b"]);
    assert!(outcome.result.is_ok());
    assert_eq!((extra(&outcome, "folders"), extra(&outcome, "listed")), (2, 1));
    let summary: Vec<(u32, &str, bool, usize)> =
        results.iter().map(|r| (r.index, r.error.as_str(), r.listed, r.children.len())).collect();
    assert_eq!(summary, [(0, "", true, 512), (0, "ProtocolError", false, 0), (1, "", true, 1)]);
}

struct Endless<'a> {
    cancel: &'a AtomicBool,
    cancel_at: usize,
    sent: usize,
}

impl Folders for Endless<'_> {
    fn stat(&mut self, _: &[u8]) -> Result<WireEntry, Status> {
        let mut entry = WireEntry::unknown(b"d", entry_kind::DIRECTORY);
        entry.etag = b"new".to_vec();
        Ok(entry)
    }

    fn list(&mut self, _: &[u8], sink: &mut dyn FnMut(&[WireEntry]) -> bool) -> Result<(), Status> {
        let chunk = vec![WireEntry::unknown(b"f", entry_kind::FILE); 100];
        while self.sent < 1000 {
            self.sent += 1;
            if self.sent == self.cancel_at {
                self.cancel.store(true, Ordering::Release);
            }
            if !sink(&chunk) {
                return Err(crate::locations::canceled());
            }
        }
        Ok(())
    }
}

#[test]
fn a_cancel_stops_a_listing_that_is_being_collected() {
    let cancel = AtomicBool::new(false);
    let mut endless = Endless { cancel: &cancel, cancel_at: 2, sent: 0 };
    let budget = FlowBudget::new(usize::MAX);
    let outcome = check(
        &mut endless,
        (&[item("/d", "old", None)], &[Reach::Everything], NOW),
        &budget,
        &cancel,
        |_, _| true,
    );
    assert_eq!((endless.sent, outcome.result.map_err(|e| e.name)), (2, Err(ErrorName::Canceled)));
}

#[test]
fn a_consumer_that_is_gone_stops_a_listing_at_its_first_batch() {
    let cancel = AtomicBool::new(false);
    let mut endless = Endless { cancel: &cancel, cancel_at: usize::MAX, sent: 0 };
    let budget = FlowBudget::new(usize::MAX);
    let mut batches = 0;
    let outcome = check(
        &mut endless,
        (&[item("/d", "old", None)], &[Reach::Everything], NOW),
        &budget,
        &cancel,
        |_, _| {
            batches += 1;
            false
        },
    );
    assert_eq!(outcome.result.map_err(|e| e.name), Err(ErrorName::Canceled));
    assert_eq!(batches, 1);
    assert!(endless.sent < 1000, "{} of 1000 chunks listed", endless.sent);
}

struct Huge<'a> {
    taken: &'a AtomicUsize,
    listed: usize,
    most_held: usize,
}

impl Folders for Huge<'_> {
    fn stat(&mut self, _: &[u8]) -> Result<WireEntry, Status> {
        let mut entry = WireEntry::unknown(b"d", entry_kind::DIRECTORY);
        entry.etag = b"new".to_vec();
        Ok(entry)
    }

    fn list(&mut self, _: &[u8], sink: &mut dyn FnMut(&[WireEntry]) -> bool) -> Result<(), Status> {
        let chunk = vec![WireEntry::unknown(b"f", entry_kind::FILE); 100];
        for _ in 0..1000 {
            self.most_held = self.most_held.max(self.listed - self.taken.load(Ordering::Acquire));
            if !sink(&chunk) {
                return Err(crate::locations::canceled());
            }
            self.listed += chunk.len();
        }
        Ok(())
    }
}

#[test]
fn a_big_listing_waits_for_the_consumer_while_the_budget_is_full() {
    let budget = FlowBudget::new(0);
    let cancel = AtomicBool::new(false);
    let taken = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<(usize, usize)>();
    let (result, listed, most_held) = thread::scope(|s| {
        let worker = s.spawn(|| {
            let mut huge = Huge { taken: &taken, listed: 0, most_held: 0 };
            let items = [item("/d", "old", None)];
            let emit = move |results: Vec<WireCheckResult>, bytes| {
                tx.send((results.iter().map(|r| r.children.len()).sum(), bytes)).is_ok()
            };
            let outcome = check(&mut huge, (&items, &[Reach::Everything], NOW), &budget, &cancel, emit);
            (outcome.result, huge.listed, huge.most_held)
        });
        loop {
            match rx.recv_timeout(Duration::from_secs(10)) {
                Ok((entries, bytes)) => {
                    taken.fetch_add(entries, Ordering::AcqRel);
                    budget.release(bytes);
                }
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => {
                    cancel.store(true, Ordering::Release);
                    break;
                }
            }
        }
        worker.join().unwrap()
    });
    assert!(result.is_ok(), "{result:?}");
    assert_eq!((listed, taken.load(Ordering::Acquire)), (100_000, 100_000));
    let bound = 3 * MAX_LIST_BATCH_BYTES / entry_wire_size(&WireEntry::unknown(b"f", entry_kind::FILE));
    assert!(most_held <= bound, "{most_held} entries held, at most {bound}");
}
