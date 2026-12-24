// SPDX-License-Identifier: LGPL-2.1-or-later

use super::{Core, Effect, Event, quota};
use crate::Status;
use crate::ffi::Conn;
use crate::jobs::JobOutcome;
use crate::jobs::check::{Reach, check, check_batches};
use crate::jobs::fd::{FdAccess, check_transfer_fd};
use crate::jobs::progress::JobProgress;
use crate::jobs::remove::remove_tree;
use crate::jobs::search::search;
use crate::jobs::transfer::{Transfer, transfer};
use crate::jobs::walk::{walk, walk_batches};
use crate::jobs::{noting, read_job};
use crate::locations::connector::Connector;
use crate::locations::copyjobs::CopyBody;
use crate::locations::worker::{Turn, Work, retrying};
use crate::locations::{CancelToken, TaskContext};
use crate::server::args::{CheckItem, CopyOpts, LocId, TransferOpts, WalkOpts};
use crate::server::{NPath, Outbox, Reply, ReplyTo, SessionId};
use netvfs_bridge_proto::Lane;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug)]
pub(super) struct TransferCall {
    pub(super) loc: LocId,
    pub(super) path: NPath,
    pub(super) fd: OwnedFd,
    pub(super) opts: TransferOpts,
    pub(super) lane: Lane,
    pub(super) upload: bool,
}

impl Core {
    fn start_job(&mut self, sid: SessionId, reply: ReplyTo) -> Option<(u32, CancelToken)> {
        if !self.quota.acquire_job() {
            reply.fail(&quota::too_many("Too many running jobs"));
            return None;
        }
        let Some(session) = self.session(sid) else {
            self.quota.release_job();
            return None;
        };
        let (_, job, cancel) = session.new_op(None, true);
        reply.ok(&Reply::Id(job));
        Some((job, cancel))
    }

    fn reporter(&self, sid: SessionId, job: u32) -> impl FnMut(i64, i64) + Send + 'static {
        let tx = self.tx.clone();
        move |done, total| drop(tx.send(Event::Progress { sid, job, done, total }))
    }

    fn run_job(
        &mut self,
        sid: SessionId,
        (loc, lane): (&LocId, Lane),
        (job, cancel): (u32, CancelToken),
        body: impl FnOnce(&mut Conn, &AtomicBool) -> JobOutcome + Send + 'static,
    ) {
        self.run_job_then(sid, (loc, lane), (job, cancel), body, None);
    }

    fn run_job_then(
        &mut self,
        sid: SessionId,
        (loc, lane): (&LocId, Lane),
        (job, cancel): (u32, CancelToken),
        body: impl FnOnce(&mut Conn, &AtomicBool) -> JobOutcome + Send + 'static,
        effect: Option<Effect>,
    ) {
        let tx = self.tx.clone();
        let flag = Arc::clone(&cancel);
        let work: Work<Connector> = Box::new(move |turn: Turn<'_, Connector>| {
            let (outcome, effect) = match turn.ready {
                Ok(conn) => {
                    let effect = effect.map(|e| e.looked(conn));
                    (body(conn, &flag), effect)
                }
                Err(status) => (JobOutcome::failed(status), None),
            };
            let outcome = outcome.settle(flag.load(Ordering::Acquire));
            let result = outcome.result.clone();
            if let Some(effect) = effect {
                drop(tx.send(Event::Own { effect, error: result.as_ref().err().map(|s| s.name) }));
            }
            drop(tx.send(Event::JobFinished { sid, job, outcome }));
            result
        });
        self.book.submit(loc.as_str(), lane, TaskContext::new(sid, cancel), work);
    }

    fn run_read_job(
        &mut self,
        sid: SessionId,
        (loc, lane): (&LocId, Lane),
        (job, cancel): (u32, CancelToken),
        body: impl Fn(&mut Conn, &AtomicBool, &mut bool) -> JobOutcome + Send + Sync + 'static,
    ) {
        let tx = self.tx.clone();
        let attempt = read_job::<Connector>(Arc::clone(&cancel), body);
        let flag = Arc::clone(&cancel);
        let finish = Box::new(move |outcome: JobOutcome| {
            let outcome = outcome.settle(flag.load(Ordering::Acquire));
            let result = outcome.result.clone();
            drop(tx.send(Event::JobFinished { sid, job, outcome }));
            result
        });
        self.book.submit(loc.as_str(), lane, TaskContext::new(sid, cancel), retrying(attempt, finish));
    }

    pub(super) fn on_transfer(
        &mut self,
        sid: SessionId,
        reply: ReplyTo,
        call: TransferCall,
        effect: Option<Effect>,
    ) {
        let need = if call.upload { FdAccess::Read } else { FdAccess::Write };
        let info = match check_transfer_fd(call.fd.as_raw_fd(), need) {
            Ok(info) => info,
            Err(status) => {
                crate::log::warning(format_args!("Refused a file descriptor: {}", status.message));
                reply.fail(&status);
                return;
            }
        };
        if let Err(status) = self.pool_for(call.loc.as_str()) {
            reply.fail(&status);
            return;
        }
        let Some(started) = self.start_job(sid, reply) else { return };
        let report = self.reporter(sid, started.0);
        let t = Transfer {
            fd: call.fd,
            info,
            path: call.path.into_bytes(),
            opts: call.opts,
            upload: call.upload,
        };
        let body = move |conn: &mut Conn, cancel: &AtomicBool| transfer(conn, &t, cancel, report);
        self.run_job_then(sid, (&call.loc, call.lane), started, body, effect);
    }

    pub(super) fn on_remove_tree(&mut self, sid: SessionId, reply: ReplyTo, loc: &LocId, path: NPath) {
        let spec = match self.pool_for(loc.as_str()) {
            Ok(spec) => spec,
            Err(status) => {
                reply.fail(&status);
                return;
            }
        };
        let bulk_busy = self.book.pools().get(loc.as_str()).is_some_and(|p| p.all_busy(Lane::Bulk));
        let lane = spec.remove_tree_lane(bulk_busy);
        let Some(started) = self.start_job(sid, reply) else { return };
        let report = self.reporter(sid, started.0);
        self.run_job(sid, (loc, lane), started, move |conn, cancel| {
            remove_tree(conn, path.as_bytes(), cancel, report)
        });
    }

    pub(super) fn on_walk(
        &mut self,
        sid: SessionId,
        reply: ReplyTo,
        (loc, lane): (&LocId, Lane),
        path: NPath,
        (opts, folders_only): (WalkOpts, bool),
    ) {
        if let Err(status) = self.pool_for(loc.as_str()) {
            reply.fail(&status);
            return;
        }
        let Some(outbox) = self.sessions.get(&sid).map(|s| s.outbox.clone()) else { return };
        let Some(started) = self.start_job(sid, reply) else { return };
        let job = started.0;
        self.run_read_job(sid, (loc, lane), started, move |conn, cancel, sent| {
            let outbox: &Outbox = &outbox;
            let what = (path.as_bytes(), &opts, folders_only);
            walk(conn, what, outbox.flow(), cancel, noting(sent, walk_batches(outbox, job)))
        });
    }

    pub(super) fn on_search(
        &mut self,
        sid: SessionId,
        reply: ReplyTo,
        (loc, lane): (&LocId, Lane),
        path: NPath,
        (text, limit, folders_only): (String, u32, bool),
    ) {
        if let Err(status) = self.pool_for(loc.as_str()) {
            reply.fail(&status);
            return;
        }
        let Some(outbox) = self.sessions.get(&sid).map(|s| s.outbox.clone()) else { return };
        let Some(started) = self.start_job(sid, reply) else { return };
        let job = started.0;
        self.run_read_job(sid, (loc, lane), started, move |conn, cancel, sent| {
            let outbox: &Outbox = &outbox;
            let what = (path.as_bytes(), text.as_str(), limit, folders_only);
            search(conn, what, outbox.flow(), cancel, noting(sent, walk_batches(outbox, job)))
        });
    }

    pub(super) fn on_check(
        &mut self,
        sid: SessionId,
        reply: ReplyTo,
        (loc, lane): (&LocId, Lane),
        items: Vec<CheckItem>,
        reach: Vec<Reach>,
    ) {
        if let Err(status) = self.pool_for(loc.as_str()) {
            reply.fail(&status);
            return;
        }
        let Some(outbox) = self.sessions.get(&sid).map(|s| s.outbox.clone()) else { return };
        let Some(started) = self.start_job(sid, reply) else { return };
        let job = started.0;
        let now_ms = super::own::now_ms();
        self.run_read_job(sid, (loc, lane), started, move |conn, cancel, sent| {
            let outbox: &Outbox = &outbox;
            let what = (items.as_slice(), reach.as_slice(), now_ms);
            check(conn, what, outbox.flow(), cancel, noting(sent, check_batches(outbox, job)))
        });
    }

    pub(super) fn on_copy_across(
        &mut self,
        sid: SessionId,
        reply: ReplyTo,
        (loc, path): (&LocId, NPath),
        (dest_loc, dest_path): (&LocId, NPath),
        (opts, effect): (CopyOpts, Option<Effect>),
    ) {
        let source = match self.pool_for(loc.as_str()) {
            Ok(spec) => spec,
            Err(status) => return reply.fail(&status),
        };
        let destination = match self.pool_for(dest_loc.as_str()) {
            Ok(spec) => spec,
            Err(status) => return reply.fail(&status),
        };
        let same_place = source.same_connection(&destination.params);
        if opts.recursive && same_place && path.holds(&dest_path) {
            return reply.fail(&Status::invalid_name("A folder cannot be copied into itself"));
        }
        let Some((job, cancel)) = self.start_job(sid, reply) else { return };
        let report = self.reporter(sid, job);
        let flag = Arc::clone(&cancel);
        let tx = self.tx.clone();
        let body: CopyBody<Connector> = Box::new(move |src: &mut Conn, dst: &mut Conn| {
            let effect = effect.map(|e| e.looked(dst));
            let mut progress = JobProgress::new(&flag, report);
            let copied = src.copy_across(
                path.as_bytes(),
                dst,
                dest_path.as_bytes(),
                (opts.recursive, opts.replace, same_place),
                Some(&mut progress),
            );
            let result = crate::jobs::settle(copied, flag.load(Ordering::Acquire));
            if let Some(effect) = effect {
                drop(tx.send(Event::Own { effect, error: result.as_ref().err().map(|s| s.name) }));
            }
            result
        });
        let task = TaskContext::new(sid, cancel);
        match self.copy_jobs.start(self.book.pools_mut(), source, destination, task, body) {
            Ok(id) => {
                self.copy_owners.insert(id, (sid, job));
            }
            Err(status) => {
                self.quota.release_job();
                self.finish_job(sid, job, JobOutcome::failed(status));
            }
        }
    }
}
