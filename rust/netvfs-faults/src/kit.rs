// SPDX-License-Identifier: LGPL-2.1-or-later
//! What the tests of every backend share: sinks, sources, progress, parameters.
#![allow(clippy::missing_panics_doc, clippy::unwrap_used, clippy::indexing_slicing, reason = "tests")]

use netvfs_vfs::{Credentials, Entry, ListSink, Params, Progress, Sink, Source, Status, Value, Zeroizing};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Listed entries, and in how many batches they came.
#[derive(Debug, Default)]
pub struct Entries(pub Vec<Entry>, pub usize);

impl ListSink for Entries {
    fn entries(&mut self, batch: &[Entry]) -> bool {
        self.0.extend_from_slice(batch);
        self.1 = self.1.saturating_add(1);
        true
    }
}

impl Entries {
    /// The sorted names.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        names(&self.0)
    }
}

/// The sorted names of `entries`.
#[must_use]
pub fn names(entries: &[Entry]) -> Vec<String> {
    let mut names: Vec<String> =
        entries.iter().map(|e| String::from_utf8_lossy(&e.name).into_owned()).collect();
    names.sort();
    names
}

/// A source of given bytes.
#[derive(Debug)]
pub struct Data<'a> {
    /// What is not read yet.
    pub left: &'a [u8],
    /// The size it tells.
    pub size: Option<u64>,
    /// The largest buffer it was asked to fill.
    pub largest: usize,
}

impl<'a> Data<'a> {
    /// A source that tells its size.
    #[must_use]
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { size: u64::try_from(bytes.len()).ok(), ..Self::size_unknown(bytes) }
    }

    /// A source that does not.
    #[must_use]
    pub const fn size_unknown(left: &'a [u8]) -> Self {
        Self { left, size: None, largest: 0 }
    }
}

impl Source for Data<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        self.largest = self.largest.max(buf.len());
        let (now, later) = self.left.split_at(self.left.len().min(buf.len()));
        buf[..now.len()].copy_from_slice(now);
        self.left = later;
        Ok(now.len())
    }

    fn size(&self) -> Option<u64> {
        self.size
    }
}

/// A sink that keeps what it gets.
#[derive(Debug, Default)]
pub struct Out(pub Vec<u8>);

impl Sink for Out {
    fn write(&mut self, data: &[u8]) -> Result<(), Status> {
        self.0.extend_from_slice(data);
        Ok(())
    }
}

/// Progress nobody watches.
#[derive(Debug)]
pub struct Quiet;

impl Progress for Quiet {
    fn update(&mut self, _: u64, _: Option<u64>) {}

    fn canceled(&mut self) -> bool {
        false
    }
}

/// Progress that remembers its last update and cancels once `after` bytes are done.
#[derive(Debug, Default)]
pub struct Moves {
    /// Bytes after which the transfer is canceled.
    pub after: Option<u64>,
    /// Bytes done and in total, as last told.
    pub last: (u64, Option<u64>),
    /// Whether the upload said it opened its file.
    pub opened: bool,
}

impl Progress for Moves {
    fn upload_opened(&mut self) {
        self.opened = true;
    }

    fn update(&mut self, done: u64, total: Option<u64>) {
        self.last = (done, total);
    }

    fn canceled(&mut self) -> bool {
        self.after.is_some_and(|a| self.last.0 >= a)
    }
}

/// Credentials with a password.
#[must_use]
pub fn credentials(user: &str, password: &str) -> Credentials {
    Credentials {
        user: user.to_owned(),
        secret: Zeroizing::new(password.as_bytes().to_vec()),
        ..Credentials::default()
    }
}

/// Parameters with text options and timeouts a slow test server meets.
#[must_use]
pub fn params(provider: &str, host: &str, port: i32, user: &str, options: &[(&str, &str)]) -> Params {
    Params {
        provider: provider.to_owned(),
        host: host.to_owned(),
        port,
        username: user.to_owned(),
        options: options.iter().map(|(k, v)| ((*k).to_owned(), Value::Str((*v).to_owned()))).collect(),
        connect_timeout_ms: 20_000,
        request_timeout_ms: 60_000,
    }
}

/// A name no other test of this or an earlier run uses.
#[must_use]
pub fn unique(prefix: &str) -> String {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    format!("{prefix}-{}-{nanos}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed))
}
