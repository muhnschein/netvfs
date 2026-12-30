// SPDX-License-Identifier: LGPL-2.1-or-later
//! GET with ranges (downloads, read handles) and streamed PUT (uploads).

use crate::backend::{Dav, MAX_ERROR_BODY, storing, target_changed};
use crate::http::{Body, Http, Req};
use crate::status::{Op, error};
use bytes::Bytes;
use http::header::{CONTENT_RANGE, IF_NONE_MATCH, RANGE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use http_body::Body as _;
use netvfs_vfs::{
    CancelToken, Disposition, EntryType, ErrorName, ExactSource, Progress, ReadHandle, Sink, Source, Status,
    WriteOptions,
};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{Mutex, mpsc};

/// Upload chunk.
pub const CHUNK: usize = 256 * 1024;
/// Largest `PUT` to Nextcloud while [`MAX_PIECES`] of them hold the file: servers limit the size of one request.
pub const PIECE: u64 = 64 * 1024 * 1024;
/// Most pieces Nextcloud puts together.
pub const MAX_PIECES: u64 = 10_000;
/// Most bytes a [`WebdavRead`] asks for ahead of its reader.
pub const MAX_READ_AHEAD: u64 = 4 * 1024 * 1024;

fn canceled() -> Status {
    Status::canceled()
}

/// `bytes=<offset>-[<last>]` for `length` bytes from `offset` (`None`: to the end).
///
/// # Errors
/// `Internal` for an empty or overflowing range.
pub fn range(offset: u64, length: Option<u64>) -> Result<HeaderValue, Status> {
    let value = match length {
        None => format!("bytes={offset}-"),
        Some(n) => {
            let last = n
                .checked_sub(1)
                .and_then(|more| offset.checked_add(more))
                .ok_or_else(|| Status::internal("Invalid range"))?;
            format!("bytes={offset}-{last}")
        }
    };
    HeaderValue::from_str(&value).map_err(|_bad| Status::internal("Invalid range"))
}

/// First byte, exclusive end and complete size of a single byte range.
#[must_use]
pub fn content_range(headers: &HeaderMap) -> Option<(u64, u64, u64)> {
    let mut values = headers.get_all(CONTENT_RANGE).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let rest = value.trim().strip_prefix("bytes ")?;
    let (span, size) = rest.split_once('/')?;
    let (first, last) = span.split_once('-')?;
    let decimal = |s: &str| s.as_bytes().first()?.is_ascii_digit().then(|| s.parse::<u64>().ok())?;
    let first = decimal(first)?;
    let end = decimal(last)?.checked_add(1)?;
    let size = decimal(size)?;
    (first < end && end <= size).then_some((first, end, size))
}

fn bad_range() -> Status {
    Status::new(ErrorName::ProtocolError, "The server sent an inconsistent byte range")
}

async fn get(
    http: &mut Http,
    path: &[u8],
    mut offset: u64,
    mut length: Option<u64>,
    mut take: impl FnMut(&[u8]) -> Result<(), Status>,
) -> Result<(), Status> {
    let mut size = None;
    loop {
        let mut req = Req::new(Method::GET, path.to_vec());
        if offset > 0 || length.is_some() {
            req = req.header(RANGE, range(offset, length)?);
        }
        let (head, mut body) = http.send(req).await?.into_parts();
        match head.status {
            StatusCode::PARTIAL_CONTENT => {
                let (first, end, total) = content_range(&head.headers).ok_or_else(bad_range)?;
                let span = end.saturating_sub(first);
                if first != offset
                    || length.is_some_and(|n| span > n)
                    || size.is_some_and(|previous| previous != total)
                {
                    return Err(bad_range());
                }
                let mut left = span;
                while let Some(data) = http.chunk(&mut body).await? {
                    left = left.checked_sub(data.len() as u64).ok_or_else(bad_range)?;
                    take(&data)?;
                }
                if left != 0 {
                    return Err(bad_range());
                }
                http.done();
                if end == total || length == Some(span) {
                    return Ok(());
                }
                size = Some(total);
                offset = end;
                length = length.map(|n| n.saturating_sub(span));
            }
            StatusCode::OK | StatusCode::RANGE_NOT_SATISFIABLE if size.is_some() => return Err(bad_range()),
            StatusCode::OK => return pump(http, body, offset, length, take).await,
            StatusCode::RANGE_NOT_SATISFIABLE => {
                http.discard(body, MAX_ERROR_BODY).await;
                return Ok(());
            }
            code => {
                let page = http.error_page(body, MAX_ERROR_BODY).await;
                return Err(error(code, Op::Other, &head.headers, &page, SystemTime::now()));
            }
        }
    }
}

async fn pump(
    http: &mut Http,
    mut body: hyper::body::Incoming,
    mut skip: u64,
    limit: Option<u64>,
    mut take: impl FnMut(&[u8]) -> Result<(), Status>,
) -> Result<(), Status> {
    let mut done = 0u64;
    while let Some(chunk) = http.chunk(&mut body).await? {
        let mut data: &[u8] = &chunk;
        let cut = usize::try_from(skip).unwrap_or(usize::MAX).min(data.len());
        data = data.get(cut..).unwrap_or_default();
        skip = skip.saturating_sub(cut as u64);
        if let Some(limit) = limit {
            let left = usize::try_from(limit.saturating_sub(done)).unwrap_or(usize::MAX);
            data = data.get(..left.min(data.len())).unwrap_or_default();
        }
        if !data.is_empty() {
            done = done.saturating_add(data.len() as u64);
            take(data)?;
        }
        if limit.is_some_and(|l| done >= l) {
            if body.is_end_stream() {
                http.done();
            } else {
                http.close();
            }
            return Ok(());
        }
    }
    http.done();
    Ok(())
}

/// `Backend::download`.
///
/// # Errors
/// `IsADirectory`, request errors, the sink's errors, `Canceled`.
pub async fn download(
    dav: &Dav,
    path: &[u8],
    offset: u64,
    length: Option<u64>,
    sink: &mut dyn Sink,
    progress: &mut dyn Progress,
) -> Result<(), Status> {
    let entry = dav.stat(path).await?;
    if entry.kind == EntryType::Directory {
        return Err(Status::new(ErrorName::IsADirectory, "Is a folder"));
    }
    if length == Some(0) {
        return Ok(());
    }
    let total = length.or_else(|| entry.size.map(|s| s.saturating_sub(offset)));
    let decoded = dav.base.resolve(path, false)?;
    let mut http = dav.http.lock().await;
    let mut moved = 0u64;
    get(&mut http, &decoded, offset, length, |data| {
        sink.write(data)?;
        moved = moved.saturating_add(data.len() as u64);
        progress.update(moved, total);
        if progress.canceled() { Err(canceled()) } else { Ok(()) }
    })
    .await
    .inspect_err(|_e| http.close())
}

pub(crate) const X_OC_MTIME: HeaderName = HeaderName::from_static("x-oc-mtime");
const OC_MTIME_FLOOR_SECONDS: i64 = 24 * 60 * 60;

fn oc_mtime(ms: i64) -> Option<i64> {
    let seconds = ms.div_euclid(1000);
    (seconds > OC_MTIME_FLOOR_SECONDS).then_some(seconds)
}

fn now_ms() -> i64 {
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
    i64::try_from(now.as_millis()).unwrap_or(i64::MAX)
}

fn staging(uploads: &[u8]) -> Vec<u8> {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let name =
        format!("/netvfs-{now:x}-{:x}-{:x}", std::process::id(), COUNT.fetch_add(1, Ordering::Relaxed));
    [uploads, name.as_bytes()].concat()
}

fn piece_len(size: Option<u64>) -> u64 {
    size.map_or(PIECE, |s| s.div_ceil(MAX_PIECES).max(PIECE))
}

struct Piece<'a> {
    source: &'a mut dyn Source,
    head: Vec<u8>,
    left: u64,
}

impl Piece<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
        let most = usize::try_from(self.left).unwrap_or(usize::MAX).min(buf.len());
        let buf = buf.get_mut(..most).unwrap_or_default();
        if buf.is_empty() {
            return Ok(0);
        }
        let n = if self.head.is_empty() {
            self.source.read(buf)?
        } else {
            let n = self.head.len().min(buf.len());
            for (to, from) in buf.iter_mut().zip(self.head.drain(..n)) {
                *to = from;
            }
            n
        };
        self.left = self.left.saturating_sub(n as u64);
        Ok(n)
    }
}

struct Onward<'a> {
    progress: &'a mut dyn Progress,
    before: u64,
    total: Option<u64>,
}

impl Progress for Onward<'_> {
    fn upload_opened(&mut self) {
        self.progress.upload_opened();
    }

    fn update(&mut self, done: u64, _: Option<u64>) {
        self.progress.update(self.before.saturating_add(done), self.total);
    }

    fn canceled(&mut self) -> bool {
        self.progress.canceled()
    }
}

async fn put_pieces(
    dav: &Dav,
    staging: &[u8],
    size: Option<u64>,
    source: &mut dyn Source,
    progress: &mut dyn Progress,
) -> Result<u64, Status> {
    let most = piece_len(size);
    let mut sent = 0u64;
    let mut head = Vec::new();
    for n in 1u64.. {
        let rest = size.map(|s| s.saturating_sub(sent));
        let last = rest.is_some_and(|r| r <= most);
        let left = if last { u64::MAX } else { most };
        let mut piece = Piece { source: &mut *source, head: std::mem::take(&mut head), left };
        let mut onward = Onward { progress: &mut *progress, before: sent, total: size };
        let req = Req::new(Method::PUT, [staging, format!("/{n:05}").as_bytes()].concat());
        let put = put(dav, req, rest.map(|r| r.min(most)), |buf| piece.read(buf), &mut onward).await?;
        sent = sent.saturating_add(put);
        if last {
            break;
        }
        head = vec![0u8; CHUNK];
        let n = source.read(&mut head)?;
        head.truncate(n);
        if n == 0 {
            break;
        }
    }
    Ok(sent)
}

/// `Backend::upload`: one PUT, the body streamed from `source`. On Nextcloud a file that is replaced, one of
/// unknown size and one over [`PIECE`] goes in pieces to the account's uploads folder first and is assembled from
/// there: the target keeps its identity (shares, versions) and never holds part of an upload.
///
/// # Errors
/// `AlreadyExists` (`CreateNew`), `IsADirectory`, `Unsupported` (`Resume`), request errors, the source's errors,
/// `Canceled`.
pub async fn upload(
    dav: &Dav,
    path: &[u8],
    options: &WriteOptions,
    source: &mut dyn Source,
    progress: &mut dyn Progress,
) -> Result<(), Status> {
    if options.disposition == Disposition::Resume {
        return Err(Status::unsupported("WebDAV cannot append to a file"));
    }
    let create = options.disposition == Disposition::CreateNew;
    if create && dav.exists(path).await? {
        return Err(Status::new(ErrorName::AlreadyExists, "The target already exists"));
    }
    let decoded = dav.base.resolve(path, false)?;
    let size = options.expected_size.or_else(|| source.size());
    let mut source = ExactSource::new(source, options);
    let mtime = options.mtime_ms.and_then(oc_mtime).filter(|_| dav.owncloud);
    let before = if dav.uploads.is_some() && !create { dav.replaceable(path).await? } else { None };
    let if_etag = options.if_etag.as_deref();
    if if_etag.is_some_and(|known| before.as_ref().is_none_or(|e| e.etag != known)) {
        return Err(target_changed(before.is_none()));
    }
    let done = match &dav.uploads {
        Some(uploads) if size.is_none_or(|s| s > PIECE) || before.is_some() => {
            let staging = staging(uploads);
            dav.make_staging(&staging).await?;
            match put_pieces(dav, &staging, size, &mut source, progress).await {
                Ok(sent) => {
                    if if_etag.is_some()
                        && let Err(e) = dav.still(path, before.as_ref()).await
                    {
                        dav.discard(&staging).await.ok();
                        return Err(e);
                    }
                    let modified = mtime.or_else(|| oc_mtime(now_ms()));
                    dav.assemble(&staging, &decoded, !create, before.as_ref(), (sent, modified), if_etag)
                        .await
                }
                Err(e) => return Err(dav.drop_staging(&staging, e).await),
            }
        }
        _ => {
            let mut req = Req::new(Method::PUT, decoded);
            if create {
                req = req.header(IF_NONE_MATCH, HeaderValue::from_static("*"));
            }
            if let Some(seconds) = mtime {
                req = req.header(X_OC_MTIME, HeaderValue::from(seconds));
            }
            put(dav, req, size, |buf| source.read(buf), progress).await.map(drop)
        }
    };
    match done {
        Ok(()) => Ok(()),
        Err(e) => Err(dav.explain(path, e).await),
    }
}

async fn put(
    dav: &Dav,
    req: Req,
    size: Option<u64>,
    mut read: impl FnMut(&mut [u8]) -> Result<usize, Status>,
    progress: &mut dyn Progress,
) -> Result<u64, Status> {
    let (tx, rx) = mpsc::channel::<Bytes>(2);
    let req = req.body(Body::Stream(rx, size)).patience(storing(size));
    let mut http = dav.http.lock().await;
    progress.upload_opened();
    let mut sent = 0u64;
    let feed = async {
        let tx = tx;
        loop {
            let mut buf = vec![0u8; CHUNK];
            let n = read(&mut buf)?;
            if n == 0 {
                return Ok::<(), Status>(());
            }
            buf.truncate(n);
            sent = sent.saturating_add(n as u64);
            if tx.send(Bytes::from(buf)).await.is_err() {
                return Ok(());
            }
            progress.update(sent, size);
            if progress.canceled() {
                return Err(canceled());
            }
        }
    };
    let answer = {
        let mut response = pin!(http.send(req));
        let mut feed = pin!(feed);
        let mut body_done = false;
        loop {
            tokio::select! {
                biased;
                answer = &mut response => break answer,
                result = &mut feed, if !body_done => {
                    result?;
                    body_done = true;
                }
            }
        }
    };
    let (head, body) = answer?.into_parts();
    let page = http.error_page(body, MAX_ERROR_BODY).await;
    if head.status.is_success() {
        return Ok(sent);
    }
    http.close();
    drop(http);
    Err(error(head.status, Op::Put, &head.headers, &page, SystemTime::now()))
}

/// `Backend::openRead`.
///
/// # Errors
/// `IsADirectory`, request errors.
pub async fn open_read(dav: &Dav, path: &[u8]) -> Result<WebdavRead, Status> {
    let entry = dav.stat(path).await?;
    if entry.kind == EntryType::Directory {
        return Err(Status::new(ErrorName::IsADirectory, "Is a folder"));
    }
    Ok(WebdavRead {
        http: Arc::clone(&dav.http),
        path: dav.base.resolve(path, false)?,
        size: entry.size,
        held: Vec::new(),
        held_at: 0,
        next: 0,
        ahead: 0,
        asked: None,
    })
}

fn next_ahead(before: u64, got: u64, took: Duration) -> u64 {
    let within_a_second =
        u128::from(got).saturating_mul(1000).checked_div(took.as_millis()).unwrap_or(u128::MAX);
    u64::try_from(within_a_second)
        .unwrap_or(u64::MAX)
        .min(before.max(got).saturating_mul(2))
        .min(MAX_READ_AHEAD)
}

/// A file read with ranged GETs. Read in order, or after `read_ahead`, each asks for more than its reader wants, up
/// to what the last one shows to arrive within a second, and the next reads are served from memory.
#[derive(Debug)]
pub struct WebdavRead {
    http: Arc<Mutex<Http>>,
    path: Vec<u8>,
    size: Option<u64>,
    held: Vec<u8>,
    held_at: u64,
    next: u64,
    ahead: u64,
    asked: Option<(u64, u64)>,
}

impl WebdavRead {
    fn copy_held(&self, offset: u64, buf: &mut [u8]) -> usize {
        let Some(at) = offset.checked_sub(self.held_at).and_then(|at| usize::try_from(at).ok()) else {
            return 0;
        };
        let held = self.held.get(at..).unwrap_or_default();
        let n = held.len().min(buf.len());
        if let (Some(to), Some(from)) = (buf.get_mut(..n), held.get(..n)) {
            to.copy_from_slice(from);
        }
        n
    }

    fn piece(&mut self, offset: u64, want: u64) -> u64 {
        let asked = self.asked.take_if(|(from, until)| (*from..*until).contains(&offset));
        let asked = asked.map_or(0, |(_, until)| until.saturating_sub(offset));
        want.max(self.ahead).max(asked)
    }

    async fn fetch(&mut self, offset: u64, length: u64) -> Result<(), Status> {
        self.held.clear();
        self.held_at = offset;
        let held = &mut self.held;
        let mut http = self.http.lock().await;
        let started = Instant::now();
        let got = get(&mut http, &self.path, offset, Some(length), |data| {
            held.extend_from_slice(data);
            Ok(())
        })
        .await
        .inspect_err(|_e| http.close());
        drop(http);
        if let Err(e) = got {
            self.held.clear();
            return Err(e);
        }
        self.ahead = next_ahead(self.ahead, self.held.len() as u64, started.elapsed());
        Ok(())
    }
}

impl ReadHandle for WebdavRead {
    fn size(&self) -> Option<u64> {
        self.size
    }

    async fn read(&mut self, offset: u64, buf: &mut [u8], cancel: &CancelToken) -> Result<usize, Status> {
        if buf.is_empty() {
            return Ok(0);
        }
        cancel.check()?;
        let mut filled = self.copy_held(offset, buf);
        let reached = offset.saturating_add(filled as u64);
        let rest = buf.get_mut(filled..).unwrap_or_default();
        if !rest.is_empty() && self.size.is_none_or(|size| reached < size) {
            if offset != self.next {
                self.ahead = 0;
            }
            let length = self.piece(reached, rest.len() as u64);
            cancel.guard(self.fetch(reached, length)).await?;
            filled = filled.saturating_add(self.copy_held(reached, rest));
        }
        self.next = offset.saturating_add(filled as u64);
        Ok(filled)
    }

    fn read_ahead(&mut self, offset: u64, bytes: u64) {
        self.asked = Some((offset, offset.saturating_add(bytes.min(MAX_READ_AHEAD))));
    }

    fn close(self, _cancel: &CancelToken) -> impl Future<Output = Result<(), Status>> {
        std::future::ready(Ok(()))
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(range(0, None).unwrap(), "bytes=0-");
        assert_eq!(range(5, Some(1)).unwrap(), "bytes=5-5");
        assert_eq!(range(5, Some(10)).unwrap(), "bytes=5-14");
        assert_eq!(range(u64::MAX, Some(1)).unwrap(), format!("bytes={0}-{0}", u64::MAX).as_str());
        range(u64::MAX, Some(2)).unwrap_err();
        range(0, Some(0)).unwrap_err();
    }

    #[test]
    fn a_piece_is_64_mib_until_10000_of_them_are_too_few() {
        let mib = 1024 * 1024;
        assert_eq!(piece_len(None), 64 * mib);
        assert_eq!(piece_len(Some(0)), 64 * mib);
        assert_eq!(piece_len(Some(640_000 * mib)), 64 * mib);
        assert_eq!(piece_len(Some(640_000 * mib + 1)), 64 * mib + 1);
        assert_eq!(piece_len(Some(6_400_000 * mib)), 640 * mib);
    }

    struct Counted(u8, usize);

    impl Source for Counted {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, Status> {
            let n = buf.len().min(self.1);
            for b in buf.iter_mut().take(n) {
                self.0 += 1;
                *b = self.0;
            }
            self.1 -= n;
            Ok(n)
        }

        fn size(&self) -> Option<u64> {
            None
        }
    }

    #[test]
    fn a_piece_starts_with_what_was_read_before_it_and_leaves_the_rest() {
        let mut source = Counted(3, 100);
        let mut piece = Piece { source: &mut source, head: vec![1, 2, 3], left: 6 };
        let mut got = Vec::new();
        let mut buf = [0u8; 2];
        loop {
            let n = piece.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            got.push(buf[..n].to_vec());
        }
        assert_eq!(got, [vec![1, 2], vec![3], vec![4, 5], vec![6]]);
        assert_eq!(source.1, 97);
    }

    #[test]
    fn reading_ahead_doubles_up_to_4_mib_and_to_what_arrives_within_a_second() {
        let (kib, mib) = (1024, 1024 * 1024);
        let ms = Duration::from_millis;
        assert_eq!(next_ahead(0, 64 * kib, ms(0)), 128 * kib);
        assert_eq!(next_ahead(0, 64 * kib, ms(10)), 128 * kib);
        assert_eq!(next_ahead(mib, mib, ms(100)), 2 * mib);
        assert_eq!(next_ahead(mib, 100, ms(0)), 2 * mib, "a short piece at the end of what is there");
        assert_eq!(next_ahead(4 * mib, 4 * mib, ms(100)), 4 * mib);
        assert_eq!(next_ahead(4 * mib, 4 * mib, ms(4000)), mib);
        assert_eq!(next_ahead(0, 64 * kib, ms(1000)), 64 * kib);
        assert_eq!(next_ahead(0, 0, ms(1000)), 0);
    }

    #[test]
    fn oc_mtimes_are_whole_seconds_after_the_first_day() {
        assert_eq!(oc_mtime(1_700_000_000_999), Some(1_700_000_000));
        assert_eq!(oc_mtime(86_401_000), Some(86_401));
        assert_eq!(oc_mtime(86_400_999), None);
        assert_eq!(oc_mtime(0), None);
        assert_eq!(oc_mtime(-1), None);
        assert_eq!(oc_mtime(i64::MAX), Some(i64::MAX / 1000));
    }

    #[test]
    fn content_ranges() {
        let mut h = HeaderMap::new();
        assert_eq!(content_range(&h), None);
        for (value, want) in [
            ("bytes 5-9/10", Some((5, 10, 10))),
            ("bytes 5-7/10", Some((5, 8, 10))),
            ("bytes 0-18446744073709551615/18446744073709551615", None),
            ("bytes 1-0/10", None),
            ("bytes 1-9/9", None),
            ("bytes +1-9/10", None),
            ("bytes 1-+9/10", None),
            ("bytes 1-9/+10", None),
            ("bytes 1-9/", None),
            (" bytes 0-0/1 ", Some((0, 1, 1))),
            ("bytes */10", None),
            ("items 5-9/10", None),
            ("bytes x-9/10", None),
        ] {
            h.insert(CONTENT_RANGE, HeaderValue::from_static(value));
            assert_eq!(content_range(&h), want, "{value}");
        }
        h.insert(CONTENT_RANGE, HeaderValue::from_static("bytes 1-9/10"));
        h.append(CONTENT_RANGE, HeaderValue::from_static("bytes 0-0/1"));
        assert_eq!(content_range(&h), None);
    }
}
