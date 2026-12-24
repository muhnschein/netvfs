// SPDX-License-Identifier: LGPL-2.1-or-later
//! GET with ranges (downloads, read handles) and streamed PUT (uploads).

use crate::backend::{Dav, MAX_ERROR_BODY, storing};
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
use std::time::SystemTime;
use tokio::sync::{Mutex, mpsc};

/// Upload chunk.
pub const CHUNK: usize = 256 * 1024;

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

const X_OC_MTIME: HeaderName = HeaderName::from_static("x-oc-mtime");
const OC_MTIME_FLOOR_SECONDS: i64 = 24 * 60 * 60;

fn oc_mtime(ms: i64) -> Option<HeaderValue> {
    let seconds = ms.div_euclid(1000);
    (seconds > OC_MTIME_FLOOR_SECONDS).then(|| HeaderValue::from(seconds))
}

const CHUNK_NAME: &[u8] = b"/00001";

fn staging(uploads: &[u8]) -> Vec<u8> {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let name =
        format!("/netvfs-{now:x}-{:x}-{:x}", std::process::id(), COUNT.fetch_add(1, Ordering::Relaxed));
    [uploads, name.as_bytes()].concat()
}

/// `Backend::upload`: one PUT, the body streamed from `source`. On Nextcloud a file that is replaced, and one of
/// unknown size, goes to the account's uploads folder first and is assembled from there: the target keeps its
/// identity (shares, versions) and never holds part of an upload.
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
    let mtime = options.mtime_ms.and_then(oc_mtime).filter(|_| dav.owncloud).map(|m| (X_OC_MTIME, m));
    let done = match &dav.uploads {
        Some(uploads) if size.is_none() || (!create && dav.holds_file(path).await?) => {
            let staging = staging(uploads);
            dav.make_staging(&staging).await?;
            let chunk = Req::new(Method::PUT, [staging.as_slice(), CHUNK_NAME].concat());
            let sent = put(dav, chunk, size, &mut source, progress).await?;
            dav.assemble(&staging, &decoded, !create, sent, mtime).await
        }
        _ => {
            let mut req = Req::new(Method::PUT, decoded);
            if create {
                req = req.header(IF_NONE_MATCH, HeaderValue::from_static("*"));
            }
            if let Some((name, value)) = mtime {
                req = req.header(name, value);
            }
            put(dav, req, size, &mut source, progress).await.map(drop)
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
    source: &mut dyn Source,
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
            let n = source.read(&mut buf)?;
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
        let mut send = pin!(http.send(req));
        let mut feed = pin!(feed);
        let mut fed = false;
        loop {
            tokio::select! {
                biased;
                answer = &mut send => break answer,
                result = &mut feed, if !fed => {
                    result?;
                    fed = true;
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
    Ok(WebdavRead { http: Arc::clone(&dav.http), path: dav.base.resolve(path, false)?, size: entry.size })
}

/// A file read with ranged GETs.
#[derive(Debug)]
pub struct WebdavRead {
    http: Arc<Mutex<Http>>,
    path: Vec<u8>,
    size: Option<u64>,
}

impl ReadHandle for WebdavRead {
    fn size(&self) -> Option<u64> {
        self.size
    }

    async fn read(&mut self, offset: u64, buf: &mut [u8], cancel: &CancelToken) -> Result<usize, Status> {
        if buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len() as u64;
        let work = async {
            let mut http = self.http.lock().await;
            let mut filled = 0usize;
            get(&mut http, &self.path, offset, Some(want), |data| {
                let end = filled.saturating_add(data.len());
                buf.get_mut(filled..end)
                    .ok_or_else(|| Status::internal("read past the buffer"))?
                    .copy_from_slice(data);
                filled = end;
                Ok(())
            })
            .await
            .inspect_err(|_e| http.close())?;
            Ok(filled)
        };
        cancel.guard(work).await
    }

    fn read_ahead(&mut self, _offset: u64, _bytes: u64) {}

    fn close(self, _cancel: &CancelToken) -> impl Future<Output = Result<(), Status>> {
        std::future::ready(Ok(()))
    }
}

#[cfg(test)]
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
    fn oc_mtimes_are_whole_seconds_after_the_first_day() {
        assert_eq!(oc_mtime(1_700_000_000_999).unwrap(), "1700000000");
        assert_eq!(oc_mtime(86_401_000).unwrap(), "86401");
        assert_eq!(oc_mtime(86_400_999), None);
        assert_eq!(oc_mtime(0), None);
        assert_eq!(oc_mtime(-1), None);
        assert_eq!(oc_mtime(i64::MAX).unwrap(), (i64::MAX / 1000).to_string().as_str());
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
