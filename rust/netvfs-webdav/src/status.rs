// SPDX-License-Identifier: LGPL-2.1-or-later
//! HTTP status codes as netvfs errors.

use http::{HeaderMap, StatusCode, header};
use netvfs_vfs::{ErrorName, Status};
use std::time::{Duration, SystemTime};

/// What the request was for; some codes mean different things per method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// MKCOL: 405 means the name is taken.
    MakeDir,
    /// PUT: 405 means a folder is there.
    Put,
    /// Anything else.
    Other,
}

const MAX_RETRY_AFTER: Duration = Duration::from_hours(24);

/// `Retry-After` (seconds or HTTP date) in ms from `now`, capped at a day; `None` when absent or unreadable.
#[must_use]
pub fn retry_after_ms(headers: &HeaderMap, now: SystemTime) -> Option<i64> {
    let value = headers.get(header::RETRY_AFTER)?.to_str().ok()?.trim();
    let wait = match value.parse::<u64>() {
        Ok(secs) => Duration::from_secs(secs),
        Err(_) => httpdate::parse_http_date(value).ok()?.duration_since(now).unwrap_or_default(),
    };
    i64::try_from(wait.min(MAX_RETRY_AFTER).as_millis()).ok()
}

/// Whether `e` is a 400 or 500 answer: what Apache `mod_dav` gives for a path below a file and a MOVE into a missing
/// folder.
#[must_use]
pub fn unresolved(e: &Status) -> bool {
    e.name == ErrorName::ProtocolError
        && (e.detail.starts_with("HTTP 400 ") || e.detail.starts_with("HTTP 500 "))
}

/// Whether `e` is a 500 answer to a folder copy: oCIS may have left half of it behind.
#[must_use]
pub fn stopped_halfway(e: &Status) -> bool {
    e.name == ErrorName::ProtocolError && e.detail.starts_with("HTTP 500 ")
}

/// Whether `e` is a 301 answer: what Apache (`mod_dir`) gives for a folder asked for without a trailing `/`.
#[must_use]
pub fn moved(e: &Status) -> bool {
    e.name == ErrorName::ProtocolError && e.detail.starts_with("HTTP 301 ")
}

const REFUSED_AT_ONCE: Duration = Duration::from_secs(5);

/// Whether `e`, which came `after` that time, is what nginx (400) and Apache (502) give for a `Destination` with
/// another scheme than their own. A late 502 is a proxy that gave up on a server still at work.
#[must_use]
pub fn refuses_destination(e: &Status, after: Duration) -> bool {
    e.name == ErrorName::ProtocolError
        && (e.detail.starts_with("HTTP 400 ")
            || (e.detail.starts_with("HTTP 502 ") && after < REFUSED_AT_ONCE))
}

/// Whether `e` comes from a proxy that did not wait for the server, which may still be at work.
#[must_use]
pub fn proxy_gave_up(e: &Status) -> bool {
    ["HTTP 502 ", "HTTP 504 ", "HTTP 524 "].iter().any(|code| e.detail.starts_with(code))
}

/// Whether `e` is about one item of an order the server otherwise carried out (207).
#[must_use]
pub fn member_failed(e: &Status) -> bool {
    e.detail.starts_with("HTTP 207, ")
}

const NO_SPACE: &str = "Not enough space on the server";

const PROCESSING: &str = "The server is still processing this file";

/// A file the server answers for with 425 ("Too Early"), as oCIS does until it has processed an upload.
#[must_use]
pub fn processing() -> Status {
    Status::new(ErrorName::Locked, PROCESSING).with_detail("HTTP 425 Too Early")
}

const OWNCLOUD_INVALID_PATH: &[u8] =
    b"<s:exception>OCA\\DAV\\Connector\\Sabre\\Exception\\InvalidPath</s:exception>";

const NEXTCLOUD_OUT_OF_SPACE: &[u8] =
    b"<s:exception>OCA\\DAV\\Connector\\Sabre\\Exception\\EntityTooLarge</s:exception>";

fn names(page: &[u8], exception: &[u8]) -> bool {
    page.windows(exception.len()).any(|w| w == exception)
}

/// The error of a non-2xx answer to `op` with error page `page` (its start).
#[must_use]
pub fn error(code: StatusCode, op: Op, headers: &HeaderMap, page: &[u8], now: SystemTime) -> Status {
    let detail = format!("HTTP {code}");
    if code == StatusCode::BAD_REQUEST && names(page, OWNCLOUD_INVALID_PATH) {
        return Status::invalid_name("The server does not allow this name").with_detail(detail);
    }
    if code == StatusCode::PAYLOAD_TOO_LARGE && names(page, NEXTCLOUD_OUT_OF_SPACE) {
        return Status::new(ErrorName::NoSpace, NO_SPACE).with_detail(detail);
    }
    let (name, message) = match code.as_u16() {
        400 => (ErrorName::ProtocolError, "The server rejected the request as malformed"),
        401 => (ErrorName::AuthFailed, "The server did not accept the user name or password"),
        403 => (ErrorName::PermissionDenied, "Permission denied"),
        404 | 410 => (ErrorName::NotFound, "No such file or folder"),
        405 if op == Op::MakeDir => (ErrorName::AlreadyExists, "The name is taken"),
        405 if op == Op::Put => (ErrorName::IsADirectory, "A folder has this name"),
        405 => (ErrorName::Unsupported, "The server does not allow this here"),
        409 => (ErrorName::NotFound, "The parent folder does not exist"),
        412 => (ErrorName::AlreadyExists, "The target already exists"),
        413 => (ErrorName::Unsupported, "The server refuses a file this large"),
        414 => (ErrorName::InvalidName, "The path is too long for the server"),
        415 | 501 => (ErrorName::Unsupported, "The server does not support this request"),
        423 => (ErrorName::Locked, "The file is locked"),
        425 => (ErrorName::Locked, PROCESSING),
        507 => (ErrorName::NoSpace, NO_SPACE),
        429 | 503 => {
            let wait = retry_after_ms(headers, now);
            if code.as_u16() == 429 || wait.is_some() {
                let s = Status::new(ErrorName::RateLimited, "The server asks to try again later")
                    .with_detail(detail);
                return s.with_retry_after_ms(wait.unwrap_or(-1));
            }
            (ErrorName::ProtocolError, "The server is unavailable")
        }
        300..=399 => (ErrorName::ProtocolError, "The server redirects elsewhere; check the address"),
        _ => (ErrorName::ProtocolError, "The server answered with an error"),
    };
    Status::new(name, message).with_detail(detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn name(code: u16, op: Op) -> ErrorName {
        error(StatusCode::from_u16(code).unwrap(), op, &HeaderMap::new(), &[], SystemTime::UNIX_EPOCH).name
    }

    fn answered(code: u16) -> Status {
        let code = StatusCode::from_u16(code).unwrap();
        error(code, Op::Other, &HeaderMap::new(), &[], SystemTime::UNIX_EPOCH)
    }

    #[test]
    fn a_late_502_does_not_refuse_the_destination() {
        let (soon, late) = (Duration::from_millis(4999), Duration::from_secs(5));
        for (code, at_once, later) in
            [(400, true, true), (502, true, false), (504, false, false), (500, false, false)]
        {
            let e = answered(code);
            assert_eq!(
                (refuses_destination(&e, soon), refuses_destination(&e, late)),
                (at_once, later),
                "{code}"
            );
        }
    }

    #[test]
    fn a_proxy_gave_up_on_502_504_and_524() {
        let gave_up: Vec<u16> = (400..600).filter(|code| proxy_gave_up(&answered(*code))).collect();
        assert_eq!(gave_up, [502, 504, 524]);
    }

    #[test]
    fn codes_map_to_names() {
        use ErrorName::*;
        let table = [
            (400, ProtocolError),
            (401, AuthFailed),
            (403, PermissionDenied),
            (404, NotFound),
            (410, NotFound),
            (405, Unsupported),
            (409, NotFound),
            (412, AlreadyExists),
            (413, Unsupported),
            (414, InvalidName),
            (415, Unsupported),
            (501, Unsupported),
            (423, Locked),
            (425, Locked),
            (507, NoSpace),
            (429, RateLimited),
            (503, ProtocolError),
            (500, ProtocolError),
            (301, ProtocolError),
            (399, ProtocolError),
        ];
        for (code, want) in table {
            assert_eq!(name(code, Op::Other), want, "{code}");
        }
        assert_eq!(name(405, Op::MakeDir), AlreadyExists);
        assert_eq!(name(405, Op::Put), IsADirectory);
        assert_eq!(name(404, Op::Put), NotFound);
        let s = error(StatusCode::NOT_FOUND, Op::Other, &HeaderMap::new(), &[], SystemTime::UNIX_EPOCH);
        assert_eq!(s.detail, "HTTP 404 Not Found");
        let message = |code| {
            error(
                StatusCode::from_u16(code).unwrap(),
                Op::Other,
                &HeaderMap::new(),
                &[],
                SystemTime::UNIX_EPOCH,
            )
            .message
        };
        assert_eq!(message(400), "The server rejected the request as malformed");
        assert_eq!(message(302), "The server redirects elsewhere; check the address");
        assert_eq!(message(502), "The server answered with an error");
    }

    #[test]
    fn only_a_bad_request_with_owncloud_invalid_path_is_an_invalid_name() {
        let page = b"<d:error><s:exception>OCA\\DAV\\Connector\\Sabre\\Exception\\InvalidPath</s:exception></d:error>";
        let of = |code: u16, page: &[u8]| {
            error(
                StatusCode::from_u16(code).unwrap(),
                Op::Put,
                &HeaderMap::new(),
                page,
                SystemTime::UNIX_EPOCH,
            )
        };
        let e = of(400, page);
        assert_eq!(
            (e.name, e.message.as_str()),
            (ErrorName::InvalidName, "The server does not allow this name")
        );
        assert_eq!(e.detail, "HTTP 400 Bad Request");
        assert!(!unresolved(&e));
        assert_eq!(of(400, &page[..page.len() - 20]).name, ErrorName::ProtocolError);
        assert_eq!(of(400, b"InvalidPath").name, ErrorName::ProtocolError);
        for code in [403, 409, 500] {
            assert_ne!(of(code, page).name, ErrorName::InvalidName, "{code}");
        }
    }

    #[test]
    fn only_a_too_large_answer_with_nextclouds_entity_too_large_is_no_space() {
        let page = b"<d:error xmlns:d=\"DAV:\" xmlns:s=\"http://sabredav.org/ns\">\n  <s:exception>OCA\\DAV\\Connector\\Sabre\\Exception\\EntityTooLarge</s:exception>\n  <s:message>Insufficient space</s:message>\n</d:error>";
        let of = |code: u16, page: &[u8]| {
            error(
                StatusCode::from_u16(code).unwrap(),
                Op::Put,
                &HeaderMap::new(),
                page,
                SystemTime::UNIX_EPOCH,
            )
        };
        let e = of(413, page);
        assert_eq!((e.name, e.message.as_str()), (ErrorName::NoSpace, "Not enough space on the server"));
        assert_eq!(e.detail, "HTTP 413 Payload Too Large");
        assert_eq!(of(413, b"<html>413 Request Entity Too Large</html>").name, ErrorName::Unsupported);
        assert_eq!(of(413, b"EntityTooLarge").name, ErrorName::Unsupported);
        for code in [400, 403, 500] {
            assert_ne!(of(code, page).name, ErrorName::NoSpace, "{code}");
        }
    }

    #[test]
    fn only_a_permanent_redirect_is_moved() {
        let of = |code| {
            let code = StatusCode::from_u16(code).unwrap();
            error(code, Op::Other, &HeaderMap::new(), &[], SystemTime::UNIX_EPOCH)
        };
        assert!(moved(&of(301)));
        for code in [302, 307, 400] {
            assert!(!moved(&of(code)), "{code}");
        }
        assert!(!moved(&Status::new(ErrorName::NotFound, "x").with_detail("HTTP 301 Moved Permanently")));
    }

    #[test]
    fn bad_requests_and_server_errors_are_unresolved() {
        let of = |code| {
            error(
                StatusCode::from_u16(code).unwrap(),
                Op::Other,
                &HeaderMap::new(),
                &[],
                SystemTime::UNIX_EPOCH,
            )
        };
        assert!(unresolved(&of(400)) && unresolved(&of(500)));
        for code in [404, 405, 409, 501, 502, 503] {
            assert!(!unresolved(&of(code)), "{code}");
        }
        let lookalike = Status::new(ErrorName::NotFound, "x").with_detail("HTTP 400 Bad Request");
        assert!(!unresolved(&lookalike));
    }

    #[test]
    fn retry_after_seconds_and_dates() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let mut h = HeaderMap::new();
        assert_eq!(retry_after_ms(&h, now), None);
        h.insert(header::RETRY_AFTER, HeaderValue::from_static(" 7 "));
        assert_eq!(retry_after_ms(&h, now), Some(7000));
        let s = error(StatusCode::SERVICE_UNAVAILABLE, Op::Other, &h, &[], now);
        assert_eq!((s.name, s.retry_after_ms), (ErrorName::RateLimited, 7000));
        h.insert(header::RETRY_AFTER, HeaderValue::from_static("Mon, 12 Jan 1970 13:46:50 GMT"));
        assert_eq!(retry_after_ms(&h, now), Some(10_000));
        h.insert(header::RETRY_AFTER, HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"));
        assert_eq!(retry_after_ms(&h, now), Some(0));
        h.insert(header::RETRY_AFTER, HeaderValue::from_static("99999999"));
        assert_eq!(retry_after_ms(&h, now), Some(86_400_000));
        h.insert(header::RETRY_AFTER, HeaderValue::from_static("soon"));
        assert_eq!(retry_after_ms(&h, now), None);
        let s = error(StatusCode::TOO_MANY_REQUESTS, Op::Other, &h, &[], now);
        assert_eq!((s.name, s.retry_after_ms), (ErrorName::RateLimited, -1));
    }
}
