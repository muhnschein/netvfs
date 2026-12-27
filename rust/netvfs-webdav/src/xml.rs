// SPDX-License-Identifier: LGPL-2.1-or-later
//! PROPFIND bodies and the multistatus answer (RFC 4918 13, RFC 4331 quotas). The answer is hostile: no DTD,
//! no entities beyond XML's five and character references, caps on responses, text, nesting and each piece of
//! markup.

use crate::paths::href_path;
use netvfs_vfs::{ErrorName, Status};
use quick_xml::events::Event;
use quick_xml::name::{Namespace, ResolveResult};
use quick_xml::reader::NsReader;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncBufRead, AsyncRead, ReadBuf};

/// Responses in one multistatus at most.
pub const MAX_RESPONSES: usize = 200_000;
/// Longest text of one element.
pub const MAX_TEXT: usize = 32 * 1024;
/// Deepest nesting.
pub const MAX_DEPTH: usize = 32;
/// Most bytes one tag, text run, comment or declaration takes in the body: text at [`MAX_TEXT`] with every line
/// end `\r\n`, plus room.
pub const MAX_EVENT: usize = 2 * MAX_TEXT + 4096;

/// PROPFIND body asking for what an entry needs.
pub const PROPFIND_ENTRY: &str = concat!(
    r#"<?xml version="1.0" encoding="utf-8"?>"#,
    r#"<d:propfind xmlns:d="DAV:"><d:prop>"#,
    "<d:resourcetype/><d:getcontentlength/><d:getlastmodified/><d:getetag/><d:getcontenttype/>",
    "</d:prop></d:propfind>"
);

/// PROPFIND body asking for the quota (RFC 4331) and ownCloud's file id, which only ownCloud and Nextcloud know.
pub const PROPFIND_QUOTA: &str = concat!(
    r#"<?xml version="1.0" encoding="utf-8"?>"#,
    r#"<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop>"#,
    "<d:resourcetype/><d:quota-available-bytes/><d:quota-used-bytes/><oc:fileid/>",
    "</d:prop></d:propfind>"
);

fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// `text` as a `like` pattern matching names that hold it (RFC 5323 5.13): `%` and `_` are wildcards and `\\`
/// escapes them.
#[must_use]
pub fn like_pattern(text: &str) -> String {
    let mut out = String::with_capacity(text.len().saturating_add(2));
    out.push('%');
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// `SEARCH` body (RFC 5323 `basicsearch`): what an entry needs of every resource at any depth below `scope` (a
/// request path under the DAV root) whose display name holds `text`, `limit` at most.
#[must_use]
pub fn search_body(scope: &str, text: &str, limit: u32) -> String {
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="utf-8"?>"#,
            r#"<d:searchrequest xmlns:d="DAV:"><d:basicsearch><d:select><d:prop>"#,
            "<d:resourcetype/><d:getcontentlength/><d:getlastmodified/><d:getetag/><d:getcontenttype/>",
            "</d:prop></d:select><d:from><d:scope><d:href>{}</d:href><d:depth>infinity</d:depth></d:scope></d:from>",
            "<d:where><d:like><d:prop><d:displayname/></d:prop><d:literal>{}</d:literal></d:like></d:where>",
            "<d:limit><d:nresults>{}</d:nresults></d:limit></d:basicsearch></d:searchrequest>"
        ),
        escaped(scope),
        escaped(&like_pattern(text)),
        limit
    )
}

const UNREADABLE_STATUS: u16 = 500;
const TOO_EARLY: u16 = 425;
const DAV: Namespace<'static> = Namespace("DAV:");
const OWNCLOUD: Namespace<'static> = Namespace("http://owncloud.org/ns");

/// The properties of one resource the server answered with 2xx.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Props {
    /// `resourcetype` holds `collection`.
    pub collection: bool,
    /// `getcontentlength`.
    pub length: Option<u64>,
    /// `getlastmodified`, ms since the epoch.
    pub modified_ms: Option<i64>,
    /// `getetag`, verbatim.
    pub etag: Vec<u8>,
    /// `getcontenttype`.
    pub content_type: String,
    /// `quota-available-bytes`; negative values (unknown, unlimited) are `None`.
    pub quota_available: Option<u64>,
    /// `quota-used-bytes`.
    pub quota_used: Option<u64>,
    /// ownCloud's `fileid` is set: the server is ownCloud or Nextcloud.
    pub owncloud: bool,
    /// A `propstat` said 425: the server is still processing the file (oCIS after an upload).
    pub processing: bool,
}

/// One `response`: decoded path and properties.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Response {
    /// The decoded path of its `href`.
    pub path: Vec<u8>,
    /// Its properties.
    pub props: Props,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum El {
    Multistatus,
    Response,
    Href,
    Status,
    Propstat,
    Prop,
    ResourceType,
    Collection,
    Length,
    Modified,
    Etag,
    ContentType,
    QuotaAvailable,
    QuotaUsed,
    OwncloudFileId,
    Other,
}

fn element(ns: &ResolveResult<'_>, local: &str) -> El {
    if *ns == ResolveResult::Bound(OWNCLOUD) && local == "fileid" {
        return El::OwncloudFileId;
    }
    if *ns != ResolveResult::Bound(DAV) {
        return El::Other;
    }
    match local {
        "multistatus" => El::Multistatus,
        "response" => El::Response,
        "href" => El::Href,
        "status" => El::Status,
        "propstat" => El::Propstat,
        "prop" => El::Prop,
        "resourcetype" => El::ResourceType,
        "collection" => El::Collection,
        "getcontentlength" => El::Length,
        "getlastmodified" => El::Modified,
        "getetag" => El::Etag,
        "getcontenttype" => El::ContentType,
        "quota-available-bytes" => El::QuotaAvailable,
        "quota-used-bytes" => El::QuotaUsed,
        _ => El::Other,
    }
}

fn bad(why: impl Into<String>) -> Status {
    Status::new(ErrorName::ProtocolError, "The server sent a malformed folder listing").with_detail(why)
}

fn unreadable(e: &quick_xml::Error) -> Status {
    bad(std::error::Error::source(e).map_or_else(|| e.to_string(), ToString::to_string))
}

fn status_code(line: &str) -> Option<u16> {
    line.split_ascii_whitespace().nth(1)?.parse().ok()
}

fn ok_status(line: &str) -> bool {
    status_code(line).is_some_and(|c| (200..300).contains(&c))
}

fn quota(text: &str) -> Option<u64> {
    text.trim().parse::<i64>().ok().and_then(|n| u64::try_from(n).ok())
}

fn http_date_ms(text: &str) -> Option<i64> {
    let at = httpdate::parse_http_date(text.trim()).ok()?;
    let since = at.duration_since(std::time::UNIX_EPOCH).ok()?;
    i64::try_from(since.as_millis()).ok()
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    #[default]
    Ok,
    Absent,
    Failed,
}

fn outcome(line: &str) -> Outcome {
    match status_code(line) {
        Some(200..=299) => Outcome::Ok,
        Some(404) => Outcome::Absent,
        _ => Outcome::Failed,
    }
}

#[derive(Debug, Default)]
struct Parser {
    stack: Vec<El>,
    text: String,
    out: Vec<Response>,
    hidden: Vec<Option<Vec<u8>>>,
    responses: usize,
    href: Option<Vec<u8>>,
    href_count: usize,
    response: Outcome,
    response_code: Option<u16>,
    failure: Option<u16>,
    props: Props,
    propstat: Props,
    propstat_ok: bool,
    root_seen: bool,
}

impl Parser {
    fn parent(&self) -> Option<El> {
        self.stack.last().copied()
    }

    fn start(&mut self, el: El) -> Result<(), Status> {
        if self.stack.len() >= MAX_DEPTH {
            return Err(bad("nested too deep"));
        }
        if self.stack.is_empty() {
            if el != El::Multistatus || self.root_seen {
                return Err(bad("not a multistatus"));
            }
            self.root_seen = true;
        }
        match (self.parent(), el) {
            (Some(El::Multistatus), El::Response) => {
                if self.responses >= MAX_RESPONSES {
                    return Err(bad("too many responses"));
                }
                self.responses = self.responses.saturating_add(1);
                self.href = None;
                self.href_count = 0;
                self.response = Outcome::Ok;
                self.props = Props::default();
            }
            (Some(El::Response), El::Propstat) => {
                self.propstat = Props::default();
                self.propstat_ok = false;
            }
            (Some(El::ResourceType), El::Collection)
                if self.stack.ends_with(&[El::Response, El::Propstat, El::Prop, El::ResourceType]) =>
            {
                self.propstat.collection = true;
            }
            _ => {}
        }
        self.text.clear();
        self.stack.push(el);
        Ok(())
    }

    fn end(&mut self) -> Result<(), Status> {
        let el = self.stack.pop().ok_or_else(|| bad("unbalanced end tag"))?;
        let parent = self.parent();
        let text = std::mem::take(&mut self.text);
        match (parent, el) {
            (Some(El::Response), El::Href) => {
                self.href_count = self.href_count.saturating_add(1);
                self.href = href_path(text.as_bytes());
            }
            (Some(El::Response), El::Status) => {
                self.response = outcome(&text);
                self.response_code = status_code(&text);
            }
            (Some(El::Propstat), El::Status) => {
                self.propstat_ok = ok_status(&text);
                self.props.processing |= status_code(&text) == Some(TOO_EARLY);
            }
            (Some(El::Prop), field) if self.stack.ends_with(&[El::Response, El::Propstat, El::Prop]) => {
                self.prop(field, &text);
            }
            (Some(El::Response), El::Propstat) if self.propstat_ok => {
                let p = std::mem::take(&mut self.propstat);
                merge(&mut self.props, p);
            }
            (Some(El::Multistatus), El::Response) => {
                if self.response != Outcome::Ok && self.failure.is_none() {
                    self.failure = Some(self.response_code.unwrap_or(UNREADABLE_STATUS));
                }
                let path = self.href.take().filter(|_| self.href_count == 1);
                match path {
                    Some(path) if self.response == Outcome::Ok => {
                        self.out.push(Response { path, props: std::mem::take(&mut self.props) });
                    }
                    Some(_) if self.response == Outcome::Absent => {}
                    path => self.hidden.push(path),
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn prop(&mut self, field: El, text: &str) {
        let p = &mut self.propstat;
        match field {
            El::Length => p.length = text.trim().parse().ok(),
            El::Modified => p.modified_ms = http_date_ms(text),
            El::Etag => p.etag = text.trim().as_bytes().to_vec(),
            El::ContentType => text.trim().clone_into(&mut p.content_type),
            El::QuotaAvailable => p.quota_available = quota(text),
            El::QuotaUsed => p.quota_used = quota(text),
            El::OwncloudFileId => p.owncloud = !text.trim().is_empty(),
            _ => {}
        }
    }

    fn push_text(&mut self, s: &str) -> Result<(), Status> {
        if self.text.len().saturating_add(s.len()) > MAX_TEXT {
            return Err(bad("text too long"));
        }
        self.text.push_str(s);
        Ok(())
    }
}

fn merge(into: &mut Props, p: Props) {
    into.collection |= p.collection;
    into.length = p.length.or(into.length);
    into.modified_ms = p.modified_ms.or(into.modified_ms);
    if !p.etag.is_empty() {
        into.etag = p.etag;
    }
    if !p.content_type.is_empty() {
        into.content_type = p.content_type;
    }
    into.quota_available = p.quota_available.or(into.quota_available);
    into.quota_used = p.quota_used.or(into.quota_used);
    into.owncloud |= p.owncloud;
}

fn predefined(name: &str) -> Option<&'static str> {
    Some(match name {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        _ => return None,
    })
}

impl Parser {
    fn event(&mut self, ns: &ResolveResult<'_>, event: Event<'_>) -> Result<bool, Status> {
        match event {
            Event::Start(e) => {
                let el = element(ns, e.local_name().as_ref());
                self.start(el)?;
            }
            Event::End(_) => self.end()?,
            Event::Text(t) => self.push_text(&t.xml10_content())?,
            Event::CData(t) => self.push_text(&t.into_inner())?,
            Event::GeneralRef(r) => {
                let resolved = if r.is_char_ref() {
                    r.resolve_char_ref()
                        .map_err(|e| bad(e.to_string()))?
                        .ok_or_else(|| bad("bad character"))?
                        .to_string()
                } else {
                    predefined(&r.into_inner()).ok_or_else(|| bad("unknown entity"))?.to_owned()
                };
                self.push_text(&resolved)?;
            }
            Event::DocType(_) => return Err(bad("a document type declaration")),
            Event::Empty(_) => return Err(bad("unexpanded empty element")),
            Event::Eof => return Ok(true),
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
        }
        Ok(false)
    }

    fn finish(self) -> Result<Vec<Response>, Status> {
        if !self.stack.is_empty() || !self.root_seen {
            return Err(bad("truncated"));
        }
        Ok(self.out)
    }
}

/// The responses of a multistatus body, in order; those with a non-2xx status, without exactly one valid `href`,
/// are left out.
///
/// # Errors
/// `ProtocolError` for anything but a well-formed multistatus within the caps.
pub fn parse(body: &[u8]) -> Result<Vec<Response>, Status> {
    let mut reader = NsReader::from_reader(body);
    reader.config_mut().expand_empty_elements = true;
    let mut p = Parser::default();
    loop {
        let start = reader.buffer_position();
        let (ns, event) = reader.read_resolved_event().map_err(|e| unreadable(&e))?;
        let eof = p.event(&ns, event)?;
        if reader.buffer_position().saturating_sub(start) > MAX_EVENT as u64 {
            return Err(bad("markup too long"));
        }
        if eof {
            return p.finish();
        }
    }
}

/// The responses of [`parse`], each handed to `on` as soon as it is read from `body`; neither is held whole. Each
/// response left out but for one with a 404 status goes to `hidden`, with its decoded path when it has exactly one
/// valid `href`.
///
/// # Errors
/// As [`parse`]; the first error of `on`; a failing `body` is `ProtocolError` too, for the caller to replace with
/// the cause.
pub async fn read(
    body: impl AsyncBufRead + Unpin,
    on: impl FnMut(Response) -> Result<(), Status>,
    hidden: impl FnMut(Option<&[u8]>),
) -> Result<(), Status> {
    drive(body, on, hidden).await.map(drop)
}

/// The status code of the first response of the multistatus `body` whose status is not 2xx, `500` when its status
/// line has no code; `None` when there is none.
///
/// # Errors
/// As [`parse`]; a failing `body` is `ProtocolError` too, for the caller to replace with the cause.
pub async fn first_failure(body: impl AsyncBufRead + Unpin) -> Result<Option<u16>, Status> {
    drive(body, |_| Ok(()), |_| {}).await
}

struct PerEvent<R> {
    body: R,
    taken: usize,
}

impl<R: AsyncBufRead + Unpin> AsyncBufRead for PerEvent<R> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<&[u8]>> {
        let this = self.get_mut();
        let room = MAX_EVENT.saturating_sub(this.taken);
        if room == 0 {
            return Poll::Ready(Err(std::io::Error::other("markup too long")));
        }
        let data = ready!(Pin::new(&mut this.body).poll_fill_buf(cx))?;
        Poll::Ready(Ok(data.get(..room.min(data.len())).unwrap_or_default()))
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        let this = self.get_mut();
        this.taken = this.taken.saturating_add(amt);
        Pin::new(&mut this.body).consume(amt);
    }
}

impl<R: AsyncBufRead + Unpin> AsyncRead for PerEvent<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        crate::http::read_buffered(self, cx, buf)
    }
}

async fn drive(
    body: impl AsyncBufRead + Unpin,
    mut on: impl FnMut(Response) -> Result<(), Status>,
    mut hidden: impl FnMut(Option<&[u8]>),
) -> Result<Option<u16>, Status> {
    let mut reader = NsReader::from_reader(PerEvent { body, taken: 0 });
    reader.config_mut().expand_empty_elements = true;
    let mut p = Parser::default();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        reader.get_mut().taken = 0;
        let (ns, event) =
            reader.read_resolved_event_into_async(&mut buf).await.map_err(|e| unreadable(&e))?;
        let eof = p.event(&ns, event)?;
        for r in p.out.drain(..) {
            on(r)?;
        }
        for h in p.hidden.drain(..) {
            hidden(h.as_deref());
        }
        if eof {
            let failure = p.failure;
            return p.finish().map(|_| failure);
        }
    }
}

#[cfg(test)]
mod tests;
