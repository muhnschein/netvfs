// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(
    clippy::arithmetic_side_effects,
    clippy::format_push_string,
    clippy::too_many_lines,
    clippy::type_complexity,
    clippy::significant_drop_tightening,
    clippy::struct_excessive_bools,
    reason = "tests"
)]

use crate::paths::{decode, encode, href_path};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub const CA: &[u8] = include_bytes!("../../netvfs-tls/testdata/ca.der");
pub const LEAF: &[u8] = include_bytes!("../../netvfs-tls/testdata/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("../../netvfs-tls/testdata/leaf.key.der");
pub const SELF: &[u8] = include_bytes!("../../netvfs-tls/testdata/self.der");
const SELF_KEY: &[u8] = include_bytes!("../../netvfs-tls/testdata/self.key.der");

pub const MTIME_MS: i64 = 784_111_777_000;
const MTIME: &str = "Sun, 06 Nov 1994 08:49:37 GMT";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Dir,
    File(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct Seen {
    pub method: Method,
    pub path: Vec<u8>,
    pub headers: HeaderMap,
}

#[derive(Debug, Default)]
pub struct State {
    pub tree: BTreeMap<Vec<u8>, Node>,
    pub seen: Vec<Seen>,
    pub auth: Option<String>,
    pub session: Option<&'static str>,
    pub no_ranges: bool,
    pub close: bool,
    pub canned: Vec<(Method, StatusCode, Vec<(&'static str, &'static str)>, Bytes)>,
    pub quota: Option<(&'static str, &'static str)>,
    pub connections: usize,
    pub drop_after: Option<usize>,
    pub drop_answer_to: Option<Method>,
    pub forbidden: Option<Vec<u8>>,
    pub owncloud: bool,
    pub dasl: Option<&'static str>,
    pub searches: Vec<String>,
    pub onto_folder: OntoFolder,
    pub processing: BTreeMap<Vec<u8>, usize>,
    pub ignore_if_none_match: bool,
    pub directory_slash: bool,
    pub slow: Option<(Method, Duration)>,
    pub plain_destination: Option<StatusCode>,
    pub done_all_the_same: bool,
    pub assembles_after: Option<usize>,
    pub lost: bool,
    pub modified: BTreeMap<Vec<u8>, u64>,
    pub late: Option<(Vec<u8>, HeaderMap)>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum OntoFolder {
    #[default]
    Target,
    Inside,
}

#[derive(Debug, Clone)]
pub struct Fake {
    pub state: Arc<Mutex<State>>,
    pub addr: SocketAddr,
}

#[derive(Debug, Clone, Copy)]
pub enum Cert {
    Trusted,
    SelfSigned,
}

fn config(cert: Cert) -> Arc<ServerConfig> {
    let (c, k) = match cert {
        Cert::Trusted => (LEAF, LEAF_KEY),
        Cert::SelfSigned => (SELF, SELF_KEY),
    };
    #[allow(deprecated, reason = "same ring provider as netvfs-tls")]
    let mut config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(c.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(k.to_vec())),
        )
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

pub fn acceptor(cert: Cert) -> TlsAcceptor {
    TlsAcceptor::from(config(cert))
}

impl Fake {
    pub async fn start(cert: Cert) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut state = State::default();
        state.tree.insert(Vec::new(), Node::Dir);
        let state = Arc::new(Mutex::new(state));
        let acceptor = TlsAcceptor::from(config(cert));
        let shared = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                shared.lock().unwrap().connections += 1;
                let acceptor = acceptor.clone();
                let state = Arc::clone(&shared);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                    let service = service_fn(move |req| {
                        let state = Arc::clone(&state);
                        let n = served.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        async move {
                            if state.lock().unwrap().drop_after.is_some_and(|d| n >= d) {
                                return Err("dropped");
                            }
                            let method = req.method().clone();
                            let out = handle(&state, req).await;
                            answer_slowly(&state, &method).await;
                            let mut s = state.lock().unwrap();
                            if s.drop_answer_to.as_ref() == Some(&method) {
                                s.drop_answer_to = None;
                                return Err("dropped");
                            }
                            Ok(out)
                        }
                    });
                    http1::Builder::new().serve_connection(TokioIo::new(tls), service).await.ok();
                });
            }
        });
        Self { state, addr }
    }

    pub fn put(&self, path: &str, node: Node) {
        self.state.lock().unwrap().tree.insert(path.as_bytes().to_vec(), node);
    }

    pub fn get(&self, path: &str) -> Option<Node> {
        self.state.lock().unwrap().tree.get(path.as_bytes()).cloned()
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.state.lock().unwrap().seen.clone()
    }

    pub fn methods(&self) -> Vec<String> {
        self.seen().iter().map(|s| s.method.to_string()).collect()
    }

    pub fn clear_seen(&self) {
        self.state.lock().unwrap().seen.clear();
    }

    pub fn with(&self, f: impl FnOnce(&mut State)) {
        f(&mut self.state.lock().unwrap());
    }
}

async fn answer_slowly(state: &Mutex<State>, method: &Method) {
    let slow = state.lock().unwrap().slow.clone().filter(|(m, _)| m == method);
    if let Some((_, delay)) = slow {
        tokio::time::sleep(delay).await;
    }
}

type Answer = Response<Full<Bytes>>;

fn answer(code: StatusCode, body: impl Into<Bytes>) -> Answer {
    Response::builder().status(code).body(Full::new(body.into())).unwrap()
}

fn parent(path: &[u8]) -> Vec<u8> {
    path.iter().rposition(|b| *b == b'/').map_or_else(Vec::new, |at| path[..at].to_vec())
}

fn deep_etag(s: &State, dir: &[u8]) -> usize {
    let prefix = [dir, b"/"].concat();
    s.tree
        .iter()
        .filter(|(p, _)| p.starts_with(&prefix))
        .map(|(p, n)| p.len() * 31 + if let Node::File(data) = n { data.len() * 7 + 1 } else { 0 })
        .sum()
}

fn props(s: &State, path: &[u8], node: &Node, quota: Option<(&str, &str)>) -> String {
    let href = encode(&[path, if *node == Node::Dir { b"/" } else { b"" }].concat());
    let href = if href == "//" { "/".to_owned() } else { href };
    let mut p = String::new();
    if s.owncloud {
        p.push_str(&format!("<oc:fileid>{}</oc:fileid>", path.len() + 1));
    }
    match node {
        Node::Dir => {
            p.push_str("<d:resourcetype><d:collection/></d:resourcetype>");
            if s.owncloud {
                p.push_str(&format!("<d:getetag>\"d{}\"</d:getetag>", deep_etag(s, path)));
            }
        }
        Node::File(data) => {
            p.push_str("<d:resourcetype/>");
            p.push_str(&format!("<d:getcontentlength>{}</d:getcontentlength>", data.len()));
            p.push_str("<d:getcontenttype>application/octet-stream</d:getcontenttype>");
            p.push_str(&format!("<d:getetag>{}</d:getetag>", etag_of(data)));
        }
    }
    let modified = s.modified.get(path).map_or_else(
        || MTIME.to_owned(),
        |secs| httpdate::fmt_http_date(std::time::UNIX_EPOCH + Duration::from_secs(*secs)),
    );
    p.push_str(&format!("<d:getlastmodified>{modified}</d:getlastmodified>"));
    if let Some((available, used)) = quota {
        p.push_str(&format!(
            "<d:quota-available-bytes>{available}</d:quota-available-bytes><d:quota-used-bytes>{used}</d:quota-used-bytes>"
        ));
    }
    let unknown = if s.owncloud {
        ""
    } else {
        "<d:propstat><d:prop><oc:fileid/></d:prop><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>"
    };
    let busy = if s.processing.get(path).is_some_and(|left| *left > 0) {
        "<d:propstat><d:prop><d:getcontentlength/></d:prop><d:status>HTTP/1.1 425 TOO EARLY</d:status></d:propstat>"
    } else {
        ""
    };
    format!(
        "<d:response><d:href>{href}</d:href><d:propstat><d:prop>{p}</d:prop>\
         <d:status>HTTP/1.1 200 OK</d:status></d:propstat>{unknown}{busy}</d:response>"
    )
}

fn multistatus(xml: &str) -> Answer {
    let body = format!(
        r#"<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">{xml}</d:multistatus>"#
    );
    answer(StatusCode::MULTI_STATUS, body)
}

fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    text.split_once(open)?.1.split_once(close).map(|(inner, _)| inner)
}

fn search(s: &mut State, k: &[u8], body: &Bytes) -> Answer {
    let text = String::from_utf8_lossy(body).into_owned();
    s.searches.push(text.clone());
    if s.dasl.is_none() {
        return answer(StatusCode::NOT_IMPLEMENTED, "");
    }
    let (Some(scope), Some(like), Some(limit)) = (
        between(&text, "<d:href>", "</d:href>").and_then(|h| decode(h.as_bytes())),
        between(&text, "<d:literal>", "</d:literal>"),
        between(&text, "<d:nresults>", "</d:nresults>").and_then(|n| n.parse::<usize>().ok()),
    ) else {
        return answer(StatusCode::BAD_REQUEST, "");
    };
    let needle = like.trim_matches('%').replace("&amp;", "&").replace('\\', "").to_lowercase();
    let prefix = [k, scope.as_slice(), b"/"].concat();
    let mut xml = String::new();
    let found: Vec<(Vec<u8>, Node)> = s
        .tree
        .iter()
        .filter(|(p, _)| p.starts_with(&prefix))
        .filter(|(p, _)| {
            let name = p.rsplit(|b| *b == b'/').next().unwrap_or_default();
            String::from_utf8_lossy(name).to_lowercase().contains(&needle)
        })
        .take(limit)
        .map(|(p, n)| (p.clone(), n.clone()))
        .collect();
    for (p, n) in &found {
        xml.push_str(&props(s, p, n, None));
    }
    multistatus(&xml)
}

fn key(path: &[u8]) -> Vec<u8> {
    path.strip_suffix(b"/").unwrap_or(path).to_vec()
}

fn byte_range(headers: &HeaderMap, len: usize) -> Option<Result<(usize, usize), ()>> {
    let value = headers.get(header::RANGE)?.to_str().ok()?;
    let (first, last) = value.strip_prefix("bytes=")?.split_once('-')?;
    let first: usize = first.parse().ok()?;
    if first >= len {
        return Some(Err(()));
    }
    let last = if last.is_empty() { len - 1 } else { last.parse::<usize>().ok()?.min(len - 1) };
    Some(Ok((first, last)))
}

async fn handle(state: &Mutex<State>, req: Request<Incoming>) -> Answer {
    let (head, body) = req.into_parts();
    let Ok(body) = body.collect().await.map(http_body_util::Collected::to_bytes) else {
        return answer(StatusCode::BAD_REQUEST, "");
    };
    let path = decode(head.uri.path().as_bytes()).unwrap();
    let mut s = state.lock().unwrap();
    s.seen.push(Seen { method: head.method.clone(), path: path.clone(), headers: head.headers.clone() });
    let mut out = respond(&mut s, &head.method, &path, &head.headers, &body);
    if let Some(session) = s.session
        && out.status() != StatusCode::UNAUTHORIZED
        && head.headers.contains_key(header::AUTHORIZATION)
    {
        out.headers_mut().append(header::SET_COOKIE, HeaderValue::from_static(session));
    }
    if s.close {
        out.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    out
}

fn in_session(session: Option<&str>, headers: &HeaderMap) -> bool {
    session.is_some_and(|session| {
        headers
            .get_all(header::COOKIE)
            .iter()
            .any(|v| v.to_str().is_ok_and(|v| v.split("; ").any(|c| c == session)))
    })
}

fn respond(s: &mut State, method: &Method, path: &[u8], headers: &HeaderMap, body: &Bytes) -> Answer {
    if let Some(at) = s.canned.iter().position(|(m, ..)| m == method) {
        let (_, code, extra, text) = s.canned.remove(at);
        let mut out = answer(code, text);
        for (k, v) in extra {
            out.headers_mut().append(k, HeaderValue::from_static(v));
        }
        return out;
    }
    if let Some(want) = &s.auth
        && headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) != Some(want.as_str())
        && !in_session(s.session, headers)
    {
        return answer(StatusCode::UNAUTHORIZED, "who?");
    }
    let k = key(path);
    if s.forbidden.as_ref() == Some(&k) {
        return answer(StatusCode::FORBIDDEN, "");
    }
    if let Some(left) = s.processing.get_mut(&k).filter(|left| **left > 0) {
        *left -= 1;
        if method.as_str() == "PROPFIND" {
            let href = encode(&k);
            return multistatus(&format!(
                "<d:response><d:href>{href}</d:href><d:propstat><d:prop><d:getcontentlength/></d:prop>\
                 <d:status>HTTP/1.1 425 TOO EARLY</d:status></d:propstat></d:response>"
            ));
        }
        return answer(StatusCode::from_u16(425).unwrap(), "resource is processing");
    }
    if s.directory_slash && s.tree.get(path) == Some(&Node::Dir) {
        let mut out = answer(StatusCode::MOVED_PERMANENTLY, "moved");
        let there = encode(&[path, b"/"].concat());
        out.headers_mut().insert(header::LOCATION, HeaderValue::from_str(&there).unwrap());
        return out;
    }
    match method.as_str() {
        "OPTIONS" => {
            let mut out = answer(StatusCode::OK, "");
            out.headers_mut().insert("dav", HeaderValue::from_static("1, 2"));
            if let Some(dasl) = s.dasl.filter(|_| k.ends_with(b"/remote.php/dav")) {
                out.headers_mut().insert("dasl", HeaderValue::from_static(dasl));
            }
            out
        }
        "SEARCH" => search(s, &k, body),
        "PROPFIND" => {
            assemble_late(s, &k);
            propfind(s, &k, headers)
        }
        "MKCOL" => mkcol(s, k),
        "DELETE" => delete(s, &k),
        "PUT" => put(s, k, headers, body),
        "GET" => get(s, &k, headers),
        "MOVE" | "COPY" => {
            let foreign = headers.get("destination").is_some_and(|d| d.as_bytes().starts_with(b"https:"));
            let refusal = s.plain_destination.filter(|_| foreign);
            if let Some(code) = refusal.filter(|_| !s.done_all_the_same) {
                return answer(code, "");
            }
            let done = transfer(s, &k, method.as_str() == "MOVE", headers);
            refusal.map_or(done, |code| answer(code, ""))
        }
        _ => answer(StatusCode::NOT_IMPLEMENTED, ""),
    }
}

fn propfind(s: &State, k: &[u8], headers: &HeaderMap) -> Answer {
    let Some(node) = s.tree.get(k).cloned() else { return answer(StatusCode::NOT_FOUND, "") };
    let mut xml = props(s, k, &node, s.quota);
    if node == Node::Dir && headers.get("depth").is_some_and(|d| d == "1") {
        let prefix = [k, b"/"].concat();
        for (p, n) in &s.tree {
            if let Some(rest) = p.strip_prefix(prefix.as_slice())
                && !rest.is_empty()
                && !rest.contains(&b'/')
            {
                xml.push_str(&props(s, p, n, None));
            }
        }
    }
    multistatus(&xml)
}

fn mkcol(s: &mut State, k: Vec<u8>) -> Answer {
    if s.tree.contains_key(&k) {
        answer(StatusCode::METHOD_NOT_ALLOWED, "")
    } else if s.tree.get(&parent(&k)) != Some(&Node::Dir) {
        answer(StatusCode::CONFLICT, "")
    } else {
        s.tree.insert(k, Node::Dir);
        answer(StatusCode::CREATED, "")
    }
}

fn delete(s: &mut State, k: &[u8]) -> Answer {
    if !s.tree.contains_key(k) {
        return answer(StatusCode::NOT_FOUND, "");
    }
    let prefix = [k, b"/"].concat();
    s.tree.retain(|p, _| p != k && !p.starts_with(&prefix));
    answer(StatusCode::NO_CONTENT, "")
}

fn put(s: &mut State, k: Vec<u8>, headers: &HeaderMap, body: &Bytes) -> Answer {
    match s.tree.get(&k) {
        Some(Node::Dir) => answer(StatusCode::METHOD_NOT_ALLOWED, ""),
        Some(_)
            if !s.ignore_if_none_match && headers.get(header::IF_NONE_MATCH).is_some_and(|v| v == "*") =>
        {
            answer(StatusCode::PRECONDITION_FAILED, "")
        }
        existing => {
            if s.tree.get(&parent(&k)) != Some(&Node::Dir) {
                return answer(StatusCode::CONFLICT, "");
            }
            let code = if existing.is_some() { StatusCode::NO_CONTENT } else { StatusCode::CREATED };
            s.tree.insert(k, Node::File(body.to_vec()));
            answer(code, "")
        }
    }
}

fn get(s: &State, k: &[u8], headers: &HeaderMap) -> Answer {
    match s.tree.get(k).cloned() {
        None => answer(StatusCode::NOT_FOUND, ""),
        Some(Node::Dir) => answer(StatusCode::OK, "<html>index</html>"),
        Some(Node::File(data)) => match byte_range(headers, data.len()) {
            Some(Ok((first, last))) if !s.no_ranges => {
                let mut out = answer(StatusCode::PARTIAL_CONTENT, data[first..=last].to_vec());
                let cr = format!("bytes {first}-{last}/{}", data.len());
                out.headers_mut().insert(header::CONTENT_RANGE, HeaderValue::from_str(&cr).unwrap());
                out
            }
            Some(Err(())) if !s.no_ranges => answer(StatusCode::RANGE_NOT_SATISFIABLE, ""),
            _ => answer(StatusCode::OK, data),
        },
    }
}

pub fn etag_of(data: &[u8]) -> String {
    let sum: u64 = data.iter().map(|b| u64::from(*b)).sum();
    format!("\"{}.{sum}\"", data.len())
}

fn tagged_etag(condition: &HeaderValue) -> Option<(Vec<u8>, &str)> {
    let (path, etag) = condition.to_str().ok()?.strip_prefix('<')?.split_once("> ([")?;
    Some((key(&href_path(path.as_bytes())?), etag.strip_suffix("])")?))
}

fn refused_by_if(s: &State, headers: &HeaderMap) -> Option<StatusCode> {
    let Some((path, etag)) = tagged_etag(headers.get("if")?) else { return Some(StatusCode::BAD_REQUEST) };
    match s.tree.get(&path) {
        None => Some(StatusCode::NOT_FOUND),
        Some(Node::File(data)) if etag_of(data) == etag => None,
        Some(_) => Some(StatusCode::PRECONDITION_FAILED),
    }
}

fn assemble(s: &mut State, staging: &[u8], target: Vec<u8>, headers: &HeaderMap) -> Answer {
    if s.tree.get(staging) != Some(&Node::Dir) {
        return answer(StatusCode::NOT_FOUND, "");
    }
    if let Some(code) = refused_by_if(s, headers) {
        return answer(code, "");
    }
    let prefix = [staging, b"/"].concat();
    let mut data = Vec::new();
    for (_, node) in s.tree.iter().filter(|(p, _)| p.starts_with(&prefix)) {
        if let Node::File(chunk) = node {
            data.extend_from_slice(chunk);
        }
    }
    let total = headers.get("oc-total-length").and_then(|v| v.to_str().ok()).map(str::to_owned);
    if total.is_some_and(|total| total != data.len().to_string()) {
        return answer(StatusCode::BAD_REQUEST, "");
    }
    let existed = s.tree.contains_key(&target);
    if existed && headers.get("overwrite").is_some_and(|o| o == "F") {
        return answer(StatusCode::PRECONDITION_FAILED, "");
    }
    s.tree.retain(|p, _| p != staging && !p.starts_with(&prefix));
    if let Some(secs) = headers.get("x-oc-mtime").and_then(|v| v.to_str().ok()?.parse().ok()) {
        s.modified.insert(target.clone(), secs);
    }
    s.tree.insert(target, Node::File(data));
    answer(if existed { StatusCode::NO_CONTENT } else { StatusCode::CREATED }, "")
}

fn assemble_late(s: &mut State, k: &[u8]) {
    let asked = s.late.as_ref().is_some_and(|(file, _)| file.strip_suffix(b"/.file") == Some(k));
    match s.assembles_after.filter(|_| asked) {
        Some(0) => {
            s.assembles_after = None;
            match s.late.take() {
                Some(_) if s.lost => {
                    delete(s, k);
                }
                Some((file, headers)) => {
                    transfer(s, &file, true, &headers);
                }
                None => {}
            }
        }
        left => s.assembles_after = left.map(|n| n - 1).or(s.assembles_after),
    }
}

fn transfer(s: &mut State, k: &[u8], remove: bool, headers: &HeaderMap) -> Answer {
    let Some(dest) = headers.get("destination").and_then(|d| href_path(d.as_bytes())) else {
        return answer(StatusCode::BAD_REQUEST, "");
    };
    let mut dk = key(&dest);
    if let Some(staging) = k.strip_suffix(b"/.file").filter(|_| remove) {
        if s.assembles_after.is_some() {
            s.late = Some((k.to_vec(), headers.clone()));
            return answer(StatusCode::GATEWAY_TIMEOUT, "");
        }
        return assemble(s, staging, dk, headers);
    }
    if s.onto_folder == OntoFolder::Inside
        && s.tree.get(&dk) == Some(&Node::Dir)
        && s.tree.get(k) != Some(&Node::Dir)
    {
        let name = k.rsplit(|b| *b == b'/').next().unwrap_or_default();
        dk = [dk.as_slice(), b"/", name].concat();
    }
    let overwrite = headers.get("overwrite").is_none_or(|o| o == "T");
    if !s.tree.contains_key(k) {
        return answer(StatusCode::NOT_FOUND, "");
    }
    if s.tree.get(&parent(&dk)) != Some(&Node::Dir) {
        return answer(StatusCode::CONFLICT, "");
    }
    let existed = s.tree.contains_key(&dk);
    if existed && !overwrite {
        return answer(StatusCode::PRECONDITION_FAILED, "");
    }
    let dprefix = [dk.as_slice(), b"/"].concat();
    s.tree.retain(|p, _| *p != dk && !p.starts_with(&dprefix));
    let prefix = [k, b"/"].concat();
    let mut busy = false;
    for (_, left) in
        s.processing.iter_mut().filter(|(p, left)| !remove && **left > 0 && p.starts_with(&prefix))
    {
        *left -= 1;
        busy = true;
    }
    if busy {
        s.tree.insert(dk, Node::Dir);
        return answer(StatusCode::INTERNAL_SERVER_ERROR, "");
    }
    let moved: Vec<(Vec<u8>, Node)> = s
        .tree
        .iter()
        .filter(|(p, _)| p.as_slice() == k || p.starts_with(&prefix))
        .map(|(p, n)| ([dk.as_slice(), &p[k.len()..]].concat(), n.clone()))
        .collect();
    if remove {
        s.tree.retain(|p, _| p != k && !p.starts_with(&prefix));
    }
    s.tree.extend(moved);
    answer(if existed { StatusCode::NO_CONTENT } else { StatusCode::CREATED }, "")
}
