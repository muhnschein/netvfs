// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(
    clippy::arithmetic_side_effects,
    clippy::too_many_lines,
    clippy::significant_drop_tightening,
    clippy::missing_panics_doc,
    reason = "tests"
)]

use netvfs_vfs::CancelToken;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::ServerSessionMemoryCache;
use rustls::{HandshakeKind, ServerConfig};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

pub const CA: &[u8] = include_bytes!("../../netvfs-tls/testdata/ca.der");
pub const LEAF: &[u8] = include_bytes!("../../netvfs-tls/testdata/leaf.der");
const LEAF_KEY: &[u8] = include_bytes!("../../netvfs-tls/testdata/leaf.key.der");
pub const SELF: &[u8] = include_bytes!("../../netvfs-tls/testdata/self.der");
const SELF_KEY: &[u8] = include_bytes!("../../netvfs-tls/testdata/self.key.der");

pub const MODIFY: &str = "20261028000000";
pub const MTIME_MS: i64 = 1_793_145_600_000;
pub const USER: &str = "alice";
pub const PASSWORD: &str = "secret";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Dir,
    File(Vec<u8>),
    Link(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Described {
    Links,
    Targets,
}

#[derive(Debug, Clone, Copy)]
pub struct BrokenMove {
    pub keeps_source: bool,
    pub leaves_target: bool,
    pub reply: &'static str,
}

#[derive(Debug)]
pub struct State {
    pub home: Vec<u8>,
    pub mlst_describes: Described,
    pub tree: BTreeMap<Vec<u8>, Node>,
    pub seen: Vec<Vec<u8>>,
    pub features: Vec<&'static str>,
    pub auth_code: u16,
    pub prot_code: u16,
    pub require_reuse: bool,
    pub tickets: bool,
    pub resumed: usize,
    pub connections: watch::Sender<usize>,
    pub forbidden: Option<Vec<u8>>,
    pub refuse: Option<(&'static str, Vec<u8>, &'static str)>,
    pub refuse_times: Option<usize>,
    pub broken_move: Option<BrokenMove>,
    pub greeting_wait: bool,
    pub listing: Option<Vec<u8>>,
    pub retr_end: Option<&'static str>,
    pub list_end: Option<&'static str>,
    pub abort_extra: Option<&'static str>,
    pub extra_lines: Vec<Vec<u8>>,
    pub hang_up_after: Option<&'static str>,
    pub unasked_after: Option<(&'static str, &'static str)>,
    pub data_via: Option<Arc<netvfs_faults::Proxy>>,
    pub most_signed_in: usize,
    pub now_signed_in: usize,
    pub breaks_upload: Option<(usize, &'static str, Sender<()>)>,
    pub cancel_on: Option<(&'static str, Vec<u8>, CancelToken, Arc<Notify>)>,
}

impl Default for State {
    fn default() -> Self {
        let mut tree = BTreeMap::new();
        tree.insert(b"/".to_vec(), Node::Dir);
        Self {
            home: b"/".to_vec(),
            mlst_describes: Described::Links,
            tree,
            seen: Vec::new(),
            features: vec!["MLST type*;size*;modify*;UNIX.mode*;", "EPSV", "UTF8", "REST STREAM"],
            auth_code: 234,
            prot_code: 200,
            require_reuse: true,
            tickets: true,
            resumed: 0,
            connections: watch::Sender::new(0),
            forbidden: None,
            refuse: None,
            refuse_times: None,
            broken_move: None,
            greeting_wait: false,
            listing: None,
            retr_end: None,
            list_end: None,
            abort_extra: None,
            extra_lines: Vec::new(),
            hang_up_after: None,
            unasked_after: None,
            data_via: None,
            most_signed_in: usize::MAX,
            now_signed_in: 0,
            breaks_upload: None,
            cancel_on: None,
        }
    }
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
    let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(c.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(k.to_vec())),
        )
        .unwrap();
    Arc::new(config)
}

#[derive(Debug, Clone)]
pub struct Fake {
    pub state: Arc<Mutex<State>>,
    pub addr: SocketAddr,
}

impl Fake {
    pub async fn start(cert: Cert) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let config = config(cert);
        let shared = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let tickets = {
                    let s = shared.lock().unwrap();
                    s.connections.send_modify(|n| *n += 1);
                    s.tickets
                };
                let mut own = (*config).clone();
                own.session_storage = ServerSessionMemoryCache::new(32);
                let mut quiet = own.clone();
                quiet.send_tls13_tickets = 0;
                let uploads = TlsAcceptor::from(Arc::new(quiet));
                let first = if tickets { TlsAcceptor::from(Arc::new(own)) } else { uploads.clone() };
                tokio::spawn(serve(tcp, first, uploads, Arc::clone(&shared)));
            }
        });
        Self { state, addr }
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().unwrap())
    }

    pub fn put(&self, path: &str, node: Node) {
        self.with(|s| s.tree.insert(path.as_bytes().to_vec(), node));
    }

    pub fn get(&self, path: &str) -> Option<Node> {
        self.with(|s| s.tree.get(path.as_bytes()).cloned())
    }

    pub fn verbs(&self) -> Vec<String> {
        self.with(|s| {
            s.seen
                .iter()
                .map(|l| {
                    String::from_utf8_lossy(l.split(|b| *b == b' ').next().unwrap_or_default()).into_owned()
                })
                .collect()
        })
    }
}

async fn say(w: &mut (impl AsyncWrite + Unpin), text: &str) {
    w.write_all(format!("{text}\r\n").as_bytes()).await.ok();
    w.flush().await.ok();
}

fn parent(path: &[u8]) -> Vec<u8> {
    match path.iter().rposition(|b| *b == b'/') {
        Some(0) | None => b"/".to_vec(),
        Some(at) => path[..at].to_vec(),
    }
}

fn norm(arg: &[u8]) -> Vec<u8> {
    let mut p = arg.to_vec();
    while p.len() > 1 && p.ends_with(b"/") {
        p.pop();
    }
    if p.is_empty() { b"/".to_vec() } else { p }
}

fn facts(node: &Node, cdir: bool) -> String {
    match node {
        Node::Dir => format!("type={};modify={MODIFY};UNIX.mode=0755;", if cdir { "cdir" } else { "dir" }),
        Node::File(d) => format!("type=file;size={};modify={MODIFY};UNIX.mode=0644;", d.len()),
        Node::Link(t) => link_facts("OS.unix=symlink", t),
    }
}

fn link_facts(kind: &str, target: &[u8]) -> String {
    format!("type={kind};size={};modify={MODIFY};UNIX.mode=0777;", target.len())
}

fn absolute(path: &[u8], folder: &[u8]) -> Vec<u8> {
    match path {
        b"." => folder.to_vec(),
        p if p.starts_with(b"/") => p.to_vec(),
        p if folder == b"/" => [b"/", p].concat(),
        p => [folder, b"/", p].concat(),
    }
}

fn real(tree: &BTreeMap<Vec<u8>, Node>, path: &[u8], follow_last: bool) -> Vec<u8> {
    let parts: Vec<&[u8]> = path.split(|b| *b == b'/').filter(|p| !p.is_empty()).collect();
    let mut at = b"/".to_vec();
    for (i, part) in parts.iter().enumerate() {
        at = absolute(part, &at);
        if let Some(Node::Link(target)) = tree.get(&at)
            && (follow_last || i + 1 < parts.len())
        {
            at.clone_from(target);
        }
    }
    at
}

fn described(s: &State, path: &[u8]) -> Option<String> {
    let node = s.tree.get(path)?;
    let Node::Link(target) = node else { return Some(facts(node, false)) };
    if s.mlst_describes == Described::Links {
        return Some(facts(node, false));
    }
    let kind = if s.tree.get(target)? == &Node::Dir { "dir" } else { "file" };
    Some(link_facts(kind, target))
}

fn gives_unique(s: &State) -> bool {
    s.features.iter().any(|f| f.contains("unique*"))
}

fn unique(s: &State, path: &[u8]) -> String {
    let node = match s.tree.get(path) {
        Some(Node::Link(target)) if s.mlst_describes == Described::Targets => target,
        _ => path,
    };
    if gives_unique(s) { format!("unique={};", String::from_utf8_lossy(node)) } else { String::new() }
}

fn children(tree: &BTreeMap<Vec<u8>, Node>, dir: &[u8]) -> Vec<(Vec<u8>, Node)> {
    let prefix = if dir == b"/" { b"/".to_vec() } else { [dir, b"/"].concat() };
    tree.iter()
        .filter(|(p, _)| {
            p.starts_with(&prefix) && p.len() > prefix.len() && !p[prefix.len()..].contains(&b'/')
        })
        .map(|(p, n)| (p[prefix.len()..].to_vec(), n.clone()))
        .collect()
}

type Ctrl = BufReader<TlsStream<TcpStream>>;

async fn serve(tcp: TcpStream, acceptor: TlsAcceptor, uploads: TlsAcceptor, state: Arc<Mutex<State>>) {
    let Some(tcp) = plain(tcp, &state).await else { return };
    let Ok(tls) = acceptor.accept(tcp).await else { return };
    let mut conn = Conn {
        ctrl: BufReader::new(tls),
        acceptor,
        uploads,
        state,
        user: false,
        account: false,
        signed_in: false,
        listener: None,
        rest: 0,
        rename_from: None,
        folder: None,
    };
    let mut line = Vec::new();
    loop {
        line.clear();
        if conn.ctrl.read_until(b'\n', &mut line).await.unwrap_or(0) == 0 || !conn.command(&line).await {
            conn.release().await;
            return;
        }
        let verb = line.split(u8::is_ascii_whitespace).next().unwrap_or_default().to_ascii_uppercase();
        let (hang_up, unasked) = {
            let s = conn.state.lock().unwrap();
            (
                s.hang_up_after.is_some_and(|v| v.as_bytes() == verb),
                s.unasked_after.filter(|(v, _)| v.as_bytes() == verb),
            )
        };
        if hang_up {
            conn.release().await;
            return;
        }
        if let Some((_, text)) = unasked {
            conn.say(text).await;
        }
    }
}

async fn plain(tcp: TcpStream, state: &Mutex<State>) -> Option<TcpStream> {
    let mut plain = BufReader::new(tcp);
    let wait = state.lock().unwrap().greeting_wait;
    if wait {
        say(plain.get_mut(), "120 Ready soon").await;
    }
    say(plain.get_mut(), "220 fake FTPS").await;
    let mut line = Vec::new();
    loop {
        line.clear();
        if plain.read_until(b'\n', &mut line).await.unwrap_or(0) == 0 {
            return None;
        }
        let cmd = line.trim_ascii_end().to_vec();
        state.lock().unwrap().seen.push(cmd.clone());
        if !cmd.eq_ignore_ascii_case(b"AUTH TLS") {
            say(plain.get_mut(), "530 Use AUTH TLS first").await;
            continue;
        }
        let code = state.lock().unwrap().auth_code;
        if code == 234 {
            say(plain.get_mut(), "234 AUTH TLS ok").await;
            return Some(plain.into_inner());
        }
        say(plain.get_mut(), &format!("{code} no TLS here")).await;
    }
}

struct Conn {
    ctrl: Ctrl,
    acceptor: TlsAcceptor,
    uploads: TlsAcceptor,
    state: Arc<Mutex<State>>,
    user: bool,
    account: bool,
    signed_in: bool,
    listener: Option<TcpListener>,
    rest: usize,
    rename_from: Option<Vec<u8>>,
    folder: Option<Vec<u8>>,
}

impl Conn {
    async fn say(&mut self, text: &str) {
        say(self.ctrl.get_mut(), text).await;
    }

    async fn command(&mut self, line: &[u8]) -> bool {
        let raw = line.trim_ascii_end().to_vec();
        let (verb, arg) = match raw.iter().position(|b| *b == b' ') {
            Some(at) => (raw[..at].to_ascii_uppercase(), raw[at + 1..].to_vec()),
            None => (raw.to_ascii_uppercase(), Vec::new()),
        };
        self.state.lock().unwrap().seen.push(if verb == b"PASS" {
            b"PASS ***".to_vec()
        } else {
            raw.clone()
        });
        let cancel = {
            let mut s = self.state.lock().unwrap();
            s.cancel_on.take_if(|(v, a, ..)| v.as_bytes() == verb && *a == arg)
        };
        if let Some((_, _, token, answer)) = cancel {
            token.cancel();
            answer.notified().await;
        }
        let asked = match verb.as_slice() {
            b"MLSD" | b"RETR" | b"STOR" | b"MLST" | b"MKD" | b"DELE" | b"RMD" | b"RNFR" | b"RNTO"
            | b"SIZE" | b"CWD" => {
                let s = self.state.lock().unwrap();
                absolute(&norm(&arg), self.folder.as_ref().unwrap_or(&s.home))
            }
            _ => norm(&arg),
        };
        if let Some(reply) = self.refusal(&verb, &asked) {
            self.say(&reply).await;
            return true;
        }
        let follow = matches!(verb.as_slice(), b"MLSD" | b"RETR" | b"STOR" | b"SIZE" | b"CWD");
        let path = real(&self.state.lock().unwrap().tree, &asked, follow);
        match verb.as_slice() {
            b"USER" | b"PASS" => self.sign_in(&verb, &arg).await,
            b"MLSD" | b"RETR" | b"STOR" => return self.transfer(&verb, &path).await,
            b"MLST" | b"MKD" | b"DELE" | b"RMD" | b"RNFR" | b"RNTO" => self.tree(&verb, &path).await,
            b"QUIT" => {
                self.say("221 Bye").await;
                return false;
            }
            b"MFMT" => self.mfmt(&arg).await,
            b"PWD" | b"CWD" | b"SIZE" => self.place(&verb, &path).await,
            _ => self.setting(&verb, &arg).await,
        }
        true
    }

    fn refusal(&self, verb: &[u8], path: &[u8]) -> Option<String> {
        if !self.signed_in && !matches!(verb, b"USER" | b"PASS" | b"QUIT" | b"FEAT") {
            return Some("530 Please sign in".into());
        }
        let mut s = self.state.lock().unwrap();
        if s.forbidden.as_deref() == Some(path)
            && !matches!(verb, b"USER" | b"PASS" | b"EPSV" | b"REST" | b"TYPE" | b"PBSZ" | b"PROT")
        {
            return Some("550 Permission denied".into());
        }
        let reply = s
            .refuse
            .as_ref()
            .filter(|(v, p, _)| v.as_bytes() == verb && p == path)
            .map(|(_, _, r)| (*r).to_owned())?;
        match s.refuse_times {
            Some(0) => return None,
            Some(n) => s.refuse_times = Some(n - 1),
            None => {}
        }
        Some(reply)
    }

    async fn release(&self) {
        let (limited, mut newcomers) = {
            let s = self.state.lock().unwrap();
            (s.most_signed_in < usize::MAX, s.connections.subscribe())
        };
        let left_alone =
            !limited || tokio::time::timeout(Duration::from_millis(100), newcomers.changed()).await.is_err();
        if self.signed_in && left_alone {
            self.state.lock().unwrap().now_signed_in -= 1;
        }
    }

    async fn admit(&mut self, welcome: &str) {
        self.signed_in = {
            let mut s = self.state.lock().unwrap();
            let free = s.now_signed_in < s.most_signed_in;
            s.now_signed_in += usize::from(free);
            free
        };
        self.say(if self.signed_in {
            welcome
        } else {
            "530 Sorry, the maximum number of clients is reached"
        })
        .await;
    }

    async fn sign_in(&mut self, verb: &[u8], arg: &[u8]) {
        match (verb, arg) {
            (b"USER", b"guest") => {
                self.admit("230 No password needed").await;
            }
            (b"USER", b"acct") => self.say("332 Need account").await,
            (b"USER", _) => {
                self.user = arg == USER.as_bytes() || arg == b"pacct";
                self.account = arg == b"pacct";
                self.say("331 Password please").await;
            }
            _ if self.account => self.say("332 Need account").await,
            _ if self.user && arg == PASSWORD.as_bytes() => {
                self.admit("230 Welcome").await;
            }
            _ => self.say("530 Login incorrect").await,
        }
    }

    async fn setting(&mut self, verb: &[u8], arg: &[u8]) {
        match verb {
            b"PBSZ" => self.say("200 PBSZ=0").await,
            b"PROT" => {
                let code = self.state.lock().unwrap().prot_code;
                self.say(&format!("{code} PROT")).await;
            }
            b"TYPE" | b"OPTS" => self.say("200 OK").await,
            b"NOOP" => self.say("200 NOOP").await,
            b"FEAT" => {
                let features = self.state.lock().unwrap().features.clone();
                let mut out = String::from("211-Features:\r\n");
                for f in features {
                    out.push(' ');
                    out.push_str(f);
                    out.push_str("\r\n");
                }
                out.push_str("211 End");
                self.say(&out).await;
            }
            b"EPSV" => {
                self.rest = 0;
                let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
                let via = self.state.lock().unwrap().data_via.clone();
                let local = l.local_addr().unwrap();
                let port = via.map_or_else(
                    || local.port(),
                    |proxy| {
                        proxy.retarget(local);
                        proxy.port()
                    },
                );
                self.listener = Some(l);
                self.say(&format!("229 Entering Extended Passive Mode (|||{port}|)")).await;
            }
            b"REST" => {
                self.rest = std::str::from_utf8(arg).ok().and_then(|a| a.parse().ok()).unwrap_or(0);
                self.say("350 Restarting").await;
            }
            b"ABOR" => {
                self.say("226 Abort done").await;
                let extra = self.state.lock().unwrap().abort_extra;
                if let Some(extra) = extra {
                    self.say(extra).await;
                }
            }
            _ => self.say("502 Not implemented").await,
        }
    }

    async fn place(&mut self, verb: &[u8], path: &[u8]) {
        let reply = {
            let s = self.state.lock().unwrap();
            match (verb, s.tree.get(path)) {
                (b"PWD", _) => {
                    let folder = String::from_utf8_lossy(self.folder.as_ref().unwrap_or(&s.home));
                    format!("257 \"{}\" is the current directory", folder.replace('"', "\"\""))
                }
                (b"CWD", Some(Node::Dir)) => {
                    self.folder = Some(path.to_vec());
                    "250 Entered".to_owned()
                }
                (b"SIZE", Some(Node::File(d))) => format!("213 {}", d.len()),
                _ => "550 Not that".to_owned(),
            }
        };
        self.say(&reply).await;
    }

    async fn mfmt(&mut self, arg: &[u8]) {
        let reply = {
            let s = self.state.lock().unwrap();
            let (time, path) = arg.split_at(arg.iter().position(|b| *b == b' ').unwrap_or(arg.len()));
            let path = norm(path.get(1..).unwrap_or_default());
            if !s.features.contains(&"MFMT") {
                "502 Not implemented".to_owned()
            } else if matches!(s.tree.get(&path), Some(Node::File(_))) {
                format!("213 Modify={}; {}", String::from_utf8_lossy(time), String::from_utf8_lossy(&path))
            } else {
                "550 No such file".to_owned()
            }
        };
        self.say(&reply).await;
    }

    async fn tree(&mut self, verb: &[u8], path: &[u8]) {
        let reply = {
            let mut s = self.state.lock().unwrap();
            match verb {
                b"MLST" => described(&s, path).map_or_else(
                    || "550 No such file".to_owned(),
                    |facts| {
                        let name = String::from_utf8_lossy(path);
                        let unique = unique(&s, path);
                        format!("250-Listing {name}\r\n {unique}{facts} {name}\r\n250 End")
                    },
                ),
                b"MKD" => change(
                    !s.tree.contains_key(path) && s.tree.get(&parent(path)) == Some(&Node::Dir),
                    || s.tree.insert(path.to_vec(), Node::Dir),
                    "257 Created",
                    "550 Cannot create",
                ),
                b"DELE" => change(
                    matches!(s.tree.get(path), Some(Node::File(_) | Node::Link(_))),
                    || s.tree.remove(path),
                    "250 Deleted",
                    "550 Cannot delete",
                ),
                b"RMD" => change(
                    s.tree.get(path) == Some(&Node::Dir) && children(&s.tree, path).is_empty(),
                    || s.tree.remove(path),
                    "250 Removed",
                    "550 Cannot remove",
                ),
                b"RNFR" => {
                    let exists = s.tree.contains_key(path);
                    self.rename_from = exists.then(|| path.to_vec());
                    (if exists { "350 Ready" } else { "550 No such file" }).to_owned()
                }
                _ => match self.rename_from.take() {
                    None => "503 RNFR first".to_owned(),
                    Some(from) => match s.broken_move {
                        None => rename(&mut s.tree, &from, path),
                        Some(broken) => {
                            let node = s.tree.get(&from).cloned().unwrap();
                            if !broken.keeps_source {
                                s.tree.remove(&from);
                            }
                            if broken.leaves_target {
                                s.tree.insert(path.to_vec(), node);
                            }
                            broken.reply.to_owned()
                        }
                    },
                },
            }
        };
        self.say(&reply).await;
    }

    fn payload(&mut self, verb: &[u8], path: &[u8]) -> Option<Vec<u8>> {
        let rest = std::mem::take(&mut self.rest);
        let s = self.state.lock().unwrap();
        match (verb, s.tree.get(path)) {
            (b"MLSD", Some(Node::Dir)) if s.listing.is_some() => s.listing.clone(),
            (b"MLSD", Some(Node::Dir)) => {
                let mut out =
                    format!("{} {}\r\n", facts(&Node::Dir, true), String::from_utf8_lossy(path)).into_bytes();
                out.extend_from_slice(b"type=pdir; ..\r\n");
                for (name, n) in children(&s.tree, path) {
                    if gives_unique(&s) {
                        out.extend_from_slice(b"unique=");
                        out.extend_from_slice(&absolute(&name, path));
                        out.push(b';');
                    }
                    out.extend_from_slice(facts(&n, false).as_bytes());
                    out.push(b' ');
                    out.extend_from_slice(&name);
                    out.extend_from_slice(b"\r\n");
                }
                for extra in &s.extra_lines {
                    out.extend_from_slice(extra);
                    out.extend_from_slice(b"\r\n");
                }
                Some(out)
            }
            (b"RETR", Some(Node::File(d))) => Some(d.get(rest.min(d.len())..).unwrap_or_default().to_vec()),
            (b"STOR", None | Some(Node::File(_))) if s.tree.get(&parent(path)) == Some(&Node::Dir) => {
                Some(Vec::new())
            }
            _ => None,
        }
    }

    async fn transfer(&mut self, verb: &[u8], path: &[u8]) -> bool {
        let Some(l) = self.listener.take() else {
            self.say("425 Use EPSV first").await;
            return true;
        };
        let Some(payload) = self.payload(verb, path) else {
            self.say("550 No such file or folder").await;
            return true;
        };
        self.say("150 Opening data connection").await;
        let Ok((tcp, _)) = l.accept().await else { return false };
        let acceptor = if verb == b"STOR" { &self.uploads } else { &self.acceptor };
        let Ok(mut data) = acceptor.accept(tcp).await else {
            self.say("425 TLS failed").await;
            return true;
        };
        let resumed = data.get_ref().1.handshake_kind() == Some(HandshakeKind::Resumed);
        let require = {
            let mut s = self.state.lock().unwrap();
            s.resumed += usize::from(resumed);
            s.require_reuse
        };
        if require && !resumed {
            drop(data);
            self.say("425 TLS session of data connection not resumed").await;
            return true;
        }
        if verb == b"STOR" {
            let mut got = Vec::new();
            let breaks = self.state.lock().unwrap().breaks_upload.clone();
            if let Some((after, reply, broken)) = breaks {
                got.resize(after, 0);
                data.read_exact(&mut got).await.unwrap();
                data.get_ref().0.set_zero_linger().unwrap();
                drop(data);
                broken.send(()).unwrap();
                self.say(reply).await;
                return true;
            }
            let whole = data.read_to_end(&mut got).await.is_ok() && data.shutdown().await.is_ok();
            self.state.lock().unwrap().tree.insert(path.to_vec(), Node::File(got));
            self.say(if whole { "226 Stored" } else { "426 Transfer aborted" }).await;
            return true;
        }
        let mut left = Vec::new();
        let sent = data.write_all(&payload).await.and(data.shutdown().await);
        if sent.and(data.read_to_end(&mut left).await).is_err() {
            return false;
        }
        let end = {
            let s = self.state.lock().unwrap();
            if verb == b"RETR" { s.retr_end } else { s.list_end }
        };
        self.say(end.unwrap_or("226 Done")).await;
        true
    }
}

fn change<T>(ok: bool, apply: impl FnOnce() -> T, yes: &str, no: &str) -> String {
    if ok {
        drop(apply());
        yes.to_owned()
    } else {
        no.to_owned()
    }
}

fn rename(tree: &mut BTreeMap<Vec<u8>, Node>, from: &[u8], to: &[u8]) -> String {
    if tree.get(&parent(to)) != Some(&Node::Dir) {
        return "550 Cannot rename".to_owned();
    }
    let below = [from, b"/"].concat();
    let moved: Vec<(Vec<u8>, Node)> = tree
        .iter()
        .filter(|(p, _)| p.as_slice() == from || p.starts_with(&below))
        .map(|(p, n)| (p.clone(), n.clone()))
        .collect();
    for (p, n) in moved {
        tree.remove(&p);
        tree.insert([to, &p[from.len()..]].concat(), n);
    }
    "250 Renamed".to_owned()
}
