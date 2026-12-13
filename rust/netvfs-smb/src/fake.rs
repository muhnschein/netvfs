// SPDX-License-Identifier: LGPL-2.1-or-later

use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

use crate::crypto::{
    Cipher, OpenKey, PreauthHash, SealKey, SessionKeys, SigningKey, derive_session_keys, server_side_keys,
};
use crate::msg::file::FileId;
use crate::msg::{Command, HEADER_LEN, Header, build, flags, split_chain};
use crate::status::NtStatus;
use crate::transport::{frame, read_frame};
use crate::wire::Writer;

pub const WAIT: Duration = Duration::from_secs(30);
pub const GSS_KEY: [u8; 16] = [0x5a; 16];
pub const SESSION_ID: u64 = 0x0000_4400_0000_0021;

pub async fn pair() -> (TcpStream, Peer) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    (client.unwrap(), Peer { stream: server.unwrap().0, keys: None })
}

pub struct ServerKeys {
    pub signing: SigningKey,
    pub seal: Option<SealKey>,
    pub open: Option<OpenKey>,
}

pub fn session_keys(cipher: Option<Cipher>) -> (SessionKeys, ServerKeys) {
    let preauth = PreauthHash::default();
    let client = derive_session_keys(&GSS_KEY, &preauth, cipher, SESSION_ID).unwrap();
    let signing = derive_session_keys(&GSS_KEY, &preauth, None, SESSION_ID).unwrap().signing;
    let (seal, open) = match cipher {
        Some(c) => {
            let (seal, open) = server_side_keys(&GSS_KEY, &preauth, c, SESSION_ID).unwrap();
            (Some(seal), Some(open))
        }
        None => (None, None),
    };
    (client, ServerKeys { signing, seal, open })
}

#[derive(Debug, Clone)]
pub struct Req {
    pub header: Header,
    pub msg: Vec<u8>,
    pub encrypted: bool,
}

impl Req {
    pub fn command(&self) -> Command {
        Command::from_code(self.header.command).unwrap()
    }

    pub fn body(&self) -> &[u8] {
        &self.msg[HEADER_LEN..]
    }
}

pub struct Peer {
    pub stream: TcpStream,
    pub keys: Option<ServerKeys>,
}

impl Peer {
    pub async fn frame(&mut self) -> Vec<u8> {
        tokio::time::timeout(WAIT, read_frame(&mut self.stream, 16 * 1024 * 1024))
            .await
            .expect("no request in time")
            .unwrap()
    }

    pub async fn recv(&mut self) -> Vec<Req> {
        let raw = self.frame().await;
        let encrypted = raw.starts_with(&[0xFD, b'S', b'M', b'B']);
        let msg = if encrypted {
            self.keys.as_ref().unwrap().open.as_ref().unwrap().open(&raw).unwrap()
        } else {
            raw
        };
        split_chain(&msg)
            .unwrap()
            .into_iter()
            .map(|r| {
                let element = msg[r].to_vec();
                let header = Header::decode(&element).unwrap();
                assert!(!header.is_response());
                if header.is_signed() {
                    self.keys.as_ref().unwrap().signing.verify(&element).unwrap();
                }
                Req { header, msg: element, encrypted }
            })
            .collect()
    }

    pub async fn recv_one(&mut self) -> Req {
        let mut reqs = self.recv().await;
        assert_eq!(reqs.len(), 1, "{reqs:?}");
        reqs.pop().unwrap()
    }

    pub async fn send_raw(&mut self, wire: &[u8]) {
        self.stream.write_all(&frame(wire).unwrap()).await.unwrap();
    }

    pub async fn send(&mut self, msgs: &[Vec<u8>], seal: bool) {
        let chain: Vec<u8> = msgs.concat();
        let wire = if seal {
            self.keys.as_mut().unwrap().seal.as_mut().unwrap().seal(&chain).unwrap()
        } else {
            chain
        };
        self.send_raw(&wire).await;
    }

    pub fn sign(&self, msg: &mut [u8]) {
        let f = u32::from_le_bytes(msg[16..20].try_into().unwrap()) | flags::SIGNED;
        msg[16..20].copy_from_slice(&f.to_le_bytes());
        self.keys.as_ref().unwrap().signing.sign(msg).unwrap();
    }
}

pub fn response(req: &Req, status: NtStatus, body: &[u8], credits: u16) -> Vec<u8> {
    let mut h = req.header.clone();
    h.status = status;
    h.flags = flags::SERVER_TO_REDIR | (h.flags & flags::RELATED_OPERATIONS);
    h.credits = credits;
    h.next_command = 0;
    h.signature = [0; 16];
    if h.session_id == 0 && req.command() == Command::SessionSetup {
        h.session_id = SESSION_ID;
    }
    build(&h, body)
}

pub fn error_body() -> Vec<u8> {
    vec![9, 0, 0, 0, 0, 0, 0, 0, 0]
}

pub fn error(req: &Req, status: NtStatus, credits: u16) -> Vec<u8> {
    response(req, status, &error_body(), credits)
}

pub fn interim(req: &Req, async_id: u64, credits: u16) -> Vec<u8> {
    let mut h = req.header.clone();
    h.status = NtStatus::PENDING;
    h.flags = flags::SERVER_TO_REDIR | flags::ASYNC_COMMAND;
    h.async_id = Some(async_id);
    h.credits = credits;
    h.next_command = 0;
    h.signature = [0; 16];
    build(&h, &error_body())
}

pub fn chain(mut msgs: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let n = msgs.len();
    for m in msgs.iter_mut().take(n.saturating_sub(1)) {
        let padded = m.len().next_multiple_of(8);
        m.resize(padded, 0);
        m[20..24].copy_from_slice(&u32::try_from(padded).unwrap().to_le_bytes());
    }
    msgs
}

pub fn four() -> Vec<u8> {
    vec![4, 0, 0, 0]
}

pub const FT: u64 = 132_539_328_000_000_000;

pub fn created_body(attributes: u32, size: u64, file_id: FileId) -> Vec<u8> {
    let mut w = Writer::new();
    w.u16(89).u8(0).u8(0).u32(1);
    w.u64(FT + 10_000).u64(FT + 20_000).u64(FT).u64(FT);
    w.u64(size).u64(size).u32(attributes).u32(0).bytes(&file_id).u32(0).u32(0);
    w.into_vec()
}

pub fn close_body() -> Vec<u8> {
    let mut b = vec![0u8; 60];
    b[0] = 60;
    b
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    Junction,
    DirSymlink,
    FileSymlink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Object {
    Link,
    Target,
}

pub struct LinkedShare {
    pub kind: LinkKind,
    pub link: Option<Vec<u16>>,
    pub target: Option<Vec<u16>>,
}

impl LinkedShare {
    pub fn new(kind: LinkKind, link: &str, target: &str) -> Self {
        Self {
            kind,
            link: Some(link.encode_utf16().collect()),
            target: Some(target.encode_utf16().collect()),
        }
    }

    fn target_is_dir(&self) -> bool {
        self.kind != LinkKind::FileSymlink
    }

    fn attributes(&self, object: Object) -> u32 {
        let dir = if self.target_is_dir() { 0x10 } else { 0 };
        match object {
            Object::Link => 0x400 | dir,
            Object::Target if dir == 0 => 0x20,
            Object::Target => dir,
        }
    }

    fn open(&self, name: &[u16], options: u32) -> Result<Object, NtStatus> {
        let object = if self.link.as_deref() == Some(name) {
            if options & 0x0020_0000 != 0 {
                Object::Link
            } else if self.kind != LinkKind::Junction {
                return Err(NtStatus(0x8000_002D));
            } else if self.target.is_some() {
                Object::Target
            } else {
                return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
            }
        } else if self.target.as_deref() == Some(name) {
            Object::Target
        } else {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
        };
        let dir = self.attributes(object) & 0x10 != 0;
        if dir && options & 0x40 != 0 {
            return Err(NtStatus::FILE_IS_A_DIRECTORY);
        }
        if !dir && options & 0x1 != 0 {
            return Err(NtStatus::NOT_A_DIRECTORY);
        }
        Ok(object)
    }

    const fn tag(&self) -> u32 {
        match self.kind {
            LinkKind::Junction => 0xA000_0003,
            _ => 0xA000_000C,
        }
    }

    fn place(&mut self, object: Object) -> &mut Option<Vec<u16>> {
        match object {
            Object::Link => &mut self.link,
            Object::Target => &mut self.target,
        }
    }

    pub fn answer(&mut self, reqs: &[Req]) -> Vec<Vec<u8>> {
        let mut opened: Result<Object, NtStatus> = Err(NtStatus::FILE_CLOSED);
        let mut delete = false;
        reqs.iter()
            .map(|req| {
                let b = req.body();
                let status = match req.command() {
                    Command::Create => {
                        let len = usize::from(u16::from_le_bytes([b[46], b[47]]));
                        let name: Vec<u16> =
                            b[56..][..len].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                        let options = u32::from_le_bytes(b[40..44].try_into().unwrap());
                        opened = self.open(&name, options);
                        opened.map(|o| created_body(self.attributes(o), 0, [0x44; 16]))
                    }
                    Command::SetInfo => opened.map(|o| {
                        let info = &b[32..];
                        match b[3] {
                            13 => delete = info[0] != 0,
                            10 => {
                                let len =
                                    usize::try_from(u32::from_le_bytes(info[16..20].try_into().unwrap()))
                                        .unwrap();
                                let to =
                                    info[20..][..len].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
                                *self.place(o) = Some(to.collect());
                            }
                            class => panic!("SET_INFO class {class}"),
                        }
                        vec![2, 0]
                    }),
                    Command::QueryInfo => opened.map(|o| {
                        assert_eq!((b[2], b[3], o), (1, 35, Object::Link), "QUERY_INFO of a link's tag only");
                        let mut body = vec![9, 0, 72, 0, 8, 0, 0, 0];
                        body.extend_from_slice(&self.attributes(o).to_le_bytes());
                        body.extend_from_slice(&self.tag().to_le_bytes());
                        body
                    }),
                    Command::Close => opened.map(|o| {
                        if delete {
                            *self.place(o) = None;
                        }
                        close_body()
                    }),
                    other => panic!("{other:?} on a linked share"),
                };
                match status {
                    Ok(body) => response(req, NtStatus::SUCCESS, &body, 1),
                    Err(status) => error(req, status, 1),
                }
            })
            .collect()
    }
}

pub struct Acceptor {
    ctx: sspi::Negotiate,
    creds: Option<sspi::CredentialsBuffers>,
}

impl Acceptor {
    pub fn new(user: &str, domain: &str, password: &str) -> Self {
        use sspi::Sspi;
        let identity = sspi::AuthIdentity {
            username: sspi::Username::new(user, (!domain.is_empty()).then_some(domain)).unwrap(),
            password: password.to_owned().into(),
        };
        let config = sspi::NegotiateConfig::new(
            Box::new(sspi::ntlm::NtlmConfig::default()),
            Some("ntlm".to_owned()),
            String::new(),
        );
        let mut ctx = sspi::Negotiate::new_server(config, vec![identity.clone()]).unwrap();
        let acquired = ctx
            .acquire_credentials_handle()
            .with_credential_use(sspi::CredentialUse::Inbound)
            .with_auth_data(&sspi::Credentials::AuthIdentity(identity))
            .execute(&mut ctx)
            .unwrap();
        Self { ctx, creds: acquired.credentials_handle }
    }

    pub fn step(&mut self, token: &[u8]) -> Vec<u8> {
        use sspi::{Sspi, SspiImpl};
        let mut input = vec![sspi::SecurityBuffer::new(token.to_vec(), sspi::BufferType::Token)];
        let mut output = vec![sspi::SecurityBuffer::new(Vec::new(), sspi::BufferType::Token)];
        let builder = self
            .ctx
            .accept_security_context()
            .with_credentials_handle(&mut self.creds)
            .with_context_requirements(sspi::ServerRequestFlags::empty())
            .with_target_data_representation(sspi::DataRepresentation::Native)
            .with_input(&mut input)
            .with_output(&mut output);
        self.ctx.accept_security_context_impl(builder).unwrap().resolve_to_result().unwrap();
        output.remove(0).buffer
    }

    pub fn session_key(&mut self) -> Vec<u8> {
        use secrecy::ExposeSecret as _;
        use sspi::Sspi;
        self.ctx.query_context_session_key().unwrap().session_key.expose_secret().to_vec()
    }
}
