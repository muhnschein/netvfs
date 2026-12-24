// SPDX-License-Identifier: LGPL-2.1-or-later
//! `nvr_*` types of `src/backends/rs/netvfs_rs.h`, by hand; `nvb_*` types are netvfs-vfs's ([`netvfs_vfs::abi`]).
//! Field and slot order are the header's; `layout` tests pin sizes and offsets on LP64.

pub use netvfs_vfs::abi::*;

use std::ffi::{c_int, c_void};
use std::marker::{PhantomData, PhantomPinned};

/// `NVR_ENTRY`, NUL-terminated for `dlsym`.
pub const NVR_ENTRY: &[u8] = b"nvr_get\0";

macro_rules! opaque {
    ($($(#[$doc:meta])* $name:ident),* $(,)?) => {$(
        $(#[$doc])*
        #[repr(C)]
        #[derive(Debug)]
        pub struct $name {
            _data: [u8; 0],
            _marker: PhantomData<(*mut u8, PhantomPinned)>,
        }
    )*};
}

opaque! {
    /// `nvr_conn`: one backend connection.
    NvrConn,
    /// `nvr_read`: one `ReadHandle`.
    NvrRead,
    /// `nvr_write`: one `WriteHandle`.
    NvrWrite,
}

/// `nvr_credentials`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NvrCredentials {
    /// User name, UTF-8.
    pub user: NvbBytes,
    /// Password, or `netvfs-key-v1:` and a base64 key.
    pub secret: NvbBytes,
    /// SMB only, may be empty.
    pub domain: NvbBytes,
}

/// `prompt` of `nvr_prompter`: fills `reply` with `reply_set` and returns
/// 1, or returns 0 to decline.
pub type NvrPromptFn =
    unsafe extern "C" fn(*mut c_void, NvbBytes, NvbBytes, *const NvbPrompt, usize, *mut NvbReply) -> c_int;

/// `nvr_prompter`: `AuthPrompter`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NvrPrompter {
    /// Passed to `prompt`.
    pub ctx: *mut c_void,
    /// NULL: no prompter.
    pub prompt: Option<NvrPromptFn>,
}

/// `nvr_write_opts`: `WriteOptions`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NvrWriteOpts {
    /// `NVB_DISPOSITION_*`.
    pub disposition: u32,
    /// -1: backend default.
    pub create_mode: i32,
    /// Where `Resume` starts.
    pub resume_offset: i64,
    /// -1 unknown.
    pub expected_size: i64,
    /// Whether `mtime_ms` is set.
    pub has_mtime: u8,
    /// Modification time to set on commit.
    pub mtime_ms: i64,
}

/// `nvr_key`: `SshKeyMaterial`, one block.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NvrKey {
    /// OpenSSH format, unencrypted.
    pub private_key: NvbBytes,
    /// `ssh-ed25519`, ….
    pub algorithm: NvbBytes,
    /// `authorized_keys` line.
    pub public_line: NvbBytes,
    /// `SHA256:` and unpadded base64.
    pub fingerprint: NvbBytes,
}

/// `NVR_DNS_QUESTION`: `nvr_dns_record` is a question.
pub const NVR_DNS_QUESTION: u16 = 0;
/// `NVR_DNS_ANSWER`.
pub const NVR_DNS_ANSWER: u16 = 1;
/// `NVR_DNS_AUTHORITY`.
pub const NVR_DNS_AUTHORITY: u16 = 2;
/// `NVR_DNS_ADDITIONAL`.
pub const NVR_DNS_ADDITIONAL: u16 = 3;

/// `nvr_dns_record`: a question or resource record, borrowed for the sink call.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NvrDnsRecord {
    /// Owner name, presentation form.
    pub name: NvbBytes,
    /// PTR and SRV target.
    pub target: NvbBytes,
    /// Other types: rdata verbatim.
    pub data: NvbBytes,
    /// TXT strings, `n_txt` of them; at least one for TXT.
    pub txt: *const NvbBytes,
    /// Number of `txt`.
    pub n_txt: usize,
    /// TTL in seconds.
    pub ttl: u32,
    /// `NVR_DNS_*`.
    pub section: u16,
    /// Type.
    pub rtype: u16,
    /// Class, top bit cleared.
    pub class: u16,
    /// SRV priority.
    pub priority: u16,
    /// SRV weight.
    pub weight: u16,
    /// SRV port.
    pub port: u16,
    /// A: first 4 bytes; AAAA: all 16.
    pub address: [u8; 16],
    /// Class's top bit: cache flush, or unicast response for a question.
    pub top_bit: u8,
}

/// `nvr_dns_message`: a decoded packet, borrowed for the sink call.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct NvrDnsMessage {
    /// Questions, then answer, authority and additional records, in packet order.
    pub records: *const NvrDnsRecord,
    /// Number of `records`.
    pub n_records: usize,
    /// Header id.
    pub id: u16,
    /// Header flags.
    pub flags: u16,
}

/// `nvr_dns_sink_fn`: gets the decoded message once; the views live until it returns.
pub type NvrDnsSinkFn = unsafe extern "C" fn(*mut c_void, *const NvrDnsMessage);

/// `nvr_table`, in the header's order.
#[repr(C)]
#[derive(Debug)]
#[allow(clippy::type_complexity, reason = "the header's function pointer types")]
pub struct NvrTable {
    /// Releases a block, wiping it; NULL is a no-op.
    pub free: unsafe extern "C" fn(*mut c_void),
    /// Fills a prompt's answers.
    pub reply_set: unsafe extern "C" fn(*mut NvbReply, *const NvbBytes, usize),
    /// A connection of a provider.
    pub conn_new: unsafe extern "C" fn(NvbBytes, *mut *mut NvrConn) -> *mut NvbError,
    /// Frees the handles left, disconnects and frees the connection; frees nothing while the connection is busy.
    pub conn_free: unsafe extern "C" fn(*mut NvrConn),
    /// `Backend::cancel`; any thread.
    pub cancel: unsafe extern "C" fn(*mut NvrConn),
    /// `Backend::resetCancel`.
    pub reset_cancel: unsafe extern "C" fn(*mut NvrConn),
    /// `Backend::connect`; `*seen` NULL: no identity.
    pub connect: unsafe extern "C" fn(*mut NvrConn, *const NvbParams, *mut *mut NvbIdentity) -> *mut NvbError,
    /// `Backend::authenticate`; the prompter may be NULL.
    pub authenticate:
        unsafe extern "C" fn(*mut NvrConn, *const NvrCredentials, *const NvrPrompter) -> *mut NvbError,
    /// `Backend::capabilities`.
    pub capabilities: unsafe extern "C" fn(*mut NvrConn, *mut *mut NvbCapabilities) -> *mut NvbError,
    /// `Backend::disconnect`.
    pub disconnect: unsafe extern "C" fn(*mut NvrConn),
    /// `Backend::keepAlive`.
    pub keep_alive: unsafe extern "C" fn(*mut NvrConn) -> *mut NvbError,
    /// `Backend::stat` (`follow` 1) and `lstat` (0).
    pub stat: unsafe extern "C" fn(*mut NvrConn, NvbBytes, i32, *mut *mut NvbEntry) -> *mut NvbError,
    /// `Backend::list`: batch size, resolve symlink types, sink.
    pub list: unsafe extern "C" fn(
        *mut NvrConn,
        NvbBytes,
        u32,
        i32,
        Option<NvbListSinkFn>,
        *mut c_void,
    ) -> *mut NvbError,
    /// `Backend::makeDir`.
    pub make_dir: unsafe extern "C" fn(*mut NvrConn, NvbBytes, i32) -> *mut NvbError,
    /// `Backend::removeFile`.
    pub remove_file: unsafe extern "C" fn(*mut NvrConn, NvbBytes) -> *mut NvbError,
    /// `Backend::removeDir`.
    pub remove_dir: unsafe extern "C" fn(*mut NvrConn, NvbBytes) -> *mut NvbError,
    /// `Backend::rename`; `replace` 1: `RenameMode::Replace`.
    pub rename: unsafe extern "C" fn(*mut NvrConn, NvbBytes, NvbBytes, i32) -> *mut NvbError,
    /// `Backend::setAttributes`.
    pub set_attributes: unsafe extern "C" fn(*mut NvrConn, NvbBytes, *const NvbAttributes) -> *mut NvbError,
    /// `Backend::readLink`.
    pub read_link: unsafe extern "C" fn(*mut NvrConn, NvbBytes, *mut *mut NvbBlob) -> *mut NvbError,
    /// `Backend::makeSymlink(target, link)`.
    pub make_symlink: unsafe extern "C" fn(*mut NvrConn, NvbBytes, NvbBytes) -> *mut NvbError,
    /// `Backend::makeHardlink(existing, link)`.
    pub make_hardlink: unsafe extern "C" fn(*mut NvrConn, NvbBytes, NvbBytes) -> *mut NvbError,
    /// `Backend::copy`: recursive, replace.
    pub copy: unsafe extern "C" fn(*mut NvrConn, NvbBytes, NvbBytes, i32, i32) -> *mut NvbError,
    /// `Backend::checksum`.
    pub checksum: unsafe extern "C" fn(*mut NvrConn, NvbBytes, NvbBytes, *mut *mut NvbBlob) -> *mut NvbError,
    /// `Backend::spaceInfo`.
    pub space_info: unsafe extern "C" fn(*mut NvrConn, NvbBytes, *mut NvbSpace) -> *mut NvbError,
    /// `Backend::openRead`; `*size` -1 unknown.
    pub open_read: unsafe extern "C" fn(*mut NvrConn, NvbBytes, *mut *mut NvrRead, *mut i64) -> *mut NvbError,
    /// `ReadHandle::read` into `buf[..cap]`.
    pub read: unsafe extern "C" fn(*mut NvrRead, i64, *mut u8, usize, *mut usize) -> *mut NvbError,
    /// `ReadHandle::readAhead`.
    pub read_ahead: unsafe extern "C" fn(*mut NvrRead, i64, i64),
    /// `ReadHandle::close`; frees unless the connection is busy (`conn_free` frees the rest).
    pub read_close: unsafe extern "C" fn(*mut NvrRead) -> *mut NvbError,
    /// `Backend::openWrite`.
    pub open_write: unsafe extern "C" fn(
        *mut NvrConn,
        NvbBytes,
        *const NvrWriteOpts,
        *mut *mut NvrWrite,
    ) -> *mut NvbError,
    /// `WriteHandle::write`.
    pub write: unsafe extern "C" fn(*mut NvrWrite, *const u8, usize) -> *mut NvbError,
    /// `WriteHandle::position`.
    pub position: unsafe extern "C" fn(*const NvrWrite) -> i64,
    /// `WriteHandle::commit`; frees unless the connection is busy (`conn_free` frees the rest).
    pub commit: unsafe extern "C" fn(*mut NvrWrite) -> *mut NvbError,
    /// `WriteHandle::abort`; frees unless the connection is busy (`conn_free` frees the rest).
    pub abort: unsafe extern "C" fn(*mut NvrWrite),
    /// `Backend::upload` from `io`. Optional last output: a file at the destination counts as its own.
    pub upload: unsafe extern "C" fn(
        *mut NvrConn,
        NvbBytes,
        *const NvbUploadOpts,
        *const NvbIo,
        *const NvbProgress,
        *mut u8,
    ) -> *mut NvbError,
    /// `Backend::download` to the local side `io`; length -1: to the end.
    pub download: unsafe extern "C" fn(
        *mut NvrConn,
        NvbBytes,
        i64,
        i64,
        *const NvbIo,
        *const NvbProgress,
    ) -> *mut NvbError,
    /// `SshKeyTools::generate` (Ed25519).
    pub key_generate: unsafe extern "C" fn(*mut *mut NvrKey) -> *mut NvbError,
    /// `SshKeyTools::importKey(file, passphrase)`.
    pub key_import: unsafe extern "C" fn(NvbBytes, NvbBytes, *mut *mut NvrKey) -> *mut NvbError,
    /// `SshKeyTools::describe(private key)`.
    pub key_describe: unsafe extern "C" fn(NvbBytes, *mut *mut NvrKey) -> *mut NvbError,
    /// `Backend::search`: root, text, limit, sink; each entry's name is its path below the root.
    pub search: unsafe extern "C" fn(
        *mut NvrConn,
        NvbBytes,
        NvbBytes,
        u32,
        Option<NvbListSinkFn>,
        *mut c_void,
    ) -> *mut NvbError,
    /// `Backend::isAlive`: 0 once the connection is known gone; no request, no wait.
    pub alive: unsafe extern "C" fn(*mut NvrConn) -> i32,
    /// `NetVfs::Dns::decode`: one mDNS packet; on success the sink gets it once, on failure `ProtocolError`.
    pub dns_decode: unsafe extern "C" fn(NvbBytes, Option<NvrDnsSinkFn>, *mut c_void) -> *mut NvbError,
    /// `NetVfs::installAuthorizedKey`: 1 when a line of the file holds the key of the line, 0 when none does, -1 when
    /// the line is not one key line.
    pub authorized_keys_has: unsafe extern "C" fn(NvbBytes, NvbBytes) -> i32,
    /// `Backend::removeTreeNative`: the folder with everything below it, in one request.
    pub remove_tree: unsafe extern "C" fn(*mut NvrConn, NvbBytes) -> *mut NvbError,
}

/// `nvr_get_fn`.
pub type NvrGetFn = unsafe extern "C" fn() -> *const NvrTable;

#[cfg(all(test, target_pointer_width = "64"))]
mod layout {
    //! Sizes and offsets as gcc gives them for the header on LP64.
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn data_types() {
        assert_eq!((size_of::<NvrCredentials>(), align_of::<NvrCredentials>()), (48, 8));
        assert_eq!(
            [
                offset_of!(NvrCredentials, user),
                offset_of!(NvrCredentials, secret),
                offset_of!(NvrCredentials, domain)
            ],
            [0, 16, 32]
        );
        assert_eq!((size_of::<NvrPrompter>(), align_of::<NvrPrompter>()), (16, 8));
        assert_eq!([offset_of!(NvrPrompter, ctx), offset_of!(NvrPrompter, prompt)], [0, 8]);
        assert_eq!((size_of::<NvrWriteOpts>(), align_of::<NvrWriteOpts>()), (40, 8));
        assert_eq!(
            [
                offset_of!(NvrWriteOpts, disposition),
                offset_of!(NvrWriteOpts, create_mode),
                offset_of!(NvrWriteOpts, resume_offset),
                offset_of!(NvrWriteOpts, expected_size),
                offset_of!(NvrWriteOpts, has_mtime),
                offset_of!(NvrWriteOpts, mtime_ms)
            ],
            [0, 4, 8, 16, 24, 32]
        );
        assert_eq!((size_of::<NvrKey>(), align_of::<NvrKey>()), (64, 8));
        assert_eq!(
            [
                offset_of!(NvrKey, private_key),
                offset_of!(NvrKey, algorithm),
                offset_of!(NvrKey, public_line),
                offset_of!(NvrKey, fingerprint)
            ],
            [0, 16, 32, 48]
        );
        assert_eq!((size_of::<NvrDnsRecord>(), align_of::<NvrDnsRecord>()), (104, 8));
        assert_eq!(
            [
                offset_of!(NvrDnsRecord, name),
                offset_of!(NvrDnsRecord, target),
                offset_of!(NvrDnsRecord, data),
                offset_of!(NvrDnsRecord, txt),
                offset_of!(NvrDnsRecord, n_txt),
                offset_of!(NvrDnsRecord, ttl),
                offset_of!(NvrDnsRecord, section),
                offset_of!(NvrDnsRecord, rtype),
                offset_of!(NvrDnsRecord, class),
                offset_of!(NvrDnsRecord, priority),
                offset_of!(NvrDnsRecord, weight),
                offset_of!(NvrDnsRecord, port),
                offset_of!(NvrDnsRecord, address),
                offset_of!(NvrDnsRecord, top_bit)
            ],
            [0, 16, 32, 48, 56, 64, 68, 70, 72, 74, 76, 78, 80, 96]
        );
        assert_eq!((size_of::<NvrDnsMessage>(), align_of::<NvrDnsMessage>()), (24, 8));
        assert_eq!(
            [
                offset_of!(NvrDnsMessage, records),
                offset_of!(NvrDnsMessage, n_records),
                offset_of!(NvrDnsMessage, id),
                offset_of!(NvrDnsMessage, flags)
            ],
            [0, 8, 16, 18]
        );
        assert_eq!((NVR_DNS_QUESTION, NVR_DNS_ANSWER, NVR_DNS_AUTHORITY, NVR_DNS_ADDITIONAL), (0, 1, 2, 3));
    }

    #[test]
    fn table() {
        assert_eq!((size_of::<NvrTable>(), align_of::<NvrTable>()), (344, 8));
        assert_eq!(
            [
                offset_of!(NvrTable, free),
                offset_of!(NvrTable, reply_set),
                offset_of!(NvrTable, conn_new),
                offset_of!(NvrTable, conn_free),
                offset_of!(NvrTable, cancel),
                offset_of!(NvrTable, reset_cancel),
                offset_of!(NvrTable, connect),
                offset_of!(NvrTable, authenticate),
                offset_of!(NvrTable, capabilities),
                offset_of!(NvrTable, disconnect),
                offset_of!(NvrTable, keep_alive),
                offset_of!(NvrTable, stat),
                offset_of!(NvrTable, list),
                offset_of!(NvrTable, make_dir),
                offset_of!(NvrTable, remove_file),
                offset_of!(NvrTable, remove_dir),
                offset_of!(NvrTable, rename),
                offset_of!(NvrTable, set_attributes),
                offset_of!(NvrTable, read_link),
                offset_of!(NvrTable, make_symlink),
                offset_of!(NvrTable, make_hardlink),
                offset_of!(NvrTable, copy),
                offset_of!(NvrTable, checksum),
                offset_of!(NvrTable, space_info),
                offset_of!(NvrTable, open_read),
                offset_of!(NvrTable, read),
                offset_of!(NvrTable, read_ahead),
                offset_of!(NvrTable, read_close),
                offset_of!(NvrTable, open_write),
                offset_of!(NvrTable, write),
                offset_of!(NvrTable, position),
                offset_of!(NvrTable, commit),
                offset_of!(NvrTable, abort),
                offset_of!(NvrTable, upload),
                offset_of!(NvrTable, download),
                offset_of!(NvrTable, key_generate),
                offset_of!(NvrTable, key_import),
                offset_of!(NvrTable, key_describe),
                offset_of!(NvrTable, search),
                offset_of!(NvrTable, alive),
                offset_of!(NvrTable, dns_decode),
                offset_of!(NvrTable, authorized_keys_has),
                offset_of!(NvrTable, remove_tree)
            ],
            [
                0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 144, 152, 160,
                168, 176, 184, 192, 200, 208, 216, 224, 232, 240, 248, 256, 264, 272, 280, 288, 296, 304,
                312, 320, 328, 336
            ]
        );
    }

    #[test]
    fn entry_name() {
        assert_eq!(NVR_ENTRY, b"nvr_get\0");
    }
}
