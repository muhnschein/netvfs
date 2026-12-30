// SPDX-License-Identifier: LGPL-2.1-or-later
//! The C ABI of `libnetvfs-bridge-ffi.so`, by hand from `src/bridge/ffi/netvfs_bridge_ffi.h`: data types (shared with netvfs-backend, [`netvfs_vfs::abi`]), handles and the table. Field and slot order are the header's; `layout` tests pin sizes and offsets on LP64 to what the C compiler gives. Ownership and threads rules are in the header.

pub use netvfs_vfs::abi::*;

use std::ffi::c_void;
use std::marker::{PhantomData, PhantomPinned};

/// `NVB_FFI_ENTRY`, NUL-terminated for `dlsym`.
pub const NVB_FFI_ENTRY: &[u8] = b"nvb_ffi_get\0";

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
    /// `nvb_conn`: one `NetVfs::Backend`.
    NvbConn,
    /// `nvb_handle`: one `NetVfs::ReadHandle`.
    NvbHandle,
    /// `nvb_discovery`: one `NetVfs::Discovery`.
    NvbDiscovery,
}

/// `nvb_ffi`: the table, in the header's order.
#[repr(C)]
#[derive(Debug)]
#[allow(clippy::type_complexity)]
pub struct NvbFfi {
    /// `QCoreApplication`; 0 ok, -1 twice.
    pub init: unsafe extern "C" fn(NvbBytes) -> i32,
    /// `exec()`; returns `quit()`'s code.
    pub run: unsafe extern "C" fn() -> i32,
    /// Queued exit; any thread.
    pub quit: unsafe extern "C" fn(i32),
    /// 1 queued, 0 not: `fn` never runs.
    pub post: unsafe extern "C" fn(Option<NvbPostFn>, *mut c_void) -> i32,
    /// After `run()`: deletes the app.
    pub shutdown: unsafe extern "C" fn(),
    /// Releases a block; NULL is a no-op.
    pub free: unsafe extern "C" fn(*mut c_void),
    /// `BackendLoader::isAvailable`.
    pub provider_available: unsafe extern "C" fn(NvbBytes) -> i32,
    /// `Url::parse`.
    pub url_parse: unsafe extern "C" fn(NvbBytes, *mut *mut NvbUrl) -> *mut NvbError,
    /// `Url::format`.
    pub url_format: unsafe extern "C" fn(*const NvbParams, NvbBytes, *mut *mut NvbBlob) -> *mut NvbError,
    /// `BackendLoader::create`.
    pub conn_new: unsafe extern "C" fn(NvbBytes, *mut *mut NvbConn) -> *mut NvbError,
    /// Closes handles, disconnects, deletes.
    pub conn_free: unsafe extern "C" fn(*mut NvbConn),
    /// `Backend::cancel`; any thread.
    pub conn_cancel: unsafe extern "C" fn(*mut NvbConn),
    /// `Backend::resetCancel`.
    pub conn_reset_cancel: unsafe extern "C" fn(*mut NvbConn),
    /// Connect, identity verdict, secret, authenticate.
    pub conn_establish: unsafe extern "C" fn(
        *mut NvbConn,
        *const NvbParams,
        NvbBytes,
        *const NvbSecret,
        *const NvbEstablishHooks,
        *mut u32,
    ) -> *mut NvbError,
    /// Fills a prompt's answers.
    pub reply_set: unsafe extern "C" fn(*mut NvbReply, *const NvbBytes, usize),
    /// `Backend::capabilities`.
    pub conn_capabilities: unsafe extern "C" fn(*mut NvbConn, *mut *mut NvbCapabilities) -> *mut NvbError,
    /// `Backend::stat`.
    pub conn_stat: unsafe extern "C" fn(*mut NvbConn, NvbBytes, i32, *mut *mut NvbEntry) -> *mut NvbError,
    /// `Backend::list`.
    pub conn_list: unsafe extern "C" fn(
        *mut NvbConn,
        NvbBytes,
        u32,
        Option<NvbListSinkFn>,
        *mut c_void,
    ) -> *mut NvbError,
    /// `Backend::readLink`.
    pub conn_read_link: unsafe extern "C" fn(*mut NvbConn, NvbBytes, *mut *mut NvbBlob) -> *mut NvbError,
    /// `Backend::spaceInfo`.
    pub conn_space_info: unsafe extern "C" fn(*mut NvbConn, NvbBytes, *mut NvbSpace) -> *mut NvbError,
    /// `Backend::checksum`.
    pub conn_checksum:
        unsafe extern "C" fn(*mut NvbConn, NvbBytes, NvbBytes, *mut *mut NvbBlob) -> *mut NvbError,
    /// `Backend::makeDir`.
    pub conn_make_dir: unsafe extern "C" fn(*mut NvbConn, NvbBytes, i32) -> *mut NvbError,
    /// `Backend::removeFile`.
    pub conn_remove_file: unsafe extern "C" fn(*mut NvbConn, NvbBytes) -> *mut NvbError,
    /// `Backend::removeDir`.
    pub conn_remove_dir: unsafe extern "C" fn(*mut NvbConn, NvbBytes) -> *mut NvbError,
    /// `Backend::rename`.
    pub conn_rename: unsafe extern "C" fn(*mut NvbConn, NvbBytes, NvbBytes, i32) -> *mut NvbError,
    /// `Backend::setAttributes`.
    pub conn_set_attributes:
        unsafe extern "C" fn(*mut NvbConn, NvbBytes, *const NvbAttributes) -> *mut NvbError,
    /// `Backend::makeSymlink`.
    pub conn_make_symlink: unsafe extern "C" fn(*mut NvbConn, NvbBytes, NvbBytes) -> *mut NvbError,
    /// `Backend::makeHardlink`.
    pub conn_make_hardlink: unsafe extern "C" fn(*mut NvbConn, NvbBytes, NvbBytes) -> *mut NvbError,
    /// `Backend::copy` (`ServerCopy`).
    pub conn_copy: unsafe extern "C" fn(*mut NvbConn, NvbBytes, NvbBytes, i32, i32) -> *mut NvbError,
    /// `Backend::openRead`.
    pub conn_open_read:
        unsafe extern "C" fn(*mut NvbConn, NvbBytes, *mut *mut NvbHandle, *mut i64) -> *mut NvbError,
    /// `ReadHandle::read`; short only at EOF.
    pub handle_read: unsafe extern "C" fn(*mut NvbHandle, i64, *mut u8, usize, *mut usize) -> *mut NvbError,
    /// `ReadHandle::readAhead`.
    pub handle_read_ahead: unsafe extern "C" fn(*mut NvbHandle, i64, i64),
    /// `ReadHandle::close` and delete; always frees.
    pub handle_close: unsafe extern "C" fn(*mut NvbHandle) -> *mut NvbError,
    /// `Backend::upload`.
    pub conn_upload: unsafe extern "C" fn(
        *mut NvbConn,
        NvbBytes,
        *const NvbUploadOpts,
        *const NvbIo,
        *const NvbProgress,
    ) -> *mut NvbError,
    /// `Backend::download`.
    pub conn_download: unsafe extern "C" fn(
        *mut NvbConn,
        NvbBytes,
        i64,
        i64,
        *const NvbIo,
        *const NvbProgress,
    ) -> *mut NvbError,
    /// `Ops::removeTree`.
    pub remove_tree:
        unsafe extern "C" fn(*mut NvbConn, NvbBytes, *const NvbProgress, *mut i64, *mut i64) -> *mut NvbError,
    /// `Ops::walk`.
    pub walk: unsafe extern "C" fn(
        *mut NvbConn,
        NvbBytes,
        *const NvbWalkOpts,
        Option<NvbWalkVisitFn>,
        *mut c_void,
    ) -> *mut NvbError,
    /// `Ops::copyAcross`.
    pub copy_across: unsafe extern "C" fn(
        *mut NvbConn,
        NvbBytes,
        *mut NvbConn,
        NvbBytes,
        *const NvbCopyOpts,
        *const NvbProgress,
    ) -> *mut NvbError,
    /// `Discovery`; Qt thread.
    pub discovery_new: unsafe extern "C" fn(*const NvbDiscoveryHooks) -> *mut NvbDiscovery,
    /// Idempotent; 1 if a socket is open.
    pub discovery_set_running: unsafe extern "C" fn(*mut NvbDiscovery, i32) -> i32,
    /// No hook call after it returns.
    pub discovery_free: unsafe extern "C" fn(*mut NvbDiscovery),
    /// `Backend::search(root, text, limit)`; each entry's name is its path below the root.
    pub conn_search: unsafe extern "C" fn(
        *mut NvbConn,
        NvbBytes,
        NvbBytes,
        u32,
        Option<NvbListSinkFn>,
        *mut c_void,
    ) -> *mut NvbError,
    /// `Backend::isAlive`: 0 once the connection is known gone; no request, no wait.
    pub conn_alive: unsafe extern "C" fn(*mut NvbConn) -> i32,
    /// The access request's texts in the system's language, from the catalogues in a folder, for an app's name.
    pub access_request: unsafe extern "C" fn(NvbBytes, NvbBytes, *mut *mut NvbAccessRequest) -> *mut NvbError,
    /// `Backend::keepAlive`: one small request, answered or failed.
    pub conn_keep_alive: unsafe extern "C" fn(*mut NvbConn) -> *mut NvbError,
    /// `Transfer::upload` over a file only while it has that version; hands out the version written.
    pub conn_replace: unsafe extern "C" fn(
        *mut NvbConn,
        NvbBytes,
        *const NvbUploadOpts,
        *const NvbVersion,
        *const NvbIo,
        *const NvbProgress,
        *mut *mut NvbEntry,
    ) -> *mut NvbError,
}

/// `nvb_ffi_get_fn`.
pub type NvbFfiGetFn = unsafe extern "C" fn() -> *const NvbFfi;

#[cfg(all(test, target_pointer_width = "64"))]
mod layout {
    //! Table size and slot offsets as gcc gives them on LP64; data types' are pinned in [`netvfs_vfs::abi`].
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn table() {
        assert_eq!((size_of::<NvbFfi>(), align_of::<NvbFfi>()), (368, 8));
        assert_eq!(
            [
                offset_of!(NvbFfi, init),
                offset_of!(NvbFfi, run),
                offset_of!(NvbFfi, quit),
                offset_of!(NvbFfi, post),
                offset_of!(NvbFfi, shutdown),
                offset_of!(NvbFfi, free),
                offset_of!(NvbFfi, provider_available),
                offset_of!(NvbFfi, url_parse),
                offset_of!(NvbFfi, url_format),
                offset_of!(NvbFfi, conn_new),
                offset_of!(NvbFfi, conn_free),
                offset_of!(NvbFfi, conn_cancel),
                offset_of!(NvbFfi, conn_reset_cancel),
                offset_of!(NvbFfi, conn_establish),
                offset_of!(NvbFfi, reply_set),
                offset_of!(NvbFfi, conn_capabilities),
                offset_of!(NvbFfi, conn_stat),
                offset_of!(NvbFfi, conn_list),
                offset_of!(NvbFfi, conn_read_link),
                offset_of!(NvbFfi, conn_space_info),
                offset_of!(NvbFfi, conn_checksum),
                offset_of!(NvbFfi, conn_make_dir),
                offset_of!(NvbFfi, conn_remove_file),
                offset_of!(NvbFfi, conn_remove_dir),
                offset_of!(NvbFfi, conn_rename),
                offset_of!(NvbFfi, conn_set_attributes),
                offset_of!(NvbFfi, conn_make_symlink),
                offset_of!(NvbFfi, conn_make_hardlink),
                offset_of!(NvbFfi, conn_copy),
                offset_of!(NvbFfi, conn_open_read),
                offset_of!(NvbFfi, handle_read),
                offset_of!(NvbFfi, handle_read_ahead),
                offset_of!(NvbFfi, handle_close),
                offset_of!(NvbFfi, conn_upload),
                offset_of!(NvbFfi, conn_download),
                offset_of!(NvbFfi, remove_tree),
                offset_of!(NvbFfi, walk),
                offset_of!(NvbFfi, copy_across),
                offset_of!(NvbFfi, discovery_new),
                offset_of!(NvbFfi, discovery_set_running),
                offset_of!(NvbFfi, discovery_free),
                offset_of!(NvbFfi, conn_search),
                offset_of!(NvbFfi, conn_alive),
                offset_of!(NvbFfi, access_request),
                offset_of!(NvbFfi, conn_keep_alive),
                offset_of!(NvbFfi, conn_replace)
            ],
            [
                0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120, 128, 136, 144, 152, 160,
                168, 176, 184, 192, 200, 208, 216, 224, 232, 240, 248, 256, 264, 272, 280, 288, 296, 304,
                312, 320, 328, 336, 344, 352, 360
            ]
        );
    }
}
