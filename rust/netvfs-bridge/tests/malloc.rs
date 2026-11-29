// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(missing_docs, clippy::unwrap_used, clippy::print_stdout)]

use std::sync::{Arc, Barrier};

const THREADS: usize = 8;
const BLOCK: usize = 1 << 16;

#[allow(unsafe_code)]
fn under_asan() -> bool {
    // SAFETY: dlsym takes RTLD_DEFAULT and a C string.
    unsafe { !libc::dlsym(libc::RTLD_DEFAULT, c"__asan_init".as_ptr()).is_null() }
}

#[allow(unsafe_code)]
fn arenas() -> usize {
    let mut buffer: *mut libc::c_char = std::ptr::null_mut();
    let mut length: libc::size_t = 0;
    // SAFETY: both out-pointers are live locals, read only after the stream is closed.
    let stream = unsafe { libc::open_memstream(&raw mut buffer, &raw mut length) };
    assert!(!stream.is_null());
    // SAFETY: `stream` is the open stream from above.
    assert_eq!(unsafe { libc::malloc_info(0, stream) }, 0);
    // SAFETY: `stream` is open and not used after this.
    assert_eq!(unsafe { libc::fclose(stream) }, 0);
    // SAFETY: after fclose, `buffer` holds `length` bytes the stream wrote.
    let text = String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(buffer.cast::<u8>(), length) })
        .into_owned();
    // SAFETY: open_memstream's buffer is malloc'd and the caller's after fclose.
    unsafe { libc::free(buffer.cast()) };
    text.matches("<heap nr=").count()
}

#[test]
fn capped_arenas_stay_capped_while_eight_threads_allocate() {
    if under_asan() {
        println!("skipped: ASan's allocator has no arenas");
        return;
    }
    netvfs_bridge::cap_malloc_arenas(2).unwrap();
    let before = arenas();
    let barrier = Arc::new(Barrier::new(THREADS));
    let threads: Vec<_> = (0..THREADS)
        .map(|_| {
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                let block = vec![7_u8; BLOCK];
                barrier.wait();
                block.len()
            })
        })
        .collect();
    for thread in threads {
        assert_eq!(thread.join().unwrap(), BLOCK);
    }
    assert_eq!(arenas(), before);
    assert!(before <= 2, "{before}");
}
