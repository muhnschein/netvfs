// SPDX-License-Identifier: LGPL-2.1-or-later

use std::io;

pub fn cap_arenas(arenas: libc::c_int) -> io::Result<()> {
    // SAFETY: mallopt takes two integers and changes only allocator settings.
    let ok = unsafe { libc::mallopt(libc::M_ARENA_MAX, arenas) };
    if ok == 1 { Ok(()) } else { Err(io::Error::other("glibc refused M_ARENA_MAX")) }
}

#[cfg(test)]
pub fn arenas() -> io::Result<usize> {
    let mut buffer: *mut libc::c_char = std::ptr::null_mut();
    let mut length: libc::size_t = 0;
    // SAFETY: both out-pointers are live locals; the stream is closed below before they are read.
    let stream = unsafe { libc::open_memstream(&raw mut buffer, &raw mut length) };
    if stream.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `stream` is the open stream from above.
    let written = unsafe { libc::malloc_info(0, stream) };
    // SAFETY: `stream` is open and not used after this.
    let closed = unsafe { libc::fclose(stream) };
    if buffer.is_null() {
        return Err(io::Error::other("malloc_info wrote nothing"));
    }
    // SAFETY: after fclose, `buffer` holds `length` bytes written by the stream.
    let text = String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(buffer.cast::<u8>(), length) })
        .into_owned();
    // SAFETY: open_memstream's buffer is malloc'd and owned by the caller after fclose.
    unsafe { libc::free(buffer.cast()) };
    if written != 0 || closed != 0 {
        return Err(io::Error::other("malloc_info failed"));
    }
    Ok(text.matches("<heap nr=").count())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    #[test]
    fn capped_arenas_stay_capped_while_eight_threads_allocate() {
        crate::cap_malloc_arenas(2).unwrap();
        let before = arenas().unwrap();
        let barrier = Arc::new(Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let block = vec![7_u8; 1 << 16];
                    barrier.wait();
                    block.len()
                })
            })
            .collect();
        for thread in threads {
            assert_eq!(thread.join().unwrap(), 1 << 16);
        }
        assert_eq!(arenas().unwrap(), before);
        assert!(before <= 2, "{before}");
    }
}
