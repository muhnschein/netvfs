// SPDX-License-Identifier: LGPL-2.1-or-later

use std::io;

pub fn cap_arenas(arenas: libc::c_int) -> io::Result<()> {
    // SAFETY: mallopt takes two integers and changes only allocator settings.
    let ok = unsafe { libc::mallopt(libc::M_ARENA_MAX, arenas) };
    if ok == 1 { Ok(()) } else { Err(io::Error::other("glibc refused M_ARENA_MAX")) }
}

pub fn trim() {
    // SAFETY: malloc_trim takes an integer and only hands free heap pages back to the kernel.
    unsafe { libc::malloc_trim(0) };
}
