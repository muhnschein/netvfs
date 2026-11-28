// SPDX-License-Identifier: LGPL-2.1-or-later

use std::io;

pub fn cap_arenas(arenas: libc::c_int) -> io::Result<()> {
    // SAFETY: mallopt takes two integers and changes only allocator settings.
    let ok = unsafe { libc::mallopt(libc::M_ARENA_MAX, arenas) };
    if ok == 1 { Ok(()) } else { Err(io::Error::other("glibc refused M_ARENA_MAX")) }
}
