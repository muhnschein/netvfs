// SPDX-License-Identifier: LGPL-2.1-or-later
#![no_main]

use libfuzzer_sys::fuzz_target;
use netvfs_rs::ffi::TABLE;
use netvfs_rs::ffi::raw::NvbBytes;
use netvfs_sftp::authorized_keys::contains;

fuzz_target!(|data: &[u8]| {
    let (line, file) = match data.iter().position(|b| *b == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &b""[..]),
    };
    let found = contains(file, line);
    let answer = unsafe { (TABLE.authorized_keys_has)(NvbBytes::of(file), NvbBytes::of(line)) };
    assert_eq!(answer, found.map_or(-1, i32::from));
    if found.is_some() {
        assert!(!line.contains(&b'\n'));
        assert_eq!(contains(line, line), Some(true));
        assert_eq!(contains(&[file, b"\n", line].concat(), line), Some(true));
    }
    if found == Some(true) {
        assert!(!file.is_empty());
    }
});
