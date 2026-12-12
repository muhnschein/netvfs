// SPDX-License-Identifier: LGPL-2.1-or-later
#![no_main]

use libfuzzer_sys::fuzz_target;
use netvfs_webdav::cookies::{Jar, MAX_COOKIES, MAX_SET_COOKIE};
use std::time::{Duration, SystemTime};

fuzz_target!(|data: &[u8]| {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let mut jar = Jar::default();
    for line in data.split(|b| *b == b'\n') {
        jar.take(line, now);
    }
    let Some(value) = jar.header() else { return };
    let sent = value.as_bytes();
    assert!(value.is_sensitive());
    assert!(sent.split(|b| *b == b';').count() <= MAX_COOKIES);
    assert!(sent.len() <= MAX_COOKIES * (MAX_SET_COOKIE + 2));
    for pair in sent.split(|b| *b == b';') {
        let pair = pair.strip_prefix(b" ").unwrap_or(pair);
        let eq = pair.iter().position(|b| *b == b'=').expect("each cookie has a name and a value");
        assert!(eq > 0);
        assert!(pair.iter().all(|b| b.is_ascii_graphic() && *b != b','));
    }
    jar.clear();
    assert_eq!(jar.header(), None);
});
