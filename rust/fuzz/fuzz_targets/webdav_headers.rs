// SPDX-License-Identifier: LGPL-2.1-or-later
#![no_main]

use http::header::{CONTENT_RANGE, RETRY_AFTER};
use http::{HeaderMap, HeaderValue};
use libfuzzer_sys::fuzz_target;
use netvfs_webdav::io::content_range;
use netvfs_webdav::status::retry_after_ms;
use std::time::{Duration, SystemTime};

fuzz_target!(|data: &[u8]| {
    let Ok(value) = HeaderValue::from_bytes(data) else { return };
    let mut headers = HeaderMap::new();
    headers.insert(RETRY_AFTER, value.clone());
    headers.insert(CONTENT_RANGE, value);
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    if let Some(ms) = retry_after_ms(&headers, now) {
        assert!((0..=86_400_000).contains(&ms));
    }
    if let Some((first, end, size)) = content_range(&headers) {
        assert!(first < end && end <= size);
        let text = std::str::from_utf8(data).expect("a start comes only from text");
        assert!(text.trim().starts_with("bytes "));
        assert!(text.contains(&first.to_string()));
    }
});
