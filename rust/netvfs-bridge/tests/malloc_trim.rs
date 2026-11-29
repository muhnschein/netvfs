// SPDX-License-Identifier: LGPL-2.1-or-later
#![allow(missing_docs, clippy::unwrap_used, clippy::print_stdout)]

const BLOCKS: usize = 2048;
const BLOCK: usize = 32 * 1024;
const FREED_KIB: u64 = (BLOCKS * BLOCK / 1024) as u64;

#[allow(unsafe_code)]
fn under_asan() -> bool {
    // SAFETY: dlsym takes RTLD_DEFAULT and a C string.
    unsafe { !libc::dlsym(libc::RTLD_DEFAULT, c"__asan_init".as_ptr()).is_null() }
}

fn rss_anon_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("RssAnon:")).unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[test]
fn trimming_hands_freed_heap_pages_back_to_the_kernel() {
    if under_asan() {
        println!("skipped: ASan's allocator keeps its own heap");
        return;
    }
    let blocks: Vec<Vec<u8>> = (0..BLOCKS).map(|i| vec![u8::try_from(i % 251).unwrap(); BLOCK]).collect();
    let above = vec![1_u8; 64];
    drop(blocks);
    let before = rss_anon_kib();
    netvfs_bridge::trim_malloc();
    let after = rss_anon_kib();
    assert!(before.saturating_sub(after) >= FREED_KIB / 2, "RssAnon {before} KiB before, {after} KiB after");
    assert_eq!(std::hint::black_box(above).len(), 64);
}
