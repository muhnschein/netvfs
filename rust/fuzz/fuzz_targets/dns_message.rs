// SPDX-License-Identifier: LGPL-2.1-or-later
#![no_main]

use libfuzzer_sys::fuzz_target;
use netvfs_rs::ffi::TABLE;
use netvfs_rs::ffi::raw::{NVR_DNS_QUESTION, NvbBytes, NvrDnsMessage};
use netvfs_vfs::dns::{self, Data, MAX_PACKET_SIZE, MAX_RECORDS, Section};
use std::ffi::c_void;

#[derive(Default)]
struct Seen {
    calls: usize,
    head: (u16, u16),
    records: Vec<(u16, Vec<u8>, u16, u16, u8, u32, Vec<u8>, Vec<u8>, Vec<Vec<u8>>, [u8; 16])>,
}

fn bytes(b: NvbBytes) -> Vec<u8> {
    if b.len == 0 {
        return Vec::new();
    }
    unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec()
}

unsafe extern "C" fn keep(ctx: *mut c_void, message: *const NvrDnsMessage) {
    let seen = unsafe { &mut *ctx.cast::<Seen>() };
    let m = unsafe { &*message };
    seen.calls += 1;
    seen.head = (m.id, m.flags);
    let records = if m.n_records == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(m.records, m.n_records) }
    };
    for r in records {
        let txt = if r.n_txt == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(r.txt, r.n_txt) } };
        seen.records.push((
            r.section,
            bytes(r.name),
            r.rtype,
            r.class,
            r.top_bit,
            r.ttl,
            bytes(r.target),
            bytes(r.data),
            txt.iter().map(|t| bytes(*t)).collect(),
            r.address,
        ));
    }
}

fn unescaped_wire_length(name: &[u8]) -> usize {
    let mut wire = 1;
    let mut label = 0;
    let mut i = 0;
    while i < name.len() {
        match name[i] {
            b'.' => {
                assert!((1..=63).contains(&label));
                wire += label + 1;
                label = 0;
                i += 1;
            }
            b'\\' if name.get(i + 1).is_some_and(u8::is_ascii_digit) => {
                label += 1;
                i += 4;
            }
            b'\\' => {
                label += 1;
                i += 2;
            }
            byte => {
                assert!(byte >= 0x20 && byte != 0x7F);
                label += 1;
                i += 1;
            }
        }
    }
    assert!(label <= 63);
    if label > 0 { wire + label + 1 } else { wire }
}

fuzz_target!(|data: &[u8]| {
    let decoded = dns::decode(data);
    let mut seen = Seen::default();
    let error = unsafe { (TABLE.dns_decode)(NvbBytes::of(data), Some(keep), (&raw mut seen).cast()) };
    match &decoded {
        Ok(m) => {
            assert!(error.is_null());
            assert!(data.len() <= MAX_PACKET_SIZE && m.records.len() <= MAX_RECORDS);
            assert_eq!((seen.calls, seen.head, seen.records.len()), (1, (m.id, m.flags), m.records.len()));
            for (r, s) in m.records.iter().zip(&seen.records) {
                assert!(unescaped_wire_length(&r.name) <= 255);
                assert_eq!(
                    (s.1.as_slice(), s.2, s.3, s.4 != 0, s.5),
                    (r.name.as_slice(), r.rtype, r.class, r.top_bit, r.ttl)
                );
                assert_eq!(s.0 == NVR_DNS_QUESTION, r.section == Section::Question);
                match &r.data {
                    Data::None | Data::Other(_) | Data::Txt(_) => assert!(s.6.is_empty()),
                    Data::Ptr(t) | Data::Srv { target: t, .. } => assert_eq!(&s.6, t),
                    Data::A(_) | Data::Aaaa(_) => assert!(s.6.is_empty() && s.7.is_empty()),
                }
                match &r.data {
                    Data::Txt(t) => assert!(!t.is_empty() && &s.8 == t),
                    Data::Other(o) => assert_eq!(&s.7, o),
                    Data::A(a) => assert_eq!(&s.9[..4], a),
                    Data::Aaaa(a) => assert_eq!(&s.9, a),
                    _ => assert!(s.8.is_empty()),
                }
            }
        }
        Err(why) => {
            assert!(!error.is_null() && seen.calls == 0);
            assert_eq!(bytes(unsafe { (*error).message }), why.0.as_bytes());
            unsafe { (TABLE.free)(error.cast()) };
        }
    }
});
