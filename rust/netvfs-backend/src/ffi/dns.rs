// SPDX-License-Identifier: LGPL-2.1-or-later

use super::conn::{bad, status};
use super::marshal::slice;
use super::raw::{
    NVR_DNS_ADDITIONAL, NVR_DNS_ANSWER, NVR_DNS_AUTHORITY, NVR_DNS_QUESTION, NvbBytes, NvbError,
    NvrDnsMessage, NvrDnsRecord, NvrDnsSinkFn,
};
use netvfs_vfs::dns::{self, Data, Record, Section};
use netvfs_vfs::{ErrorName, Status};
use std::ffi::c_void;

fn txt_views(record: &Record) -> Vec<NvbBytes> {
    match &record.data {
        Data::Txt(strings) => strings.iter().map(|s| NvbBytes::of(s)).collect(),
        _ => Vec::new(),
    }
}

fn view(record: &Record, txt: &[NvbBytes]) -> NvrDnsRecord {
    let mut out = NvrDnsRecord {
        name: NvbBytes::of(&record.name),
        target: NvbBytes::EMPTY,
        data: NvbBytes::EMPTY,
        txt: txt.as_ptr(),
        n_txt: txt.len(),
        ttl: record.ttl,
        section: match record.section {
            Section::Question => NVR_DNS_QUESTION,
            Section::Answer => NVR_DNS_ANSWER,
            Section::Authority => NVR_DNS_AUTHORITY,
            Section::Additional => NVR_DNS_ADDITIONAL,
        },
        rtype: record.rtype,
        class: record.class,
        priority: 0,
        weight: 0,
        port: 0,
        address: [0; 16],
        top_bit: u8::from(record.top_bit),
    };
    match &record.data {
        Data::None | Data::Txt(_) => {}
        Data::Ptr(target) => out.target = NvbBytes::of(target),
        Data::Srv { priority, weight, port, target } => {
            (out.priority, out.weight, out.port) = (*priority, *weight, *port);
            out.target = NvbBytes::of(target);
        }
        Data::A(v4) => out.address.iter_mut().zip(v4).for_each(|(slot, byte)| *slot = *byte),
        Data::Aaaa(v6) => out.address = *v6,
        Data::Other(rdata) => out.data = NvbBytes::of(rdata),
    }
    out
}

pub unsafe extern "C" fn dns_decode(
    packet: NvbBytes,
    sink: Option<NvrDnsSinkFn>,
    ctx: *mut c_void,
) -> *mut NvbError {
    status(|| {
        let sink = sink.ok_or_else(|| bad("DNS sink"))?;
        // SAFETY: contract.
        let packet = unsafe { slice(packet) };
        let message = dns::decode(packet).map_err(|why| Status::new(ErrorName::ProtocolError, why.0))?;
        let txts: Vec<Vec<NvbBytes>> = message.records.iter().map(txt_views).collect();
        let records: Vec<NvrDnsRecord> =
            message.records.iter().zip(&txts).map(|(record, txt)| view(record, txt)).collect();
        let decoded = NvrDnsMessage {
            records: records.as_ptr(),
            n_records: records.len(),
            id: message.id,
            flags: message.flags,
        };
        // SAFETY: caller's `sink` and `ctx`; views point into `message`, `txts` and `records`, alive until return.
        unsafe { sink(ctx, &raw const decoded) };
        Ok(())
    })
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::type_complexity)]
mod tests {
    use super::*;
    use crate::ffi::alloc::{free, live_blocks};
    use crate::ffi::marshal::items;

    #[derive(Debug, Default, PartialEq, Eq)]
    struct Seen {
        calls: usize,
        id: u16,
        flags: u16,
        records: Vec<(u16, Vec<u8>, u16, u16, u8, u32, [u16; 3], Vec<u8>, Vec<u8>, Vec<Vec<u8>>, [u8; 16])>,
    }

    unsafe extern "C" fn keep(ctx: *mut c_void, message: *const NvrDnsMessage) {
        // SAFETY: test: ctx is a Seen; the message and its views live for the call.
        unsafe {
            let seen = &mut *ctx.cast::<Seen>();
            let m = &*message;
            seen.calls += 1;
            (seen.id, seen.flags) = (m.id, m.flags);
            for r in items(m.records, m.n_records) {
                let txt = items(r.txt, r.n_txt).iter().map(|b| slice(*b).to_vec()).collect();
                seen.records.push((
                    r.section,
                    slice(r.name).to_vec(),
                    r.rtype,
                    r.class,
                    r.top_bit,
                    r.ttl,
                    [r.priority, r.weight, r.port],
                    slice(r.target).to_vec(),
                    slice(r.data).to_vec(),
                    txt,
                    r.address,
                ));
            }
        }
    }

    fn run(packet: &[u8], seen: &mut Seen) -> *mut NvbError {
        // SAFETY: test: the packet outlives the call; `keep` reads only what the sink gets.
        unsafe { dns_decode(NvbBytes::of(packet), Some(keep), (&raw mut *seen).cast()) }
    }

    fn header(counts: [u16; 4]) -> Vec<u8> {
        let mut p = vec![0x12, 0x34, 0x84, 0x00];
        for c in counts {
            p.extend_from_slice(&c.to_be_bytes());
        }
        p
    }

    #[test]
    fn the_sink_gets_every_record_with_its_fields() {
        let mut p = header([1, 2, 1, 2]);
        p.extend_from_slice(b"\x01q\x00\x00\x0c\x80\x01");
        p.extend_from_slice(b"\xc0\x0c\x00\x0c\x00\x01\x00\x00\x11\x94\x00\x04\x01i\xc0\x0c");
        p.extend_from_slice(
            b"\x01s\x00\x00\x21\x80\x01\x00\x00\x00\x78\x00\x09\x00\x01\x00\x02\x01\xbd\x01h\x00",
        );
        p.extend_from_slice(b"\x01t\x00\x00\x10\x00\x01\x00\x00\x00\x01\x00\x05\x01a\x00\x01b");
        p.extend_from_slice(b"\x01h\x00\x00\x01\x80\x01\x00\x00\x00\x02\x00\x04\xc0\x00\x02\x07");
        p.extend_from_slice(b"\x01h\x00\x00\x1c\x00\x01\x00\x00\x00\x03\x00\x10\x20\x01\x0d\xb8");
        p.extend_from_slice(&[0; 11]);
        p.push(9);
        p.extend_from_slice(b"\x01o\x00\x00\x63\x00\x01\x00\x00\x00\x04\x00\x02\xde\xad");
        let mut p6 = header([1, 2, 1, 3]);
        p6.extend_from_slice(&p[12..]);
        let mut seen = Seen::default();
        let before = live_blocks();
        assert!(run(&p6, &mut seen).is_null());
        assert_eq!(live_blocks(), before);
        assert_eq!((seen.calls, seen.id, seen.flags, seen.records.len()), (1, 0x1234, 0x8400, 7));
        let none: Vec<Vec<u8>> = Vec::new();
        let mut v4 = [0; 16];
        v4[..4].copy_from_slice(&[192, 0, 2, 7]);
        let mut v6 = [0; 16];
        v6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        v6[15] = 9;
        let r = &seen.records;
        assert_eq!(
            r[0],
            (NVR_DNS_QUESTION, b"q".to_vec(), 12, 1, 1, 0, [0; 3], vec![], vec![], none.clone(), [0; 16])
        );
        assert_eq!(
            r[1],
            (
                NVR_DNS_ANSWER,
                b"q".to_vec(),
                12,
                1,
                0,
                4500,
                [0; 3],
                b"i.q".to_vec(),
                vec![],
                none.clone(),
                [0; 16]
            )
        );
        assert_eq!(
            r[2],
            (
                NVR_DNS_ANSWER,
                b"s".to_vec(),
                33,
                1,
                1,
                120,
                [1, 2, 445],
                b"h".to_vec(),
                vec![],
                none.clone(),
                [0; 16]
            )
        );
        assert_eq!(
            r[3],
            (
                NVR_DNS_AUTHORITY,
                b"t".to_vec(),
                16,
                1,
                0,
                1,
                [0; 3],
                vec![],
                vec![],
                vec![b"a".to_vec(), Vec::new(), b"b".to_vec()],
                [0; 16]
            )
        );
        assert_eq!(
            r[4],
            (NVR_DNS_ADDITIONAL, b"h".to_vec(), 1, 1, 1, 2, [0; 3], vec![], vec![], none.clone(), v4)
        );
        assert_eq!(
            r[5],
            (NVR_DNS_ADDITIONAL, b"h".to_vec(), 28, 1, 0, 3, [0; 3], vec![], vec![], none.clone(), v6)
        );
        assert_eq!(
            r[6],
            (NVR_DNS_ADDITIONAL, b"o".to_vec(), 99, 1, 0, 4, [0; 3], vec![], vec![0xde, 0xad], none, [0; 16])
        );
    }

    #[test]
    fn a_malformed_packet_is_a_protocol_error_and_the_sink_is_not_called() {
        let mut seen = Seen::default();
        let before = live_blocks();
        let e = run(&header([1, 0, 0, 0]), &mut seen);
        assert!(!e.is_null());
        // SAFETY: test: `e` is a live error block, freed once below.
        let (name, message) = unsafe { (slice((*e).name).to_vec(), slice((*e).message).to_vec()) };
        assert_eq!(name, b"ProtocolError");
        assert_eq!(message, b"record counts exceed the packet size");
        // SAFETY: test: releases the block once.
        unsafe { free(e.cast()) };
        assert_eq!(live_blocks(), before);
        assert_eq!(seen, Seen::default());
    }

    #[test]
    fn a_missing_sink_is_refused() {
        // SAFETY: test: a NULL sink is checked before anything is read.
        let e = unsafe { dns_decode(NvbBytes::of(&header([0; 4])), None, std::ptr::null_mut()) };
        assert!(!e.is_null());
        // SAFETY: test: `e` is a live error block, freed once below.
        let message = unsafe { slice((*e).message).to_vec() };
        assert_eq!(message, b"Missing DNS sink from the plugin");
        // SAFETY: test: releases the block once.
        unsafe { free(e.cast()) };
    }
}
