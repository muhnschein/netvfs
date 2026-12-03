// SPDX-License-Identifier: LGPL-2.1-or-later
//! mDNS answers (RFC 6762, 6763), decoded for `NetVfs::Dns::decode` (`src/core/dnsmessage.h`).
//!
//! Bounds-checked, no forward compression pointers, names ≤ 255 wire bytes, labels ≤ 63, record counts must fit
//! the packet; malformed = whole message rejected. Names in presentation form: labels joined by `.`; `.` and `\`
//! in a label as `\.` and `\\`, control bytes `\DDD`; no trailing dot, root empty; bytes ≥ 0x80 and spaces kept.

/// Smallest packet: the header.
pub const HEADER_SIZE: usize = 12;
/// Largest packet (RFC 6762 section 17).
pub const MAX_PACKET_SIZE: usize = 9000;
/// Most questions and records in one packet.
pub const MAX_RECORDS: usize = 512;
/// Longest name on the wire, length bytes and root included.
pub const MAX_NAME_LENGTH: usize = 255;

/// Type A.
pub const TYPE_A: u16 = 1;
/// Type PTR.
pub const TYPE_PTR: u16 = 12;
/// Type TXT.
pub const TYPE_TXT: u16 = 16;
/// Type AAAA.
pub const TYPE_AAAA: u16 = 28;
/// Type SRV.
pub const TYPE_SRV: u16 = 33;

const TOP_BIT: u16 = 0x8000;
const POINTER: u8 = 0xC0;
const QUESTION_MIN_SIZE: usize = 5;
const RECORD_MIN_SIZE: usize = 11;
const SRV_MIN_SIZE: usize = 7;

/// Part of the message an entry came in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    /// Question.
    Question,
    /// Answer record.
    Answer,
    /// Authority record.
    Authority,
    /// Additional record.
    Additional,
}

/// Record data by type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    /// A question carries none.
    None,
    /// PTR: target name.
    Ptr(Vec<u8>),
    /// SRV.
    Srv {
        /// Priority.
        priority: u16,
        /// Weight.
        weight: u16,
        /// Port.
        port: u16,
        /// Target host name.
        target: Vec<u8>,
    },
    /// TXT strings; zero-length record = one empty string (RFC 6763 section 6.1).
    Txt(Vec<Vec<u8>>),
    /// A: IPv4 address.
    A([u8; 4]),
    /// AAAA: IPv6 address.
    Aaaa([u8; 16]),
    /// Any other type: rdata verbatim.
    Other(Vec<u8>),
}

/// A question or a resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Where it came in.
    pub section: Section,
    /// Owner name, presentation form.
    pub name: Vec<u8>,
    /// Type.
    pub rtype: u16,
    /// Class, top bit cleared.
    pub class: u16,
    /// Class's top bit: cache flush (records), unicast response (questions).
    pub top_bit: bool,
    /// TTL in seconds; 0 for questions.
    pub ttl: u32,
    /// Data by type.
    pub data: Data,
}

/// A decoded message: questions, then answer, authority and additional records, in packet order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Header id.
    pub id: u16,
    /// Header flags.
    pub flags: u16,
    /// Questions and records.
    pub records: Vec<Record>,
}

/// Why a packet was rejected: short English text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let bytes = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(bytes)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn name(&mut self) -> Result<Vec<u8>, Malformed> {
        let mut out = Vec::new();
        let mut at = self.pos;
        let mut resume = None;
        let mut wire = 1usize;
        loop {
            let len = *self.data.get(at).ok_or(Malformed("name runs past the end of the packet"))?;
            if len == 0 {
                break;
            }
            match len & POINTER {
                POINTER => {
                    let low = *self
                        .data
                        .get(at.saturating_add(1))
                        .ok_or(Malformed("truncated compression pointer"))?;
                    let target = usize::from(u16::from_be_bytes([len & !POINTER, low]));
                    resume.get_or_insert_with(|| at.saturating_add(2));
                    if target >= at {
                        return Err(Malformed("compression pointer does not point backwards"));
                    }
                    at = target;
                }
                0 => {
                    let start = at.saturating_add(1);
                    let end = start.saturating_add(usize::from(len));
                    let label = self
                        .data
                        .get(start..end)
                        .ok_or(Malformed("label runs past the end of the packet"))?;
                    wire = wire.saturating_add(label.len()).saturating_add(1);
                    if wire > MAX_NAME_LENGTH {
                        return Err(Malformed("name longer than 255 bytes"));
                    }
                    if !out.is_empty() {
                        out.push(b'.');
                    }
                    escape(label, &mut out);
                    at = end;
                }
                _ => return Err(Malformed("reserved label type")),
            }
        }
        self.pos = resume.unwrap_or_else(|| at.saturating_add(1));
        Ok(out)
    }

    fn question(&mut self) -> Result<Record, Malformed> {
        let name = self.name()?;
        let (Some(rtype), Some(class)) = (self.u16(), self.u16()) else {
            return Err(Malformed("truncated question"));
        };
        Ok(Record {
            section: Section::Question,
            name,
            rtype,
            class: class & !TOP_BIT,
            top_bit: class & TOP_BIT != 0,
            ttl: 0,
            data: Data::None,
        })
    }

    fn record(&mut self, section: Section) -> Result<Record, Malformed> {
        let name = self.name()?;
        let (Some(rtype), Some(class), Some(ttl), Some(rdlength)) =
            (self.u16(), self.u16(), self.u32(), self.u16())
        else {
            return Err(Malformed("truncated record header"));
        };
        let rdlength = usize::from(rdlength);
        if self.remaining() < rdlength {
            return Err(Malformed("record data runs past the end of the packet"));
        }
        let end = self.pos.saturating_add(rdlength);
        let data = self.rdata(rtype, end)?;
        if self.pos != end {
            return Err(Malformed("record data length mismatch"));
        }
        Ok(Record { section, name, rtype, class: class & !TOP_BIT, top_bit: class & TOP_BIT != 0, ttl, data })
    }

    fn rdata(&mut self, rtype: u16, end: usize) -> Result<Data, Malformed> {
        match rtype {
            TYPE_PTR => Ok(Data::Ptr(self.name()?)),
            TYPE_SRV => self.srv(end),
            _ => {
                let bytes = self.take(end.saturating_sub(self.pos)).unwrap_or_default();
                fixed(rtype, bytes)
            }
        }
    }

    fn srv(&mut self, end: usize) -> Result<Data, Malformed> {
        const SHORT: Malformed = Malformed("SRV record too short");
        if end.saturating_sub(self.pos) < SRV_MIN_SIZE {
            return Err(SHORT);
        }
        let (Some(priority), Some(weight), Some(port)) = (self.u16(), self.u16(), self.u16()) else {
            return Err(SHORT);
        };
        Ok(Data::Srv { priority, weight, port, target: self.name()? })
    }
}

fn escape(label: &[u8], out: &mut Vec<u8>) {
    for &byte in label {
        match byte {
            b'.' | b'\\' => out.extend_from_slice(&[b'\\', byte]),
            0..0x20 | 0x7F => out.extend_from_slice(format!("\\{byte:03}").as_bytes()),
            _ => out.push(byte),
        }
    }
}

fn fixed(rtype: u16, bytes: &[u8]) -> Result<Data, Malformed> {
    match rtype {
        TYPE_TXT => txt(bytes).map(Data::Txt),
        TYPE_A => bytes.try_into().map(Data::A).map_err(|_wrong_length| Malformed("bad A record length")),
        TYPE_AAAA => {
            bytes.try_into().map(Data::Aaaa).map_err(|_wrong_length| Malformed("bad AAAA record length"))
        }
        _ => Ok(Data::Other(bytes.to_vec())),
    }
}

fn txt(mut bytes: &[u8]) -> Result<Vec<Vec<u8>>, Malformed> {
    if bytes.is_empty() {
        return Ok(vec![Vec::new()]);
    }
    let mut strings = Vec::new();
    while let Some((&len, rest)) = bytes.split_first() {
        let (string, tail) =
            rest.split_at_checked(usize::from(len)).ok_or(Malformed("malformed TXT record"))?;
        strings.push(string.to_vec());
        bytes = tail;
    }
    Ok(strings)
}

fn header(r: &mut Reader<'_>) -> Option<[u16; 6]> {
    Some([r.u16()?, r.u16()?, r.u16()?, r.u16()?, r.u16()?, r.u16()?])
}

/// Decodes one packet.
///
/// # Errors
///
/// [`Malformed`] when the packet breaks any rule of the module docs.
pub fn decode(packet: &[u8]) -> Result<Message, Malformed> {
    let mut r = Reader { data: packet, pos: 0 };
    let Some([id, flags, questions, answers, authority, additional]) =
        header(&mut r).filter(|_| packet.len() <= MAX_PACKET_SIZE)
    else {
        return Err(Malformed("packet size out of range"));
    };
    let records = [answers, authority, additional].into_iter().map(usize::from).sum::<usize>();
    let total = records.saturating_add(usize::from(questions));
    if total > MAX_RECORDS {
        return Err(Malformed("too many records"));
    }
    let least = usize::from(questions)
        .saturating_mul(QUESTION_MIN_SIZE)
        .saturating_add(records.saturating_mul(RECORD_MIN_SIZE));
    if least > r.remaining() {
        return Err(Malformed("record counts exceed the packet size"));
    }
    let mut out = Vec::with_capacity(total);
    for _ in 0..questions {
        out.push(r.question()?);
    }
    for (section, count) in
        [(Section::Answer, answers), (Section::Authority, authority), (Section::Additional, additional)]
    {
        for _ in 0..count {
            out.push(r.record(section)?);
        }
    }
    Ok(Message { id, flags, records: out })
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::assertions_on_result_states)]
mod tests {
    use super::*;

    struct Pkt(Vec<u8>);

    impl Pkt {
        fn header(id: u16, flags: u16, counts: [u16; 4]) -> Self {
            let mut p = Self(Vec::new()).u16(id).u16(flags);
            for count in counts {
                p = p.u16(count);
            }
            p
        }
        fn u8(mut self, v: u8) -> Self {
            self.0.push(v);
            self
        }
        fn u16(self, v: u16) -> Self {
            self.raw(&v.to_be_bytes())
        }
        fn u32(self, v: u32) -> Self {
            self.raw(&v.to_be_bytes())
        }
        fn raw(mut self, b: &[u8]) -> Self {
            self.0.extend_from_slice(b);
            self
        }
        fn label(self, l: &[u8]) -> Self {
            self.u8(u8::try_from(l.len()).unwrap()).raw(l)
        }
        fn name(self, dotted: &str) -> Self {
            dotted.split('.').filter(|l| !l.is_empty()).fold(self, |p, l| p.label(l.as_bytes())).u8(0)
        }
        fn ptr(self, offset: usize) -> Self {
            self.u16(0xC000 | u16::try_from(offset).unwrap())
        }
        fn len(&self) -> usize {
            self.0.len()
        }
        fn patch_length(mut self, at: usize) -> Self {
            let length = u16::try_from(self.0.len() - at - 2).unwrap().to_be_bytes();
            self.0[at..at + 2].copy_from_slice(&length);
            self
        }
    }

    fn avahi_response() -> Vec<u8> {
        let p = Pkt::header(0, 0x8400, [0, 1, 0, 3]).name("_smb._tcp.local");
        let (type_name, local) = (12, 22);
        let p = p.u16(TYPE_PTR).u16(1).u32(4500);
        let at = p.len();
        let p = p.u16(0);
        let instance = p.len();
        let p = p.label(b"My NAS").ptr(type_name).patch_length(at);
        let p = p.ptr(instance).u16(TYPE_SRV).u16(0x8001).u32(120);
        let at = p.len();
        let p = p.u16(0).u16(0).u16(0).u16(445).label(b"nas").ptr(local).patch_length(at);
        let p = p.ptr(instance).u16(TYPE_TXT).u16(0x8001).u32(4500).u16(10).label(b"txtvers=1");
        p.label(b"nas").ptr(local).u16(TYPE_A).u16(0x8001).u32(120).u16(4).raw(&[192, 0, 2, 7]).0
    }

    fn rejects(packet: &[u8]) -> &'static str {
        decode(packet).unwrap_err().0
    }

    fn question_with(name: &[u8]) -> Vec<u8> {
        Pkt::header(0, 0, [1, 0, 0, 0]).raw(name).u16(TYPE_PTR).u16(1).0
    }

    fn answer_with(rtype: u16, rdata: &[u8], rdlength: Option<u16>) -> Vec<u8> {
        let rdlength = rdlength.unwrap_or_else(|| u16::try_from(rdata.len()).unwrap());
        Pkt::header(0, 0x8400, [0, 1, 0, 0])
            .name("x.local")
            .u16(rtype)
            .u16(1)
            .u32(10)
            .u16(rdlength)
            .raw(rdata)
            .0
    }

    fn answer_data(rtype: u16, rdata: &[u8]) -> Data {
        decode(&answer_with(rtype, rdata, None)).unwrap().records.remove(0).data
    }

    fn first_name(packet: &[u8]) -> Vec<u8> {
        decode(packet).unwrap().records.remove(0).name
    }

    #[test]
    fn decodes_an_avahi_style_response() {
        let m = decode(&avahi_response()).unwrap();
        assert_eq!((m.id, m.flags, m.records.len()), (0, 0x8400, 4));
        let ptr = &m.records[0];
        assert_eq!((ptr.section, ptr.name.as_slice()), (Section::Answer, &b"_smb._tcp.local"[..]));
        assert_eq!((ptr.rtype, ptr.class, ptr.top_bit, ptr.ttl), (TYPE_PTR, 1, false, 4500));
        assert_eq!(ptr.data, Data::Ptr(b"My NAS._smb._tcp.local".to_vec()));
        let srv = &m.records[1];
        assert_eq!((srv.section, srv.name.as_slice()), (Section::Additional, &b"My NAS._smb._tcp.local"[..]));
        assert_eq!((srv.rtype, srv.class, srv.top_bit, srv.ttl), (TYPE_SRV, 1, true, 120));
        assert_eq!(srv.data, Data::Srv { priority: 0, weight: 0, port: 445, target: b"nas.local".to_vec() });
        assert_eq!(m.records[2].data, Data::Txt(vec![b"txtvers=1".to_vec()]));
        let a = &m.records[3];
        assert_eq!((a.section, a.name.as_slice(), a.rtype), (Section::Additional, &b"nas.local"[..], TYPE_A));
        assert_eq!(a.data, Data::A([192, 0, 2, 7]));
    }

    #[test]
    fn decodes_a_question_with_the_unicast_bit() {
        let p = Pkt::header(0x42, 0, [2, 0, 0, 0]).name("_ssh._tcp.local").u16(TYPE_PTR).u16(0x8001);
        let p = p.label(b"host").ptr(12 + 10).u16(255).u16(1);
        let m = decode(&p.0).unwrap();
        assert_eq!((m.id, m.flags), (0x42, 0));
        let [first, second] = m.records.as_slice() else { panic!("two questions: {m:?}") };
        assert_eq!((first.section, first.name.as_slice()), (Section::Question, &b"_ssh._tcp.local"[..]));
        assert_eq!((first.rtype, first.class, first.top_bit, first.ttl), (TYPE_PTR, 1, true, 0));
        assert_eq!(first.data, Data::None);
        assert_eq!((second.name.as_slice(), second.rtype, second.top_bit), (&b"host.local"[..], 255, false));
    }

    #[test]
    fn puts_each_record_in_its_section() {
        let p = Pkt::header(7, 0x8400, [1, 1, 2, 1]).name("q.local").u16(TYPE_A).u16(1);
        let p = (0..4).fold(p, |p, i| p.label(&[b'a' + i]).u8(0).u16(99).u16(1).u32(1).u16(1).u8(i));
        let m = decode(&p.0).unwrap();
        let sections: Vec<_> = m.records.iter().map(|r| (r.section, r.name.clone())).collect();
        assert_eq!(
            sections,
            [
                (Section::Question, b"q.local".to_vec()),
                (Section::Answer, b"a".to_vec()),
                (Section::Authority, b"b".to_vec()),
                (Section::Authority, b"c".to_vec()),
                (Section::Additional, b"d".to_vec()),
            ]
        );
        assert_eq!(m.records[4].data, Data::Other(vec![3]));
    }

    #[test]
    fn decodes_aaaa_empty_txt_and_unknown_types() {
        let mut v6 = [0u8; 16];
        v6[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        v6[15] = 1;
        assert_eq!(answer_data(TYPE_AAAA, &v6), Data::Aaaa(v6));
        assert_eq!(answer_data(TYPE_TXT, &[0]), Data::Txt(vec![Vec::new()]));
        assert_eq!(answer_data(TYPE_TXT, &[]), Data::Txt(vec![Vec::new()]));
        assert_eq!(
            answer_data(TYPE_TXT, b"\x01a\x00\x02bc"),
            Data::Txt(vec![b"a".to_vec(), Vec::new(), b"bc".to_vec()])
        );
        assert_eq!(answer_data(99, &[0xde, 0xad, 0xbe, 0xef]), Data::Other(vec![0xde, 0xad, 0xbe, 0xef]));
        assert_eq!(answer_data(99, &[]), Data::Other(Vec::new()));
        assert_eq!(
            answer_data(TYPE_SRV, &[0, 1, 0, 2, 0x1f, 0x90, 0]),
            Data::Srv { priority: 1, weight: 2, port: 8080, target: Vec::new() }
        );
    }

    #[test]
    fn escapes_labels_with_dots_and_control_bytes() {
        let p = Pkt::header(0, 0, [1, 0, 0, 0]).label(b"a.b").label(b"c\\d\x01").label(b"local").u8(0);
        assert_eq!(first_name(&p.u16(TYPE_PTR).u16(1).0), b"a\\.b.c\\\\d\\001.local");
        let edges = Pkt::header(0, 0, [1, 0, 0, 0]).label(b"\x00\x1f \x7e\x7f\x80\xff").u8(0);
        assert_eq!(first_name(&edges.u16(TYPE_PTR).u16(1).0), b"\\000\\031 \x7e\\127\x80\xff");
    }

    #[test]
    fn keeps_utf8_in_names() {
        let utf8 = "Büro-NAS ☃".as_bytes();
        let p = Pkt::header(0, 0, [1, 0, 0, 0]).label(utf8).label(b"local").u8(0).u16(TYPE_PTR).u16(1);
        assert_eq!(first_name(&p.0), [utf8, b".local"].concat());
    }

    #[test]
    fn rejects_short_and_oversized_packets() {
        for size in [0, 11, MAX_PACKET_SIZE + 1] {
            assert_eq!(rejects(&vec![0; size]), "packet size out of range", "{size} bytes");
        }
        assert_eq!(decode(&[0; HEADER_SIZE]).unwrap(), Message { id: 0, flags: 0, records: Vec::new() });
        assert!(decode(&[0; MAX_PACKET_SIZE]).is_ok());
    }

    #[test]
    fn rejects_counts_that_cannot_fit() {
        assert_eq!(rejects(&Pkt::header(0, 0x8400, [0xFFFF; 4]).0), "too many records");
        assert_eq!(rejects(&Pkt::header(0, 0, [1, 0, 0, 0]).0), "record counts exceed the packet size");
        let r = Pkt::header(0, 0x8400, [0, 700, 0, 0]).raw(&[0; 11 * 700]);
        assert_eq!(rejects(&r.0), "too many records");
        let most = Pkt::header(0, 0, [512, 0, 0, 0]).raw(&[0; 5 * 513]);
        assert_eq!(decode(&most.0).unwrap().records.len(), MAX_RECORDS);
        let over = Pkt::header(0, 0, [400, 100, 13, 0]).raw(&[0; 5 * 400 + 11 * 113]);
        assert_eq!(rejects(&over.0), "too many records");
        let exact = Pkt::header(0, 0, [1, 1, 0, 0]).u8(0).u16(1).u16(1).u8(0).u16(99).u16(1).u32(0).u16(0);
        assert_eq!(decode(&exact.0).unwrap().records.len(), 2);
        let short = Pkt::header(0, 0, [1, 1, 0, 0]).u8(0).u16(1).u16(1).u8(0).u16(99).u16(1).u32(0).u8(0);
        assert_eq!(rejects(&short.0), "record counts exceed the packet size");
    }

    #[test]
    fn rejects_compression_pointer_loops() {
        let backwards = "compression pointer does not point backwards";
        assert_eq!(rejects(&question_with(&[0xC0, 0x0C])), backwards);
        assert_eq!(rejects(&question_with(&[0xC0, 0x0E, 0x01, b'a', 0x00])), backwards);
        assert_eq!(
            rejects(&Pkt::header(0, 0, [1, 0, 0, 0]).ptr(14).ptr(12).u16(TYPE_PTR).u16(1).0),
            backwards
        );
        assert_eq!(rejects(&question_with(&[0xC3, 0xFF])), backwards);
        assert_eq!(rejects(&Pkt::header(0, 0, [1, 0, 0, 0]).raw(&[0xC0; 5]).0), backwards);
        let lone = Pkt::header(0, 0, [1, 0, 0, 0]).u8(0xC0);
        assert_eq!(rejects(&lone.0), "record counts exceed the packet size");
        let at_end = Pkt::header(0, 0, [2, 0, 0, 0]).label(&[b'x'; 20]).u8(0).u16(1).u16(1).u8(0xC0);
        assert_eq!(rejects(&at_end.0), "truncated compression pointer");
    }

    #[test]
    fn a_pointer_resumes_after_itself() {
        let p = Pkt::header(0, 0, [2, 0, 0, 0]).name("b.local").u16(TYPE_A).u16(1);
        let p = p.label(b"a").ptr(12).u16(TYPE_AAAA).u16(0x8001);
        let m = decode(&p.0).unwrap();
        assert_eq!(m.records[1].name, b"a.b.local");
        assert_eq!((m.records[1].rtype, m.records[1].class, m.records[1].top_bit), (TYPE_AAAA, 1, true));
    }

    #[test]
    fn rejects_label_loops_through_backward_pointers() {
        let p = Pkt::header(0, 0, [1, 0, 0, 0]).label(b"a").ptr(12).u16(TYPE_PTR).u16(1);
        assert_eq!(rejects(&p.0), "name longer than 255 bytes");
    }

    #[test]
    fn rejects_overlong_and_reserved_names() {
        let named = |labels: &[usize]| {
            let p = labels.iter().fold(Pkt::header(0, 0, [1, 0, 0, 0]), |p, n| p.label(&vec![b'x'; *n]));
            p.u8(0).u16(TYPE_PTR).u16(1).0
        };
        assert_eq!(rejects(&named(&[63; 4])), "name longer than 255 bytes");
        assert_eq!(first_name(&named(&[63, 63, 63, 61])).len(), 63 * 3 + 61 + 3);
        assert_eq!(rejects(&named(&[63, 63, 63, 62])), "name longer than 255 bytes");
        assert_eq!(
            rejects(&question_with(&[[0x40].as_slice(), &[b'x'; 64], &[0]].concat())),
            "reserved label type"
        );
        assert_eq!(rejects(&question_with(&[0x80, 0x00])), "reserved label type");
    }

    #[test]
    fn rejects_labels_past_the_end() {
        assert_eq!(
            rejects(&question_with(&[0x3F, b'a', b'a', 0, 0, 0])),
            "label runs past the end of the packet"
        );
        let p = Pkt::header(0, 0, [1, 0, 0, 0]).label(b"abcd");
        assert_eq!(rejects(&p.0), "name runs past the end of the packet");
    }

    #[test]
    fn rejects_bad_records() {
        let cases: [(Vec<u8>, &str); 14] = [
            (answer_with(99, &[1, 2], Some(3)), "record data runs past the end of the packet"),
            (answer_with(99, &[1, 2], Some(0xFFFF)), "record data runs past the end of the packet"),
            (answer_with(TYPE_A, &[192, 0, 2, 7], Some(3)), "bad A record length"),
            (answer_with(TYPE_A, &[192, 0, 2, 7, 0], None), "bad A record length"),
            (answer_with(TYPE_A, &[192, 0, 2], None), "bad A record length"),
            (answer_with(TYPE_AAAA, &[1; 15], None), "bad AAAA record length"),
            (answer_with(TYPE_AAAA, &[1; 17], None), "bad AAAA record length"),
            (answer_with(TYPE_SRV, &[0, 0, 0, 0, 0, 0x50], None), "SRV record too short"),
            (
                answer_with(TYPE_SRV, &[0, 0, 0, 0, 0, 0x50, 3, b'a', b'b', b'c'], None),
                "name runs past the end of the packet",
            ),
            (answer_with(TYPE_PTR, &[2, b'a', b'b', 0], Some(2)), "record data length mismatch"),
            (answer_with(TYPE_TXT, &[5, b'a', b'b', b'c', b'd'], None), "malformed TXT record"),
            (answer_with(TYPE_PTR, &[1, b'a', 0, 0, 0], None), "record data length mismatch"),
            (Pkt::header(0, 0, [1, 0, 0, 0]).name("x.local").u16(TYPE_PTR).0, "truncated question"),
            (
                Pkt::header(0, 0x8400, [0, 1, 0, 0]).name("x.local").u16(TYPE_PTR).u16(1).u16(0).0,
                "truncated record header",
            ),
        ];
        for (packet, why) in cases {
            assert_eq!(rejects(&packet), why, "{packet:02x?}");
        }
        let overrun =
            Pkt::header(0, 0x8400, [0, 2, 0, 0]).name("x.local").u16(TYPE_TXT).u16(1).u32(10).u16(3);
        let overrun = overrun.raw(&[5, b'a', b'b']).name("y.local").u16(TYPE_A).u16(1).u32(10).u16(4);
        assert_eq!(rejects(&overrun.raw(&[192, 0, 2, 7]).0), "malformed TXT record");
    }

    #[test]
    fn rejects_every_truncation_of_a_valid_packet() {
        let full = avahi_response();
        assert!(decode(&full).is_ok());
        for len in 0..full.len() {
            assert!(decode(&full[..len]).is_err(), "prefix of {len} bytes accepted");
        }
    }

    #[test]
    fn survives_every_byte_mutation() {
        let full = avahi_response();
        let mut decoded = 0;
        for i in 0..full.len() {
            for v in [0x00, 0x01, 0x3F, 0x40, 0x80, 0xBF, 0xC0, 0xFF] {
                let mut mutated = full.clone();
                mutated[i] = v;
                if decode(&mutated).is_ok() {
                    decoded += 1;
                }
            }
        }
        assert!(decoded > 0);
    }
}
