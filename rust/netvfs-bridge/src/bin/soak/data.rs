// SPDX-License-Identifier: LGPL-2.1-or-later

#[derive(Debug, Clone)]
pub struct Stream {
    state: u64,
    left: u64,
    word: [u8; 8],
    used: usize,
}

impl Stream {
    pub const fn new(seed: u64, len: u64) -> Self {
        Self { state: seed, left: len, word: [0; 8], used: 8 }
    }

    const fn next_word(&mut self) -> [u8; 8] {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)).to_le_bytes()
    }

    pub fn fill(&mut self, buf: &mut [u8]) -> usize {
        let n = usize::try_from(self.left).map_or(buf.len(), |left| left.min(buf.len()));
        for b in buf.iter_mut().take(n) {
            if self.used >= self.word.len() {
                self.word = self.next_word();
                self.used = 0;
            }
            *b = self.word.get(self.used).copied().unwrap_or_default();
            self.used = self.used.saturating_add(1);
        }
        self.left = self.left.saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
        n
    }

    pub fn bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        let n = Self::new(seed, u64::try_from(len).unwrap_or(u64::MAX)).fill(&mut out);
        out.truncate(n);
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compared {
    Same,
    DiffersAt(u64),
    Shorter(u64),
    Longer,
}

#[derive(Debug)]
pub struct Checker {
    expected: Stream,
    offset: u64,
    first_difference: Option<u64>,
    longer: bool,
    scratch: Vec<u8>,
}

impl Checker {
    pub const fn new(seed: u64, len: u64) -> Self {
        Self {
            expected: Stream::new(seed, len),
            offset: 0,
            first_difference: None,
            longer: false,
            scratch: Vec::new(),
        }
    }

    pub fn feed(&mut self, got: &[u8]) {
        self.scratch.resize(got.len(), 0);
        let n = self.expected.fill(&mut self.scratch);
        if n < got.len() {
            self.longer = true;
        }
        if self.first_difference.is_none()
            && let Some(at) = got.iter().zip(&self.scratch).take(n).position(|(a, b)| a != b)
        {
            self.first_difference = Some(self.offset.saturating_add(u64::try_from(at).unwrap_or(u64::MAX)));
        }
        self.offset = self.offset.saturating_add(u64::try_from(got.len()).unwrap_or(u64::MAX));
    }

    pub fn finish(self) -> Compared {
        match (self.first_difference, self.longer) {
            (Some(at), _) => Compared::DiffersAt(at),
            (None, true) => Compared::Longer,
            (None, false) if self.expected.left > 0 => Compared::Shorter(self.offset),
            (None, false) => Compared::Same,
        }
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, reason = "tests")]
mod tests {
    use super::*;

    #[test]
    fn the_same_seed_gives_the_same_bytes_in_any_chunks() {
        let whole = Stream::bytes(7, 1000);
        assert_eq!(whole.len(), 1000);
        let mut s = Stream::new(7, 1000);
        let mut parts = Vec::new();
        for size in [1, 3, 8, 13, 500, 4096] {
            let mut buf = vec![0; size];
            let n = s.fill(&mut buf);
            parts.extend_from_slice(&buf[..n]);
        }
        assert_eq!(parts, whole);
        assert_eq!(s.fill(&mut [0; 4]), 0);
        assert_ne!(Stream::bytes(8, 1000), whole);
        assert_eq!(&Stream::bytes(7, 10)[..], &whole[..10]);
        assert!(whole.iter().any(|b| *b != whole[0]));
        assert_eq!(Stream::bytes(7, 0), Vec::<u8>::new());
    }

    #[test]
    fn known_first_bytes() {
        assert_eq!(Stream::bytes(0, 8), 0xE220_A839_7B1D_CDAF_u64.to_le_bytes());
    }

    #[test]
    fn checker_verdicts() {
        let data = Stream::bytes(3, 100);
        let check = |got: &[&[u8]]| {
            let mut c = Checker::new(3, 100);
            for part in got {
                c.feed(part);
            }
            c.finish()
        };
        assert_eq!(check(&[&data[..40], &data[40..]]), Compared::Same);
        assert_eq!(check(&[&data[..40]]), Compared::Shorter(40));
        assert_eq!(check(&[]), Compared::Shorter(0));
        let mut longer = data.clone();
        longer.push(1);
        assert_eq!(check(&[&longer]), Compared::Longer);
        let mut bad = data;
        bad[57] ^= 1;
        bad[90] ^= 1;
        assert_eq!(check(&[&bad[..50], &bad[50..]]), Compared::DiffersAt(57));
        let mut bad_long = bad;
        bad_long.push(0);
        assert_eq!(check(&[&bad_long]), Compared::DiffersAt(57));
        assert_eq!(Checker::new(3, 0).finish(), Compared::Same);
    }
}
