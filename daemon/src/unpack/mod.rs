//! Decompression of request bodies: gzip, deflate (RFC 1950–1952) and Brotli
//! (RFC 7932).
//!
//! Only for looking at them. The application gets the body as it was sent, so
//! nothing here has to be fast or complete in the way a library is: checksums
//! are not verified, because a wrong one makes the application refuse the body
//! and not us. What matters is the other direction. The input comes from an
//! attacker, so the output never grows beyond a limit that the caller sets, and
//! the work is bounded by the size of input and output together.

mod brotli;
mod inflate;

/// How the unpacking ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Everything was read.
    Whole,
    /// The input stopped in the middle.
    CutShort,
    /// There is more than the limit allows.
    TooLong,
    /// This is not what it claims to be.
    Damaged,
}

/// Undo one `Content-Encoding`. `None` if it is not one we know. What could be
/// unpacked is returned however it ended.
pub fn unpack(encoding: &str, data: &[u8], limit: usize) -> Option<(Vec<u8>, End)> {
    let mut out = Output {
        bytes: Vec::new(),
        limit,
    };
    let end = match encoding {
        "gzip" | "x-gzip" => inflate::gzip(data, &mut out),
        "deflate" => inflate::deflate(data, &mut out),
        "br" => brotli::brotli(data, &mut out),
        _ => return None,
    };
    Some((out.bytes, end.err().unwrap_or(End::Whole)))
}

/// Everything here stops with the way it ended.
type Step<T> = Result<T, End>;

struct Output {
    bytes: Vec<u8>,
    limit: usize,
}

impl Output {
    fn push(&mut self, b: u8) -> Step<()> {
        if self.bytes.len() >= self.limit {
            return Err(End::TooLong);
        }
        self.bytes.push(b);
        Ok(())
    }

    fn extend(&mut self, data: &[u8]) -> Step<()> {
        let room = self.limit - self.bytes.len();
        self.bytes.extend_from_slice(&data[..data.len().min(room)]);
        if data.len() > room {
            return Err(End::TooLong);
        }
        Ok(())
    }

    /// Repeat what stands `distance` bytes back.
    fn copy(&mut self, distance: usize, length: usize) -> Step<()> {
        let start = self.bytes.len().checked_sub(distance).ok_or(End::Damaged)?;
        if distance == 0 {
            return Err(End::Damaged);
        }
        let room = self.limit - self.bytes.len();
        for i in start..start + length.min(room) {
            self.bytes.push(self.bytes[i]);
        }
        if length > room {
            return Err(End::TooLong);
        }
        Ok(())
    }
}

/// Bits, lowest first.
struct Bits<'a> {
    data: &'a [u8],
    at: usize,
    held: u64,
    count: u32,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Bits {
            data,
            at: 0,
            held: 0,
            count: 0,
        }
    }

    fn fill(&mut self) {
        while self.count <= 56 {
            let Some(b) = self.data.get(self.at) else {
                return;
            };
            self.held |= u64::from(*b) << self.count;
            self.at += 1;
            self.count += 8;
        }
    }

    /// Up to 32 bits without taking them. Beyond the end there are zeros.
    fn peek(&mut self, n: u32) -> u32 {
        if self.count < n {
            self.fill();
        }
        (self.held & ((1u64 << n) - 1)) as u32
    }

    fn skip(&mut self, n: u32) -> Step<()> {
        if self.count < n {
            return Err(End::CutShort);
        }
        self.held >>= n;
        self.count -= n;
        Ok(())
    }

    fn take(&mut self, n: u32) -> Step<u32> {
        let v = self.peek(n);
        self.skip(n)?;
        Ok(v)
    }

    fn flag(&mut self) -> Step<bool> {
        Ok(self.take(1)? == 1)
    }

    /// Go on with the next whole byte. Returns the bits left out.
    fn align(&mut self) -> u32 {
        let n = self.count % 8;
        let rest = (self.held & ((1u64 << n) - 1)) as u32;
        self.held >>= n;
        self.count -= n;
        rest
    }

    /// Whole bytes. Only after [`Bits::align`]. Fewer than `n` at the end.
    fn bytes(&mut self, n: usize) -> &'a [u8] {
        let from = self.at - (self.count / 8) as usize;
        let to = self.data.len().min(from.saturating_add(n));
        (self.at, self.held, self.count) = (to, 0, 0);
        &self.data[from..to]
    }

    /// How many bits were taken so far.
    fn position(&self) -> usize {
        self.at * 8 - self.count as usize
    }
}

const FAST: u32 = 8;

/// A prefix code, as both formats describe one: by the length of each symbol's
/// code. Short codes are looked up, long ones are counted down bit by bit.
struct Code {
    /// By the next 8 bits: symbol and length, or 0 for a longer code.
    fast: Vec<u16>,
    count: [u16; 16],
    symbols: Vec<u16>,
    /// A code with one symbol needs no bits to say which one it is.
    only: Option<u16>,
}

impl Code {
    fn single(symbol: u16) -> Code {
        Code {
            fast: Vec::new(),
            count: [0; 16],
            symbols: Vec::new(),
            only: Some(symbol),
        }
    }

    fn new(lengths: &[u8]) -> Step<Code> {
        let mut count = [0u16; 16];
        for l in lengths {
            count[usize::from(*l)] += 1;
        }
        count[0] = 0;
        let mut left = 1i32;
        let mut start = [0u16; 16];
        for l in 1..16 {
            left = left * 2 - i32::from(count[l]);
            if left < 0 {
                return Err(End::Damaged); // two symbols with the same code
            }
            start[l] = start[l - 1] + count[l - 1];
        }
        let mut symbols = vec![0u16; lengths.iter().filter(|l| **l != 0).count()];
        let mut next = start;
        for (symbol, l) in lengths.iter().enumerate().filter(|(_, l)| **l != 0) {
            symbols[usize::from(next[usize::from(*l)])] = symbol as u16;
            next[usize::from(*l)] += 1;
        }
        let mut code = Code {
            fast: vec![0; 1 << FAST],
            count,
            symbols,
            only: None,
        };
        let mut first = 0u32;
        for l in 1..=FAST {
            first <<= 1;
            for i in 0..u32::from(count[l as usize]) {
                let symbol = code.symbols[usize::from(start[l as usize]) + i as usize];
                // Codes are sent with their highest bit first.
                let mut at = ((first + i).reverse_bits() >> (32 - l)) as usize;
                while at < 1 << FAST {
                    code.fast[at] = symbol << 4 | l as u16;
                    at += 1 << l;
                }
            }
            first += u32::from(count[l as usize]);
        }
        Ok(code)
    }

    fn read(&self, bits: &mut Bits) -> Step<u16> {
        if let Some(s) = self.only {
            return Ok(s);
        }
        let ahead = bits.peek(15);
        let found = self.fast[(ahead & ((1 << FAST) - 1)) as usize];
        if found != 0 {
            bits.skip(u32::from(found & 15))?;
            return Ok(found >> 4);
        }
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for l in 1..16u32 {
            code |= (ahead >> (l - 1) & 1) as i32;
            let count = i32::from(self.count[l as usize]);
            if code - count < first {
                bits.skip(l)?;
                return Ok(self.symbols[(index + code - first) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(if bits.count < 15 {
            End::CutShort
        } else {
            End::Damaged
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(encoding: &str, data: &[u8]) -> (Vec<u8>, End) {
        unpack(encoding, data, 1 << 20).unwrap()
    }

    /// "a" 3 times and a stored block, by hand.
    #[test]
    fn stored_and_fixed_blocks() {
        let stored = [1, 3, 0, 0xfc, 0xff, b'a', b'b', b'c'];
        assert_eq!(all("deflate", &stored), (b"abc".to_vec(), End::Whole));
        let wrong = [1, 3, 0, 0xfc, 0xfe, b'a', b'b', b'c'];
        assert_eq!(all("deflate", &wrong).1, End::Damaged);
        // python3 -c 'import zlib; print(list(zlib.compress(b"aaaaaaaaaa", 9)))'
        let fixed = [120, 218, 75, 76, 132, 1, 0, 20, 225, 3, 203];
        assert_eq!(all("deflate", &fixed), (vec![b'a'; 10], End::Whole));
    }

    #[test]
    fn brotli_by_hand() {
        // An empty stream, and metadata before one.
        assert_eq!(all("br", &[0x06]), (vec![], End::Whole));
        assert_eq!(all("br", &[]).1, End::CutShort);
        // "abc", not compressed.
        let plain = [0x0f, 0x01, 0x80, b'a', b'b', b'c', 0x03];
        assert_eq!(all("br", &plain), (b"abc".to_vec(), End::Whole));
    }

    #[test]
    fn the_limit_holds_exactly() {
        let fixed = [120, 218, 75, 76, 132, 1, 0, 20, 225, 3, 203];
        for limit in 0..12 {
            let (out, end) = unpack("deflate", &fixed, limit).unwrap();
            assert_eq!(out.len(), limit.min(10));
            assert_eq!(end == End::Whole, limit >= 10, "{limit}");
        }
        assert!(unpack("zstd", &[], 1).is_none());
    }

    /// Whatever is sent, it ends, stays within the limit and does not panic.
    #[test]
    fn garbage_is_survived() {
        let mut seed = 7u32;
        let mut next = || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 16) as u8
        };
        // Packed by Node.
        let good: [(&str, &[u8]); 2] = [
            ("deflate", include_bytes!("sample.zlib")),
            ("br", include_bytes!("sample.br")),
        ];
        let text = include_bytes!("sample.txt");
        for (encoding, packed) in good {
            assert_eq!(all(encoding, packed), (text.to_vec(), End::Whole));
            // Zlib ends with a checksum, which is not looked at.
            for n in (0..packed.len() - 4).step_by(7) {
                let (out, end) = all(encoding, &packed[..n]);
                assert_eq!(end, End::CutShort, "{encoding} {n}");
                assert!(text.starts_with(&out), "{encoding} {n}");
            }
            for _ in 0..3_000 {
                let mut broken = packed.to_vec();
                for _ in 0..1 + next() % 4 {
                    let at = (usize::from(next()) << 8 | usize::from(next())) % broken.len();
                    broken[at] = next();
                }
                let (out, _) = unpack(encoding, &broken, 20_000).unwrap();
                assert!(out.len() <= 20_000);
            }
        }
        for n in 0..3_000 {
            let noise: Vec<u8> = (0..n % 300).map(|_| next()).collect();
            for encoding in ["gzip", "deflate", "br"] {
                assert!(unpack(encoding, &noise, 5_000).unwrap().0.len() <= 5_000);
            }
        }
    }
}
