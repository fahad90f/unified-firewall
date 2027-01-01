//! Brotli, after RFC 7932.
//!
//! The dictionary (`brotli_dictionary.bin`) and the table of word changes are part
//! of the format. They are those of the Brotli authors, under the MIT licence:
//! see `docs/THIRD-PARTY-NOTICES.md`.

use super::{Bits, Code, End, Output, Step};

static DICTIONARY: &[u8; 122_784] = include_bytes!("brotli_dictionary.bin");
/// How many bits number the words of each length.
const WORD_BITS: [u32; 25] = [
    0, 0, 0, 0, 10, 10, 11, 11, 10, 10, 10, 10, 10, 9, 9, 8, 7, 7, 8, 7, 7, 6, 6, 5, 5,
];

const INSERT: [(u32, u32); 24] = [
    (0, 0),
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 1),
    (8, 1),
    (10, 2),
    (14, 2),
    (18, 3),
    (26, 3),
    (34, 4),
    (50, 4),
    (66, 5),
    (98, 5),
    (130, 6),
    (194, 7),
    (322, 8),
    (578, 9),
    (1090, 10),
    (2114, 12),
    (6210, 14),
    (22594, 24),
];
const COPY: [(u32, u32); 24] = [
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 1),
    (12, 1),
    (14, 2),
    (18, 2),
    (22, 3),
    (30, 3),
    (38, 4),
    (54, 4),
    (70, 5),
    (102, 5),
    (134, 6),
    (198, 7),
    (326, 8),
    (582, 9),
    (1094, 10),
    (2118, 24),
];
const BLOCK_LENGTH: [(u32, u32); 26] = [
    (1, 2),
    (5, 2),
    (9, 2),
    (13, 2),
    (17, 3),
    (25, 3),
    (33, 3),
    (41, 3),
    (49, 4),
    (65, 4),
    (81, 4),
    (97, 4),
    (113, 5),
    (145, 5),
    (177, 5),
    (209, 5),
    (241, 6),
    (305, 6),
    (369, 7),
    (497, 8),
    (753, 9),
    (1265, 10),
    (2289, 11),
    (4337, 12),
    (8433, 13),
    (16625, 24),
];

/// What the last byte says about the next one, in text.
const CONTEXT_1: [u8; 128] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 0, 0, 4, 0, 0, //
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, //
    8, 12, 16, 12, 12, 20, 12, 16, 24, 28, 12, 12, 32, 12, 36, 12, //
    44, 44, 44, 44, 44, 44, 44, 44, 44, 44, 32, 32, 24, 40, 28, 12, //
    12, 48, 52, 52, 52, 48, 52, 52, 52, 48, 52, 52, 52, 52, 52, 48, //
    52, 52, 52, 52, 52, 48, 52, 52, 52, 52, 52, 24, 12, 28, 12, 12, //
    12, 56, 60, 60, 60, 56, 60, 60, 60, 56, 60, 60, 60, 60, 60, 56, //
    60, 60, 60, 60, 60, 56, 60, 60, 60, 60, 60, 24, 12, 28, 12, 0,
];

/// Which of 64 situations a literal is in, from the two bytes before it.
fn situation(mode: u32, last: u8, before: u8) -> usize {
    let signed = |b: u8| match b {
        0 => 0,
        1..=15 => 1,
        16..=63 => 2,
        64..=127 => 3,
        128..=191 => 4,
        192..=239 => 5,
        240..=254 => 6,
        255 => 7,
    };
    usize::from(match mode {
        0 => last & 0x3f,
        1 => last >> 2,
        2 => {
            let first = match last {
                0..=127 => CONTEXT_1[usize::from(last)],
                128..=191 => last & 1,
                _ => 2 + (last & 1),
            };
            first
                | match before {
                    b'0'..=b'9' | b'A'..=b'Z' | 224..=255 => 2,
                    b'a'..=b'z' => 3,
                    33..=126 => 1,
                    _ => 0,
                }
        }
        _ => signed(last) << 3 | signed(before),
    })
}

/// What can be done to a word of the dictionary: text before and after it, and
/// 0 nothing, 1..=9 that many letters off the end, 10 first letter in capitals,
/// 11 all letters, 12..=20 one to nine letters off the start.
#[rustfmt::skip]
const CHANGES: [(&[u8], u8, &[u8]); 121] = [
    (b"", 0, b""),
    (b"", 0, b" "),
    (b" ", 0, b" "),
    (b"", 12, b""),
    (b"", 10, b" "),
    (b"", 0, b" the "),
    (b" ", 0, b""),
    (b"s ", 0, b" "),
    (b"", 0, b" of "),
    (b"", 10, b""),
    (b"", 0, b" and "),
    (b"", 13, b""),
    (b"", 1, b""),
    (b", ", 0, b" "),
    (b"", 0, b", "),
    (b" ", 10, b" "),
    (b"", 0, b" in "),
    (b"", 0, b" to "),
    (b"e ", 0, b" "),
    (b"", 0, b"\""),
    (b"", 0, b"."),
    (b"", 0, b"\">"),
    (b"", 0, b"\n"),
    (b"", 3, b""),
    (b"", 0, b"]"),
    (b"", 0, b" for "),
    (b"", 14, b""),
    (b"", 2, b""),
    (b"", 0, b" a "),
    (b"", 0, b" that "),
    (b" ", 10, b""),
    (b"", 0, b". "),
    (b".", 0, b""),
    (b" ", 0, b", "),
    (b"", 15, b""),
    (b"", 0, b" with "),
    (b"", 0, b"'"),
    (b"", 0, b" from "),
    (b"", 0, b" by "),
    (b"", 16, b""),
    (b"", 17, b""),
    (b" the ", 0, b""),
    (b"", 4, b""),
    (b"", 0, b". The "),
    (b"", 11, b""),
    (b"", 0, b" on "),
    (b"", 0, b" as "),
    (b"", 0, b" is "),
    (b"", 7, b""),
    (b"", 1, b"ing "),
    (b"", 0, b"\n\t"),
    (b"", 0, b":"),
    (b" ", 0, b". "),
    (b"", 0, b"ed "),
    (b"", 20, b""),
    (b"", 18, b""),
    (b"", 6, b""),
    (b"", 0, b"("),
    (b"", 10, b", "),
    (b"", 8, b""),
    (b"", 0, b" at "),
    (b"", 0, b"ly "),
    (b" the ", 0, b" of "),
    (b"", 5, b""),
    (b"", 9, b""),
    (b" ", 10, b", "),
    (b"", 10, b"\""),
    (b".", 0, b"("),
    (b"", 11, b" "),
    (b"", 10, b"\">"),
    (b"", 0, b"=\""),
    (b" ", 0, b"."),
    (b".com/", 0, b""),
    (b" the ", 0, b" of the "),
    (b"", 10, b"'"),
    (b"", 0, b". This "),
    (b"", 0, b","),
    (b".", 0, b" "),
    (b"", 10, b"("),
    (b"", 10, b"."),
    (b"", 0, b" not "),
    (b" ", 0, b"=\""),
    (b"", 0, b"er "),
    (b" ", 11, b" "),
    (b"", 0, b"al "),
    (b" ", 11, b""),
    (b"", 0, b"='"),
    (b"", 11, b"\""),
    (b"", 10, b". "),
    (b" ", 0, b"("),
    (b"", 0, b"ful "),
    (b" ", 10, b". "),
    (b"", 0, b"ive "),
    (b"", 0, b"less "),
    (b"", 11, b"'"),
    (b"", 0, b"est "),
    (b" ", 10, b"."),
    (b"", 11, b"\">"),
    (b" ", 0, b"='"),
    (b"", 10, b","),
    (b"", 0, b"ize "),
    (b"", 11, b"."),
    (b"\xc2\xa0", 0, b""),
    (b" ", 0, b","),
    (b"", 10, b"=\""),
    (b"", 11, b"=\""),
    (b"", 0, b"ous "),
    (b"", 11, b", "),
    (b"", 10, b"='"),
    (b" ", 10, b","),
    (b" ", 11, b"=\""),
    (b" ", 11, b", "),
    (b"", 11, b","),
    (b"", 11, b"("),
    (b"", 11, b". "),
    (b" ", 11, b"."),
    (b"", 11, b"='"),
    (b" ", 11, b". "),
    (b" ", 10, b"=\""),
    (b" ", 11, b"='"),
    (b" ", 10, b"='"),
];

fn word(length: usize, number: usize, out: &mut Output) -> Step<()> {
    let bits = *WORD_BITS
        .get(length)
        .filter(|b| **b > 0)
        .ok_or(End::Damaged)?;
    let start: usize = (4..length).map(|l| l << WORD_BITS[l]).sum();
    let at = start + length * (number & ((1 << bits) - 1));
    let mut word = [0u8; 24];
    word[..length].copy_from_slice(&DICTIONARY[at..at + length]);
    let (before, change, after) = CHANGES.get(number >> bits).ok_or(End::Damaged)?;
    out.extend(before)?;
    let (from, to) = match change {
        1..=9 => (0, length.saturating_sub(usize::from(*change))),
        12..=20 => (length.min(usize::from(*change) - 11), length),
        _ => (0, length),
    };
    let mut i = 0;
    while (*change == 10 && i == 0) || (*change == 11 && i < length) {
        i += capital(&mut word[i..length]);
    }
    out.extend(&word[from..to])?;
    out.extend(after)
}

/// Brotli's own idea of a capital letter. Returns how long the letter was.
fn capital(word: &mut [u8]) -> usize {
    match word {
        [a, ..] if *a < 0xc0 => {
            if a.is_ascii_lowercase() {
                *a ^= 32;
            }
            1
        }
        [a, rest @ ..] if *a < 0xe0 => {
            if let Some(b) = rest.first_mut() {
                *b ^= 32;
            }
            2
        }
        [_, _, c, ..] => {
            *c ^= 5;
            3
        }
        _ => 3,
    }
}

/// 1 to 256.
fn how_many(bits: &mut Bits) -> Step<usize> {
    if !bits.flag()? {
        return Ok(1);
    }
    let n = bits.take(3)?;
    Ok((1 << n) + 1 + bits.take(n)? as usize)
}

fn read_code(bits: &mut Bits, alphabet: usize) -> Step<Code> {
    let skipped = bits.take(2)? as usize;
    let mut lengths = vec![0u8; alphabet];
    if skipped == 1 {
        let n = bits.take(2)? as usize + 1;
        let width = usize::BITS - (alphabet - 1).leading_zeros();
        let mut symbols = [0usize; 4];
        for s in &mut symbols[..n] {
            *s = bits.take(width)? as usize;
            if *s >= alphabet {
                return Err(End::Damaged);
            }
        }
        if n == 1 {
            return Ok(Code::single(symbols[0] as u16));
        }
        let shape: [u8; 4] = match n {
            2 => [1, 1, 0, 0],
            3 => [1, 2, 2, 0],
            _ if bits.flag()? => [1, 2, 3, 3],
            _ => [2, 2, 2, 2],
        };
        for (s, l) in symbols.iter().zip(shape).take(n) {
            if lengths[*s] != 0 {
                return Err(End::Damaged); // the same one twice
            }
            lengths[*s] = l;
        }
        return Code::new(&lengths);
    }

    const ORDER: [usize; 18] = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut code_lengths = [0u8; 18];
    let mut room = 32i32;
    let mut used = 0;
    for at in &ORDER[skipped..] {
        let (l, width) = match bits.peek(4) {
            0 | 4 | 8 | 12 => (0, 2),
            1 | 5 | 9 | 13 => (4, 2),
            2 | 6 | 10 | 14 => (3, 2),
            3 | 11 => (2, 3),
            7 => (1, 4),
            _ => (5, 4),
        };
        bits.skip(width)?;
        code_lengths[*at] = l;
        if l != 0 {
            used += 1;
            room -= 32 >> l;
            if room <= 0 {
                break;
            }
        }
    }
    let code = match used {
        1 => {
            let symbol = code_lengths.iter().position(|l| *l != 0).unwrap_or(0);
            Code::single(symbol as u16)
        }
        _ if room == 0 => Code::new(&code_lengths)?,
        _ => return Err(End::Damaged),
    };

    let mut at = 0;
    let mut room = 32_768i32;
    let mut last = 8u8; // repeated by 16
    let mut repeat = 0usize;
    let mut repeated = 0u8;
    while at < alphabet && room > 0 {
        let symbol = code.read(bits)? as u8;
        if symbol < 16 {
            repeat = 0;
            lengths[at] = symbol;
            at += 1;
            if symbol != 0 {
                last = symbol;
                room -= 32_768 >> symbol;
            }
            continue;
        }
        let (width, value) = if symbol == 16 { (2, last) } else { (3, 0) };
        if repeated != value {
            (repeat, repeated) = (0, value);
        }
        let before = repeat;
        if repeat > 0 {
            repeat = (repeat - 2) << width;
        }
        repeat += bits.take(width)? as usize + 3;
        let more = repeat - before;
        if at + more > alphabet {
            return Err(End::Damaged);
        }
        lengths[at..at + more].fill(value);
        at += more;
        if value != 0 {
            room -= (more as i32) << (15 - value);
        }
    }
    if room != 0 {
        return Err(End::Damaged);
    }
    Code::new(&lengths)
}

/// Literals, commands and distances each come in blocks of several types.
struct Blocks {
    types: usize,
    /// How the next type and the next length are written.
    codes: Option<(Code, Code)>,
    now: usize,
    before: usize,
    left: u32,
}

impl Blocks {
    fn read(bits: &mut Bits) -> Step<Blocks> {
        let types = how_many(bits)?;
        let mut blocks = Blocks {
            types,
            codes: None,
            now: 0,
            before: 1,
            left: u32::MAX,
        };
        if types > 1 {
            let codes = (read_code(bits, types + 2)?, read_code(bits, 26)?);
            blocks.left = Self::length(bits, &codes.1)?;
            blocks.codes = Some(codes);
        }
        Ok(blocks)
    }

    fn length(bits: &mut Bits, code: &Code) -> Step<u32> {
        let (base, extra) = BLOCK_LENGTH[usize::from(code.read(bits)?)];
        Ok(base + bits.take(extra)?)
    }

    /// The type of the next item.
    fn next(&mut self, bits: &mut Bits) -> Step<usize> {
        if let (0, Some((kind, length))) = (self.left, &self.codes) {
            let new = match usize::from(kind.read(bits)?) {
                0 => self.before,
                1 => (self.now + 1) % self.types,
                n => n - 2,
            };
            (self.before, self.now) = (self.now, new);
            self.left = Self::length(bits, length)?;
        }
        self.left = self.left.saturating_sub(1);
        Ok(self.now)
    }
}

/// Which code belongs to which situation.
fn read_map(bits: &mut Bits, size: usize) -> Step<(usize, Vec<u8>)> {
    let trees = how_many(bits)?;
    let mut map = vec![0u8; size];
    if trees == 1 {
        return Ok((1, map));
    }
    let longest_run = if bits.flag()? {
        1 + bits.take(4)? as usize
    } else {
        0
    };
    let code = read_code(bits, longest_run + trees)?;
    let mut i = 0;
    while i < size {
        let symbol = usize::from(code.read(bits)?);
        if symbol == 0 {
            i += 1;
        } else if symbol <= longest_run {
            i += (1 << symbol) + bits.take(symbol as u32)? as usize;
            if i > size {
                return Err(End::Damaged);
            }
        } else {
            map[i] = (symbol - longest_run) as u8;
            i += 1;
        }
    }
    if bits.flag()? {
        let mut order: Vec<u8> = (0..=255).collect();
        for m in &mut map {
            let at = usize::from(*m);
            *m = order[at];
            order.copy_within(0..at, 1);
            order[0] = *m;
        }
    }
    Ok((trees, map))
}

pub(super) fn brotli(data: &[u8], out: &mut Output) -> Step<()> {
    let bits = &mut Bits::new(data);
    let window = match bits.flag()? {
        false => 16,
        true => match (bits.take(3)?, 0) {
            (0, _) => match bits.take(3)? {
                0 => 17,
                1 => return Err(End::Damaged), // a format of its own, not for the web
                n => 8 + n,
            },
            (n, _) => 17 + n,
        },
    };
    let window = (1usize << window) - 16;
    let mut distances = [4usize, 11, 15, 16]; // the latest first
    loop {
        let last = bits.flag()?;
        if last && bits.flag()? {
            return Ok(());
        }
        let nibbles = bits.take(2)? + 4;
        if nibbles == 7 {
            // Something for somebody else. Not part of the text.
            if bits.flag()? {
                return Err(End::Damaged);
            }
            let width = bits.take(2)? * 8;
            let n = bits.take(width)? as usize + usize::from(width > 0);
            bits.align();
            if bits.bytes(n).len() < n {
                return Err(End::CutShort);
            }
        } else {
            let length = bits.take(nibbles * 4)? as usize + 1;
            if nibbles > 4 && (length - 1) >> (nibbles * 4 - 4) == 0 {
                return Err(End::Damaged);
            }
            if !last && bits.flag()? {
                bits.align();
                let stored = bits.bytes(length);
                out.extend(stored)?;
                if stored.len() < length {
                    return Err(End::CutShort);
                }
            } else {
                meta_block(bits, out, length, window, &mut distances)?;
            }
        }
        if last {
            return Ok(());
        }
    }
}

fn meta_block(
    bits: &mut Bits,
    out: &mut Output,
    length: usize,
    window: usize,
    distances: &mut [usize; 4],
) -> Step<()> {
    let mut literal = Blocks::read(bits)?;
    let mut command = Blocks::read(bits)?;
    let mut distance = Blocks::read(bits)?;
    let postfix = bits.take(2)?;
    let direct = (bits.take(4)? as usize) << postfix;
    let modes = (0..literal.types)
        .map(|_| bits.take(2))
        .collect::<Step<Vec<u32>>>()?;
    let (trees, literal_map) = read_map(bits, 64 * literal.types)?;
    let (distance_trees, distance_map) = read_map(bits, 4 * distance.types)?;
    let mut codes = |n: usize, alphabet: usize| {
        (0..n)
            .map(|_| read_code(bits, alphabet))
            .collect::<Step<Vec<Code>>>()
    };
    let literal_codes = codes(trees, 256)?;
    let command_codes = codes(command.types, 704)?;
    let distance_codes = codes(distance_trees, 16 + direct + (48 << postfix))?;

    let end = out.bytes.len().saturating_add(length);
    while out.bytes.len() < end {
        let (was, at) = (bits.position(), out.bytes.len());
        let kind = command.next(bits)?;
        let symbol = usize::from(command_codes[kind].read(bits)?);
        let (insert, copy) = match symbol >> 6 {
            0 | 2 => (0, 0),
            1 | 3 => (0, 8),
            4 => (8, 0),
            5 => (8, 8),
            6 => (0, 16),
            7 => (16, 0),
            8 => (8, 16),
            9 => (16, 8),
            _ => (16, 16),
        };
        let (base, extra) = INSERT[insert + (symbol >> 3 & 7)];
        let insert = (base + bits.take(extra)?) as usize;
        let (base, extra) = COPY[copy + (symbol & 7)];
        let copy = (base + bits.take(extra)?) as usize;
        if insert > end - out.bytes.len() {
            return Err(End::Damaged);
        }
        for _ in 0..insert {
            let kind = literal.next(bits)?;
            let n = out.bytes.len();
            let back = |i: usize| n.checked_sub(i).map_or(0, |at| out.bytes[at]);
            let here = situation(modes[kind], back(1), back(2));
            let tree = usize::from(literal_map[64 * kind + here]);
            let byte = literal_codes.get(tree).ok_or(End::Damaged)?.read(bits)?;
            out.push(byte as u8)?;
        }
        if out.bytes.len() == end {
            return Ok(());
        }

        let mut again = symbol < 128;
        let mut far = distances[0];
        if !again {
            let kind = distance.next(bits)?;
            let tree = usize::from(distance_map[4 * kind + copy.min(5) - 2]);
            let code = distance_codes.get(tree).ok_or(End::Damaged)?.read(bits)?;
            let code = usize::from(code);
            again = code == 0;
            far = match code {
                0..=3 => distances[code],
                4..=15 => {
                    let from = distances[usize::from(code > 9)] as isize;
                    let step = [-1, 1, -2, 2, -3, 3][(code - 4) % 6];
                    (from + step).try_into().map_err(|_| End::Damaged)?
                }
                _ if code < 16 + direct => code - 15,
                _ => {
                    let code = code - direct - 16;
                    let high = code >> postfix;
                    let width = 1 + (high as u32 >> 1);
                    let offset = ((2 + (high & 1)) << width) - 4;
                    let low = code & ((1 << postfix) - 1);
                    ((offset + bits.take(width)? as usize) << postfix) + low + direct + 1
                }
            };
        }
        let reach = window.min(out.bytes.len());
        if far <= reach {
            if !again {
                distances.copy_within(0..3, 1);
                distances[0] = far;
            }
            if copy > end - out.bytes.len() {
                return Err(End::Damaged);
            }
            out.copy(far, copy)?;
        } else {
            word(copy, far - reach - 1, out)?;
            if out.bytes.len() > end {
                return Err(End::Damaged);
            }
        }
        if bits.position() == was && out.bytes.len() == at {
            return Err(End::Damaged); // it would go on like this for ever
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wrong entry here garbles some bodies and not others, so all of it is
    /// compared with the tables of the Brotli that Node contains.
    #[test]
    fn every_situation_has_the_number_it_has_elsewhere() {
        let mut sum = 0u32;
        for mode in 0..4 {
            for last in 0..=255 {
                for before in 0..=255 {
                    let n = situation(mode, last, before) as u32;
                    sum = sum.wrapping_mul(31).wrapping_add(n);
                }
            }
        }
        assert_eq!(sum, 0x1924ca00);
        // All words of all lengths are there, and nothing else.
        let size: usize = (4..25).map(|l| l << WORD_BITS[l]).sum();
        assert_eq!(size, DICTIONARY.len());
    }
}
