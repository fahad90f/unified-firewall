//! gzip, zlib and bare deflate.

use super::{Bits, Code, End, Output, Step};

/// One member after the other, as zlib and Node read them: what follows the first
/// is part of the text.
pub(super) fn gzip(data: &[u8], out: &mut Output) -> Step<()> {
    let mut bits = Bits::new(data);
    loop {
        let head = bits.bytes(10);
        if head.len() < 10 {
            return Err(End::CutShort);
        }
        if head[..3] != [0x1f, 0x8b, 8] || head[3] & 0xe0 != 0 {
            return Err(End::Damaged);
        }
        let flags = head[3];
        if flags & 4 != 0 {
            let n = bits.take(16)? as usize;
            if bits.bytes(n).len() < n {
                return Err(End::CutShort);
            }
        }
        for name_or_comment in [8, 16] {
            while flags & name_or_comment != 0 && bits.take(8)? != 0 {}
        }
        if flags & 2 != 0 {
            bits.take(16)?;
        }
        blocks(&mut bits, out)?;
        bits.align();
        if bits.bytes(8).len() < 8 {
            return Err(End::CutShort);
        }
        // Padding and other leftovers are not read as text by anybody.
        if bits.peek(16) != 0x8b1f {
            return Ok(());
        }
        bits.align();
    }
}

/// With the two bytes zlib puts in front, or, as some clients send it, without.
pub(super) fn deflate(data: &[u8], out: &mut Output) -> Step<()> {
    let zlib = matches!(data, [a, b, ..]
        if a & 15 == 8 && a >> 4 <= 7 && (usize::from(*a) << 8 | usize::from(*b)) % 31 == 0);
    if zlib && data[1] & 0x20 != 0 {
        return Err(End::Damaged); // needs a dictionary that nobody sent
    }
    let mut bits = Bits::new(if zlib { &data[2..] } else { data });
    blocks(&mut bits, out)
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
/// The order in which the lengths of the length codes are sent.
const ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn blocks(bits: &mut Bits, out: &mut Output) -> Step<()> {
    loop {
        let last = bits.flag()?;
        match bits.take(2)? {
            0 => {
                bits.align();
                let n = bits.take(16)?;
                if bits.take(16)? != !n & 0xffff {
                    return Err(End::Damaged);
                }
                let stored = bits.bytes(n as usize);
                out.extend(stored)?;
                if stored.len() < n as usize {
                    return Err(End::CutShort);
                }
            }
            1 => {
                let mut lengths = [8u8; 288];
                lengths[144..256].fill(9);
                lengths[256..280].fill(7);
                block(bits, out, &Code::new(&lengths)?, &Code::new(&[5; 30])?)?;
            }
            2 => {
                let (text, distance) = codes(bits)?;
                block(bits, out, &text, &distance)?;
            }
            _ => return Err(End::Damaged),
        }
        if last {
            return Ok(());
        }
    }
}

fn codes(bits: &mut Bits) -> Step<(Code, Code)> {
    let text = bits.take(5)? as usize + 257;
    let distance = bits.take(5)? as usize + 1;
    let given = bits.take(4)? as usize + 4;
    let mut lengths = [0u8; 19];
    for at in &ORDER[..given] {
        lengths[*at] = bits.take(3)? as u8;
    }
    let code = Code::new(&lengths)?;
    let mut lengths = Vec::with_capacity(text + distance);
    while lengths.len() < text + distance {
        let (value, times) = match code.read(bits)? {
            16 => {
                let before = *lengths.last().ok_or(End::Damaged)?;
                (before, 3 + bits.take(2)?)
            }
            17 => (0, 3 + bits.take(3)?),
            18 => (0, 11 + bits.take(7)?),
            n => (n as u8, 1),
        };
        lengths.extend((0..times).map(|_| value));
    }
    if lengths.len() > text + distance {
        return Err(End::Damaged);
    }
    Ok((Code::new(&lengths[..text])?, Code::new(&lengths[text..])?))
}

fn block(bits: &mut Bits, out: &mut Output, text: &Code, distance: &Code) -> Step<()> {
    loop {
        let symbol = text.read(bits)?;
        match symbol {
            0..=255 => out.push(symbol as u8)?,
            256 => return Ok(()),
            _ => {
                let i = usize::from(symbol - 257);
                let base = *LENGTH_BASE.get(i).ok_or(End::Damaged)?;
                let length = u32::from(base) + bits.take(u32::from(LENGTH_EXTRA[i]))?;
                let i = usize::from(distance.read(bits)?);
                let base = *DISTANCE_BASE.get(i).ok_or(End::Damaged)?;
                let back = u32::from(base) + bits.take((i as u32 / 2).saturating_sub(1))?;
                out.copy(back as usize, length as usize)?;
            }
        }
    }
}
