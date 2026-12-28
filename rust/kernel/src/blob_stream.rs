// RFC 1950/1951 streaming zlib member decoder for one Git full blob.
// Separate executable; v0.12 rv-core, rv-pack and rv-indexpack are unchanged.
// Huffman grammar follows the fixed/dynamic subset in the shipped zlib.rs.
// Git object type, PACK trailer and OID validation are the caller's duties.
// Standard zlib Adler-32 verifies member integrity; this program has no Git
// hash implementation. Output is provisional until the exit status is zero.

use std::{env, io};
use std::io::{Read, Write};
use std::process::ExitCode;

const MAX_BLOB: usize = 32 * 1024 * 1024;
const MAX_MEMBER: usize = 33 * 1024 * 1024;
const MAX_BLOCKS: usize = 8192;
const INPUT_BUFFER: usize = 8192;
const OUTPUT_BUFFER: usize = 16384;
const RING: usize = 32768;

struct Bits {
    src: io::Stdin,
    buf: [u8; INPUT_BUFFER],
    at: usize,
    end: usize,
    consumed: usize,
    spare: usize,
    byte: usize,
}

// Keep the physical buffer position distinct from the compressed member
// length: a read may already include bytes belonging to the next PACK entry.
fn raw(b: &mut Bits) -> Option<usize> {
    if b.consumed >= MAX_MEMBER { return None; }
    if b.at == b.end {
        b.at = 0;
        b.end = b.src.read(&mut b.buf).ok()?;
        if b.end == 0 { return None; }
    }
    let byte = b.buf[b.at] as usize;
    b.at += 1;
    b.consumed += 1;
    Some(byte)
}

fn bits(b: &mut Bits, n: usize) -> Option<usize> {
    let mut value = 0usize;
    let mut remaining = n;
    let mut used = 0usize;
    while remaining > 0 {
        if b.spare == 0 {
            b.byte = raw(b)?;
            b.spare = 8;
        }
        let take = if remaining < b.spare { remaining } else { b.spare };
        value |= (b.byte & ((1usize << take) - 1)) << used;
        b.byte >>= take;
        b.spare -= take;
        remaining -= take;
        used += take;
    }
    Some(value)
}

fn align(b: &mut Bits) {
    b.spare = 0;
    b.byte = 0;
}

fn exact_eof(b: &mut Bits) -> Option<()> {
    if b.at < b.end { return None; }
    let mut more = [0u8; 1];
    if b.src.read(&mut more).ok()? != 0 { return None; }
    Some(())
}

struct Output {
    sink: io::Stdout,
    ring: [u8; RING],
    buf: [u8; OUTPUT_BUFFER],
    buffered: usize,
    written: usize,
    limit: usize,
    adler_a: u32,
    adler_b: u32,
}

fn flush(out: &mut Output) -> Option<()> {
    out.sink.write_all(&out.buf[..out.buffered]).ok()?;
    out.buffered = 0;
    Some(())
}

fn emit(out: &mut Output, x: u8) -> Option<()> {
    if out.written >= out.limit { return None; }
    out.ring[out.written & (RING - 1)] = x;
    out.buf[out.buffered] = x;
    out.buffered += 1;
    out.written += 1;
    out.adler_a += x as u32;
    if out.adler_a >= 65521 { out.adler_a -= 65521; }
    out.adler_b += out.adler_a;
    if out.adler_b >= 65521 { out.adler_b -= 65521; }
    if out.buffered == OUTPUT_BUFFER { flush(out)?; }
    Some(())
}

struct Huff {
    count: [usize; 16],
    start: [usize; 16],
    symbols: [usize; 288],
    max: usize,
}

// kind 0 requires a complete tree; 1 permits a one-bit singleton;
// kind 2 also permits an empty distance tree for all-literal blocks.
fn huffman(lens: &[u8], kind: u8) -> Option<Huff> {
    if lens.len() > 288 { return None; }
    let mut out = Huff {
        count: [0;16], start: [0;16], symbols: [0;288], max: 0,
    };
    let mut i = 0;
    while i < lens.len() {
        let len = lens[i] as usize;
        if len > 15 { return None; }
        if len != 0 {
            out.count[len] += 1;
            if len > out.max { out.max = len; }
        }
        i += 1;
    }
    if out.max == 0 {
        if kind == 2 { return Some(out); }
        return None;
    }
    let mut left = 1usize;
    i = 1;
    while i <= out.max {
        left *= 2;
        if out.count[i] > left { return None; }
        left -= out.count[i];
        if i > 1 { out.start[i] = out.start[i-1] + out.count[i-1]; }
        i += 1;
    }
    if left != 0 && (kind == 0 || out.max != 1) { return None; }
    let mut next = [0usize;16];
    i = 1;
    while i <= out.max {
        next[i] = out.start[i];
        i += 1;
    }
    i = 0;
    while i < lens.len() {
        let len = lens[i] as usize;
        if len != 0 {
            out.symbols[next[len]] = i;
            next[len] += 1;
        }
        i += 1;
    }
    Some(out)
}

fn symbol(b: &mut Bits, h: &Huff) -> Option<usize> {
    let mut code = 0usize;
    let mut first = 0usize;
    let mut len = 1;
    while len <= h.max {
        code = (code << 1) | bits(b, 1)?;
        let count = h.count[len];
        if code >= first && code-first < count {
            return Some(h.symbols[h.start[len] + code-first]);
        }
        first = (first + count) << 1;
        len += 1;
    }
    None
}

fn fixed() -> Option<(Huff, Huff)> {
    let mut lit = [0u8;288];
    let mut i = 0;
    while i < 288 {
        lit[i] = if i < 144 { 8 } else if i < 256 { 9 } else if i < 280 { 7 } else { 8 };
        i += 1;
    }
    let dist = [5u8;32];
    Some((huffman(&lit,0)?, huffman(&dist,0)?))
}

fn dynamic(b: &mut Bits) -> Option<(Huff, Huff)> {
    let nl = 257 + bits(b,5)?;
    let nd = 1 + bits(b,5)?;
    let nc = 4 + bits(b,4)?;
    if nl > 286 || nd > 30 { return None; }
    let order = [16usize,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15];
    let mut clen = [0u8;19];
    let mut i = 0;
    while i < nc {
        clen[order[i]] = bits(b,3)? as u8;
        i += 1;
    }
    let codes = huffman(&clen,0)?;
    let mut lengths = [0u8; 318];
    i = 0;
    while i < nl+nd {
        let s = symbol(b,&codes)?;
        if s < 16 {
            lengths[i] = s as u8;
            i += 1;
        } else {
            let (n,len) = if s == 16 {
                if i == 0 { return None; }
                (3 + bits(b,2)?, lengths[i-1])
            } else if s == 17 {
                (3 + bits(b,3)?, 0)
            } else if s == 18 {
                (11 + bits(b,7)?, 0)
            } else {
                return None;
            };
            if n > nl+nd-i { return None; }
            let end = i+n;
            while i < end {
                lengths[i] = len;
                i += 1;
            }
        }
    }
    if lengths[256] == 0 { return None; }
    Some((huffman(&lengths[..nl],1)?, huffman(&lengths[nl..nl+nd],2)?))
}

fn coded(b: &mut Bits, out: &mut Output, lit: &Huff, dist: &Huff, window: usize) -> Option<()> {
    let lbase = [3usize,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
    let lextra = [0usize,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
    let dbase = [1usize,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
    loop {
        let s = symbol(b, lit)?;
        if s < 256 {
            emit(out, s as u8)?;
        } else if s == 256 {
            return Some(());
        } else {
            if s > 285 { return None; }
            let li = s - 257;
            let length = lbase[li] + bits(b, lextra[li])?;
            let ds = symbol(b, dist)?;
            if ds >= 30 { return None; }
            let extra = if ds < 4 { 0 } else { ds/2 - 1 };
            let distance = dbase[ds] + bits(b, extra)?;
            if distance > out.written || distance > window || length > out.limit - out.written {
                return None;
            }
            let end = out.written + length;
            while out.written < end {
                let x = out.ring[(out.written - distance) & (RING - 1)];
                emit(out, x)?;
            }
        }
    }
}

fn member(b: &mut Bits, out: &mut Output) -> Option<()> {
    let cmf = raw(b)?;
    let flg = raw(b)?;
    if cmf % 16 != 8 || cmf / 16 > 7 || flg & 32 != 0 || (cmf*256+flg) % 31 != 0 {
        return None;
    }
    let window = 1usize << (8 + cmf/16);
    let mut blocks = 0;
    loop {
        if blocks == MAX_BLOCKS { return None; }
        blocks += 1;
        let final_block = bits(b,1)?;
        let kind = bits(b,2)?;
        if kind == 0 {
            align(b);
            let len = raw(b)? | (raw(b)? << 8);
            let nlen = raw(b)? | (raw(b)? << 8);
            if len + nlen != 65535 || len > out.limit - out.written { return None; }
            let mut j = 0;
            while j < len {
                let x = raw(b)? as u8;
                emit(out, x)?;
                j += 1;
            }
        } else if kind == 1 || kind == 2 {
            let (lit, dist) = if kind == 1 { fixed()? } else { dynamic(b)? };
            coded(b, out, &lit, &dist, window)?;
        } else {
            return None;
        }
        if final_block != 0 { break; }
    }
    align(b);
    let alleged = ((raw(b)? as u32) << 24) | ((raw(b)? as u32) << 16) |
        ((raw(b)? as u32) << 8) | raw(b)? as u32;
    if alleged != ((out.adler_b << 16) | out.adler_a) || out.written != out.limit {
        return None;
    }
    Some(())
}

fn decimal(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.len() == 0 || bytes.len() > 8 || (bytes.len() > 1 && bytes[0] == 48) { return None; }
    let mut n = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c < 48 || c > 57 { return None; }
        n = n * 10 + (c - 48) as usize;
        if n > MAX_BLOB { return None; }
        i += 1;
    }
    Some(n)
}

fn run() -> Option<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 { return None; }
    let strict = if args[1] == "--strict" { true }
        else if args[1] == "--member" { false } else { return None; };
    let limit = decimal(&args[2])?;
    let mut input = Bits {
        src: io::stdin(), buf: [0; INPUT_BUFFER], at: 0, end: 0,
        consumed: 0, spare: 0, byte: 0,
    };
    let mut out = Output {
        sink: io::stdout(), ring: [0; RING], buf: [0; OUTPUT_BUFFER],
        buffered: 0, written: 0, limit, adler_a: 1, adler_b: 0,
    };
    member(&mut input, &mut out)?;
    if strict { exact_eof(&mut input)?; }
    flush(&mut out)?;
    if !strict {
        let mut footer = [0u8; 8];
        let mut rest = input.consumed;
        let mut i = 8;
        while i > 0 {
            i -= 1;
            footer[i] = rest as u8;
            rest >>= 8;
        }
        out.sink.write_all(&footer).ok()?;
    }
    out.sink.flush().ok()?;
    Some(())
}

fn main() -> ExitCode {
    if run().is_some() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
