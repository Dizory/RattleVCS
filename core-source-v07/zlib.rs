// Git loose-object zlib container (RFC 1950) and DEFLATE (RFC 1951).
// Decoder: stored, fixed Huffman, dynamic Huffman. Encoder: only stored blocks.
// This module is runtime-tested; no formal verification is claimed.
pub const MAX_CANONICAL: usize = 16777216 + 32;
pub const MAX_ZLIB: usize = MAX_CANONICAL + 65536;

fn append(out: &mut Vec<u8>, src: &[u8]) {
    let mut i = 0;
    while i < src.len() {
        out.push(src[i]);
        i += 1;
    }
}

fn adler(data: &[u8]) -> u32 {
    let mut a = 1u32;
    let mut b = 0u32;
    let mut i = 0;
    while i < data.len() {
        a += data[i] as u32;
        if a >= 65521 { a -= 65521; }
        b += a;
        if b >= 65521 { b -= 65521; }
        i += 1;
    }
    (b << 16) | a
}

pub fn encode(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() > MAX_CANONICAL { return None; }
    let blocks = if data.len() == 0 { 1 } else { (data.len() + 65534) / 65535 };
    let mut out = Vec::with_capacity(data.len() + blocks * 5 + 6);
    // Deflate, 32 KiB window, low compression, no dictionary, valid FCHECK.
    out.push(0x78);
    out.push(0x01);
    let mut i = 0;
    loop {
        let remain = data.len() - i;
        let n = if remain > 65535 { 65535 } else { remain };
        out.push(if n == remain { 1 } else { 0 });
        out.push(n as u8);
        out.push((n >> 8) as u8);
        let inv = 65535 - n;
        out.push(inv as u8);
        out.push((inv >> 8) as u8);
        append(&mut out, &data[i..i+n]);
        i += n;
        if i == data.len() { break; }
    }
    let sum = adler(data);
    out.push((sum >> 24) as u8);
    out.push((sum >> 16) as u8);
    out.push((sum >> 8) as u8);
    out.push(sum as u8);
    Some(out)
}

struct Bits<'a> {
    src: &'a [u8],
    pos: usize,
}

fn bits(b: &mut Bits, n: usize) -> Option<usize> {
    if b.pos + n > b.src.len() * 8 { return None; }
    let mut value = 0usize;
    let mut i = 0;
    while i < n {
        let x = (b.src[b.pos / 8] >> (b.pos % 8)) & 1;
        value |= (x as usize) << i;
        b.pos += 1;
        i += 1;
    }
    Some(value)
}

fn align(b: &mut Bits) {
    b.pos = ((b.pos + 7) / 8) * 8;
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

fn coded(b: &mut Bits, out: &mut Vec<u8>, lit: &Huff, dist: &Huff, window: usize, limit: usize) -> Option<()> {
    let lbase = [3usize,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
    let lextra = [0usize,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
    let dbase = [1usize,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
    loop {
        let s = symbol(b,lit)?;
        if s < 256 {
            if out.len() >= limit { return None; }
            out.push(s as u8);
        } else if s == 256 {
            return Some(());
        } else {
            if s > 285 { return None; }
            let li = s-257;
            let length = lbase[li] + bits(b,lextra[li])?;
            let ds = symbol(b,dist)?;
            if ds >= 30 { return None; }
            let extra = if ds < 4 { 0 } else { ds/2-1 };
            let distance = dbase[ds] + bits(b,extra)?;
            if distance > out.len() || distance > window || length > limit-out.len() {
                return None;
            }
            let end = out.len()+length;
            while out.len() < end {
                let x = out[out.len()-distance];
                out.push(x);
            }
        }
    }
}

pub fn decode(data: &[u8]) -> Option<Vec<u8>> {
    decode_bounded(data, MAX_CANONICAL)
}

pub fn decode_bounded(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    let (out, consumed) = member(data, limit)?;
    if consumed != data.len() { return None; }
    Some(out)
}

// For consecutive members within an outer PACK container. The full caller
// bounds this slice; member returns the first Adler-verified member boundary.
pub fn member(data: &[u8], limit: usize) -> Option<(Vec<u8>,usize)> {
    if limit > MAX_CANONICAL { return None; }
    if data.len() < 8 || data.len() > MAX_ZLIB { return None; }
    let cmf = data[0] as usize;
    let flg = data[1] as usize;
    if cmf % 16 != 8 || cmf / 16 > 7 || flg & 32 != 0 || (cmf*256+flg) % 31 != 0 {
        return None;
    }
    let window = 1usize << (8 + cmf/16);
    let mut b = Bits { src: &data[2..], pos: 0 };
    let mut out = Vec::new();
    loop {
        let final_block = bits(&mut b,1)?;
        let kind = bits(&mut b,2)?;
        if kind == 0 {
            align(&mut b);
            let len = bits(&mut b,16)?;
            let nlen = bits(&mut b,16)?;
            let at = b.pos / 8;
            if len+nlen != 65535 || len > limit-out.len() || len > b.src.len()-at {
                return None;
            }
            append(&mut out,&b.src[at..at+len]);
            b.pos += len*8;
        } else if kind == 1 || kind == 2 {
            let (lit,dist) = if kind == 1 { fixed()? } else { dynamic(&mut b)? };
            coded(&mut b,&mut out,&lit,&dist,window,limit)?;
        } else {
            return None;
        }
        if final_block != 0 { break; }
    }
    align(&mut b);
    let end = 2+b.pos/8;
    if end > data.len() || data.len()-end < 4 { return None; }
    let sum = ((data[end] as u32) << 24) | ((data[end+1] as u32) << 16) |
        ((data[end+2] as u32) << 8) | data[end+3] as u32;
    if sum != adler(&out) { return None; }
    Some((out,end+4))
}
