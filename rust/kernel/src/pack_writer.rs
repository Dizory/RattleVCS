// Git PACK v2: SHA-1, full commit/tree/blob entries, stored DEFLATE.
// https://git-scm.com/docs/gitformat-pack
use std::collections::BTreeSet;

pub const MAX_REQUEST: usize = 64 * 1024 * 1024;
const MAX_OUTPUT: usize = 65 * 1024 * 1024;
const MAX_OBJECTS: usize = 100000;

fn read_u32(d: &[u8], i: usize) -> usize {
    ((d[i] as usize) << 24) | ((d[i + 1] as usize) << 16)
        | ((d[i + 2] as usize) << 8) | (d[i + 3] as usize)
}

/// Emit the type and uncompressed length of one full PACK v2 entry.
/// The transport streams a checked object at a time through the same framing
/// as the bounded local object protocol.
pub fn entry_header(out: &mut Vec<u8>, kind: u8, size: usize) {
    let mut remaining = size >> 4;
    let first = ((size & 15) as u8) | (kind << 4);
    out.push(if remaining != 0 { first | 128 } else { first });
    while remaining != 0 {
        let byte = (remaining & 127) as u8;
        remaining >>= 7;
        out.push(if remaining != 0 { byte | 128 } else { byte });
    }
}

// Input: count:u32be, then count repetitions of length:u32be and canonical
// loose object bytes (without zlib). Response has no protocol status prefix.
// Caller selects the object graph; this function checks object-local format.
pub fn write(d: &[u8]) -> Option<Vec<u8>> {
    if d.len() < 4 || d.len() > MAX_REQUEST { return None; }
    let count = read_u32(d,0);
    if count > MAX_OBJECTS || count > (d.len() - 4) / 11 { return None; }
    let mut out = Vec::with_capacity(d.len() + 32);
    super::add(&mut out,b"PACK\0\0\0\x02");
    super::add(&mut out,&d[..4]);
    let mut seen = BTreeSet::new();
    let mut off = 4;
    let mut i = 0;
    while i < count {
        if d.len() - off < 4 { return None; }
        let n = read_u32(d,off);
        off += 4;
        if n > d.len() - off || n > super::MAX + 32 { return None; }
        let canonical = &d[off..off+n];
        let (tag, body) = super::canonical_parts(canonical)?;
        if !seen.insert(super::oid::digest_bytes(canonical)) { return None; }
        let kind = if tag == 67 { 1 } else if tag == 84 { 2 } else { 3 };
        entry_header(&mut out,kind,body.len());
        let compressed = super::zlib::encode(body)?;
        if out.len() + compressed.len() + 20 > MAX_OUTPUT { return None; }
        super::add(&mut out,&compressed);
        off += n;
        i += 1;
    }
    if off != d.len() { return None; }
    let trailer = super::oid::digest_bytes(&out);
    super::add(&mut out,&trailer);
    Some(out)
}
