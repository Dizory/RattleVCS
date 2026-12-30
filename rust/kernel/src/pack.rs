// Read-only, bounded SHA-1 Git PACK v2 / IDX v2.
// https://git-scm.com/docs/gitformat-pack
use crate::{oid,zlib};
use std::{cell::Cell, collections::BTreeSet, ops::Range, time::Instant};

pub const MAX_PACK: usize = 16*1024*1024 + 20;
pub const MAX_IDX: usize = 16*1024*1024 + 20;
const MAX_OBJECT: usize = 16*1024*1024;
const MAX_ENTRIES: usize = 250000;
const MAX_CHAIN: usize = 64;
const MAX_CHAIN_BYTES: usize = 64*1024*1024;

fn be32(s: &[u8], off: usize) -> Option<usize> {
    if off > s.len() || s.len()-off < 4 { return None; }
    Some((s[off] as usize) << 24 | (s[off+1] as usize) << 16 |
         (s[off+2] as usize) << 8 | s[off+3] as usize)
}

fn sha_matches(data: &[u8], expected: &[u8]) -> Option<()> {
    // Both callers have already enforced the appropriate file/receive bound.
    if oid::digest_bytes(data).as_slice() != expected { return None; }
    Some(())
}

fn crc_table() -> [u32;256] {
    let mut tab = [0u32;256];
    let mut i = 0;
    while i < 256 {
        let mut x = i as u32;
        let mut j = 0;
        while j < 8 {
            x = (x >> 1) ^ if x & 1 != 0 { 0xedb88320u32 } else { 0 };
            j += 1;
        }
        tab[i] = x;
        i += 1;
    }
    tab
}

fn crc32(data: &[u8], tab: &[u32;256]) -> u32 {
    let mut c = 0xffffffffu32;
    let mut i = 0;
    while i < data.len() {
        c = (c >> 8) ^ tab[((c as u8) ^ data[i]) as usize];
        i += 1;
    }
    !c
}

struct Index {
    names: Range<usize>,
    crcs: Range<usize>,
    by_off: Vec<(usize,usize)>,
    by_oid: Vec<usize>,
}

fn index(idx: &[u8], pack: &[u8]) -> Option<Index> {
    if idx.len() < 1072 || idx.len() > MAX_IDX ||
       pack.len() < 32 || pack.len() > MAX_PACK { return None; }
    if &idx[..4] != b"\xfftOc" || be32(idx,4)? != 2 ||
       &pack[..4] != b"PACK" || be32(pack,4)? != 2 { return None; }
    let n = be32(idx,1028)?;
    if n > MAX_ENTRIES || n != be32(pack,8)? { return None; }
    let idx_end = idx.len()-40;
    let pack_end = pack.len()-20;
    let names_at = 1032;
    let crc_at = names_at+n*20;
    let off_at = crc_at+n*4;
    let large_at = off_at+n*4;
    if large_at > idx_end || (idx_end-large_at)%8 != 0 ||
       (idx_end-large_at)/8 > n { return None; }
    let expected_pack_sha = &pack[pack_end..];
    if &idx[idx_end..idx_end+20] != expected_pack_sha { return None; }
    sha_matches(pack.get(..pack_end)?,expected_pack_sha)?;
    sha_matches(&idx[..idx_end+20],&idx[idx_end+20..])?;
    let names = &idx[names_at..crc_at];
    let mut histogram = [0usize;256];
    let mut order = Vec::with_capacity(n);
    let mut large_seen = BTreeSet::new();
    let mut i = 0;
    while i < n {
        if i > 0 && names[(i-1)*20..i*20] >= names[i*20..i*20+20] { return None; }
        histogram[names[i*20] as usize] += 1;
        let raw = be32(idx,off_at+i*4)?;
        let off = if raw & 0x80000000 != 0 {
            let slot = raw & 0x7fffffff;
            if slot >= (idx_end-large_at)/8 || !large_seen.insert(slot) { return None; }
            let at = large_at+slot*8;
            // Under MAX_PACK, a real upper word would be out of range.
            if be32(idx,at)? != 0 { return None; }
            be32(idx,at+4)?
        } else { raw };
        if off < 12 || off >= pack_end { return None; }
        order.push((off,i));
        i += 1;
    }
    if large_seen.len() != (idx_end-large_at)/8 { return None; }
    let mut sum = 0;
    i = 0;
    while i < 256 {
        sum += histogram[i];
        if sum != be32(idx,8+i*4)? { return None; }
        i += 1;
    }
    order.sort_unstable();
    if (n == 0 && pack_end != 12) || (n > 0 && order[0].0 != 12) { return None; }
    let mut by_oid = vec![0usize;n];
    i = 0;
    while i < n {
        if i > 0 && order[i-1].0 == order[i].0 { return None; }
        by_oid[order[i].1] = i;
        i += 1;
    }
    Some(Index { names: names_at..crc_at, crcs: crc_at..off_at, by_off: order, by_oid })
}

fn find_oid(index: &Index, names: &[u8], name: &[u8]) -> Option<usize> {
    if name.len() != 20 { return None; }
    let mut low = 0;
    let mut high = index.by_oid.len();
    while low < high {
        let mid = low + (high-low)/2;
        let hit = &names[mid*20..mid*20+20];
        if hit < name { low = mid+1; }
        else if hit > name { high = mid; }
        else { return Some(index.by_oid[mid]); }
    }
    None
}

fn find_offset(index: &Index, off: usize) -> Option<usize> {
    let mut low = 0;
    let mut high = index.by_off.len();
    while low < high {
        let mid = low + (high-low)/2;
        let hit = index.by_off[mid].0;
        if hit < off { low = mid+1; }
        else if hit > off { high = mid; }
        else { return Some(mid); }
    }
    None
}

fn octet(data: &[u8], pos: &mut usize) -> Option<usize> {
    let p = *pos;
    if p >= data.len() { return None; }
    *pos += 1;
    Some(data[p] as usize)
}

// Bound shifts before taking another chunk. No signed or wrapping arithmetic.
fn var_tail(data: &[u8], pos: &mut usize, mut c: usize, mut n: usize, mut shift: usize) -> Option<usize> {
    while c & 128 != 0 {
        if shift > 25 { return None; }
        c = octet(data,pos)?;
        n |= (c & 127) << shift;
        shift += 7;
    }
    if n > MAX_OBJECT { return None; }
    Some(n)
}

fn offset_distance(data: &[u8], pos: &mut usize, limit: usize) -> Option<usize> {
    let mut c = octet(data,pos)?;
    let mut n = c & 127;
    while c & 128 != 0 {
        if n >= limit/128 { return None; }
        c = octet(data,pos)?;
        n = (n+1)*128 + (c&127);
    }
    if n == 0 || n > limit { return None; }
    Some(n)
}

fn append(out: &mut Vec<u8>, src: &[u8]) {
    let mut i = 0;
    while i < src.len() { out.push(src[i]); i += 1; }
}

fn object_id(kind: u8, data: &[u8]) -> Option<Vec<u8>> {
    let prefix = if kind == 1 { &b"commit "[..] } else if kind == 2 { &b"tree "[..] }
                 else if kind == 3 { &b"blob "[..] } else if kind == 4 { &b"tag "[..] }
                 else { return None; };
    let mut canonical = Vec::with_capacity(data.len()+24);
    append(&mut canonical,prefix);
    let mut decimal = [0u8;20];
    let mut n = data.len();
    let mut end = 20;
    loop {
        end -= 1;
        decimal[end] = 48+(n%10) as u8;
        n /= 10;
        if n == 0 { break; }
    }
    append(&mut canonical,&decimal[end..]);
    canonical.push(0);
    append(&mut canonical,data);
    let out = oid::packet(&canonical)?;
    Some(out[1..].to_vec())
}

fn object_name(kind: u8, data: &[u8], expected: &[u8]) -> Option<()> {
    if &object_id(kind,data)?[..] != expected { return None; }
    Some(())
}

fn apply_delta(delta: &[u8], base: &[u8], budget: &mut usize) -> Option<Vec<u8>> {
    let mut p = 0;
    let c = octet(delta,&mut p)?;
    let old_len = var_tail(delta,&mut p,c,c&127,7)?;
    let c = octet(delta,&mut p)?;
    let new_len = var_tail(delta,&mut p,c,c&127,7)?;
    if old_len != base.len() || new_len > *budget { return None; }
    *budget -= new_len;
    let mut out = Vec::with_capacity(new_len);
    while p < delta.len() {
        let op = octet(delta,&mut p)?;
        if op == 0 { return None; }
        if op & 128 == 0 {
            if op > delta.len()-p || op > new_len-out.len() { return None; }
            append(&mut out,&delta[p..p+op]);
            p += op;
        } else {
            let mut off = 0;
            let mut len = 0;
            let mut j = 0;
            while j < 7 {
                if op & (1<<j) != 0 {
                    let x = octet(delta,&mut p)?;
                    if j < 4 { off |= x << (8*j); }
                    else { len |= x << (8*(j-4)); }
                }
                j += 1;
            }
            if len == 0 { len = 65536; }
            if off > base.len() || len > base.len()-off || len > new_len-out.len() {
                return None;
            }
            append(&mut out,&base[off..off+len]);
        }
    }
    if out.len() != new_len { return None; }
    Some(out)
}

// Returns the Git type number (1 commit, 2 tree, 3 blob, 4 tag) and raw body.
pub fn read(idx: &[u8], pack: &[u8], name: &[u8]) -> Option<(u8,Vec<u8>)> {
    let index = index(idx,pack)?;
    read_indexed(&index, idx, pack, &crc_table(), name, &Cell::new(usize::MAX))
}

/// Owns the exact immutable bytes verified at open. Share an operation's
/// work budget across reads and pairs. Object contents are still checked
/// against the CRC and every SHA-1 ID in the resolved delta chain.
pub struct VerifiedPack {
    index: Index,
    idx: Vec<u8>,
    pack: Vec<u8>,
    crc: [u32; 256],
}

impl VerifiedPack {
    pub fn open(idx: Vec<u8>, pack: Vec<u8>) -> Option<Self> {
        let index = index(&idx, &pack)?;
        let mut names = idx[index.names.clone()].chunks_exact(20);
        if names.next().is_some_and(|id| id == [0; 20]) { return None; }
        Some(Self { index, idx, pack, crc: crc_table() })
    }

    pub fn count(&self) -> usize { self.index.by_oid.len() }

    pub fn byte_len(&self) -> usize { self.idx.len() + self.pack.len() }

    pub fn contains(&self, name: &[u8; 20]) -> bool {
        find_oid(&self.index, &self.idx[self.index.names.clone()], name).is_some()
    }

    pub fn read(&self, name: &[u8; 20], work: &Cell<usize>) -> Option<(u8, Vec<u8>)> {
        read_indexed(&self.index, &self.idx, &self.pack, &self.crc, name, work)
    }
}

fn read_indexed(index: &Index, idx: &[u8], pack: &[u8], table: &[u32; 256],
                name: &[u8], work: &Cell<usize>) -> Option<(u8, Vec<u8>)> {
    let names = &idx[index.names.clone()];
    let crcs = &idx[index.crcs.clone()];
    let mut n = find_oid(index, names, name)?;
    let mut seen = BTreeSet::new();
    let mut deltas = Vec::new();
    let mut budget = MAX_CHAIN_BYTES;
    let (kind,mut body) = loop {
        if seen.len() >= MAX_CHAIN || !seen.insert(n) { return None; }
        let (off,id) = index.by_off[n];
        let end = if n+1 < index.by_off.len() { index.by_off[n+1].0 } else { pack.len()-20 };
        let entry = &pack[off..end];
        work.set(work.get().checked_sub(entry.len())?);
        if crc32(entry,table) as usize != be32(crcs,id*4)? { return None; }
        let mut p = 0;
        let c = octet(entry,&mut p)?;
        let kind = ((c >> 4) & 7) as u8;
        let size = var_tail(entry,&mut p,c,c&15,4)?;
        let base = if kind == 6 {
            let distance = offset_distance(entry,&mut p,MAX_PACK)?;
            if distance > off { return None; }
            Some(find_offset(index,off-distance)?)
        } else if kind == 7 {
            if entry.len()-p < 20 { return None; }
            let target = find_oid(index,names,&entry[p..p+20])?;
            p += 20;
            Some(target)
        } else {
            if kind < 1 || kind > 4 { return None; }
            None
        };
        if size > budget { return None; }
        work.set(work.get().checked_sub(size)?);
        let raw = zlib::decode_bounded(&entry[p..],size)?;
        if raw.len() != size { return None; }
        budget -= size;
        match base {
            Some(target) => {
                deltas.push((id,raw));
                n = target;
            }
            None => {
                object_name(kind,&raw,&names[id*20..id*20+20])?;
                break (kind,raw);
            }
        }
    };
    loop {
        match deltas.pop() {
            Some((id,delta)) => {
                let before = budget;
                body = apply_delta(&delta,&body,&mut budget)?;
                work.set(work.get().checked_sub(before-budget)?);
                object_name(kind,&body,&names[id*20..id*20+20])?;
            }
            None => { break; }
        }
    }
    Some((kind,body))
}

use std::collections::BTreeMap;

struct IngestNode {
    off: usize,
    crc: u32,
    kind: u8,
    depth: usize,
    bytes: Option<Vec<u8>>,
    waiting: Vec<usize>,
}

fn unlock(nodes: &mut [IngestNode], ready: &mut Vec<usize>, budget: &mut usize,
          kind: u8, base: &[u8], depth: usize, child: usize) -> Option<()> {
    let node = nodes.get_mut(child)?;
    let program = node.bytes.take()?;
    if depth >= MAX_CHAIN || node.depth != 0 { return None; }
    let body = apply_delta(&program,base,budget)?;
    node.bytes = Some(body);
    node.kind = kind;
    node.depth = depth + 1;
    ready.push(child);
    Some(())
}

fn write_word(out: &mut Vec<u8>, n: u32) {
    out.push((n >> 24) as u8);
    out.push((n >> 16) as u8);
    out.push((n >> 8) as u8);
    out.push(n as u8);
}

type Id = [u8; 20];
type Entries = BTreeMap<Id, (usize, u32)>;

fn ingest<'a>(pack: &[u8], max_count: usize, max_bytes:usize, mut budget:usize, mut check: impl FnMut() -> Option<()>,
              mut external: impl FnMut(&Id) -> Option<(u8, &'a [u8])>,
              mut consume: impl FnMut(Id, u8, Vec<u8>) -> Option<()>) -> Option<Entries> {
    if pack.len() < 32 || pack.len() > max_bytes || &pack[..4] != b"PACK" || be32(pack,4)? != 2 {
        return None;
    }
    let n = be32(pack,8)?;
    let end = pack.len()-20;
    // At least one type/size byte plus an eight-byte zlib member per entry.
    if n > max_count || n > (end-12)/9 { return None; }
    sha_matches(&pack[..end],&pack[end..])?;
    let mut nodes: Vec<IngestNode> = Vec::with_capacity(n);
    let mut offsets = BTreeMap::new();
    let mut refs: BTreeMap<Id,Vec<usize>> = BTreeMap::new();
    let mut ready = Vec::new();
    let table = crc_table();
    let mut start = 12;
    let mut i = 0;
    while i < n {
        check()?;
        let data = &pack[start..end];
        let mut p = 0;
        let c = octet(data,&mut p)?;
        let kind = ((c >> 4) & 7) as u8;
        let size = var_tail(data,&mut p,c,c&15,4)?;
        if kind == 6 {
            let distance = offset_distance(data,&mut p,max_bytes)?;
            if distance > start { return None; }
            let base: usize = *offsets.get(&(start-distance))?;
            nodes[base].waiting.push(i);
        } else if kind == 7 {
            if data.len()-p < 20 { return None; }
            let key: Id = data[p..p+20].try_into().ok()?;
            p += 20;
            refs.entry(key).or_default().push(i);
        } else if kind < 1 || kind > 4 {
            return None;
        } else {
            ready.push(i);
        }
        if size > budget { return None; }
        // The remainder may contain many more entries than the maximum
        // compressed length of this one object. Keep the member bound local.
        let member=&data[p..];
        let (payload,used) = zlib::member(&member[..member.len().min(zlib::MAX_ZLIB)],size)?;
        if payload.len() != size { return None; }
        budget -= size;
        let total = p+used;
        offsets.insert(start,i);
        nodes.push(IngestNode { off:start, crc:crc32(&data[..total],&table), kind,
            bytes:Some(payload), depth:if kind < 5 { 1 } else { 0 }, waiting:Vec::new() });
        start += total;
        i += 1;
    }
    if start != end { return None; }

    let mut entries = Entries::new();
    let mut tried_external = false;
    loop {
        check()?;
        let Some(node) = ready.pop() else {
            if tried_external || refs.is_empty() { break; }
            // After resolving all known in-pack bases, try each remaining
            // name once against the caller's verified pre-push closure.
            tried_external = true;
            let available = refs.keys().filter_map(|id| {
                external(id).map(|(kind, body)| (*id, kind, body))
            }).collect::<Vec<_>>();
            for (id, kind, body) in available {
                check()?;
                if object_id(kind,body)?.as_slice()!=id { return None; }
                for child in refs.remove(&id)? {
                    check()?;
                    unlock(&mut nodes,&mut ready,&mut budget,kind,body,1,child)?;
                }
            }
            continue;
        };
        let kind = nodes[node].kind;
        let depth = nodes[node].depth;
        let body = nodes[node].bytes.take()?;
        let name: Id = object_id(kind,&body)?.try_into().ok()?;
        if entries.contains_key(&name) { return None; }
        for child in std::mem::take(&mut nodes[node].waiting) {
            check()?;
            unlock(&mut nodes,&mut ready,&mut budget,kind,&body,depth,child)?;
        }
        if let Some(waiting) = refs.remove(&name) {
            for child in waiting {
                check()?;
                unlock(&mut nodes,&mut ready,&mut budget,kind,&body,depth,child)?;
            }
        }
        entries.insert(name,(nodes[node].off,nodes[node].crc));
        consume(name, kind, body)?;
    }
    if entries.len() != n || refs.len() != 0 { return None; }
    Some(entries)
}

/// Decode a receive pack once. A REF_DELTA may refer to an external object
/// only when supplied by the already verified reachable Git closure.
pub fn receive<'a>(pack: &[u8], until: Instant,
                   load_base: impl FnMut(&Id) -> Option<(u8, &'a [u8])>)
    -> Option<BTreeMap<Id, (u8, Vec<u8>)>>
{
    use crate::ordinary_limits::{body_limit, GRAPH_OBJECTS, GRAPH_BYTES};
    let mut decoded = BTreeMap::new();
    let mut used = 0;
    // Charge both delta programs and reconstructed objects. The final set
    // of reachable objects has its own, smaller aggregate byte limit.
    ingest(pack, GRAPH_OBJECTS, crate::ordinary_limits::INCOMING_PACK, 2*GRAPH_BYTES,
        || (Instant::now() < until).then_some(()), load_base,
        |name, kind, body| {
            let label = match kind { 1=>b"commit".as_slice(), 2=>b"tree", 3=>b"blob", _=>return None };
            if name == [0; 20] || body.len() > body_limit(label) { return None; }
            used += body.len();
            if used > GRAPH_BYTES { return None; }
            decoded.insert(name, (kind, body));
            Some(())
        })?;
    Some(decoded)
}

// Validate all entries in a complete SHA-1 PACK v2 before emitting an IDX v2.
// No index is returned on partial output, unsupported input or thin packs.
pub fn index_packet(pack: &[u8]) -> Option<Vec<u8>> {
    let entries = ingest(pack, MAX_ENTRIES, MAX_PACK, MAX_CHAIN_BYTES, || Some(()), |_| None, |_,_,_| Some(()))?;
    let n = entries.len();
    let end = pack.len()-20;

    let mut fan = [0u32;256];
    let mut ids = Vec::with_capacity(n*20);
    let mut crcs = Vec::with_capacity(n*4);
    let mut offsets = Vec::with_capacity(n*4);
    for (name,(off,crc)) in entries {
        fan[name[0] as usize] += 1;
        append(&mut ids,&name);
        write_word(&mut crcs,crc);
        // MAX_PACK < 2^31, so generated indices need no 64-bit slots.
        write_word(&mut offsets,off as u32);
    }
    let idx_size = 1072 + n*28;
    if idx_size > MAX_IDX { return None; }
    let mut out = Vec::with_capacity(idx_size);
    append(&mut out,b"\xfftOc");
    write_word(&mut out,2);
    let mut acc = 0;
    for count in fan {
        acc += count;
        write_word(&mut out,acc);
    }
    append(&mut out,&ids);
    append(&mut out,&crcs);
    append(&mut out,&offsets);
    append(&mut out,&pack[end..]);
    let idx_hash = oid::packet(&out)?;
    append(&mut out,&idx_hash[1..]);
    Some(out)
}

pub fn names(idx:&[u8],pack:&[u8])->Option<Vec<u8>> {
    let checked=index(idx,pack)?;
    Some(idx[checked.names].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn receive_requires_a_verified_external_delta_base() {
        let base = b"base text";
        let base_id: Id = object_id(3, base).unwrap().try_into().unwrap();
        let delta = [9, 8, 0x90, 4, 4, b' ', b'n', b'e', b'w'];
        let mut pack = b"PACK\0\0\0\x02\0\0\0\x01".to_vec();
        pack.push(0x70 | delta.len() as u8);
        pack.extend_from_slice(&base_id);
        pack.extend(zlib::encode(&delta).unwrap());
        pack.extend_from_slice(&oid::digest_bytes(&pack));

        let deadline = Instant::now() + Duration::from_secs(2);
        let decoded = receive(&pack, deadline, |id| {
            (*id == base_id).then_some((3, base.as_slice()))
        }).unwrap();
        let new_id: Id = object_id(3, b"base new").unwrap().try_into().unwrap();
        assert_eq!(decoded, BTreeMap::from([(new_id, (3, b"base new".to_vec()))]));
        assert!(receive(&pack, deadline, |_| None).is_none());
        assert!(receive(&pack, deadline, |_| Some((3, b"fake data"))).is_none());
        assert!(index_packet(&pack).is_none());
    }

    #[test]
    fn verified_pack_reuses_its_index_and_charges_each_lookup() {
        let bytes = b"blob 5\0wrote";
        let mut wire = 1u32.to_be_bytes().to_vec();
        wire.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        wire.extend_from_slice(bytes);
        let pack = crate::pack_writer::write(&wire).unwrap();
        let idx = index_packet(&pack).unwrap();
        let saved = VerifiedPack::open(idx, pack).unwrap();
        let id = oid::digest_bytes(bytes);
        assert_eq!(saved.count(), 1);
        assert!(saved.contains(&id));
        let work = Cell::new(32);
        assert_eq!(saved.read(&id, &work), Some((3, b"wrote".to_vec())));
        assert!(work.get() < 32);
        assert!(saved.read(&id, &work).is_none());
    }
}
