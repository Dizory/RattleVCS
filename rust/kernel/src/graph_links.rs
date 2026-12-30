// Canonical graph object parser shared by validation and both local and
// receive-pack readers. No traversal, disk access or object existence queries.
use std::collections::BTreeSet;

const MAX_TREE_ENTRIES: usize = 100000;
const MAX_COMMIT_HEADER: usize = 65536;
const MAX_PARENTS: usize = 16;

pub fn name_ok(n: &[u8]) -> bool {
    if n.len() == 0 || n.len() > 255 || n == b"." || n == b".." { return false; }
    if n.len() == 4 && n[0] == b'.' && (n[1]|32) == b'g'
        && (n[2]|32) == b'i' && (n[3]|32) == b't' {
        return false;
    }
    let mut i = 0;
    while i < n.len() {
        let c = n[i];
        if c < 32 || c == 127 || c == b'/' || c == b'\\' { return false; }
        i += 1;
    }
    true
}

fn write_u32(o: &mut Vec<u8>, n: usize) {
    o.push((n >> 24) as u8);
    o.push((n >> 16) as u8);
    o.push((n >> 8) as u8);
    o.push(n as u8);
}

fn tree_scan(d: &[u8], out: &mut Vec<u8>, emit: bool) -> Option<usize> {
    let mut names = BTreeSet::new();
    let mut i = 0;
    let mut count = 0;
    let mut previous: &[u8] = b"";
    let mut prev_dir = false;
    while i < d.len() {
        if count == MAX_TREE_ENTRIES { return None; }
        let mode = if super::starts(&d[i..], b"40000 ") { i+=6; 0 }
            else if super::starts(&d[i..], b"100644 ") { i+=7; 1 }
            else if super::starts(&d[i..], b"100755 ") { i+=7; 2 }
            else { return None; };
        let start = i;
        while i < d.len() && d[i] != 0 && i - start <= 255 { i += 1; }
        if d.len() - i < 21 || i - start > 255 { return None; }
        let name = &d[start..i];
        if !name_ok(name) || !names.insert(name) { return None; }
        let dir = mode == 0;
        if count != 0 {
            let mut j = 0;
            while j < previous.len() && j < name.len() && previous[j] == name[j] { j += 1; }
            let p = if j < previous.len() { previous[j] } else if prev_dir { b'/' } else { 0 };
            let c = if j < name.len() { name[j] } else if dir { b'/' } else { 0 };
            if p >= c { return None; }
        }
        let oid = &d[i+1..i+21];
        let mut j = 0;
        while j < 20 && oid[j] == 0 { j += 1; }
        if j == 20 { return None; }
        if emit {
            out.push(mode);
            out.push(name.len() as u8);
            super::add(out,name);
            super::add(out,oid);
        }
        count += 1;
        previous = name;
        prev_dir = dir;
        i += 21;
    }
    Some(count)
}

pub fn tree_ok(d: &[u8]) -> bool {
    tree_scan(d,&mut Vec::new(),false).is_some()
}

fn nibble(x: u8) -> u8 {
    if x <= b'9' { x - b'0' } else { x - b'a' + 10 }
}

fn add_oid(o: &mut Vec<u8>, s: &[u8]) {
    let mut i = 0;
    while i < 40 {
        o.push((nibble(s[i]) << 4) | nibble(s[i+1]));
        i += 2;
    }
}

// Commit identities stay opaque: format checks require nonempty author and
// committer rows without embedded NUL, not a signature or identity proof.
fn identity_end(d: &[u8], i: usize, prefix: &[u8]) -> Option<usize> {
    if !super::starts(&d[i..],prefix) { return None; }
    let first = i + prefix.len();
    let mut at = first;
    while at < d.len() && at <= MAX_COMMIT_HEADER {
        if d[at] == b'\n' {
            if at == first { return None; }
            return Some(at);
        }
        if d[at] == 0 { return None; }
        at += 1;
    }
    None
}

// Optional Git headers (including gpgsig and mergetag continuation rows)
// are opaque object bytes. Only the leading tree and parents are links.
fn message_offset(d: &[u8], mut at: usize) -> Option<usize> {
    let mut have_header = false;
    while at <= MAX_COMMIT_HEADER {
        let rest = d.get(at..d.len().min(MAX_COMMIT_HEADER + 1))?;
        let end = rest.iter().position(|&b| b == b'\n')?;
        let row = &rest[..end];
        at += end + 1;
        if row.is_empty() { return Some(at); }
        if row.contains(&0) { return None; }
        if row[0] == b' ' {
            if !have_header { return None; }
            continue;
        }
        let boundary = row.iter().position(|&b| b == b' ')?;
        let key = &row[..boundary];
        if key.is_empty() || matches!(key, b"tree"|b"parent"|b"author"|b"committer") ||
            !key.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-') { return None; }
        have_header = true;
    }
    None
}

fn commit_scan(d: &[u8], out: &mut Vec<u8>, emit: bool) -> Option<()> {
    if d.len() < 46 || !super::starts(d,b"tree ") || d[45] != b'\n'
        || !super::hex_id(&d[5..45]) {
        return None;
    }
    let mut i = 46;
    let mut count = 0;
    while super::starts(&d[i..],b"parent ") {
        if count == MAX_PARENTS || d.len() - i < 48 || d[i+47] != b'\n'
            || !super::hex_id(&d[i+7..i+47]) {
            return None;
        }
        let mut prev = 46;
        while prev < i {
            if &d[prev+7..prev+47] == &d[i+7..i+47] { return None; }
            prev += 48;
        }
        count += 1;
        i += 48;
    }
    let a = identity_end(d,i,b"author ")?;
    let c = identity_end(d,a+1,b"committer ")?;
    let start = message_offset(d,c+1)?;
    if emit {
        write_u32(out,start);
        out.push(count as u8);
        add_oid(out,&d[5..45]);
        i = 46;
        let mut p = 0;
        while p < count {
            add_oid(out,&d[i+7..i+47]);
            i += 48;
            p += 1;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_and_encoded_commits_keep_their_true_message_offset() {
        let leading=b"Ctree 0123456789abcdef0123456789abcdef01234567\nauthor QA <qa@example.org> 1 +0000\ncommitter QA <qa@example.org> 1 +0000\n";
        let input=[leading.as_slice(), b"encoding UTF-8\ngpgsig -----BEGIN PGP SIGNATURE-----\n opaque\n -----END PGP SIGNATURE-----\n\nMessage\n"].concat();
        let output=packet(&input).unwrap();
        let start=u32::from_be_bytes(output[1..5].try_into().unwrap()) as usize;
        assert_eq!(&input[start+1..],b"Message\n");
        for invalid in [b" detached\n\nm".as_slice(), b"parent forged\n\nm", b"gpgsig x\0y\n\nm", b"gpgsig unterminated"] {
            assert!(packet(&[leading.as_slice(),invalid].concat()).is_none());
        }
    }
}

pub fn commit_ok(d: &[u8]) -> bool {
    commit_scan(d,&mut Vec::new(),false).is_some()
}

// L{C,T}<body>:
//   C -> '+' + BE u32 message offset + u8 parent count + raw tree + raw parents
//   T -> '+' + BE u32 entry count + [{u8 mode, u8 name len, name, raw OID}...]
// Mode 0 = tree, 1 = regular blob, 2 = executable blob.
pub fn packet(d: &[u8]) -> Option<Vec<u8>> {
    if d.len() == 0 || d.len() - 1 > super::MAX { return None; }
    let mut out = Vec::new();
    out.push(b'+');
    if d[0] == b'C' {
        commit_scan(&d[1..],&mut out,true)?;
    } else if d[0] == b'T' {
        write_u32(&mut out,0);
        let count = tree_scan(&d[1..],&mut out,true)?;
        out[1] = (count >> 24) as u8;
        out[2] = (count >> 16) as u8;
        out[3] = (count >> 8) as u8;
        out[4] = count as u8;
    } else { return None; }
    Some(out)
}
