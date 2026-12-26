// Parse Git's SHA-1 packed-refs file. Non-branch refs and peel records are
// validated but deliberately not exposed by this CLI.
use std::collections::BTreeSet;

const MAX_REFS: usize = 100000;
const MAX_NAME: usize = 1024;
const MAX_BYTES: usize = 16 * 1024 * 1024 - 1;

fn refname_ok(name: &[u8]) -> bool {
    if name.len() < 7 || name.len() > MAX_NAME || !super::starts(name,b"refs/")
        || name[name.len()-1] == b'.' {
        return false;
    }
    let mut i = 0;
    let mut start = 0;
    let mut slashes = 0;
    while i <= name.len() {
        if i == name.len() || name[i] == b'/' {
            if i == start || name[start] == b'.'
                || (i - start >= 5 && &name[i-5..i] == b".lock") {
                return false;
            }
            if i < name.len() { slashes += 1; }
            start = i + 1;
        } else {
            let b = name[i];
            if b <= 32 || b == 127 || b == b'~' || b == b'^' || b == b':'
                || b == b'?' || b == b'*' || b == b'[' || b == b'\\' {
                return false;
            }
            if i > start && ((b == b'.' && name[i-1] == b'.')
                || (b == b'{' && name[i-1] == b'@')) {
                return false;
            }
        }
        i += 1;
    }
    slashes >= 2
}

// F<raw file> -> '+' + repeated "<oid> <local-branch>\n", in file order.
// File need not claim or be sorted. All input lines must end in LF.
pub fn parse(d: &[u8]) -> Option<Vec<u8>> {
    parse_with(d, |branch| super::refs::local(branch).is_some())
}

/// Parse the same packed-refs format with a caller's local branch policy.
/// The legacy packet parser above retains its original namespace.
pub fn parse_with(d: &[u8], valid_branch: impl Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
    if d.len() > MAX_BYTES { return None; }
    let mut result = Vec::new();
    result.push(b'+');
    let mut seen = BTreeSet::new();
    let mut i = 0;
    let mut may_peel = false;
    while i < d.len() {
        let start = i;
        i = super::newline(d, i);
        if i == d.len() || i == start || i - start > 41 + MAX_NAME {
            return None;
        }
        let line = &d[start..i];
        i += 1;
        if line[0] == b'#' {
            let mut j = 1;
            while j < line.len() {
                if line[j] < 32 || line[j] == 127 { return None; }
                j += 1;
            }
            may_peel = false;
        } else if line[0] == b'^' {
            if !may_peel || !super::hex_id(&line[1..]) { return None; }
            may_peel = false;
        } else {
            if line.len() < 42 || line[40] != b' ' || !super::hex_id(&line[..40]) {
                return None;
            }
            let name = &line[41..];
            if !refname_ok(name) || seen.len() >= MAX_REFS || !seen.insert(name) {
                return None;
            }
            if super::starts(name,b"refs/heads/") {
                let branch = &name[11..];
                if !valid_branch(branch) {
                    // Omitting an unsupported branch could hide a collision.
                    return None;
                }
                super::add(&mut result, &line[..41]);
                super::add(&mut result, branch);
                result.push(b'\n');
            }
            may_peel = true;
        }
    }
    Some(result)
}
