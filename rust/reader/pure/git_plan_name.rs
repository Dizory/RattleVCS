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

