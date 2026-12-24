const MAX_NAME: usize = 192;
const MAX_COMPONENT: usize = 64;
const MAX_DEPTH: usize = 8;
fn alnum(b: u8) -> bool {
    (b >= b'0' && b <= b'9') || (b >= b'A' && b <= b'Z') || (b >= b'a' && b <= b'z')
}

pub fn good_short(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_NAME || name == b"HEAD" { return false; }
    let mut components = 1;
    let mut size = 0;
    for &b in name {
        if b == b'/' {
            if size == 0 || components == MAX_DEPTH { return false; }
            size = 0;
            components += 1;
        } else {
            if size == MAX_COMPONENT || (!alnum(b) && (size == 0 || (b != b'_' && b != b'-'))) {
                return false;
            }
            size += 1;
        }
    }
    size != 0
}

