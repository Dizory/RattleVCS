//! Read-only wire adapter for the pilot's optional native browser helpers.
//! The modules below are the same sources as the Rattle guests. This adapter
//! targets rustc on hosts without a native Rattle backend, notably AArch64.
//! Never use it to receive, publish, or modify objects.
#![forbid(unsafe_code)]

#[allow(dead_code)]
mod graph_links;
mod oid;
mod packed_refs;
mod refs;
#[allow(dead_code)]
mod zlib;

use std::io::{self, Read, Write};

const MAX: usize = 16 * 1024 * 1024;

// Host primitives required by the shared decoders in object.rs.
fn starts(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes.starts_with(prefix)
}

fn add(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend_from_slice(bytes);
}

fn hex_id(id: &[u8]) -> bool {
    id.len() == 40
        && id.iter().any(|b| *b != b'0')
        && id.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn newline(bytes: &[u8], from: usize) -> usize {
    bytes[from..]
        .iter()
        .position(|b| *b == b'\n')
        .map_or(bytes.len(), |offset| from + offset)
}

fn main() -> io::Result<()> {
    let mut request = Vec::new();
    io::stdin()
        .take((zlib::MAX_ZLIB + 2) as u64)
        .read_to_end(&mut request)?;
    let mut out = io::stdout().lock();
    let result = match request.split_first() {
        Some((b'D', body)) if body.len() <= zlib::MAX_ZLIB => {
            if let Some(raw) = zlib::decode(body) {
                out.write_all(b"+")?;
                return out.write_all(&raw);
            }
            None
        }
        Some((b'H', body)) if body.len() <= MAX => oid::packet(body),
        Some((b'L', body)) => graph_links::packet(body),
        Some((b'F', body)) if body.len() < MAX + 40 => packed_refs::parse(body),
        _ => None,
    };
    out.write_all(result.as_deref().unwrap_or(b"-"))
}
