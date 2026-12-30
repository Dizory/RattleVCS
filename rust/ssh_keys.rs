// SPDX-License-Identifier: MIT
//! Canonical public key shape used by account storage and the OpenSSH helper.
//! OpenSSH is responsible for authenticating signatures and negotiating keys.

pub const KEY_TYPE: &str = "ssh-ed25519";
pub const MAX_KEYS: usize = 16;
pub const MAX_REGISTRY: usize = 512;
pub const TABLE: &[u8] = b"CREATE TABLE IF NOT EXISTS ws.ssh_keys (
 id TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE,
 public_key TEXT NOT NULL UNIQUE, label TEXT NOT NULL, created INTEGER NOT NULL CHECK(created>=0)
) STRICT";

pub struct PublicKey<'a> {
    pub encoded: &'a str,
    pub blob: [u8; 51],
}

pub fn id(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn parse(input: &str) -> Option<PublicKey<'_>> {
    let input = input.trim();
    if input.len() > 512 || input.chars().any(|c| c.is_control() && c != '\t') {
        return None;
    }
    let mut fields = input.split_ascii_whitespace();
    if fields.next()? != KEY_TYPE {
        return None;
    }
    let encoded = fields.next()?;
    if encoded.len() != 68 {
        return None;
    }
    let mut blob = [0; 51];
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (input, output) in encoded.as_bytes().chunks_exact(4).zip(blob.chunks_exact_mut(3)) {
        let value = input.iter().try_fold(0u32, |value, byte| {
            let digit = alphabet.iter().position(|candidate| candidate == byte)?;
            Some((value << 6) | digit as u32)
        })?;
        output.copy_from_slice(&value.to_be_bytes()[1..]);
    }
    if blob[..19] != *b"\0\0\0\x0bssh-ed25519\0\0\0\x20" {
        return None;
    }
    Some(PublicKey { encoded, blob })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_single_plain_ed25519_public_key_is_accepted() {
        let encoded = "AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
        let line = format!("{KEY_TYPE} {encoded} working copy");
        assert_eq!(parse(&line).unwrap().blob[19..], [1; 32]);
        assert!(parse(&format!("restrict,command=wrong {line}")).is_none());
        assert!(parse(&format!("{line}\n{line}")).is_none());
        assert!(parse(&format!("{KEY_TYPE} {encoded}=")).is_none());
    }
}
