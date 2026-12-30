// SPDX-License-Identifier: MIT
//! RFC 6238, 30-second periods and six digits (authenticator app profile).
//! The only plaintext provisioning key returned by this API is a fresh one.
use super::{random, seal, unseal, Clear, HMAC, P};
use std::path::Path;

unsafe extern "C" {
    fn EVP_sha1() -> P;
    fn CRYPTO_memcmp(a: *const u8, b: *const u8, count: usize) -> i32;
}
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub struct Provision {
    secret: Clear,
    pub sealed: String,
}
impl Provision {
    pub fn display_once(&self) -> &str {
        std::str::from_utf8(&self.secret.0).expect("base32")
    }
}

fn encode(key: &[u8]) -> Clear {
    let mut result = Vec::with_capacity(32);
    for chunk in key.chunks_exact(5) {
        let n = chunk.iter().fold(0u64, |acc, &c| acc << 8 | u64::from(c));
        for shift in (0..8).rev() {
            result.push(BASE32[((n >> (5 * shift)) & 31) as usize]);
        }
    }
    Clear(result)
}
fn decode(encoded: &[u8]) -> Option<Clear> {
    if encoded.len() != 32 {
        return None;
    }
    let mut key = Clear(Vec::with_capacity(20));
    for chunk in encoded.chunks_exact(8) {
        let mut n = 0u64;
        for c in chunk {
            n = n << 5 | BASE32.iter().position(|v| v == c)? as u64;
        }
        key.0.extend_from_slice(&n.to_be_bytes()[3..]);
    }
    Some(key)
}

pub fn provision(dir: &Path, create: bool, scope: &str) -> Option<Provision> {
    let mut raw = Clear(vec![0; 20]);
    random(&mut raw.0)?;
    let secret = encode(&raw.0);
    let sealed = seal(dir, create, scope, std::str::from_utf8(&secret.0).ok()?)?;
    Some(Provision { secret, sealed })
}

fn hotp(key: &[u8], counter: u64) -> Option<u32> {
    if key.len() != 20 {
        return None;
    }
    let mut hash = Clear(vec![0; 20]);
    let mut len = 0u32;
    let message = counter.to_be_bytes();
    // SAFETY: libcrypto consumes these fixed length buffers during HMAC.
    // SHA-1 produces 20 bytes and the output is disjoint from all inputs.
    unsafe {
        let algorithm = EVP_sha1();
        if algorithm.is_null()
            || HMAC(
                algorithm,
                key.as_ptr(),
                20,
                message.as_ptr(),
                8,
                hash.0.as_mut_ptr(),
                &mut len,
            )
            .is_null()
            || len != 20
        {
            return None;
        }
    }
    let at = (hash.0[19] & 15) as usize;
    Some(u32::from_be_bytes(hash.0[at..at + 4].try_into().ok()?) & 0x7fff_ffff)
}

fn step(key: &[u8], input: &[u8], now: i64, last: i64) -> Option<Option<i64>> {
    if input.len() != 6 || !input.iter().all(u8::is_ascii_digit) {
        return Some(None);
    }
    let supplied = input
        .iter()
        .fold(0u32, |n, ch| n * 10 + u32::from(ch - b'0'))
        .to_be_bytes();
    let mut matched = None;
    let current = now.checked_div(30)?;
    // Always check all periods. A code is consumed by advancing the stored
    // counter in the transaction that creates the session.
    for slot in [current - 1, current, current + 1] {
        let Ok(counter) = u64::try_from(slot) else {
            continue;
        };
        let expected = (hotp(key, counter)? % 1_000_000).to_be_bytes();
        // SAFETY: both arrays are initialized four-byte integers.
        let same = unsafe { CRYPTO_memcmp(supplied.as_ptr(), expected.as_ptr(), 4) } == 0;
        if same && slot > last {
            matched = Some(slot)
        }
    }
    Some(matched)
}

/// The caller must commit the result as its new replay watermark, or refuse.
pub fn verify(
    dir: &Path,
    scope: &str,
    sealed: &str,
    input: &[u8],
    now: i64,
    last: i64,
) -> Option<Option<i64>> {
    let secret = unseal(dir, scope, sealed)?;
    let key = decode(&secret.0)?;
    step(&key.0, input, now, last)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn published_vectors_and_replay_watermark() {
        // Public RFC 6238 Appendix B test material, with the six-digit
        // truncation also used by the interactive login.
        let key = b"12345678901234567890";
        let encoded = encode(key);
        assert_eq!(&encoded.0, b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(&decode(&encoded.0).unwrap().0, key);
        for (now, code) in [
            (59, 94287082u32),
            (1111111109, 7081804),
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
            (20000000000, 65353130),
        ] {
            let at = now / 30;
            assert_eq!(hotp(key, at as u64).unwrap() % 100_000_000, code);
            let otp = format!("{:06}", code % 1_000_000);
            for offset in [-30i64, 0, 30] {
                assert_eq!(
                    step(key, otp.as_bytes(), now + offset, at - 1),
                    Some(Some(at))
                );
            }
            assert_eq!(step(key, otp.as_bytes(), now, at), Some(None));
            assert_eq!(step(key, otp.as_bytes(), now + 60, -1), Some(None));
        }
    }
    #[test]
    fn provisioning_does_not_cross_scopes_or_instances() {
        use std::{fs, os::unix::fs::DirBuilderExt};
        let tmp = std::env::temp_dir().join(super::super::id().unwrap());
        fs::DirBuilder::new().mode(0o700).create(&tmp).unwrap();
        let data = provision(&tmp, true, "account/a/1").unwrap();
        let decoded = decode(data.display_once().as_bytes()).unwrap();
        let code = format!("{:06}", hotp(&decoded.0, 12).unwrap() % 1_000_000);
        assert_eq!(
            verify(&tmp, "account/a/1", &data.sealed, code.as_bytes(), 360, -1),
            Some(Some(12))
        );
        assert_eq!(
            verify(&tmp, "account/b/1", &data.sealed, code.as_bytes(), 360, -1),
            None
        );
        fs::remove_file(tmp.join(super::super::KEY_FILE)).unwrap();
        assert_eq!(
            verify(&tmp, "account/a/1", &data.sealed, code.as_bytes(), 360, -1),
            None
        );
        fs::remove_dir(tmp).unwrap();
    }
}
