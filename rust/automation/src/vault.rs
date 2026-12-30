// SPDX-License-Identifier: MIT
//! Use libcrypto EVP authenticated encryption with a per-installation key.
//! The web application exposes only secret names and revision numbers. Neither
//! plaintext nor the wrapping key is stored in either SQLite database.
use std::{
    ffi::c_void,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    ptr,
};
type P = *mut c_void;
pub mod totp;
const KEY_FILE: &str = ".rv-workspace-key-v1";
const GET_TAG: i32 = 0x10;
const SET_TAG: i32 = 0x11;
#[cfg(target_arch = "aarch64")]
const NOFOLLOW: i32 = 0o100000;
#[cfg(target_arch = "x86_64")]
const NOFOLLOW: i32 = 0o400000;
#[link(name = "crypto")]
unsafe extern "C" {
    fn RAND_bytes(buf: *mut u8, len: i32) -> i32;
    fn OPENSSL_cleanse(ptr: P, len: usize);
    fn EVP_CIPHER_CTX_new() -> P;
    fn EVP_CIPHER_CTX_free(ctx: P);
    fn EVP_aes_256_gcm() -> P;
    fn EVP_CIPHER_CTX_ctrl(ctx: P, operation: i32, count: i32, tag: P) -> i32;
    fn EVP_CipherInit_ex(
        ctx: P,
        cipher: P,
        engine: P,
        key: *const u8,
        iv: *const u8,
        enc: i32,
    ) -> i32;
    fn EVP_CipherUpdate(
        ctx: P,
        output: *mut u8,
        len: *mut i32,
        input: *const u8,
        bytes: i32,
    ) -> i32;
    fn EVP_CipherFinal_ex(ctx: P, output: *mut u8, len: *mut i32) -> i32;
    fn EVP_sha256() -> P;
    fn HMAC(
        md: P,
        key: *const u8,
        key_len: i32,
        data: *const u8,
        data_len: usize,
        mac: *mut u8,
        len: *mut u32,
    ) -> *mut u8;
}
struct Key([u8; 32]);
struct Clear(Vec<u8>);
struct Ctx(P);
impl Drop for Ctx {
    fn drop(&mut self) {
        unsafe { EVP_CIPHER_CTX_free(self.0) }
    }
}
impl Drop for Key {
    fn drop(&mut self) {
        unsafe { OPENSSL_cleanse(self.0.as_mut_ptr().cast(), self.0.len()) }
    }
}
impl Drop for Clear {
    fn drop(&mut self) {
        unsafe { OPENSSL_cleanse(self.0.as_mut_ptr().cast(), self.0.len()) }
    }
}
fn random(bytes: &mut [u8]) -> Option<()> {
    (unsafe { RAND_bytes(bytes.as_mut_ptr(), bytes.len().try_into().ok()?) } == 1).then_some(())
}
pub fn id() -> Option<String> {
    let mut b = [0; 16];
    random(&mut b)?;
    Some(hex(&b))
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn unhex(data: &str) -> Option<Vec<u8>> {
    if data.len() % 2 != 0 || !data.bytes().all(|v| v.is_ascii_hexdigit()) {
        return None;
    }
    (0..data.len())
        .step_by(2)
        .map(|p| u8::from_str_radix(&data[p..p + 2], 16).ok())
        .collect()
}
fn key(dir: &Path, create: bool) -> Option<Key> {
    let parent = fs::symlink_metadata(dir).ok()?;
    if !parent.is_dir() || parent.mode() & 0o077 != 0 {
        return None;
    }
    let path = dir.join(KEY_FILE);
    let mut key = Key([0; 32]);
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW)
        .open(&path)
    {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && create => {
            random(&mut key.0)?;
            let mut new = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(NOFOLLOW)
                .open(&path)
                .ok()?;
            new.write_all(&key.0).ok()?;
            new.sync_all().ok()?;
            File::open(dir).ok()?.sync_all().ok()?;
            return Some(key);
        }
        Ok(f) => f,
        Err(_) => return None,
    };
    let m = file.metadata().ok()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != parent.uid()
        || m.gid() != parent.gid()
        || m.dev() != parent.dev()
        || m.mode() & 0o7777 != 0o600
        || m.len() != 32
    {
        return None;
    }
    file.read_exact(&mut key.0).ok()?;
    Some(key)
}

fn crypt(
    key: &Key,
    scope: &str,
    iv: &[u8],
    data: &[u8],
    tag: &mut [u8; 16],
    enc: bool,
) -> Option<Clear> {
    if scope.is_empty() || scope.len() > 2048 || iv.len() != 12 || !(32..=256).contains(&data.len())
    {
        return None;
    }
    // EVP's GCM default nonce length is 12 bytes. Output buffers also reserve
    // one block for Final, checked before any plaintext can leave this function.
    let mut out = Clear(vec![0; data.len() + 32]);
    let mut n = 0;
    unsafe {
        let ctx = Ctx(EVP_CIPHER_CTX_new());
        let alg = EVP_aes_256_gcm();
        if ctx.0.is_null()
            || alg.is_null()
            || EVP_CipherInit_ex(
                ctx.0,
                alg,
                ptr::null_mut(),
                key.0.as_ptr(),
                iv.as_ptr(),
                i32::from(enc),
            ) != 1
        {
            return None;
        }
        if EVP_CipherUpdate(
            ctx.0,
            ptr::null_mut(),
            &mut n,
            scope.as_ptr(),
            scope.len() as i32,
        ) != 1
        {
            return None;
        }
        if EVP_CipherUpdate(
            ctx.0,
            out.0.as_mut_ptr(),
            &mut n,
            data.as_ptr(),
            data.len() as i32,
        ) != 1
            || n as usize != data.len()
        {
            return None;
        }
        if !enc && EVP_CIPHER_CTX_ctrl(ctx.0, SET_TAG, 16, tag.as_mut_ptr().cast()) != 1 {
            return None;
        }
        if EVP_CipherFinal_ex(ctx.0, out.0.as_mut_ptr().add(data.len()), &mut n) != 1 || n != 0 {
            return None;
        }
        if enc && EVP_CIPHER_CTX_ctrl(ctx.0, GET_TAG, 16, tag.as_mut_ptr().cast()) != 1 {
            return None;
        }
    }
    out.0.truncate(data.len());
    Some(out)
}
pub fn valid(data: &str) -> bool {
    (32..=256).contains(&data.len()) && data.bytes().all(|b| b.is_ascii_graphic())
}
pub fn seal(dir: &Path, can_create: bool, scope: &str, data: &str) -> Option<String> {
    if !valid(data) {
        return None;
    }
    let k = key(dir, can_create)?;
    let mut iv = [0; 12];
    random(&mut iv)?;
    let mut tag = [0; 16];
    let bytes = crypt(&k, scope, &iv, data.as_bytes(), &mut tag, true)?;
    Some(format!("1.{}{}{}", hex(&iv), hex(&tag), hex(&bytes.0)))
}
/// A secret is never returned, even to administrators. The caller must
/// supply the original repository, purpose and credential revision.
fn unseal(dir: &Path, scope: &str, sealed: &str) -> Option<Clear> {
    if sealed.len() > 570 {
        return None;
    }
    let k = key(dir, false)?;
    let bytes = unhex(sealed.strip_prefix("1.")?)?;
    let mut tag = bytes.get(12..28)?.try_into().ok()?;
    crypt(&k, scope, &bytes[..12], &bytes[28..], &mut tag, false)
}
pub fn sign(dir: &Path, scope: &str, sealed: &str, payload: &[u8]) -> Option<String> {
    let clear = unseal(dir, scope, sealed)?;
    let mut out = [0u8; 32];
    let mut len = 0u32;
    if unsafe {
        HMAC(
            EVP_sha256(),
            clear.0.as_ptr(),
            clear.0.len() as i32,
            payload.as_ptr(),
            payload.len(),
            out.as_mut_ptr(),
            &mut len,
        )
    }
    .is_null()
        || len != 32
    {
        return None;
    }
    Some(hex(&out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    #[test]
    fn secret_round_trip_is_bound_to_the_workflow_and_repository() {
        let dir = std::env::temp_dir().join(format!("rv-automation-{}", id().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let test_key = "q".repeat(48);
        assert!(seal(&dir, false, "qa:report:1", &test_key).is_none());
        let sealed = seal(&dir, true, "qa:report:1", &test_key).unwrap();
        assert!(!sealed.contains(&test_key));
        let a = sign(&dir, "qa:report:1", &sealed, b"report").unwrap();
        let other = seal(&dir, false, "qa:report:1", &test_key).unwrap();
        assert_ne!(other, sealed);
        assert_eq!(a, sign(&dir, "qa:report:1", &other, b"report").unwrap());
        assert!(sign(&dir, "other:report:1", &sealed, b"report").is_none());
        assert!(sign(&dir, "qa:report:2", &sealed, b"report").is_none());
        let mut modified = sealed.clone();
        modified.replace_range(30..31, if &sealed[30..31] == "0" { "1" } else { "0" });
        assert!(sign(&dir, "qa:report:1", &modified, b"report").is_none());
        fs::remove_file(dir.join(KEY_FILE)).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
