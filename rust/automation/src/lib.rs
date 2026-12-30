// SPDX-License-Identifier: MIT
//! Native automation shared by the browser and the registered owner.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod delivery;
pub mod extensions;
pub mod site;
pub mod vault;
pub mod webhooks;
pub fn report(slug: &str, branch: &str, oid: &str, status: &str, log: &str) -> Vec<u8> {
    format!("{slug} / {branch} @ {oid}\n{status}\n\n{log}").into_bytes()
}

/// One digest format across the registry, download checks and CI outputs.
pub fn digest(bytes: &[u8]) -> Option<String> {
    #[link(name = "crypto")]
    unsafe extern "C" {
        fn SHA256(input: *const u8, size: usize, digest: *mut u8) -> *mut u8;
    }
    let mut result = [0u8;32];
    // SAFETY: libcrypto consumes the slice synchronously. The output buffer
    // holds exactly one SHA-256 digest and never aliases the input.
    let ptr = unsafe { SHA256(bytes.as_ptr(), bytes.len(), result.as_mut_ptr()) };
    (ptr==result.as_mut_ptr()).then(||result.iter().map(|b|format!("{b:02x}")).collect())
}
