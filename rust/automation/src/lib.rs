// SPDX-License-Identifier: MIT
//! Native automation shared by the browser and the registered owner.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod delivery;
pub mod extensions;
pub mod vault;
pub mod webhooks;
pub fn report(slug: &str, branch: &str, oid: &str, status: &str, log: &str) -> Vec<u8> {
    format!("{slug} / {branch} @ {oid}\n{status}\n\n{log}").into_bytes()
}
