// SPDX-License-Identifier: MIT
#![cfg(all(target_os="linux",any(target_arch="x86_64",target_arch="aarch64")))]
pub mod files;
pub mod stream;
pub type Oid=[u8;20];
pub mod core{
 pub fn time(t:std::time::Instant)->std::io::Result<()>{if std::time::Instant::now()<t{Ok(())}else{Err(std::io::ErrorKind::TimedOut.into())}}
}
pub mod repo;
pub use repo::{LargeRepo,Profile,PreparedPush};
