// SPDX-License-Identifier: MIT
// rustc fixture to exercise the bridge timeout/cancellation; not a guest.
fn main() { std::thread::sleep(std::time::Duration::from_secs(4)); }
