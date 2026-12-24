// SPDX-License-Identifier: MIT
pub fn hex(input: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(input.len() * 2);
    for byte in input { write!(&mut out, "{byte:02x}").expect("String writes cannot fail"); }
    out
}
