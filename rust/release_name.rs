// SPDX-License-Identifier: MIT
//! Names used for published releases and their virtual Git tags.

pub fn valid(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && !name.contains("..")
        && !name.ends_with('.')
        && !name.ends_with(".lock")
        && name != "HEAD"
}
