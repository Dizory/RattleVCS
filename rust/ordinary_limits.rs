// SPDX-License-Identifier: MIT
//! Byte limits shared by the native ordinary Git transport, PR checks and
//! repository views. Large Git, LFS, total graph and pack limits are separate.

pub const BLOB_BYTES: usize = 128 * 1024;
pub const METADATA_BYTES: usize = 64 * 1024;
const BLOB_FRAME: usize = BLOB_BYTES + b"blob 131072\0".len();
// The stored-block zlib writer needs 6 framing bytes and 5 per 65535
// input bytes. Keep the existing 64-byte allowance for stock Git streams.
pub const LOOSE_BYTES: usize = BLOB_FRAME + 64;

pub fn body_limit(kind: &[u8]) -> usize {
    if kind == b"blob" { BLOB_BYTES } else { METADATA_BYTES }
}

pub fn canonical_limit(kind: &[u8]) -> usize {
    if kind == b"blob" { BLOB_FRAME } else { METADATA_BYTES }
}
