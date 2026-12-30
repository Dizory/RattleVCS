// SPDX-License-Identifier: MIT
//! Ordinary Git admission, transport, storage and reader bounds.
//! Large Git and LFS retain their own profiles.

const MIB: usize = 1024 * 1024;

pub const BLOB_BYTES: usize = 8 * MIB;
pub const METADATA_BYTES: usize = MIB;
pub const PREVIEW_BYTES: usize = 128 * 1024;
const BLOB_FRAME: usize = BLOB_BYTES + b"blob 8388608\0".len();
// Stored zlib blocks cost 5 bytes per 65535 input bytes plus the wrapper.
pub const LOOSE_BYTES: usize = BLOB_FRAME + 1024;

pub const GRAPH_OBJECTS: usize = 32_768;
pub const GRAPH_BYTES: usize = 128 * MIB;
pub const GRAPH_PENDING: usize = GRAPH_OBJECTS * 16;
pub const TREE_ENTRIES: usize = 8192;
// Ingesting a push creates verified loose files. Existing enrolled index
// pairs retain their independent per-file admission and read limits.
pub const INDEXED_PACK: usize = 16 * MIB + 20;
pub const INCOMING_PACK: usize = 32 * MIB + 20;
pub const EXPORT_PACK: usize = GRAPH_BYTES + MIB;
pub const RELEASE_TAGS: usize = 256;
pub const ADVERTISEMENT_BYTES: usize = 64 * 1024;
pub const BRANCH_TRANSACTIONS: u32 = 4096;
// Published receipts and retained branch refs share decimal ordinals of width four.
const _: () = assert!(BRANCH_TRANSACTIONS <= 9999);
pub const BRANCH_ARCHIVE_NAMESPACE: &str = "rattlevcs";
pub const BRANCH_ARCHIVE_DIRECTORY: &str = "archive";

pub fn branch_archive_ordinal(name: &str) -> Option<u32> {
    if name.len() != 4 || !name.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let number = name.parse().ok()?;
    (1..=BRANCH_TRANSACTIONS).contains(&number).then_some(number)
}

pub const STORED_OBJECTS: usize = 65_536;
pub const STORED_BYTES: u64 = 256 * MIB as u64;
pub const PACK_PAIRS: usize = 4;
pub const PACK_INDEX: usize = 1024 * 1024;
pub const PACK_PAIRS_BYTES: usize = 32 * MIB;
pub const PACK_AUX_BYTES: usize = MIB;
pub const PACK_READ_WORK: usize = 512 * MIB;

// Stored pack entries add at most 5 bytes beyond the graph's canonical
// header and length frame, plus 5 bytes per 65535 input bytes.
const _: () = assert!(GRAPH_BYTES + GRAPH_OBJECTS * 5 + GRAPH_BYTES / 65535 * 5 + 32 <= EXPORT_PACK);

pub fn body_limit(kind: &[u8]) -> usize {
    if kind == b"blob" { BLOB_BYTES } else { METADATA_BYTES }
}

pub fn canonical_limit(kind: &[u8]) -> usize {
    if kind == b"blob" { BLOB_FRAME } else { METADATA_BYTES }
}
