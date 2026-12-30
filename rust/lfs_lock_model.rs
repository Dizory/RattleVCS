// SPDX-License-Identifier: MIT
//! Shared lock types and canonical repository path rules.
pub const LOCKS_PER_REPO: i64 = 256;
pub const TABLE: &str = "CREATE TABLE IF NOT EXISTS lfs_locks (
 sequence INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, id TEXT NOT NULL,
 path TEXT NOT NULL, owner TEXT NOT NULL, created INTEGER NOT NULL,
 UNIQUE(slug,path), UNIQUE(slug,id)
) STRICT";

pub fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 512
        && !path
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | ':'))
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && !part.eq_ignore_ascii_case(".git")
                && part.len() <= 255
        })
}
