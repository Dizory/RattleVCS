// SPDX-License-Identifier: MIT
//! Only the enrolled writable copy can acquire a workspace catalogue.
//! Never accept symlinks, extra files, live journals or an unknown format.
use super::{bad, files};
use std::{
    fs::File,
    io::{self, Read},
    os::unix::fs::MetadataExt,
};
pub(super) fn check(auth: &File, mid: u64) -> io::Result<()> {
    let names = files::list(auth, 4)?;
    if names == [".rv-lfs-instance-v1", "auth.sqlite3"] {
        return Ok(());
    }
    if names == [".rv-lfs-instance-v1", ".rv-workspace-key-v1", "auth.sqlite3", "workspace.sqlite3"] {
        let key = files::at(auth, ".rv-workspace-key-v1", files::RD)?;
        let meta = files::owned(&key,false,mid)?;
        if meta.mode() & 0o7777 != 0o600 || meta.gid()!=auth.metadata()?.gid() || meta.len()!=32 {
            return Err(bad());
        }
    } else if names != [".rv-lfs-instance-v1", "auth.sqlite3", "workspace.sqlite3"] {
        return Err(bad());
    }
    let mut db = files::at(auth, "workspace.sqlite3", files::RD)?;
    let meta = files::owned(&db, false, mid)?;
    if meta.mode() & 0o7777 != 0o600
        || meta.gid() != auth.metadata()?.gid()
        || !(100..=16 * 1024 * 1024).contains(&meta.len())
    {
        return Err(bad());
    }
    let mut bytes = [0u8; 100];
    db.read_exact(&mut bytes)?;
    if &bytes[..16] != b"SQLite format 3\0"
        || bytes[18..20] != [1, 1]
        || bytes[60..64] != 1i32.to_be_bytes()
        || bytes[68..72] != 1381381971i32.to_be_bytes()
    {
        return Err(bad());
    }
    Ok(())
}
