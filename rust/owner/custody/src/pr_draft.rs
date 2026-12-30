// SPDX-License-Identifier: MIT
//! Atomic draft state for the native PR publisher.
use super::{
    automation,
    pr_sql::{
        act, n,
        V::{N, T},
    },
    Admission, Db,
};
use std::{
    fs,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

#[path = "../../../pull_draft.rs"]
mod schema;
const WORKSPACE: &str = include_str!("../../../browser/src/workspace/schema.sql");
const ID: i64 = 1381381971;
const LIMIT: i64 = 16 * 1024 * 1024;

pub(super) fn attach(claim: &Admission, db: &Db) -> Option<()> {
    attach_workspace(claim, db, "delete")?;
    db.exec(schema::TABLE)
}

pub(super) fn initialize_workspace(claim: &Admission) -> Option<()> {
    let db = Db::open(&std::ffi::CString::new(":memory:").ok()?, super::READWRITE_CREATE)?;
    db.exec("BEGIN IMMEDIATE")?;
    attach_workspace(claim, &db, "memory")?;
    db.exec("COMMIT")?;
    db.finalize()
}

fn attach_workspace(claim: &Admission, db: &Db, main_mode: &str) -> Option<()> {
    let auth = claim.auth_path().ok()?;
    let dir = auth.parent()?;
    let parent = fs::symlink_metadata(dir).ok()?;
    let path = dir.join("workspace.sqlite3");
    let file = match fs::symlink_metadata(&path) {
        Ok(stat) => stat,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .ok()?;
            file.sync_all().ok()?;
            fs::File::open(dir).ok()?.sync_all().ok()?;
            file.metadata().ok()?
        }
        Err(_) => return None,
    };
    if !file.is_file()
        || file.nlink() != 1
        || file.uid() != parent.uid()
        || file.gid() != parent.gid()
        || file.dev() != parent.dev()
        || file.mode() & 0o7777 != 0o600
        || file.len() > LIMIT as u64
    {
        return None;
    }
    let witness = fs::read_to_string(dir.join(".rv-lfs-instance-v1")).ok()?;
    let binding = witness.strip_suffix('\n')?;
    if binding.len() != 64
        || !binding
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9'|b'a'..=b'f'))
    {
        return None;
    }
    act(db, b"ATTACH DATABASE ?1 AS ws", &[T(path.to_str()?)])?;
    for (mode, synchronous, expected) in [
        (
            b"PRAGMA main.journal_mode".as_slice(),
            b"PRAGMA main.synchronous".as_slice(),
            main_mode,
        ),
        (
            b"PRAGMA ws.journal_mode".as_slice(),
            b"PRAGMA ws.synchronous".as_slice(),
            "delete",
        ),
    ] {
        let journal = db.pr_stmt(mode, &[], false)?;
        if journal.step() != super::ROW
            || journal.text_pr(0, 6)? != expected
            || journal.step() != super::DONE
            || db.integer(synchronous)? != 2
        {
            return None;
        }
        journal.finish()?;
    }
    let version = db.integer(b"PRAGMA ws.user_version")?;
    let id = db.integer(b"PRAGMA ws.application_id")?;
    if (version, id) == (0, 0) && n(db, b"SELECT count(*) FROM ws.sqlite_schema", &[])? == 0 {
        db.exec(WORKSPACE)?;
        act(
            db,
            b"INSERT INTO ws.instance(binding) VALUES(?1)",
            &[T(binding)],
        )?;
        // A newly created catalogue has a valid base even if the operation is
        // rejected later. The caller retains the publication gate throughout.
        db.exec("COMMIT; BEGIN IMMEDIATE")?;
    } else if (version, id) != (1, ID) {
        return None;
    }
    if n(
        db,
        b"SELECT count(*) FROM ws.instance WHERE binding=?1",
        &[T(binding)],
    )? != 1
    {
        return None;
    }
    Some(())
}

pub(super) fn is_draft(claim: &Admission, number: u32) -> Option<bool> {
    let Some(db) = automation::catalog(claim, false)? else {
        return Some(false);
    };
    if n(
        &db,
        b"SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='pull_drafts'",
        &[],
    )? == 0
    {
        return Some(false);
    }
    Some(
        n(
            &db,
            b"SELECT count(*) FROM pull_drafts WHERE slug=?1 AND number=?2",
            &[T(claim.slug()), N(number.into())],
        )? == 1,
    )
}
pub(super) fn check_size(db: &Db) -> Option<()> {
    let pages = db.integer(b"PRAGMA ws.page_count")?;
    let page_size = db.integer(b"PRAGMA ws.page_size")?;
    (pages > 0 && page_size >= 512 && pages.checked_mul(page_size)? <= LIMIT).then_some(())
}
