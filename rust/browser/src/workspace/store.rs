// SPDX-License-Identifier: MIT
//! Attach a repository-scoped extension catalogue without changing schema 6.
//! The caller owns the publication gate. No second auth handle may be open.
use super::*;
use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
const SCHEMA: &str = include_str!("schema.sql");
const ORGANIZATIONS: &str = "-- Organization catalogue";
const EVENT_FEED: &str = "-- Agent event feed";
const DEPENDENCIES: &str = "-- Dependency catalogue";
const DEPLOYMENTS: &str = "-- Delivery rules";
pub(super) const LIMIT: i64 = 16 * 1024 * 1024;
const ID: i64 = 1381381971;
unsafe extern "C" {
    fn sqlite3_column_count(stmt: Statement) -> i32;
    fn sqlite3_changes(db: Sqlite) -> i32;
    fn sqlite3_db_filename(db:Sqlite,name:*const u8)->*const std::ffi::c_char;
}

pub(super) fn directory(db:&Db)->Result<std::path::PathBuf>{
    use std::{ffi::CStr,os::unix::ffi::OsStrExt};
    let raw=unsafe{sqlite3_db_filename(db.0,c"ws".as_ptr().cast())};
    if raw.is_null(){return Err(Error::Io)}
    let path=Path::new(std::ffi::OsStr::from_bytes(unsafe{CStr::from_ptr(raw)}.to_bytes()));
    if !path.is_absolute()||path.file_name().and_then(|v|v.to_str())!=Some("workspace.sqlite3"){return Err(Error::Io)}
    Ok(path.parent().ok_or(Error::Io)?.to_owned())
}

fn init(db: &Db, binding: &str) -> Option<()> {
    for q in SCHEMA.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        db.control(q.as_bytes())?;
    }
    db.exec(
        b"INSERT INTO ws.instance(binding) VALUES(?1)",
        &[T(binding)],
    )
}

fn attach(db: &Db, path: &str) -> Option<()> {
    db.exec(b"ATTACH DATABASE ?1 AS ws", &[T(path)])?;
    db.control(b"PRAGMA ws.synchronous=FULL")?;
    if db.scalar(b"PRAGMA ws.synchronous", None)? != Some(2) {
        return None;
    }
    let mode = db.prepare(b"PRAGMA ws.journal_mode", false)?;
    if unsafe { sqlite3_step(mode.0) } != SQLITE_ROW
        || browser_issue::text(mode.0, 0, 6)?.as_str() != if path == ":memory:" { "memory" } else { "delete" }
        || unsafe { sqlite3_step(mode.0) } != SQLITE_DONE
    {
        return None;
    }
    mode.finish()
}

pub(super) fn open(f: &volume::Fence, write: bool) -> Option<Db> {
    let auth = Path::new(str::from_utf8(f.db_name.strip_suffix(&[0])?).ok()?).parent()?;
    let path = auth.join("workspace.sqlite3");
    let parent = fs::symlink_metadata(auth).ok()?;
    let binding = copy_lease::read(
        &copy_lease::dir(&f.maintenance()?.root, "auth")?,
        ".rv-lfs-instance-v1",
        65,
    )?;
    let binding = str::from_utf8(&binding).ok()?.strip_suffix('\n')?;
    if !copy_lease::code(binding.as_bytes()) {
        return None;
    }
    let present = path.try_exists().ok()?;
    if !present && write {
        let file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .ok()?;
        file.sync_all().ok()?;
        fs::File::open(auth).ok()?.sync_all().ok()?;
    }
    let disk = present || write;
    if disk {
        let m = fs::symlink_metadata(&path).ok()?;
        if !m.is_file()
            || m.nlink() != 1
            || m.uid() != parent.uid()
            || m.gid() != parent.gid()
            || m.dev() != parent.dev()
            || m.mode() & 0o7777 != 0o600
            || m.len() > LIMIT as u64
        {
            return None;
        }
    }
    let db = Db::open(f, true)?;
    attach(&db, if disk { path.to_str()? } else { ":memory:" })?;
    db.check_schema(f, true)?;
    let version = db.scalar(b"PRAGMA ws.user_version", None)??;
    let app = db.scalar(b"PRAGMA ws.application_id", None)??;
    if (version, app) == (0, 0) && db.number(b"SELECT count(*) FROM ws.sqlite_schema", &[])? == 0 {
        init(&db, binding)?;
        if disk {
            // A rejected first form must not leave an empty file that
            // would prevent a clean, witnessed restart.
            db.control(b"COMMIT")?;
            db.check_schema(f, true)?;
        }
    } else if (version, app) != (1, ID) {
        return None;
    }
    if db.number(
        b"SELECT count(*) FROM ws.instance WHERE binding=?1",
        &[T(binding)],
    )? != 1
    {
        return None;
    }
    // Older development workspaces already use v1. Install the organization
    // tables under the same gate before serving either workspace or ACL forms.
    let tables = db.number(b"SELECT count(*) FROM ws.sqlite_schema WHERE type='table' AND name GLOB 'org_*'", &[])?;
    if tables == 0 {
        let (_, sql) = SCHEMA.split_once(ORGANIZATIONS)?;
        for statement in sql.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            db.control(statement.as_bytes())?;
        }
        db.control(b"COMMIT")?;
        db.check_schema(f, true)?;
    } else if tables != 7 {
        return None;
    }
    for (names, start, end) in [
        (&["agent_event_feeds"][..], EVENT_FEED, ORGANIZATIONS),
        (&["dependency_versions"][..], DEPENDENCIES, EVENT_FEED),
        (&["deployment_targets", "deployments"][..], DEPLOYMENTS, DEPENDENCIES),
    ] {
        let mut present = 0;
        for &name in names {
            present += db.number(b"SELECT count(*) FROM ws.sqlite_schema WHERE type='table' AND name=?1", &[T(name)])?;
        }
        if present == 0 {
            let (_, sql) = SCHEMA.split_once(start)?;
            let (section, _) = sql.split_once(end)?;
            for statement in section.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                db.control(statement.as_bytes())?;
            }
            db.control(b"COMMIT")?;
            db.check_schema(f, true)?;
        } else if present != names.len() as i64 {
            return None;
        }
    }
    if !write {
        db.control(b"PRAGMA query_only=ON")?
    }
    Some(db)
}

pub(super) fn exists(f: &volume::Fence) -> Option<bool> {
    let auth = Path::new(str::from_utf8(f.db_name.strip_suffix(&[0])?).ok()?).parent()?;
    // A symlink or other malformed entry must reach the usual file validation.
    match fs::symlink_metadata(auth.join("workspace.sqlite3")) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

pub(super) fn finish(db: Db, f: &volume::Fence) -> Option<()> {
    let n = db.scalar(b"PRAGMA ws.page_count", None)??;
    let bytes = db.scalar(b"PRAGMA ws.page_size", None)??;
    if n <= 0 || bytes < 512 || n.checked_mul(bytes)? > LIMIT {
        return None;
    }
    human_auth::check_pages(&db)?;
    human_auth::finish(f, db)
}

pub(super) fn query<const K: usize>(
    db: &Db,
    sql: &str,
    args: &[Val],
    limit: usize,
) -> Result<Vec<[String; K]>> {
    let st = db.bound(sql.as_bytes(), args, true).ok_or(Error::Io)?;
    if unsafe { sqlite3_column_count(st.0) } != K as i32 {
        return Err(Error::Io);
    }
    let mut out = Vec::new();
    let mut remaining = 1_048_576;
    loop {
        match unsafe { sqlite3_step(st.0) } {
            SQLITE_DONE => break,
            SQLITE_ROW if out.len() < limit => {
                let mut row: [String; K] = std::array::from_fn(|_| String::new());
                for (i, col) in row.iter_mut().enumerate() {
                    let c = i as i32;
                    *col = match unsafe { sqlite3_column_type(st.0, c) } {
                        1 => unsafe { sqlite3_column_int64(st.0, c) }.to_string(),
                        3 => browser_issue::text(st.0, c, remaining).ok_or(Error::Io)?,
                        _ => return Err(Error::Io),
                    };
                    remaining = remaining.checked_sub(col.len()).ok_or(Error::Io)?;
                }
                out.push(row);
            }
            _ => return Err(Error::Io),
        }
    }
    st.finish().ok_or(Error::Io)?;
    Ok(out)
}

pub(super) fn changed(db: &Db) -> bool {
    unsafe { sqlite3_changes(db.0) == 1 }
}

#[cfg(test)]
pub(super) fn test_db() -> Db {
    let mut db = Db(
        ptr::null_mut(),
        Box::new(Instant::now() + Duration::from_secs(8)),
    );
    assert_eq!(
        unsafe { sqlite3_open_v2(c":memory:".as_ptr().cast(), &mut db.0, 6, ptr::null()) },
        0
    );
    db.control(b"PRAGMA foreign_keys=ON").unwrap();
    for q in include_str!("../../../server/src/schema6-public029.sql")
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        db.control(q.as_bytes())
            .unwrap_or_else(|| panic!("auth fixture: {q}"));
    }
    attach(&db, ":memory:").unwrap();
    init(&db, "test").unwrap();
    db
}
