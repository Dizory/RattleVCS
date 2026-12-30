// SPDX-License-Identifier: MIT
//! Durable lock catalogue. The owner publication gate covers every operation.
use super::{
    automation, now, pr_draft,
    pr_sql::{
        act, n, random16,
        V::{N, T},
    },
    Admission, Db, PublishGate, DONE, ROW,
};
#[path = "../../../lfs_lock_model.rs"]
mod model;
pub use model::{valid_id, valid_path, LOCKS_PER_REPO};

const GLOBAL_LIMIT: i64 = 4096;
const MAX_BYTES: i64 = 16 * 1024 * 1024;
const SELECT: &str = "SELECT sequence,id,path,owner,strftime('%Y-%m-%dT%H:%M:%SZ',created,'unixepoch') FROM lfs_locks";

#[derive(Debug)]
pub struct Lock {
    pub id: String,
    pub path: String,
    pub owner: String,
    pub timestamp: String,
}

#[derive(Debug)]
pub enum Error {
    Unavailable,
    Invalid,
    Missing,
    Denied,
    Full,
    Conflict(Lock),
}
type Result<T> = std::result::Result<T, Error>;
fn db<T>(value: Option<T>) -> Result<T> {
    value.ok_or(Error::Unavailable)
}

fn exists(catalog: &Db) -> Result<bool> {
    Ok(db(n(
        catalog,
        b"SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='lfs_locks'",
        &[],
    ))? == 1)
}

#[derive(Default)]
pub struct Query<'a> {
    pub path: &'a str,
    pub id: &'a str,
    pub after: i64,
    pub limit: i64,
}
pub struct Page {
    pub locks: Vec<Lock>,
    pub next_after: Option<i64>,
}

fn rows(catalog: &Db, slug: &str, query: Query<'_>) -> Result<Page> {
    if query.after < 0
        || !(1..=LOCKS_PER_REPO).contains(&query.limit)
        || (!query.path.is_empty() && !valid_path(query.path))
        || (!query.id.is_empty() && !valid_id(query.id))
    {
        return Err(Error::Invalid);
    }
    let sql = format!(
        "{SELECT} WHERE slug=?1 AND sequence>?2
        AND (?3='' OR id=?3) AND (?4='' OR path=?4)
        ORDER BY sequence LIMIT ?5"
    );
    let stream = db(catalog.pr_stmt(
        sql.as_bytes(),
        &[
            T(slug),
            N(query.after),
            T(query.id),
            T(query.path),
            N(query.limit + 1),
        ],
        true,
    ))?;
    let mut locks = Vec::new();
    let mut last = None;
    let mut next_after = None;
    loop {
        match stream.step() {
            DONE => break,
            ROW if locks.len() == query.limit as usize => {
                next_after = last;
                break;
            }
            ROW => {}
            _ => return Err(Error::Unavailable),
        }
        let sequence = db(stream.integer(0))?;
        let id = db(stream.text_pr(1, 32))?;
        let path = db(stream.text_pr(2, 512))?;
        let owner = db(stream.text_pr(3, 32))?;
        let timestamp = db(stream.text_pr(4, 20))?;
        if !valid_id(&id)
            || !valid_path(&path)
            || !super::safe_user(owner.as_bytes())
            || timestamp.len() != 20
        {
            return Err(Error::Unavailable);
        }
        locks.push(Lock {
            id,
            path,
            owner,
            timestamp,
        });
        last = Some(sequence);
    }
    db(stream.finish())?;
    Ok(Page { locks, next_after })
}

pub fn list(claim: &Admission, gate: &PublishGate<'_>, query: Query<'_>) -> Result<Page> {
    gate.verify(claim).map_err(|_| Error::Unavailable)?;
    let empty = Page {
        locks: Vec::new(),
        next_after: None,
    };
    let Some(catalog) = db(automation::catalog(claim, false))? else {
        return Ok(empty);
    };
    let page = if exists(&catalog)? {
        rows(&catalog, claim.slug(), query)?
    } else {
        empty
    };
    db(catalog.signed_id())?;
    Ok(page)
}

pub enum Mutation<'a> {
    Create(&'a str),
    Unlock { id: &'a str, force: bool },
}

/// The caller checks the current PAT and its write grant while holding both
/// the same publication gate and the live auth transaction.
pub fn apply(
    claim: &Admission,
    gate: &PublishGate<'_>,
    user: &str,
    owner: bool,
    action: Mutation<'_>,
) -> Result<Lock> {
    gate.verify(claim).map_err(|_| Error::Unavailable)?;
    if !super::safe_user(user.as_bytes()) {
        return Err(Error::Invalid);
    }
    let create = match action {
        Mutation::Create(path) if valid_path(path) => true,
        Mutation::Unlock { id, .. } if valid_id(id) => false,
        _ => return Err(Error::Invalid),
    };
    let catalog = match db(automation::catalog(claim, true))? {
        Some(catalog) => catalog,
        None if create => {
            db(pr_draft::initialize_workspace(claim))?;
            db(db(automation::catalog(claim, true))?)?
        }
        None => return Err(Error::Missing),
    };
    if db(super::repository_archive::stored(&catalog, claim.slug()))? {
        return Err(Error::Denied);
    }
    if create {
        db(catalog.exec(model::TABLE))?;
    } else if !exists(&catalog)? {
        return Err(Error::Missing);
    }
    let slug = claim.slug();
    let lock = match action {
        Mutation::Create(path) => {
            if let Some(lock) = rows(
                &catalog,
                slug,
                Query {
                    path,
                    limit: 1,
                    ..Default::default()
                },
            )?
            .locks
            .pop()
            {
                return Err(Error::Conflict(lock));
            }
            if db(n(
                &catalog,
                b"SELECT count(*) FROM lfs_locks WHERE slug=?1",
                &[T(slug)],
            ))? >= LOCKS_PER_REPO
                || db(n(&catalog, b"SELECT count(*) FROM lfs_locks", &[]))? >= GLOBAL_LIMIT
            {
                return Err(Error::Full);
            }
            let id = super::core::hex(&db(random16())?);
            db(act(
                &catalog,
                b"INSERT INTO lfs_locks(slug,id,path,owner,created) VALUES(?1,?2,?3,?4,?5)",
                &[T(slug), T(&id), T(path), T(user), N(db(now())?)],
            ))?;
            rows(
                &catalog,
                slug,
                Query {
                    id: &id,
                    limit: 1,
                    ..Default::default()
                },
            )?
            .locks
            .pop()
            .ok_or(Error::Unavailable)?
        }
        Mutation::Unlock { id, force } => {
            let lock = rows(
                &catalog,
                slug,
                Query {
                    id,
                    limit: 1,
                    ..Default::default()
                },
            )?
            .locks
            .pop()
            .ok_or(Error::Missing)?;
            if lock.owner != user && !(owner && force) {
                return Err(Error::Denied);
            }
            db(act(
                &catalog,
                b"DELETE FROM lfs_locks WHERE slug=?1 AND id=?2",
                &[T(slug), T(id)],
            ))?;
            lock
        }
    };
    let pages = db(catalog.integer(b"PRAGMA page_count"))?;
    let page_size = db(catalog.integer(b"PRAGMA page_size"))?;
    if pages <= 0 || page_size < 512 || pages.checked_mul(page_size).ok_or(Error::Full)? > MAX_BYTES
    {
        return Err(Error::Full);
    }
    db(catalog.signed_id())?;
    gate.verify(claim).map_err(|_| Error::Unavailable)?;
    db(catalog.exec("COMMIT"))?;
    db(catalog.finalize())?;
    Ok(lock)
}
