// SPDX-License-Identifier: MIT
//! Native draft metadata under the repository publication gate.
use super::*;
use std::collections::BTreeSet;

fn exists(db: &Db) -> Option<bool> {
    Some(
        db.number(
            b"SELECT count(*) FROM ws.sqlite_schema WHERE type='table' AND name='pull_drafts'",
            &[],
        )? == 1,
    )
}

pub(super) fn numbers(db: &Db, slug: &str, attached: bool) -> Option<BTreeSet<u32>> {
    if !attached || !exists(db)? {
        return Some(BTreeSet::new());
    }
    store::query::<1>(
        db,
        "SELECT number FROM ws.pull_drafts WHERE slug=?1 ORDER BY number",
        &[T(slug)],
        256,
    )
    .ok()?
    .into_iter()
    .map(|[n]| n.parse().ok())
    .collect()
}

pub(super) fn ready(c: &Context, action: &str, f: &mut Fields) -> Result<String> {
    if action != "ready" {
        return Err(Error::Invalid);
    }
    let number = f.id("number")?;
    let args = [T(c.slug), N(number)];
    let row = c.get::<2>(
        "SELECT author,status FROM main.pull_requests WHERE slug=?1 AND number=?2",
        &args,
        1,
    )?;
    let Some([author, status]) = row.first() else {
        return Err(Error::Missing);
    };
    if !c.owner() && author != &c.actor.name {
        return Err(Error::Denied);
    }
    if status != "open"
        || c.n(
            "SELECT count(*) FROM main.pull_request_merges WHERE slug=?1 AND pr_number=?2",
            &args,
        )? != 0
    {
        return Err(Error::Conflict);
    }
    if exists(c.db).ok_or(Error::Io)? {
        c.exec(
            "DELETE FROM ws.pull_drafts WHERE slug=?1 AND number=?2",
            &args,
        )?;
    }
    Ok(format!("/r/{}/pulls/{number}", c.slug))
}
