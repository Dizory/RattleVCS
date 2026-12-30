// SPDX-License-Identifier: MIT
//! Session-scoped, bounded reactions stored in the workspace catalogue.
use super::*;
use rv_ui::reactions::{Emoji, Kind, Tally};

const TABLE: &[u8] = b"CREATE TABLE IF NOT EXISTS ws.reactions(
    slug TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('issue','pull')),
    number INTEGER NOT NULL CHECK(number BETWEEN 1 AND 2147483647),
    emoji TEXT NOT NULL CHECK(emoji IN ('like','heart','eyes')),
    username TEXT NOT NULL,
    PRIMARY KEY(slug,kind,number,emoji,username)
  ) STRICT, WITHOUT ROWID";

pub(super) fn apply(c: &Context, action: &str, fields: &mut Fields) -> Result<String> {
    if action != "set" {
        return Err(Error::Invalid);
    }
    let kind = Kind::from_value(&fields.take("kind")?).ok_or(Error::Invalid)?;
    let emoji = Emoji::from_value(&fields.take("emoji")?).ok_or(Error::Invalid)?;
    let number = fields.id("number")?;
    let yes = match fields.take("on")?.as_str() {
        "0" => false,
        "1" => true,
        _ => return Err(Error::Invalid),
    };
    let (table, path) = match kind {
        Kind::Issue => ("issues", "issues"),
        Kind::Pull => ("pull_requests", "pulls"),
    };
    if c.n(
        &format!("SELECT count(*) FROM main.{table} WHERE slug=?1 AND number=?2"),
        &[T(c.slug), N(number)],
    )? != 1
    {
        return Err(Error::Missing);
    }
    c.db.control(TABLE).ok_or(Error::Io)?;
    let key = [
        T(c.slug),
        T(kind.value()),
        N(number),
        T(emoji.value()),
        T(&c.actor.name),
    ];
    if yes {
        let existing = c.n(
            "SELECT count(*) FROM ws.reactions WHERE slug=?1 AND kind=?2 AND number=?3 AND emoji=?4 AND username=?5", &key)?;
        if existing == 0 {
            if c.n("SELECT count(*) FROM ws.reactions WHERE slug=?1", &key[..1])? >= 16384
                || c.n("SELECT count(*) FROM ws.reactions", &[])? >= 65536
            {
                return Err(Error::Full);
            }
            c.change("INSERT INTO ws.reactions VALUES(?1,?2,?3,?4,?5)", &key)?;
        }
    } else {
        c.exec("DELETE FROM ws.reactions WHERE slug=?1 AND kind=?2 AND number=?3 AND emoji=?4 AND username=?5", &key)?;
    }
    Ok(format!("/r/{}/{path}/{number}#reactions", c.slug))
}

pub(crate) fn read(
    f: &volume::Fence,
    slug: &str,
    digest: &[u8; 32],
    actor: &repo_facts::Actor,
    kind: Kind,
    number: u32,
) -> Option<Vec<Tally>> {
    let (db, attached) = open_acl(f, false)?;
    if repo_facts::actor(&db, f, slug, digest)?.as_ref() != Some(actor) {
        return None;
    }
    let rows = if attached
        && db.number(
            b"SELECT count(*) FROM ws.sqlite_schema WHERE type='table' AND name='reactions'",
            &[],
        )? == 1
    {
        store::query::<3>(&db,
            "SELECT emoji,count(*),max(username=?4) FROM ws.reactions WHERE slug=?1 AND kind=?2 AND number=?3 GROUP BY emoji",
            &[T(slug), T(kind.value()), N(number.into()), T(&actor.name)], 3).ok()?
    } else {
        Vec::new()
    };
    let tallies = rows
        .into_iter()
        .map(|[name, count, mine]| {
            Some(Tally {
                emoji: Emoji::from_value(&name)?,
                count: count.parse().ok()?,
                mine: match mine.as_str() {
                    "0" => false,
                    "1" => true,
                    _ => return None,
                },
            })
        })
        .collect::<Option<_>>()?;
    finish_acl(f, db, attached, false)?;
    Some(tallies)
}
