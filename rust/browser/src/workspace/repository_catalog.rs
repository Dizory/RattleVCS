// SPDX-License-Identifier: MIT
//! Repository descriptions, topics and personal catalogue preferences.
//! The browser supplies an enrolled repository and holds its publication gate.
use super::*;

const TABLES: [&[u8]; 3] = [
    b"CREATE TABLE IF NOT EXISTS ws.repository_details (
      slug TEXT PRIMARY KEY NOT NULL, description TEXT NOT NULL, version INTEGER NOT NULL CHECK(version>0),
      actor TEXT NOT NULL, changed INTEGER NOT NULL CHECK(changed>=0)
    ) STRICT",
    b"CREATE TABLE IF NOT EXISTS ws.repository_topics (
      slug TEXT NOT NULL REFERENCES repository_details(slug) ON DELETE CASCADE,
      topic TEXT NOT NULL, PRIMARY KEY(slug,topic)
    ) STRICT",
    b"CREATE TABLE IF NOT EXISTS ws.repository_preferences (
      slug TEXT NOT NULL, username TEXT NOT NULL, starred INTEGER NOT NULL CHECK(starred IN (0,1)),
      pinned INTEGER NOT NULL CHECK(pinned IN (0,1)), PRIMARY KEY(slug,username)
    ) STRICT",
];

#[derive(Default)]
pub struct Card {
    pub description: String,
    pub topics: Vec<String>,
    pub version: i64,
    pub archived: bool,
    pub starred: bool,
    pub pinned: bool,
    pub stars: i64,
}

impl Card {
    pub fn view(&self) -> rv_ui::repository_catalog::Card<'_> {
        rv_ui::repository_catalog::Card {
            description: &self.description,
            topics: &self.topics,
            version: self.version,
            archived: self.archived,
            starred: self.starred,
            pinned: self.pinned,
            stars: self.stars,
        }
    }
}

pub fn topic(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && !name.starts_with('-')
        && !name.ends_with('-')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn details(description: &str, topics: &str) -> Option<(String, Vec<String>)> {
    let description = description.trim();
    if description.chars().count() > 240
        || description
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
    {
        return None;
    }
    let mut names = std::collections::BTreeSet::new();
    for tag in topics
        .split(',')
        .map(str::trim)
        .filter(|tag| !tag.is_empty())
    {
        let tag = tag.to_ascii_lowercase();
        if !topic(&tag) {
            return None;
        }
        names.insert(tag);
        if names.len() > 12 {
            return None;
        }
    }
    Some((description.into(), names.into_iter().collect()))
}

fn flag(value: &str) -> Option<bool> {
    match value {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

pub fn read(db: &Db, attached: bool, slug: &str, username: &str) -> Option<Card> {
    if !attached {
        return Some(Card::default());
    }
    let mut card = Card {
        archived: repository_archive::state(db, slug)?.archived,
        ..Card::default()
    };
    let installed = db.number(
        b"SELECT count(*) FROM ws.sqlite_schema WHERE type='table'
       AND name IN ('repository_details','repository_topics','repository_preferences')",
        &[],
    )?;
    if installed == 0 {
        return Some(card);
    }
    if installed != 3 {
        return None;
    }
    if let Some([description, version]) = store::query::<2>(
        db,
        "SELECT description,version FROM ws.repository_details WHERE slug=?1",
        &[T(slug)],
        1,
    )
    .ok()?
    .pop()
    {
        card.version = version.parse().ok().filter(|v| *v > 0)?;
        let normalized = details(&description, "")?.0;
        if normalized != description {
            return None;
        }
        card.description = description;
        card.topics = store::query::<1>(
            db,
            "SELECT topic FROM ws.repository_topics WHERE slug=?1 ORDER BY topic",
            &[T(slug)],
            12,
        )
        .ok()?
        .into_iter()
        .map(|[value]| topic(&value).then_some(value))
        .collect::<Option<_>>()?;
    }
    if let Some([starred, pinned]) = store::query::<2>(
        db,
        "SELECT starred,pinned FROM ws.repository_preferences WHERE slug=?1 AND username=?2",
        &[T(slug), T(username)],
        1,
    )
    .ok()?
    .pop()
    {
        card.starred = flag(&starred)?;
        card.pinned = flag(&pinned)?;
    }
    card.stars=db.number(b"SELECT count(*) FROM ws.repository_preferences p JOIN main.users u ON u.username=p.username
      WHERE p.slug=?1 AND p.starred=1 AND (u.role='owner' OR EXISTS(SELECT 1 FROM main.repo_grants g
      WHERE g.slug=p.slug AND g.username=p.username))",&[T(slug)])?;
    Some(card)
}

pub fn load(f: &volume::Fence, slug: &str, username: &str) -> Option<Card> {
    let (db, attached) = open_acl(f, false)?;
    let state = read(&db, attached, slug, username)?;
    finish_acl(f, db, attached, false)?;
    Some(state)
}

enum Change {
    Details {
        version: i64,
        description: String,
        topics: Vec<String>,
    },
    Star(bool),
    Pin(bool),
}

fn change(
    f: &volume::Fence,
    slug: &str,
    digest: &[u8; 32],
    csrf: &str,
    action: Change,
    l: browser_discussion::Words,
) -> Option<Reply> {
    let auth = Db::open(f, false)?;
    auth.check_schema(f, false)?;
    let actor = browser_issue::authenticate_write(&auth, slug, digest, csrf)?;
    human_auth::finish(f, auth)?;
    let Some(actor) = actor else {
        return Some(browser_denied_lang(l));
    };
    if matches!(&action, Change::Details { .. }) && actor.access != 3 {
        return Some(browser_denied_lang(l));
    }
    let db = store::open(f, true)?;
    if browser_issue::authenticate_write(&db, slug, digest, csrf)?.as_ref() != Some(&actor) {
        return Some(browser_denied_lang(l));
    }
    let before = read(&db, true, slug, &actor.name)?;
    if let Change::Details { version, .. } = &action {
        if before.archived {
            return Some(repository_archive::notice(l));
        }
        if before.version != *version {
            return Some(answer(
                409,
                l.t(
                    "Сведения о репозитории изменились. Обновите страницу.",
                    "The repository details changed. Reload the page.",
                ),
            ));
        }
    }
    for table in TABLES {
        db.control(table)?;
    }
    let location = match action {
        Change::Details {
            version,
            description,
            topics,
        } => {
            db.exec(b"INSERT INTO ws.repository_details(slug,description,version,actor,changed) VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(slug) DO UPDATE SET description=excluded.description,version=excluded.version,actor=excluded.actor,changed=excluded.changed",
             &[T(slug),T(&description),N(version.checked_add(1)?),T(&actor.name),N(human_auth::now()?)])?;
            db.exec(
                b"DELETE FROM ws.repository_topics WHERE slug=?1",
                &[T(slug)],
            )?;
            for name in topics {
                db.exec(
                    b"INSERT INTO ws.repository_topics(slug,topic) VALUES(?1,?2)",
                    &[T(slug), T(&name)],
                )?;
            }
            format!("/r/{slug}/settings#repository-details")
        }
        personal => {
            let (starred, pinned) = match personal {
                Change::Star(v) => (v, before.pinned),
                Change::Pin(v) => (before.starred, v),
                Change::Details { .. } => return None,
            };
            if starred || pinned {
                db.exec(b"INSERT INTO ws.repository_preferences(slug,username,starred,pinned) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(slug,username) DO UPDATE SET starred=excluded.starred,pinned=excluded.pinned",
                 &[T(slug),T(&actor.name),N(i64::from(starred)),N(i64::from(pinned))])?;
            } else {
                db.exec(
                    b"DELETE FROM ws.repository_preferences WHERE slug=?1 AND username=?2",
                    &[T(slug), T(&actor.name)],
                )?;
            }
            format!("/r/{slug}#repository-about")
        }
    };
    store::finish(db, f)?;
    Some((303, location))
}

pub fn post(f: &volume::Fence, slug: &str, op: &str, raw: &[u8], cookies: &[&str]) -> Reply {
    let l = browser_discussion::locale(cookies);
    let Some(fields) = frontend::fields(raw) else {
        return bad_view();
    };
    let Some(csrf) = fields.get("csrf") else {
        return bad_view();
    };
    let intent = if op == "settings/details" && fields.len() == 4 {
        let (Some(description), Some(topics), Some(version)) = (
            fields.get("description"),
            fields.get("topics"),
            fields.get("version"),
        ) else {
            return bad_view();
        };
        let Some(version) = copy_lease::decimal(version).and_then(|n| i64::try_from(n).ok()) else {
            return bad_view();
        };
        let Some((description, topics)) = details(description, topics) else {
            return bad_view();
        };
        Change::Details {
            version,
            description,
            topics,
        }
    } else if op == "preferences" && fields.len() == 2 {
        match fields.get("action").map(String::as_str) {
            Some("star") => Change::Star(true),
            Some("unstar") => Change::Star(false),
            Some("pin") => Change::Pin(true),
            Some("unpin") => Change::Pin(false),
            _ => return bad_view(),
        }
    } else {
        return bad_view();
    };
    let digest = match human_auth::cookie(cookies) {
        Some(Some(v)) => v,
        Some(None) => return browser_denied_lang(l),
        None => return bad_head(),
    };
    change(f, slug, &digest, csrf, intent, l).unwrap_or_else(unavailable)
}
