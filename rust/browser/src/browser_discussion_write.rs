// SPDX-License-Identifier: MIT
//! Human discussion mutations and moderation in the sealed catalogue.
use super::{browser_issue::text, human_discussion_events::RootEvent, owned_fd::Collaboration as Route, repo_collaboration::*, HumanEvent};
use super::Val::{Null, Num as N, Text as T};

#[allow(dead_code)]
#[path = "../../large/src/repo/unicode_tables.rs"]
mod unicode_tables;

struct Topic {
    author: String,
    title: String,
    body: String,
    qa: bool,
    locked: bool,
    hidden: bool,
    answer: Option<i64>,
}

struct ReplyRow {
    author: String,
    body: String,
    depth: i64,
    hidden: bool,
}

fn topic(tx: &Transaction<'_>, n: i64) -> Result<Topic> {
    tx.row(
        b"SELECT t.author,t.title,t.body,c.kind,t.locked,t.hidden,t.accepted_reply \
          FROM main.discussion_topics t JOIN main.discussion_categories c ON c.slug=t.slug AND c.number=t.category_number \
          WHERE t.slug=?1 AND t.number=?2\0",
        &[T(tx.slug), N(n)],
        |s| Some(Topic {
            author: text(s, 0, 64)?,
            title: text(s, 1, 240)?,
            body: text(s, 2, 4096)?,
            qa: match text(s, 3, 10)?.as_str() {
                "qa" => true,
                "discussion" => false,
                _ => return None,
            },
            locked: flag(s, 4)?,
            hidden: flag(s, 5)?,
            answer: if unsafe { super::sqlite3_column_type(s, 6) } == 5 { None } else { Some(integer(s, 6)?) },
        }),
    )
}

fn reply(tx: &Transaction<'_>, n: i64, r: i64) -> Result<ReplyRow> {
    tx.row(
        b"SELECT author,body,depth,hidden FROM main.discussion_replies WHERE slug=?1 AND topic_number=?2 AND number=?3\0",
        &[T(tx.slug), N(n), N(r)],
        |s| Some(ReplyRow { author: text(s, 0, 64)?, body: text(s, 1, 2048)?, depth: integer(s, 2)?, hidden: flag(s, 3)? }),
    )
}

fn flag(s: super::Statement, col: i32) -> Option<bool> {
    match integer(s, col)? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

fn fold(name: &str) -> String {
    let rows = unicode_tables::FOLD;
    let mut out = String::new();
    for c in name.chars() {
        if let Ok(i) = rows.binary_search_by_key(&(c as u32), |row| row.0) {
            out.extend(rows[i].1.iter().map(|n| char::from_u32(*n).expect("Unicode scalar table")));
        } else {
            out.push(c);
        }
    }
    out
}

enum Sequence {
    Category,
    Topic,
    Reply(i64),
    Audit,
}

fn next(tx: &Transaction<'_>, sequence: Sequence) -> Result<i64> {
    let slug = tx.slug;
    let (table, key, scoped, total) = match sequence {
        Sequence::Category => ("discussion_categories", vec![T(slug)], 24, 1024),
        Sequence::Topic => ("discussion_topics", vec![T(slug)], 512, 4096),
        Sequence::Reply(n) => ("discussion_replies", vec![T(slug), N(n)], 256, 16384),
        Sequence::Audit => ("discussion_moderation", vec![T(slug)], 4096, 32768),
    };
    let clause = if key.len() == 2 { "slug=?1 AND topic_number=?2" } else { "slug=?1" };
    if tx.number(format!("SELECT count(*) FROM main.{table} WHERE {clause}\0").as_bytes(), &key)? >= scoped
        || tx.number(format!("SELECT count(*) FROM main.{table}\0").as_bytes(), &[])? >= total
    {
        return Err(Error::Full);
    }
    let n = tx.number(format!("SELECT coalesce(max(number),0)+1 FROM main.{table} WHERE {clause}\0").as_bytes(), &key)?;
    if !(1..=i64::from(i32::MAX)).contains(&n) {
        return Err(Error::Full);
    }
    Ok(n)
}

fn publish(tx: &Transaction<'_>, event: RootEvent) -> Result<()> {
    tx.publish(HumanEvent::Discussion(event))
}

fn add_category(tx: &Transaction<'_>, form: &mut Fields) -> Result<String> {
    tx.role(3)?;
    let name = form.title("name")?;
    let key = fold(&name);
    let kind = match form.take("kind")?.as_str() {
        "discussion" => "discussion",
        "qa" => "qa",
        _ => return Err(Error::Invalid),
    };
    if tx.number(b"SELECT count(*) FROM main.discussion_categories WHERE slug=?1 AND name_key=?2\0", &[T(tx.slug), T(&key)])? != 0 {
        return Err(Error::Conflict);
    }
    let n = next(tx, Sequence::Category)?;
    tx.run(
        b"INSERT INTO main.discussion_categories(slug,number,name,name_key,kind,created_by,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7)\0",
        &[T(tx.slug), N(n), T(&name), T(&key), T(kind), T(&tx.actor.name), N(tx.now)],
    )?;
    publish(tx, RootEvent::Category { category: n, kind })?;
    Ok(format!("/r/{}/discussions?category={n}", tx.slug))
}

fn add_topic(tx: &Transaction<'_>, form: &mut Fields) -> Result<String> {
    tx.role(2)?;
    let category = form.number("category")?;
    let title = form.title("title")?;
    let body = form.body("body", 4096, true)?;
    if tx.number(b"SELECT count(*) FROM main.discussion_categories WHERE slug=?1 AND number=?2\0", &[T(tx.slug), N(category)])? != 1 {
        return Err(Error::Missing);
    }
    let n = next(tx, Sequence::Topic)?;
    tx.run(
        b"INSERT INTO main.discussion_topics(slug,number,category_number,title,body,author,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?7)\0",
        &[T(tx.slug), N(n), N(category), T(&title), T(&body), T(&tx.actor.name), N(tx.now)],
    )?;
    publish(tx, RootEvent::Topic { topic: n, category })?;
    Ok(format!("/r/{}/discussions/{n}", tx.slug))
}

fn add_reply(tx: &Transaction<'_>, topic: i64, form: &mut Fields) -> Result<String> {
    let parent = form.parent()?;
    let body = form.body("body", 2048, true)?;
    let depth = match parent {
        Some(parent) => {
            let row = reply(tx, topic, parent)?;
            if row.hidden || row.depth >= 6 {
                return Err(Error::Conflict);
            }
            row.depth + 1
        }
        None => 0,
    };
    let n = next(tx, Sequence::Reply(topic))?;
    tx.run(
        b"INSERT INTO main.discussion_replies(slug,topic_number,number,parent_number,depth,body,author,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)\0",
        &[T(tx.slug), N(topic), N(n), parent.map_or(Null, N), N(depth), T(&body), T(&tx.actor.name), N(tx.now)],
    )?;
    touch(tx, topic)?;
    publish(tx, RootEvent::Reply { topic, reply: n, parent })?;
    Ok(location(tx.slug, "discussions", topic, "discussion-reply", n))
}

fn audit(tx: &Transaction<'_>, topic: i64, reply: Option<i64>, action: &str, reason: &str) -> Result<i64> {
    let n = next(tx, Sequence::Audit)?;
    tx.run(
        b"INSERT INTO main.discussion_moderation(slug,number,topic_number,reply_number,action,actor,reason,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)\0",
        &[T(tx.slug), N(n), N(topic), reply.map_or(Null, N), T(action), T(&tx.actor.name), T(reason), N(tx.now)],
    )?;
    Ok(n)
}

fn touch(tx: &Transaction<'_>, topic: i64) -> Result<()> {
    tx.run(
        b"UPDATE main.discussion_topics SET updated_at=max(updated_at,?3) WHERE slug=?1 AND number=?2\0",
        &[T(tx.slug), N(topic), N(tx.now)],
    )
}

pub(super) fn apply(tx: &Transaction<'_>, route: Route, form: &mut Fields) -> Result<String> {
    match route {
        Route::DiscussionCategory => return add_category(tx, form),
        Route::DiscussionCreate => return add_topic(tx, form),
        _ => {}
    }
    let n = form.number("id")?;
    let current = topic(tx, n)?;
    let slug = tx.slug;
    let now = tx.now;
    let url = format!("/r/{slug}/discussions/{n}");
    if current.hidden && route != Route::DiscussionHideTopic {
        return Err(Error::Conflict);
    }
    match route {
        Route::DiscussionReply => {
            if current.locked {
                return Err(Error::Conflict);
            }
            return add_reply(tx, n, form);
        }
        Route::DiscussionAnswer => {
            tx.edits(&current.author)?;
            if current.locked || !current.qa {
                return Err(Error::Conflict);
            }
            let raw = form.take("reply")?;
            let answer = if raw.is_empty() { None } else { Some(Fields::id(&raw)?) };
            if let Some(id) = answer {
                if reply(tx, n, id)?.hidden {
                    return Err(Error::Conflict);
                }
            }
            if current.answer != answer {
                tx.run(
                    b"UPDATE main.discussion_topics SET accepted_reply=?3,updated_at=max(updated_at,?4) WHERE slug=?1 AND number=?2\0",
                    &[T(slug), N(n), answer.map_or(Null, N), N(now)],
                )?;
                publish(tx, RootEvent::Answer { topic: n, answer })?;
            }
            if let Some(id) = answer {
                return Ok(location(slug, "discussions", n, "discussion-reply", id));
            }
        }
        Route::DiscussionLock | Route::DiscussionUnlock => {
            tx.role(3)?;
            let reason = form.reason()?;
            let locked = route == Route::DiscussionLock;
            if current.locked != locked {
                let id = audit(tx, n, None, if locked { "locked" } else { "unlocked" }, &reason)?;
                tx.run(
                    b"UPDATE main.discussion_topics SET locked=?3,updated_at=max(updated_at,?4) WHERE slug=?1 AND number=?2\0",
                    &[T(slug), N(n), N(i64::from(locked)), N(now)],
                )?;
                publish(tx, RootEvent::Lock { topic: n, locked, audit: id })?;
            }
        }
        Route::DiscussionHideTopic | Route::DiscussionHideReply => {
            tx.role(3)?;
            let reason = form.reason()?;
            let (r, cleared, action) = if route == Route::DiscussionHideTopic {
                if current.hidden {
                    return Ok(url);
                }
                tx.run(
                    b"UPDATE main.discussion_topics SET hidden=1,accepted_reply=NULL,updated_at=max(updated_at,?3) WHERE slug=?1 AND number=?2\0",
                    &[T(slug), N(n), N(now)],
                )?;
                (None, current.answer.is_some(), "topic-hidden")
            } else {
                let r = form.number("reply")?;
                if reply(tx, n, r)?.hidden {
                    return Ok(url);
                }
                tx.run(
                    b"UPDATE main.discussion_topics SET accepted_reply=CASE WHEN accepted_reply=?3 THEN NULL ELSE accepted_reply END,updated_at=max(updated_at,?4) WHERE slug=?1 AND number=?2\0",
                    &[T(slug), N(n), N(r), N(now)],
                )?;
                tx.run(
                    b"UPDATE main.discussion_replies SET hidden=1 WHERE slug=?1 AND topic_number=?2 AND number=?3\0",
                    &[T(slug), N(n), N(r)],
                )?;
                (Some(r), current.answer == Some(r), "reply-hidden")
            };
            let id = audit(tx, n, r, action, &reason)?;
            publish(tx, RootEvent::Hidden { topic: n, reply: r, audit: id, cleared })?;
            if let Some(r) = r {
                return Ok(location(slug, "discussions", n, "discussion-reply", r));
            }
        }
        Route::DiscussionEdit => {
            tx.edits(&current.author)?;
            if current.locked && tx.actor.access != 3 {
                return Err(Error::Conflict);
            }
            let version = form.version()?;
            let title = form.title("title")?;
            let body = form.body("body", 4096, true)?;
            check_version(&version, &current.title, &current.body)?;
            tx.run(
                b"UPDATE main.discussion_topics SET title=?3,body=?4,updated_at=max(updated_at,?5) WHERE slug=?1 AND number=?2\0",
                &[T(slug), N(n), T(&title), T(&body), N(now)],
            )?;
        }
        Route::DiscussionReplyEdit => {
            let id = form.number("reply")?;
            let row = reply(tx, n, id)?;
            tx.edits(&row.author)?;
            if row.hidden || (current.locked && tx.actor.access != 3) {
                return Err(Error::Conflict);
            }
            let version = form.version()?;
            let body = form.body("body", 2048, true)?;
            check_version(&version, "", &row.body)?;
            tx.run(b"UPDATE main.discussion_replies SET body=?4 WHERE slug=?1 AND topic_number=?2 AND number=?3\0",
                &[T(slug), N(n), N(id), T(&body)])?;
            touch(tx, n)?;
            return Ok(location(slug, "discussions", n, "discussion-reply", id));
        }
        _ => return Err(Error::Invalid),
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    #[test]
    fn category_keys_use_full_case_folding() {
        for (name, key) in [("Вопросы", "вопросы"), ("Straße", "strasse"), ("Σς", "σσ"), ("İ", "i\u{307}")] {
            assert_eq!(super::fold(name), key);
        }
    }
}
