// SPDX-License-Identifier: MIT
//! Search only the established collaboration snapshot for a verified repo.
use super::list_search::{excerpt, CommentRows, Kind};
use super::{num, rows, text, Db, MAX_ISSUES, MAX_PULLS, MAX_TOPICS, N, T};
use rv_ui::{collab_view::Number, forge_search::Kind as HitKind};

pub(crate) struct Document {
    pub id: Number,
    pub title: String,
    pub excerpt: String,
    pub reply: Option<Number>,
}

pub(crate) fn documents(
    db: &Db,
    slug: &str,
    kind: HitKind,
    word: &str,
    mut found: impl FnMut(Document),
) -> Option<()> {
    let (table, extra, limit, comment_kind) = match kind {
        HitKind::Issues => ("issues", "", MAX_ISSUES, Kind::Issue),
        HitKind::Pulls => ("pull_requests", "", MAX_PULLS, Kind::Pull),
        HitKind::Discussions => (
            "discussion_topics",
            " AND hidden=0",
            MAX_TOPICS,
            Kind::Discussion,
        ),
        _ => return None,
    };
    let sql = format!("SELECT number,title,body FROM main.{table} WHERE slug=?1{extra} ORDER BY number DESC LIMIT ?2\0");
    let entries = rows(
        db,
        sql.as_bytes(),
        &[T(slug), N((limit + 1) as i64)],
        limit,
        |row| Some((num(row, 0)?, text(row, 1, 240)?, text(row, 2, 4096)?)),
    )?;
    let comments = CommentRows { db, slug };
    for (id, title, body) in entries {
        let (snippet, reply) = if body.to_lowercase().contains(word) {
            (excerpt(&body, word).0, None)
        } else if title.to_lowercase().contains(word) {
            (String::new(), None)
        } else if let Some((reply, snippet)) = comments.literal(comment_kind, id, word)? {
            (snippet, Some(reply))
        } else {
            continue;
        };
        found(Document {
            id,
            title,
            excerpt: snippet,
            reply,
        });
    }
    Some(())
}
