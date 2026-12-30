// SPDX-License-Identifier: MIT
//! Write a review note for the owner-verified current pull request pair.
use super::{
    core, now,
    pr_review_note::{review_body, review_note, ReviewKind, ReviewPin},
    pr_sql::{
        self as sql,
        V::{N, T},
    },
    Db, Oid, PrReply, DONE, ROW,
};

#[path = "../../../collab/src/printable.rs"]
mod printable;

const MAX_COMMENTS: usize = 128;
const MAX_NUMBER: u32 = 2147483647;

pub struct AgentReview {
    pub(super) number: u32,
    pub(super) expected_revision: Option<u32>,
    pub(super) from: Oid,
    pub(super) base: Oid,
    seen: usize,
    kind: ReviewKind,
    text: String,
}

impl AgentReview {
    pub fn new(
        number: u32,
        expected_revision: Option<u32>,
        from: Oid,
        base: Oid,
        seen: usize,
        kind: ReviewKind,
        text: &str,
    ) -> Option<Self> {
        if !(1..=MAX_NUMBER).contains(&number) || from == base || seen > MAX_COMMENTS {
            return None;
        }
        let body = text.replace("\r\n", "\n").replace('\r', "\n");
        if !body.chars().all(|c| {
            printable::ok(c) || matches!(c, '\t' | '\n') || (c.is_whitespace() && !c.is_control())
        }) {
            return None;
        }
        let source = core::hex(&from);
        let target = core::hex(&base);
        let pin = ReviewPin::new(expected_revision.unwrap_or(0), &source, &target)?;
        review_body(pin, kind, &body)?;
        Some(Self {
            number,
            expected_revision,
            from,
            base,
            seen,
            kind,
            text: body,
        })
    }

    fn receipt(&self, db: &Db, slug: &str, id: u32, rendered: &str) -> Option<PrReply> {
        let note = review_note(rendered)?;
        let data = sql::text(
            db,
            b"SELECT json_object(
          'slug',slug,'number',number,'pr_number',pr_number,'author',author,'created_at',created_at,
          'revision',?4,'source_oid',?5,'target_oid',?6,'verdict',?7,'body',?8)
          FROM main.pull_request_comments WHERE slug=?1 AND pr_number=?2 AND number=?3\0",
            &[
                T(slug),
                N(self.number.into()),
                N(id.into()),
                N(note.pin.version.into()),
                T(note.pin.source),
                T(note.pin.target),
                T(note.kind.value()),
                T(note.text),
            ],
            8192,
        )?;
        Some(PrReply::Done {
            number: self.number,
            body: data,
            ref_after: None,
        })
    }
}

pub(super) fn apply(
    db: &Db,
    slug: &str,
    actor: sql::Author<'_>,
    revision: u32,
    input: &AgentReview,
) -> Option<PrReply> {
    let name = actor.name();
    let source = core::hex(&input.from);
    let target = core::hex(&input.base);
    let pin = ReviewPin::new(revision, &source, &target)?;
    let rendered = review_body(pin, input.kind, &input.text)?;
    let key = [T(slug), N(input.number.into())];
    if input.kind != ReviewKind::Comment
        && sql::n(
            db,
            b"SELECT count(*) FROM main.pull_requests WHERE slug=?1 AND number=?2 AND author=?3\0",
            &[T(slug), N(input.number.into()), T(&name)],
        )? != 0
    {
        return Some(PrReply::Denied);
    }
    let q = db.pr_stmt(
        b"SELECT number,author,body FROM main.pull_request_comments
        WHERE slug=?1 AND pr_number=?2 ORDER BY number LIMIT 129\0",
        &key,
        true,
    )?;
    let mut count = 0;
    let mut after_seen = None;
    let mut prior = None;
    let mut last_id = 0;
    loop {
        match q.step() {
            DONE => break,
            ROW if count == MAX_COMMENTS => return Some(PrReply::Limit),
            ROW => {
                last_id = u32::try_from(q.integer(0)?)
                    .ok()
                    .filter(|n| (1..=MAX_NUMBER).contains(n))?;
                if q.text_pr(1, 64)?.as_str() == name {
                    let body = q.text_pr(2, 2048)?;
                    if let Some(note) = review_note(&body) {
                        if count >= input.seen {
                            after_seen = Some((last_id, body == rendered));
                        }
                        if note.pin == pin && note.kind != ReviewKind::Comment {
                            prior = Some(note.kind);
                        }
                    }
                }
                count += 1;
            }
            _ => return None,
        }
    }
    q.finish()?;
    if input.seen > count {
        return Some(PrReply::Stale);
    }
    if let Some((id, same)) = after_seen {
        return if same {
            input.receipt(db, slug, id, &rendered)
        } else {
            Some(PrReply::Stale)
        };
    }
    if input.kind == ReviewKind::Withdraw
        && !matches!(prior, Some(ReviewKind::Approve | ReviewKind::Changes))
    {
        return Some(PrReply::Stale);
    }
    if count >= MAX_COMMENTS
        || last_id == MAX_NUMBER
        || sql::n(
            db,
            b"SELECT count(*) FROM main.pull_request_comments\0",
            &[],
        )? >= 16384
    {
        return Some(PrReply::Limit);
    }
    let reply = last_id + 1;
    let timestamp = now()?;
    let Some(event) = sql::plan_event(
        db,
        slug,
        actor,
        sql::Kind::Reply(reply),
        input.number,
        timestamp,
    )?
    else {
        return Some(PrReply::Queue);
    };
    sql::act(
        db,
        b"INSERT INTO main.pull_request_comments(slug,pr_number,number,author,body,created_at)
        VALUES(?1,?2,?3,?4,?5,?6)\0",
        &[
            T(slug),
            N(input.number.into()),
            N(reply.into()),
            T(&name),
            T(&rendered),
            N(timestamp),
        ],
    )?;
    sql::act(
        db,
        b"UPDATE main.pull_requests SET updated_at=max(updated_at,?3)
        WHERE slug=?1 AND number=?2 AND status='open'\0",
        &[T(slug), N(input.number.into()), N(timestamp)],
    )?;
    if sql::changes(db)? != 1 {
        return None;
    }
    event.write(db)?;
    input.receipt(db, slug, reply, &rendered)
}
