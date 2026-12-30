// SPDX-License-Identifier: MIT
//! Owner-authorized cursor for new events in one enrolled repository.
use super::*;
use Val::{Blob as B, Num as N, Text as T};

pub(super) const SCOPE: u16 = 16;
const PAGE: usize = 50;

pub(super) fn consent(db: &Db, slug: &str, agent: &str, now: i64) -> Option<()> {
    db.exec(
        b"DELETE FROM ws.agent_event_feeds AS f WHERE slug=?1 AND NOT EXISTS (
          SELECT 1 FROM main.agent_credentials c WHERE c.slug=f.slug AND c.id=f.agent_id
          AND c.generation=f.generation AND c.expires_at>?2)\0",
        &[T(slug), N(now)],
    )?;
    let start = db.number(b"SELECT count(*) FROM main.forge_events WHERE slug=?1\0", &[T(slug)])?;
    db.exec(
        b"INSERT INTO ws.agent_event_feeds(slug,agent_id,generation,first_sequence) VALUES(?1,?2,0,?3)\0",
        &[T(slug), T(agent), N(start)],
    )
}

fn token_digest(authorization: Option<&str>) -> Option<[u8; 32]> {
    let token = authorization?.strip_prefix("Bearer ")?;
    if token.len() != 51 || !token.starts_with("rva_api_") || !token.as_bytes()[8..].iter().copied().all(alnum) {
        return None;
    }
    let mut input = b"RattleVCS Forge service bearer credential v1\0forge-api\0".to_vec();
    input.extend_from_slice(token.as_bytes());
    let digest = sha(&input);
    input.fill(0);
    digest
}

pub(super) fn read(f: &volume::Fence, slug: &str, after: i64, authorization: Option<&str>) -> Reply {
    let forbidden = || answer(403, r#"{"error":"event polling is unavailable for this credential"}"#);
    let Some(digest) = token_digest(authorization) else {
        return answer(401, r#"{"error":"authentication required"}"#)
    };
    (|| {
        let h = f.maintenance()?;
        let _gate = h.hot_gate()??;
        if slug != f.slug || h.agent_grants(slug).is_none_or(|(_, api)| api & SCOPE == 0) {
            return Some(not_found());
        }
        let account = Db::open(f, false)?;
        account.check_schema(f, false)?;
        let now = human_auth::now()?;
        let credential = [T(slug), B(&digest), N(now), N(SCOPE.into())];
        let mask = account.number(
            b"SELECT coalesce((SELECT c.scope_mask FROM main.agent_credentials c
              JOIN main.users u ON u.username=c.issuer AND u.role='owner' AND u.session_revision=c.issuer_revision
              WHERE c.slug=?1 AND c.audience='forge-api' AND c.digest=?2 AND c.issued_at<=?3 AND c.expires_at>?3),0)\0",
            &credential[..3],
        )?;
        human_auth::finish(f, account)?;
        if mask == 0 {
            return Some(answer(401, r#"{"error":"authentication required"}"#));
        }
        if mask != i64::from(SCOPE) { return Some(forbidden()) }
        let (db, attached) = workspace::open_acl(f, false)?;
        if !attached {
            return Some(forbidden());
        }
        let start = db.number(
            b"SELECT coalesce((SELECT f.first_sequence FROM ws.agent_event_feeds f
                JOIN main.agent_credentials c ON c.slug=f.slug AND c.id=f.agent_id AND c.generation=f.generation
                JOIN main.users u ON u.username=c.issuer AND u.role='owner' AND u.session_revision=c.issuer_revision
                WHERE f.slug=?1 AND c.audience='forge-api' AND c.digest=?2 AND c.issued_at<=?3 AND c.expires_at>?3 AND c.scope_mask=?4),-1)\0",
            &credential,
        )?;
        if start < 0 {
            return Some(forbidden());
        }
        let total = db.number(b"SELECT count(*) FROM main.forge_events WHERE slug=?1\0", &[T(slug)])?;
        if !(start..=32768).contains(&total) { return None }
        let offset = after.max(start).min(total);
        let q = db.bound(
            b"SELECT json_object('id',event_id,'kind',kind,'entity',entity,'created_at',created_at)
              FROM main.forge_events WHERE slug=?1 ORDER BY sequence LIMIT ?2 OFFSET ?3\0",
            &[T(slug), N(PAGE as i64), N(offset)],
            true,
        )?;
        let mut items = Vec::new();
        loop {
            match unsafe { sqlite3_step(q.0) } {
                SQLITE_DONE => break,
                SQLITE_ROW if items.len() < PAGE => items.push(browser_issue::text(q.0, 0, 512)?),
                _ => return None,
            }
        }
        q.finish()?;
        let next = offset + items.len() as i64;
        workspace::finish_acl(f, db, true, false)?;
        Some((200, format!(r#"{{"events":[{}],"next_after":{next},"has_more":{}}}"#, items.join(","), next < total)))
    })().unwrap_or_else(unavailable)
}
