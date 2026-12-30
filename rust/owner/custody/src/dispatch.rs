// SPDX-License-Identifier: MIT
//! Serialized outbox admission, asynchronous HTTPS, and fenced receipts.
//! No request thread owns SQLite locks. Recover an unacknowledged delivery
//! with its original idempotency key after the lease expires.
use super::{
    automation::catalog,
    finish, now, open_guard,
    pr_sql::{
        act, n,
        V::{N, T},
    },
    Admission, Anchor, Db, DONE, ROW,
};
use rv_automation::{delivery::Request, vault, webhooks};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
mod extensions;

struct Subscription {
    id: i64,
    slug: String,
    version: i64,
    mask: i64,
    events: i64,
    activity: i64,
    owner: String,
}
struct Message {
    id: i64,
    attempt: i64,
    request: Request,
}
struct Receipt {
    id: i64,
    attempt: i64,
    status: i32,
}

fn subscriptions(db: &Db) -> Option<Vec<Subscription>> {
    let q=db.pr_stmt(b"SELECT id,slug,version,events,auth_seq,activity_seq,author FROM webhooks h WHERE enabled=1
        AND NOT EXISTS(SELECT 1 FROM repository_archives a WHERE a.slug=h.slug AND a.archived=1)
        ORDER BY id LIMIT 65",&[],true)?;
    let mut v = vec![];
    loop {
        match q.step() {
            ROW if v.len() < 64 => v.push(Subscription {
                id: q.integer(0)?,
                slug: q.text_pr(1, 128)?,
                version: q.integer(2)?,
                mask: q.integer(3)?,
                events: q.integer(4)?,
                activity: q.integer(5)?,
                owner: q.text_pr(6, 64)?,
            }),
            DONE => break,
            _ => return None,
        }
    }
    q.finish()?;
    Some(v)
}
fn quote(text: &str) -> String {
    let mut result = String::new();
    rv_git::json::escape(&mut result, text);
    result
}
fn enqueue(db: &Db, auth: &Db, hook: &Subscription, ts: i64) -> Option<bool> {
    let mut slots=32-n(db,b"SELECT count(*) FROM deliveries WHERE hook=?1 AND state IN ('sending','waiting','failed') AND attempt<3",&[N(hook.id)])?;
    if slots <= 0 {
        return Some(false);
    }
    let mut work = false;
    for local in [false, true] {
        let (source, sql, previous): (&Db, &[u8], i64) = if local {
            (db,b"SELECT id,kind,actor,subject,stamp,CASE WHEN kind='git.push' THEN detail ELSE '' END FROM activity WHERE slug=?1 AND id>?2 ORDER BY id LIMIT 64",hook.activity)
        } else {
            (auth,b"SELECT sequence,kind,actor,entity,created_at,'' FROM forge_events WHERE slug=?1 AND sequence>?2 ORDER BY sequence LIMIT 64",hook.events)
        };
        let q = source.pr_stmt(sql, &[T(&hook.slug), N(previous)], true)?;
        let mut through = previous;
        let mut rows = 0;
        while slots > 0 {
            match q.step() {
                ROW => {}
                DONE => break,
                _ => return None,
            }
            rows += 1;
            through = q.integer(0)?;
            let kind = q.text_pr(1, 80)?;
            if !webhooks::accepts(hook.mask, &kind) {
                continue;
            }
            let token = vault::id()?;
            let actor = q.text_pr(2, 128)?;
            let subject = q.text_pr(3, 512)?;
            let created = q.integer(4)?;
            let after = q.text_pr(5, 40)?;
            let revision = if kind == "git.push" && rv_git::hex_id(after.as_bytes()) {
                format!(r#","after":"{after}""#)
            } else {
                String::new()
            };
            let body = format!(
                r#"{{"delivery":"{token}","repository":{},"event":{},"actor":{},"entity":{},"created_at":{created}{revision}}}"#,
                quote(&hook.slug),
                quote(&kind),
                quote(&actor),
                quote(&subject)
            );
            if body.len() > 2048 {
                return None;
            }
            act(db,b"INSERT INTO deliveries(token,hook,version,kind,body,state,attempt,due,status,updated)
       VALUES(?1,?2,?3,?4,?5,'waiting',0,?6,0,?6)",&[T(&token),N(hook.id),N(hook.version),T(&kind),T(&body),N(ts)])?;
            slots -= 1;
        }
        q.finish()?;
        if through != previous {
            let update: &[u8] = if local {
                b"UPDATE webhooks SET activity_seq=?1 WHERE id=?2 AND version=?3"
            } else {
                b"UPDATE webhooks SET auth_seq=?1 WHERE id=?2 AND version=?3"
            };
            act(db, update, &[N(through), N(hook.id), N(hook.version)])?;
        }
        work |= rows == 64;
    }
    Some(work)
}
fn receipt(db: &Db, r: Receipt, ts: i64) -> Option<()> {
    let state = if (200..300).contains(&r.status) {
        "done"
    } else {
        "failed"
    };
    let due = ts + if r.attempt <= 1 { 30 } else { 180 };
    act(db,b"UPDATE deliveries SET state=?1,status=?2,due=?3,updated=?4 WHERE id=?5 AND state='sending' AND attempt=?6",
 &[T(state),N(i64::from(r.status)),N(due),N(ts),N(r.id),N(r.attempt)])
}
fn reserve(db: &Db, claim: &Admission, ts: i64) -> Option<Option<Message>> {
    let q=db.pr_stmt(b"SELECT d.id,d.attempt,d.token,d.kind,d.body,h.url,h.sealed,h.slug
   FROM deliveries d JOIN webhooks h ON h.id=d.hook AND h.version=d.version AND h.enabled=1
   WHERE d.due<=?1 AND ((d.state='failed' AND d.attempt<3) OR d.state='waiting' OR (d.state='sending' AND d.attempt<6))
   AND NOT EXISTS(SELECT 1 FROM repository_archives a WHERE a.slug=h.slug AND a.archived=1)
   ORDER BY d.due,d.id LIMIT 1",&[N(ts)],true)?;
    match q.step() {
        ROW => {}
        DONE => return Some(None),
        _ => return None,
    }
    let id = q.integer(0)?;
    let attempt = q.integer(1)? + 1;
    let token = q.text_pr(2, 32)?;
    let event = q.text_pr(3, 80)?;
    let body = q.text_pr(4, 2048)?;
    let url = q.text_pr(5, 768)?;
    let sealed = q.text_pr(6, 570)?;
    let slug = q.text_pr(7, 128)?;
    q.finish()?;
    let mac = vault::sign(
        claim.auth_path().ok()?.parent()?,
        &format!("webhook/{slug}/{url}"),
        &sealed,
        body.as_bytes(),
    )?;
    act(
        db,
        b"UPDATE deliveries SET state='sending',attempt=?1,due=?2,updated=?3,status=0 WHERE id=?4",
        &[N(attempt), N(ts + 45), N(ts), N(id)],
    )?;
    Some(Some(Message {
        id,
        attempt,
        request: Request {
            url,
            token,
            event,
            mac,
            body,
        },
    }))
}
fn transact(
    claim: &Admission,
    result: Option<Receipt>,
    scan: bool,
) -> Option<(Option<Message>, Option<u64>)> {
    let path = claim.auth_path().ok()?.parent()?.join("workspace.sqlite3");
    if !path.try_exists().ok()? {
        return Some((None, None));
    }
    let gate = claim.enter().ok()?;
    gate.verify(claim).ok()?;
    let Some(db) = catalog(claim, true)? else {
        return Some((None, None));
    };
    let ts = now()?;
    if let Some(result) = result {
        receipt(&db, result, ts)?
    }
    let active = subscriptions(&db)?;
    let apps = extensions::active(&db)?;
    let mut more = false;
    if scan && (!active.is_empty() || !apps.is_empty()) {
        let a = Anchor::open(claim.auth_path().ok()?.to_owned())?;
        let auth = open_guard(&a, false)?;
        for app in apps {
            more |= app.handle(&db, &auth, ts)?;
        }
        for hook in active {
            if n(&auth,b"SELECT count(*) FROM repositories r JOIN users u ON u.username=?1 AND u.role='owner' WHERE r.slug=?2",
       &[T(&hook.owner),T(&hook.slug)])?!=1{
        act(&db,b"UPDATE webhooks SET version=version+1,enabled=0 WHERE id=?1",&[N(hook.id)])?;
        act(&db,b"UPDATE deliveries SET state='cancelled' WHERE hook=?1 AND state IN ('waiting','sending')",&[N(hook.id)])?;
        continue
     }
            more |= enqueue(&db, &auth, &hook, ts)?;
            act(&db,b"UPDATE deliveries SET state='failed',status=0 WHERE hook=?1 AND state='sending' AND due<=?2 AND attempt>=6",&[N(hook.id),N(ts)])?;
            act(&db,b"DELETE FROM deliveries WHERE hook=?1 AND id<=(SELECT id FROM deliveries WHERE hook=?1 ORDER BY id DESC LIMIT 1 OFFSET 32)
      AND (state IN ('done','cancelled') OR (state='failed' AND attempt>=3))",&[N(hook.id)])?;
        }
        finish(&a, auth)?;
    }
    let message = if scan { reserve(&db, claim, ts)? } else { None };
    let due=n(&db,b"SELECT coalesce(min(d.due),0) FROM deliveries d JOIN webhooks h ON h.id=d.hook AND h.version=d.version AND h.enabled=1
   WHERE (d.state IN ('waiting','sending') OR (d.state='failed' AND d.attempt<3))
   AND NOT EXISTS(SELECT 1 FROM repository_archives a WHERE a.slug=h.slug AND a.archived=1)",&[])?;
    let delay = if more {
        Some(1)
    } else if due > 0 {
        Some((due - ts).max(0) as u64)
    } else {
        None
    };
    if db
        .integer(b"PRAGMA page_size")?
        .checked_mul(db.integer(b"PRAGMA page_count")?)?
        > 16 * 1024 * 1024
    {
        return None;
    }
    gate.verify(claim).ok()?;
    db.signed_id()?;
    db.exec("COMMIT")?;
    db.finalize()?;
    Some((message, delay))
}

/// One network operation at a time. The listener remains responsive to
/// requests and verified stop signals, including during DNS and TLS setup.
pub struct Outbox {
    due: Option<Instant>,
    flight: Option<JoinHandle<Receipt>>,
    dirty: bool,
}
impl Outbox {
    pub fn new() -> Self {
        Self {
            due: None,
            flight: None,
            dirty: true,
        }
    }
    pub fn changed(&mut self) {
        self.dirty = true
    }
    pub fn wake(&self, until: Instant) -> Instant {
        if self.flight.is_some() {
            until.min(Instant::now() + Duration::from_millis(150))
        } else {
            self.due.map_or(until, |at| until.min(at))
        }
    }
    pub fn tick(&mut self, claim: &Admission) {
        if self.flight.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let done = self.flight.take().and_then(|h| h.join().ok());
        if !self.dirty && done.is_none() && !self.due.is_some_and(|v| Instant::now() >= v) {
            return;
        }
        self.dirty = false;
        let Some((msg, next)) = transact(claim, done, true) else {
            self.due = Some(Instant::now() + Duration::from_secs(10));
            return;
        };
        self.due = next.and_then(|s| Instant::now().checked_add(Duration::from_secs(s)));
        if let Some(Message {
            id,
            attempt,
            request,
        }) = msg
        {
            self.flight = thread::Builder::new()
                .name("forge-delivery".into())
                .spawn(move || Receipt {
                    id,
                    attempt,
                    status: request.send(),
                })
                .ok();
        }
    }
    pub fn stop(&mut self, claim: &Admission) {
        if self.flight.as_ref().is_some_and(|h| h.is_finished()) {
            if let Some(r) = self.flight.take().and_then(|h| h.join().ok()) {
                let _ = transact(claim, Some(r), false);
            }
        }
    }
}
