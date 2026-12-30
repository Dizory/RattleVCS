// SPDX-License-Identifier: MIT
//! Live repository authorization after the local OpenSSH transport proves a key.
use super::{acl_snapshot, automation, core, finish, open_guard, pr_sql::{n, V::T},
    publish, safe_user, sha256, ssh_keys, Admission, Anchor, Db, FixtureOutcome, GitProof,
    Oid, PublishGate, Worker, DONE, ROW};
use std::time::{Duration, Instant};

pub struct Registration {
    pub id: String,
    pub owner: String,
}

fn locate(claim: &Admission, sql: &[u8], value: &str) -> Option<Option<Registration>> {
    claim.verify().ok()?;
    let Some(db) = automation::catalog(claim, false)? else { return Some(None); };
    match n(&db, b"SELECT count(*) FROM sqlite_schema WHERE name='ssh_keys' AND type='table'", &[])? {
        0 => return Some(None),
        1 => {},
        _ => return None,
    }
    let row = db.pr_stmt(sql, &[T(value)], true)?;
    match row.step() {
        DONE => { row.finish()?; return Some(None); },
        ROW => {},
        _ => return None,
    }
    let id = row.text_pr(0, 64)?;
    let owner = row.text_pr(1, 32)?;
    let encoded = row.text_pr(2, 68)?;
    let fingerprint = row.text_pr(3, 64)?;
    let public = format!("{} {encoded}", ssh_keys::KEY_TYPE);
    let key = ssh_keys::parse(&public)?;
    let expected = core::hex(&sha256(&key.blob)?.0);
    if !ssh_keys::id(&id) || !safe_user(owner.as_bytes()) || expected != fingerprint || row.step() != DONE {
        return None;
    }
    row.finish()?;
    db.signed_id()?;
    claim.verify().ok()?;
    Some(Some(Registration { id, owner }))
}

pub fn by_key(claim: &Admission, encoded: &str) -> Option<Registration> {
    let public = format!("{} {encoded}", ssh_keys::KEY_TYPE);
    if ssh_keys::parse(&public)?.encoded != encoded { return None; }
    locate(claim, b"SELECT id,owner,public_key,fingerprint FROM ssh_keys WHERE public_key=?1 LIMIT 2", encoded)?
}

pub fn by_id(claim: &Admission, id: &str) -> Option<Option<Registration>> {
    if !ssh_keys::id(id) { return Some(None); }
    locate(claim, b"SELECT id,owner,public_key,fingerprint FROM ssh_keys WHERE id=?1 LIMIT 2", id)
}

pub(super) fn authorized(db: &Db, claim: &Admission, user: &[u8], id: &str, write: bool, until: Instant) -> Option<bool> {
    if !by_id(claim, id)?.is_some_and(|key| key.owner.as_bytes() == user) { return Some(false); }
    if write && super::repository_archived(claim)? { return Some(false); }
    let worker = Worker::connect(until.min(Instant::now() + Duration::from_secs(2)))?;
    let facts = acl_snapshot(db, &worker.statements[0], user, claim.slug().as_bytes())?;
    worker.repository_permission(&facts, write)
}

pub(super) fn permit_inner(anchor: &Anchor, claim: &Admission, user: &[u8], id: &str, write: bool,
    until: Instant) -> Option<bool> {
    let db = open_guard(anchor, false)?;
    let allowed = authorized(&db, claim, user, id, write, until)?;
    finish(anchor, db)?;
    Some(allowed)
}

pub fn permit(claim: &Admission, user: &[u8], id: &str, write: bool, until: Instant) -> FixtureOutcome {
    let allowed = (|| {
        claim.verify().ok()?;
        let anchor = Anchor::open(claim.auth_path().ok()?.to_owned())?;
        permit_inner(&anchor, claim, user, id, write, until)
    })();
    match allowed {
        Some(true) => FixtureOutcome::Permitted,
        Some(false) => FixtureOutcome::Denied,
        None => FixtureOutcome::Refused,
    }
}

pub fn publish_ref(claim: &Admission, gate: &PublishGate<'_>, user: &[u8], id: &str, branch: &str,
    old: Option<Oid>, new: Oid, pack_pin: [u8; 32], until: Instant) -> FixtureOutcome {
    (|| {
        let anchor = Anchor::open(claim.auth_path().ok()?.to_owned())?;
        publish(&anchor, claim, gate, user, GitProof::Ssh(id), branch, old, new, Some(pack_pin), until, |_| Some(()))
    })().unwrap_or(FixtureOutcome::Refused)
}
