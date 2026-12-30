// SPDX-License-Identifier: MIT
//! Publish a previously admitted source tip as the first ref of a private
//! member. The object's reachable graph has already entered quarantine via
//! the ordinary Git host, and is verified again here before publication.
use super::{browser_branch::Outcome, browser_fork::Copy, core, finish, graph, ledger, open_guard,
    policy, pr_sql, refs, sha256, Admission, Anchor, Db, PackedObjects, PublishGate};
use std::time::{Duration, Instant};

fn scope(source: &Admission, target: &Admission, request: &Copy<'_>) -> bool {
    source.slug() == request.source && target.slug() == request.target && source.slug() != target.slug()
        && target.named_dynamic() && source.same_roster(target)
}

fn authorize(db: &Db, request: &Copy<'_>) -> Option<bool> {
    let owner = pr_sql::n(db, b"SELECT count(*) FROM main.users WHERE username=?1 AND role='owner'\0",
                          &[pr_sql::V::T(request.session.username)])? == 1;
    Some(owner && pr_sql::browser_writer(db, request.source, &request.session)?
               && pr_sql::browser_writer(db, request.target, &request.session)?)
}

pub fn permit_browser_fork(source: &Admission, target: &Admission, gate: &PublishGate<'_>, request: &Copy<'_>) -> Option<bool> {
    if !scope(source, target, request) { return Some(false); }
    gate.verify(target).ok()?;
    source.verify().ok()?;
    let anchor = Anchor::open(target.auth_path().ok()?.to_owned())?;
    let db = open_guard(&anchor, false)?;
    db.signed_id()?;
    let allowed = authorize(&db, request)?;
    finish(&anchor, db)?;
    Some(allowed)
}

pub fn create_browser_fork(
    source: &Admission,
    target: &Admission,
    gate: &PublishGate<'_>,
    request: &Copy<'_>,
    pack_pin: [u8; 32],
    deadline: Instant,
) -> Outcome {
    let until = deadline.min(Instant::now() + Duration::from_secs(8));
    if !scope(source, target, request) { return Outcome::Denied; }
    (|| {
        gate.verify(target).ok()?;
        if !super::automation::direct(target,"main")? {return Some(Outcome::Denied)}
        let expected = core::oid(request.expected.as_bytes())?;
        let auth = Anchor::open(target.auth_path().ok()?.to_owned())?;
        let old = open_guard(&auth, false)?;
        old.signed_id()?;
        if !authorize(&old, request)? { return Some(Outcome::Denied); }

        let guest = core::Core::open().ok()?;
        let policy = policy::Policy::open().ok()?;
        let source_tree = refs::Fixture::open(source).ok()?;
        let source_snapshot = source_tree.snapshot(&guest, &policy, until).ok()?;
        if source_snapshot.tip(request.branch).is_none_or(|reference| reference.value != expected)
            || !source_snapshot.locks.is_empty() {
            return Some(Outcome::Conflict);
        }
        let fixture = refs::Fixture::open(target).ok()?;
        let packs = PackedObjects::open_initial(fixture.objects(), until).ok()?;
        if packs.pin() != pack_pin { return Some(Outcome::Uncertain); }
        let journal = ledger::Journal { f: &fixture, guest: &guest, policy: &policy, packs: &packs, until };
        if pr_sql::pending(&old, target.slug())?.is_some() || journal.validate_reviewed(&old, target.slug()).is_err() {
            return Some(Outcome::Uncertain);
        }
        let Ok(Ok(current)) = journal.recover(false) else { return Some(Outcome::Uncertain); };
        finish(&auth, old)?;
        if !current.snap.refs.is_empty() || current.consumed >= ledger::LIMIT {
            return Some(Outcome::Conflict);
        }

        let graph = graph::check(fixture.objects(), fixture.mid, std::iter::once(expected), [0; 20], expected,
            &guest, &packs, until).ok()?;
        let source_witness = sha256(source.registration())?;
        let db = open_guard(&auth, true)?;
        db.signed_id()?;
        if pr_sql::pending(&db, target.slug())?.is_some() { return Some(Outcome::Uncertain); }
        if !authorize(&db, request)? { return Some(Outcome::Denied); }
        if source_tree.snapshot(&guest, &policy, until).ok()? != source_snapshot { return Some(Outcome::Conflict); }
        graph.recheck(fixture.objects(), fixture.mid, [0; 20], expected, &packs, until).ok()?;

        let Ok(mut stage) = journal.prepare_fork(&current, expected, request.session.username.as_bytes(), source_witness.0)
            else { return Some(Outcome::Uncertain); };
        if stage.ready().is_err() || graph.recheck(fixture.objects(), fixture.mid, [0; 20], expected, &packs, until).is_err()
            || source_tree.snapshot(&guest, &policy, until).ok().as_ref() != Some(&source_snapshot) {
            return Some(Outcome::Uncertain);
        }
        match authorize(&db, request) {
            Some(true) => {},
            Some(false) => return Some(if stage.cancel().is_ok() && finish(&auth, db).is_some() {
                Outcome::Denied
            } else {
                Outcome::Uncertain
            }),
            None => return Some(Outcome::Uncertain),
        }
        if gate.verify(target).is_err() || packs.verify_live(fixture.objects(), until).is_err()
            || stage.rename().is_err() || stage.durable().is_err() || finish(&auth, db).is_none() {
            return Some(Outcome::Uncertain);
        }
        super::automation::pushed(target,"main",expected,request.session.username);
        Some(Outcome::Created)
    })().unwrap_or(Outcome::Unavailable)
}
