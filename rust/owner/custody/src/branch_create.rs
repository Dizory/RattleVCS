// SPDX-License-Identifier: MIT
//! Publish an absent branch at an independently checked existing source tip.
use super::{browser_branch::{Create, Outcome}, core, finish, graph, ledger, open_guard, policy,
    pr_sql, refs, Admission, Anchor, PackedObjects, PublishGate};
use std::time::{Duration, Instant};

pub fn create_browser_branch(
    claim: &Admission,
    gate: &PublishGate<'_>,
    request: &Create<'_>,
    pack_pin: [u8; 32],
    deadline: Instant,
) -> Outcome {
    let until = deadline.min(Instant::now() + Duration::from_secs(8));
    if claim.slug() != request.slug || claim.initial_main() || claim.followup_main()
        || claim.dynamic_new() && !claim.named_dynamic() {
        return Outcome::Denied;
    }
    (|| {
        gate.verify(claim).ok()?;
        let target = core::oid(request.expected.as_bytes())?;
        let auth = Anchor::open(claim.auth_path().ok()?.to_owned())?;
        let old = open_guard(&auth, false)?;
        old.signed_id()?;
        if !pr_sql::browser_writer(&old, claim.slug(), &request.session)? {
            finish(&auth, old)?;
            return Some(Outcome::Denied);
        }

        let fixture = refs::Fixture::open(claim).ok()?;
        let guest = core::Core::open().ok()?;
        let policy = policy::Policy::open().ok()?;
        let packs = if claim.named_dynamic() {
            PackedObjects::open_initial(fixture.objects(), until)
        } else {
            PackedObjects::open(fixture.objects(), until)
        }.ok()?;
        if packs.pin() != pack_pin { return Some(Outcome::Uncertain); }
        let journal = ledger::Journal { f: &fixture, guest: &guest, policy: &policy, packs: &packs, until };
        if pr_sql::pending(&old, claim.slug())?.is_some() || journal.validate_reviewed(&old, claim.slug()).is_err() {
            return Some(Outcome::Uncertain);
        }
        let Ok(Ok(current)) = journal.recover(false) else { return Some(Outcome::Uncertain); };
        finish(&auth, old)?;

        if !super::automation::direct(claim,request.target)? { return Some(Outcome::Denied); }
        if request.target == "main" || current.snap.tip(request.target).is_some() || current.tombstoned(request.target)
            || current.snap.tip(request.source).is_none_or(|reference| reference.value != target)
            || current.consumed >= ledger::LIMIT
            || current.snap.check_candidate(request.target, &policy, until).is_err() {
            return Some(Outcome::Conflict);
        }
        let graph = graph::check_new_branch_retaining(fixture.objects(), fixture.mid,
            current.snap.refs.values().map(|reference| reference.value),
            current.snap.archives.values().map(|reference| reference.value), target, &guest, &packs, until).ok()?;
        if journal.snapshot().ok()? != current.snap { return Some(Outcome::Uncertain); }

        let db = open_guard(&auth, true)?;
        db.signed_id()?;
        if pr_sql::pending(&db, claim.slug())?.is_some() { return Some(Outcome::Uncertain); }
        if !pr_sql::browser_writer(&db, claim.slug(), &request.session)? {
            finish(&auth, db)?;
            return Some(Outcome::Denied);
        }
        graph.recheck(fixture.objects(), fixture.mid, [0; 20], target, &packs, until).ok()?;
        // After creating the durable intent, every failure must resolve the
        // exact receipt or stop the owner. Never report a retry-safe failure.
        let Ok(mut stage) = journal.prepare_browser_branch(&current, request.target, target, request.session.username.as_bytes())
            else { return Some(Outcome::Uncertain); };
        if stage.ready().is_err() || graph.recheck(fixture.objects(), fixture.mid, [0; 20], target, &packs, until).is_err() {
            return Some(Outcome::Uncertain);
        }
        match pr_sql::browser_writer(&db, claim.slug(), &request.session) {
            Some(true) => {},
            Some(false) => return Some(if stage.cancel().is_ok() && finish(&auth, db).is_some() {
                Outcome::Denied
            } else {
                Outcome::Uncertain
            }),
            _ => return Some(Outcome::Uncertain),
        }
        if gate.verify(claim).is_err() || packs.verify_live(fixture.objects(), until).is_err()
            || stage.rename().is_err() || stage.durable().is_err() || finish(&auth, db).is_none() {
            return Some(Outcome::Uncertain);
        }
        super::automation::pushed(claim,request.target,target,request.session.username);
        Some(Outcome::Created)
    })().unwrap_or(Outcome::Unavailable)
}
