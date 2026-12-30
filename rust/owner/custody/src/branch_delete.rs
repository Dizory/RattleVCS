// SPDX-License-Identifier: MIT
//! Move a verified loose branch inode into private Git retention custody.
use super::{automation, authorize, browser_branch::{Delete, DeleteOutcome as Outcome}, core, files,
    finish, graph, ledger, open_guard, policy, pr_sql, refs, safe_pat, safe_user, sha256,
    Admission, Anchor, Oid, PackedObjects, PublishGate};
use pr_sql::{n, V::T};
use rv_kernel::ordinary_limits::BRANCH_ARCHIVE_NAMESPACE;
use std::{io,time::{Duration, Instant}};

pub fn supported(claim: &Admission) -> bool {
    !claim.initial_main() && !claim.followup_main() && (!claim.dynamic_new() || claim.named_dynamic())
}

/// A retired name must be refused before a received pack is installed.
pub fn retired(claim: &Admission, gate: &PublishGate<'_>, branch: &str,
    pack_pin: [u8; 32], until: Instant) -> io::Result<bool> {
    gate.verify(claim)?;
    let root = files::bare_dir(claim.repo_path())?;
    let refs = files::directory(&root, "refs", files::mount(&root)?)?;
    if files::optional(&refs, BRANCH_ARCHIVE_NAMESPACE)?.is_none() { return Ok(false); }
    claim.receipts_complete_publish(gate, pack_pin, until)?;
    let (side, mid) = claim.side();
    let ledger = files::directory(side, super::admission::RECEIPTS, mid)?;
    ledger::contains_retired(&ledger, mid, branch, until)
}

pub fn git(claim: &Admission, gate: &PublishGate<'_>, user: &[u8], pat: &[u8], branch: &str,
    expected: Oid, pack_pin: [u8; 32], deadline: Instant) -> Outcome {
    if !safe_user(user) || !safe_pat(pat) { return Outcome::Denied; }
    let Some(digest) = sha256(pat) else { return Outcome::Unavailable; };
    run(claim, gate, branch, expected, user, pack_pin, deadline,
        |db, until| authorize(db, user, claim.slug().as_bytes(), &digest.0, until))
}

pub fn browser(claim: &Admission, gate: &PublishGate<'_>, request: &Delete<'_>,
    pack_pin: [u8; 32], deadline: Instant) -> Outcome {
    if request.slug != claim.slug() { return Outcome::Denied; }
    let Some(expected) = core::oid(request.expected.as_bytes()) else { return Outcome::Stale; };
    run(claim, gate, request.branch, expected, request.session.username.as_bytes(), pack_pin, deadline,
        |db, _| pr_sql::browser_writer(db, claim.slug(), &request.session))
}

pub fn ssh(claim: &Admission, gate: &PublishGate<'_>, user: &[u8], id: &str, branch: &str,
    expected: Oid, pack_pin: [u8; 32], deadline: Instant) -> Outcome {
    run(claim, gate, branch, expected, user, pack_pin, deadline,
        |db, until| super::ssh_access::authorized(db, claim, user, id, true, until))
}

fn run(claim: &Admission, gate: &PublishGate<'_>, branch: &str, expected: Oid, actor: &[u8],
    pack_pin: [u8; 32], deadline: Instant, mut authenticated: impl FnMut(&super::Db, Instant) -> Option<bool>) -> Outcome {
    if !supported(claim) || !rv_git::valid_branch(branch.as_bytes()) { return Outcome::Protected; }
    let until = deadline.min(Instant::now() + Duration::from_secs(8));
    (|| {
        gate.verify(claim).ok()?;
        let auth = Anchor::open(claim.auth_path().ok()?.to_owned())?;
        let db = open_guard(&auth, true)?;
        db.signed_id()?;
        if !authenticated(&db, until)? { return Some(Outcome::Denied); }
        if super::repository_archived(claim)? { return Some(Outcome::Denied); }
        if !refs::can_delete_branch(branch) { return Some(Outcome::Protected); }
        if pr_sql::pending(&db, claim.slug())?.is_some() { return Some(Outcome::Uncertain); }
        let fixture = refs::Fixture::open(claim).ok()?;
        let guest = core::Core::open().ok()?;
        let policy = policy::Policy::open().ok()?;
        let packs = if claim.named_dynamic() { PackedObjects::open_initial(fixture.objects(), until) }
                    else { PackedObjects::open(fixture.objects(), until) }.ok()?;
        if packs.pin() != pack_pin { return Some(Outcome::Uncertain); }
        let journal = ledger::Journal { f: &fixture, guest: &guest, policy: &policy, packs: &packs, until };
        if journal.validate_reviewed(&db, claim.slug()).is_err() { return Some(Outcome::Uncertain); }
        let Ok(Ok(current)) = journal.recover(false) else { return Some(Outcome::Uncertain); };
        if current.replay_delete(branch, expected, actor) { return Some(Outcome::Deleted); }
        let Some(old) = current.snap.tip(branch).filter(|r| r.value == expected) else { return Some(Outcome::Stale); };
        if current.snap.loose_without_packed(branch).is_none() { return Some(Outcome::Packed); }
        if current.consumed >= ledger::LIMIT { return Some(Outcome::Unavailable); }
        if n(&db, b"SELECT count(*) FROM pull_requests WHERE slug=?1 AND status='open' AND (source=?2 OR target=?2)", &[T(claim.slug()), T(branch)])? != 0 {
            return Some(Outcome::Dependencies);
        }
        // Hold both data stores until the ref has moved. The ordinary Git gate
        // excludes another owner operation while their witnesses are current.
        let workspace = automation::catalog(claim, true)?;
        if let Some(workspace) = workspace.as_ref() {
            if super::repository_archive::stored(workspace, claim.slug())? { return Some(Outcome::Denied); }
            if n(workspace, b"SELECT count(*) FROM rules WHERE slug=?1 AND branch=?2", &[T(claim.slug()), T(branch)])? != 0 {
                return Some(Outcome::Protected);
            }
            if dependencies(workspace, claim.slug(), branch)? { return Some(Outcome::Dependencies); }
        }
        let main = current.snap.tip("main")?.value;
        let proof = graph::check(fixture.objects(), fixture.mid, current.snap.retained_tips(), [0; 20], main, &guest, &packs, until).ok()?;
        if !authenticated(&db, until)? { return Some(Outcome::Denied); }
        let Ok(stage) = journal.prepare_delete(&current, branch, old, actor) else { return Some(Outcome::Uncertain); };
        if gate.verify(claim).is_err() || proof.recheck(fixture.objects(), fixture.mid, [0; 20], main, &packs, until).is_err()
            || workspace.as_ref().is_some_and(|db| db.signed_id().is_none())
        { return Some(Outcome::Uncertain); }
        match authenticated(&db, until) {
            Some(true) => {},
            Some(false) => return Some(if stage.cancel().is_ok() { Outcome::Denied } else { Outcome::Uncertain }),
            None => return Some(Outcome::Uncertain),
        }
        if stage.publish().is_err() || finish(&auth, db).is_none() { return Some(Outcome::Uncertain); }
        Some(Outcome::Deleted)
    })().unwrap_or(Outcome::Unavailable)
}

fn dependencies(db: &super::Db, slug: &str, branch: &str) -> Option<bool> {
    let params = [T(slug), T(branch)];
    for (table, sql) in [
        ("releases", b"SELECT count(*) FROM releases WHERE slug=?1 AND branch=?2".as_slice()),
        ("packages", b"SELECT count(*) FROM packages WHERE slug=?1 AND branch=?2"),
        ("page_builds", b"SELECT count(*) FROM page_builds WHERE slug=?1 AND branch=?2"),
        ("deployment_targets", b"SELECT count(*) FROM deployment_targets WHERE slug=?1 AND branch=?2"),
        ("environments", b"SELECT count(*) FROM environments WHERE slug=?1 AND branch=?2"),
        ("editor_drafts", b"SELECT count(*) FROM editor_drafts WHERE slug=?1 AND branch=?2"),
    ] {
        // Workspaces created before later feature tables existed have no
        // records in the corresponding catalogue.
        let table = n(db, b"SELECT count(*) FROM sqlite_schema WHERE type='table' AND name=?1", &[T(table)])?;
        if table == 1 && n(db, sql, &params)? != 0 { return Some(true); }
    }
    Some(false)
}
