// SPDX-License-Identifier: MIT
//! Publish the first ref of a private member from a pinned source. Forks use
//! the existing pack quarantine, templates install only the selected tree.
use super::{
    browser_branch::Outcome,
    browser_fork::{Copy, CopyKind},
    core, finish, graph, ledger, now, open_guard, policy, pr_sql, refs, sha256, Admission, Anchor,
    Db, Oid, PackedObjects, PublishGate,
};
use std::time::{Duration, Instant};

fn scope(source: &Admission, target: &Admission, request: &Copy<'_>) -> bool {
    source.slug() == request.source
        && target.slug() == request.target
        && source.slug() != target.slug()
        && target.named_dynamic()
        && source.same_roster(target)
}

fn authorize(db: &Db, request: &Copy<'_>) -> Option<bool> {
    let owner = pr_sql::n(
        db,
        b"SELECT count(*) FROM main.users WHERE username=?1 AND role='owner'\0",
        &[pr_sql::V::T(request.session.username)],
    )? == 1;
    let source = match request.kind {
        CopyKind::Fork => pr_sql::browser_writer(db, request.source, &request.session)?,
        CopyKind::Template => pr_sql::browser_reader(db, request.source, &request.session)?,
    };
    Some(owner && source && pr_sql::browser_writer(db, request.target, &request.session)?)
}

pub fn permit_repository_copy(
    source: &Admission,
    target: &Admission,
    gate: &PublishGate<'_>,
    request: &Copy<'_>,
) -> Option<bool> {
    if !scope(source, target, request) {
        return Some(false);
    }
    gate.verify(target).ok()?;
    source.verify().ok()?;
    if !super::automation::direct(target, "main")? {
        return Some(false);
    }
    let anchor = Anchor::open(target.auth_path().ok()?.to_owned())?;
    let db = open_guard(&anchor, false)?;
    db.signed_id()?;
    let allowed = authorize(&db, request)?;
    finish(&anchor, db)?;
    Some(allowed)
}

pub fn publish_repository_copy(
    source: &Admission,
    target: &Admission,
    gate: &PublishGate<'_>,
    request: &Copy<'_>,
    pack_pin: [u8; 32],
    deadline: Instant,
) -> Result<Oid, Outcome> {
    let until = deadline.min(Instant::now() + Duration::from_secs(8));
    if !scope(source, target, request) {
        return Err(Outcome::Denied);
    }
    (|| {
        gate.verify(target).ok()?;
        if !super::automation::direct(target, "main")? {
            return Some(Err(Outcome::Denied));
        }
        let expected = core::oid(request.expected.as_bytes())?;
        let auth = Anchor::open(target.auth_path().ok()?.to_owned())?;
        let old = open_guard(&auth, false)?;
        old.signed_id()?;
        if !authorize(&old, request)? {
            return Some(Err(Outcome::Denied));
        }

        let guest = core::Core::open().ok()?;
        let policy = policy::Policy::open().ok()?;
        let source_tree = refs::Fixture::open(source).ok()?;
        let source_snapshot = source_tree.snapshot(&guest, &policy, until).ok()?;
        if source_snapshot
            .tip(request.branch)
            .is_none_or(|reference| reference.value != expected)
            || !source_snapshot.locks.is_empty()
        {
            return Some(Err(Outcome::Conflict));
        }
        let fixture = refs::Fixture::open(target).ok()?;
        let packs = PackedObjects::open_initial(fixture.objects(), until).ok()?;
        if packs.pin() != pack_pin {
            return Some(Err(Outcome::Uncertain));
        }
        let journal = ledger::Journal {
            f: &fixture,
            guest: &guest,
            policy: &policy,
            packs: &packs,
            until,
        };
        if pr_sql::pending(&old, target.slug())?.is_some()
            || journal.validate_reviewed(&old, target.slug()).is_err()
        {
            return Some(Err(Outcome::Uncertain));
        }
        let Ok(Ok(current)) = journal.recover(false) else {
            return Some(Err(Outcome::Uncertain));
        };
        finish(&auth, old)?;
        if !current.snap.refs.is_empty() || current.consumed >= ledger::LIMIT {
            return Some(Err(Outcome::Conflict));
        }

        let template = if request.kind == CopyKind::Template {
            let source_packs = if source.named_dynamic() {
                PackedObjects::open_initial(source_tree.objects(), until)
            } else {
                PackedObjects::open(source_tree.objects(), until)
            }
            .ok()?;
            let source_graph = ledger::Journal {
                f: &source_tree,
                guest: &guest,
                policy: &policy,
                packs: &source_packs,
                until,
            };
            Some(
                graph::prepare_template(
                    &source_graph,
                    expected,
                    target.slug(),
                    request.session.username,
                    now()?,
                )
                .ok()?,
            )
        } else {
            None
        };
        let db = open_guard(&auth, true)?;
        db.signed_id()?;
        if pr_sql::pending(&db, target.slug())?.is_some()
            || journal.snapshot().ok()? != current.snap
        {
            return Some(Err(Outcome::Uncertain));
        }
        if !authorize(&db, request)? || !super::automation::direct(target, "main")? {
            return Some(Err(Outcome::Denied));
        }
        if source_tree.snapshot(&guest, &policy, until).ok()? != source_snapshot {
            return Some(Err(Outcome::Conflict));
        }

        let new = template.as_ref().map_or(expected, |p| p.commit);
        let graph = if let Some(publication) = &template {
            graph::install_merge(&journal, publication).ok()?;
            graph::check_initial(
                fixture.objects(),
                fixture.mid,
                new,
                &guest,
                &packs,
                until,
                true,
            )
        } else {
            graph::check(
                fixture.objects(),
                fixture.mid,
                std::iter::once(new),
                [0; 20],
                new,
                &guest,
                &packs,
                until,
            )
        }
        .ok()?;
        graph
            .recheck(fixture.objects(), fixture.mid, [0; 20], new, &packs, until)
            .ok()?;

        let user = request.session.username.as_bytes();
        let stage = match request.kind {
            CopyKind::Fork => {
                journal.prepare_fork(&current, new, user, sha256(source.registration())?.0)
            }
            CopyKind::Template => journal.prepare_template(&current, new, user),
        };
        let Ok(mut stage) = stage else {
            return Some(Err(Outcome::Uncertain));
        };
        if stage.ready().is_err()
            || graph
                .recheck(fixture.objects(), fixture.mid, [0; 20], new, &packs, until)
                .is_err()
            || source_tree.snapshot(&guest, &policy, until).ok().as_ref() != Some(&source_snapshot)
        {
            return Some(Err(Outcome::Uncertain));
        }
        match authorize(&db, request) {
            Some(true) => {}
            Some(false) => {
                return Some(if stage.cancel().is_ok() && finish(&auth, db).is_some() {
                    Err(Outcome::Denied)
                } else {
                    Err(Outcome::Uncertain)
                })
            }
            None => return Some(Err(Outcome::Uncertain)),
        }
        if gate.verify(target).is_err()
            || packs.verify_live(fixture.objects(), until).is_err()
            || stage.rename().is_err()
            || stage.durable().is_err()
            || finish(&auth, db).is_none()
        {
            return Some(Err(Outcome::Uncertain));
        }
        super::automation::pushed(target, "main", new, request.session.username);
        Some(Ok(new))
    })()
    .unwrap_or(Err(Outcome::Unavailable))
}
