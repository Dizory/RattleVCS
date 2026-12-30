// SPDX-License-Identifier: MIT
//! Publish one bounded browser file edit under the existing Git and branch
//! policy gates. Only the owner computes or installs canonical Git objects.
use super::{
    browser_branch::Outcome,
    browser_edit::{Edit, Operation},
    core, finish, graph, ledger, now, open_guard, policy, pr_sql, refs, Admission, Anchor, Oid,
    PackedObjects, PublishGate,
};
use rv_kernel::merge::{EditError, EditOperation, FileEdit};
use std::time::{Duration, Instant};

pub fn publish_file_edit(
    claim: &Admission,
    gate: &PublishGate<'_>,
    request: &Edit<'_>,
    pack_pin: [u8; 32],
    deadline: Instant,
) -> Result<Oid, Outcome> {
    let until = deadline.min(Instant::now() + Duration::from_secs(8));
    if claim.slug() != request.slug
        || claim.initial_main()
        || claim.followup_main()
        || claim.dynamic_new() && !claim.named_dynamic()
    {
        return Err(Outcome::Denied);
    }
    (|| {
        gate.verify(claim).ok()?;
        let expected = if request.expected == "0000000000000000000000000000000000000000" {
            None
        } else {
            Some(core::oid(request.expected.as_bytes())?)
        };
        let auth = Anchor::open(claim.auth_path().ok()?.to_owned())?;
        let db = open_guard(&auth, false)?;
        db.signed_id()?;
        if !pr_sql::browser_writer(&db, claim.slug(), &request.session)?
            || !super::automation::direct(claim, request.branch)?
        {
            return Some(Err(Outcome::Denied));
        }
        let fixture = refs::Fixture::open(claim).ok()?;
        let guest = core::Core::open().ok()?;
        let policy = policy::Policy::open().ok()?;
        let packs = if claim.named_dynamic() {
            PackedObjects::open_initial(fixture.objects(), until)
        } else {
            PackedObjects::open(fixture.objects(), until)
        }
        .ok()?;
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
        if pr_sql::pending(&db, claim.slug())?.is_some()
            || journal.validate_reviewed(&db, claim.slug()).is_err()
        {
            return Some(Err(Outcome::Uncertain));
        }
        let Ok(Ok(current)) = journal.recover(false) else {
            return Some(Err(Outcome::Uncertain));
        };
        finish(&auth, db)?;
        let first = expected.is_none()
            && request.operation == Operation::Add
            && claim.named_dynamic()
            && request.branch == "main"
            && current.snap.refs.is_empty();
        if expected.is_none() && !first
            || current
                .snap
                .tip(request.branch)
                .map(|reference| reference.value)
                != expected
            || current.consumed >= ledger::LIMIT
            || current
                .snap
                .check_candidate(request.branch, &policy, until)
                .is_err()
        {
            return Some(Err(Outcome::Conflict));
        }
        let instruction = FileEdit {
            operation: match request.operation {
                Operation::Add => EditOperation::Add,
                Operation::Modify => EditOperation::Modify,
                Operation::Delete => EditOperation::Delete,
            },
            path: request.path,
            text: request.text,
            actor: request.session.username,
            timestamp: now()?,
            subject: request.subject,
        };
        let roots = || current.snap.refs.values().map(|reference| reference.value);
        let publication = match graph::prepare_edit(&journal, roots(), expected, &instruction) {
            Ok(value) => value,
            Err(EditError::Conflict | EditError::Invalid) => return Some(Err(Outcome::Conflict)),
            Err(EditError::Unsupported) => return Some(Err(Outcome::Unavailable)),
        };
        let tip = publication.commit;
        let db = open_guard(&auth, true)?;
        db.signed_id()?;
        if !pr_sql::browser_writer(&db, claim.slug(), &request.session)?
            || !super::automation::direct(claim, request.branch)?
        {
            return Some(Err(Outcome::Denied));
        }
        if journal.snapshot().ok()? != current.snap || pr_sql::pending(&db, claim.slug())?.is_some()
        {
            return Some(Err(Outcome::Uncertain));
        }
        graph::install_merge(&journal, &publication).ok()?;
        let old = expected.unwrap_or([0; 20]);
        let proof = if first {
            graph::check_initial(
                fixture.objects(),
                fixture.mid,
                tip,
                &guest,
                &packs,
                until,
                true,
            )
        } else {
            graph::check(
                fixture.objects(),
                fixture.mid,
                roots(),
                old,
                tip,
                &guest,
                &packs,
                until,
            )
        }
        .ok()?;
        let Ok(mut stage) = journal.prepare_web_edit(
            &current,
            request.branch,
            tip,
            request.session.username.as_bytes(),
        ) else {
            return Some(Err(Outcome::Uncertain));
        };
        if stage.ready().is_err()
            || proof
                .recheck(fixture.objects(), fixture.mid, old, tip, &packs, until)
                .is_err()
        {
            return Some(Err(Outcome::Uncertain));
        }
        match pr_sql::browser_writer(&db, claim.slug(), &request.session) {
            Some(true) => {}
            Some(false) => {
                return Some(Err(
                    if stage.cancel().is_ok() && finish(&auth, db).is_some() {
                        Outcome::Denied
                    } else {
                        Outcome::Uncertain
                    },
                ))
            }
            None => return Some(Err(Outcome::Uncertain)),
        }
        if gate.verify(claim).is_err()
            || packs.verify_live(fixture.objects(), until).is_err()
            || stage.rename().is_err()
            || stage.durable().is_err()
            || finish(&auth, db).is_none()
        {
            return Some(Err(Outcome::Uncertain));
        }
        super::automation::pushed(claim, request.branch, tip, request.session.username);
        Some(Ok(tip))
    })()
    .unwrap_or(Err(Outcome::Unavailable))
}
