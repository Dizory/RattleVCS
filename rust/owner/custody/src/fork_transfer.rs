// SPDX-License-Identifier: MIT
//! Re-authorize a sync or import against the durable fork relation and both
//! branch pins. The published ref uses the ordinary crash-witnessed journal.
use super::{browser_branch::Outcome, browser_fork::{Action,Transfer}, core, finish, graph, ledger,
    open_guard, policy, pr_sql, refs, sha256, Admission, Anchor, Db, PackedObjects, PublishGate};
use std::time::{Duration,Instant};

fn scope(parent:&Admission,fork:&Admission,request:&Transfer<'_>)->bool{
    parent.slug()==request.parent&&fork.slug()==request.fork&&fork.named_dynamic()
        &&parent.slug()!=fork.slug()&&parent.same_roster(fork)
        &&(request.action!=Action::Review||!parent.dynamic_new())
}

fn authorize(db:&Db,request:&Transfer<'_>)->Option<bool>{
    let fork=pr_sql::browser_writer(db,request.fork,&request.session)?;
    Some(fork&&match request.action{
        Action::Sync=>pr_sql::browser_reader(db,request.parent,&request.session)?,
        Action::Review=>pr_sql::browser_writer(db,request.parent,&request.session)?,
    })
}

fn relation(parent:&Admission,fork:&Admission,stop:Instant)->Option<bool>{
    let fixture=refs::Fixture::open(fork).ok()?;
    let guest=core::Core::open().ok()?;
    let policy=policy::Policy::open().ok()?;
    let packs=PackedObjects::open_initial(fixture.objects(),stop).ok()?;
    let journal=ledger::Journal{f:&fixture,guest:&guest,policy:&policy,packs:&packs,until:stop};
    Some(journal.fork_source().ok()?==Some(sha256(parent.registration())?.0))
}

pub fn permit_fork_transfer(parent:&Admission,fork:&Admission,gate:&PublishGate<'_>,request:&Transfer<'_>,stop:Instant)->Option<bool>{
    if !scope(parent,fork,request){return Some(false)}
    let destination=match request.action{Action::Sync=>fork,Action::Review=>parent};
    gate.verify(destination).ok()?;
    let imported=request.review_branch(&sha256(fork.registration())?.0);
    let branch=if request.action==Action::Sync{"main"}else{&imported};
    if !super::automation::direct(destination,branch)?{return Some(false)}
    let auth=Anchor::open(destination.auth_path().ok()?.to_owned())?;
    let db=open_guard(&auth,false)?;
    db.signed_id()?;
    let allowed=authorize(&db,request)?;
    finish(&auth,db)?;
    Some(allowed&&relation(parent,fork,stop)?)
}

pub fn publish_fork_transfer(parent:&Admission,fork:&Admission,gate:&PublishGate<'_>,request:&Transfer<'_>,
    pack_pin:[u8;32],deadline:Instant)->Outcome{
    let until=deadline.min(Instant::now()+Duration::from_secs(8));
    let (source,destination)=match request.action{Action::Sync=>(parent,fork),Action::Review=>(fork,parent)};
    (||{
        if !permit_fork_transfer(parent,fork,gate,request,until)?{return Some(Outcome::Denied)}
        let fork_pin=core::oid(request.fork_pin.as_bytes())?;
        let parent_pin=core::oid(request.parent_pin.as_bytes())?;
        let fork_witness=sha256(fork.registration())?;
        let imported=request.review_branch(&fork_witness.0);
        let (source_branch,destination_branch,destination_pin_branch,expected_source,expected_destination,old)=match request.action{
            Action::Sync=>(request.parent_branch,"main","main",parent_pin,fork_pin,Some(fork_pin)),
            Action::Review=>(request.fork_branch,imported.as_str(),request.parent_branch,fork_pin,parent_pin,None),
        };
        let guest=core::Core::open().ok()?;
        let policy=policy::Policy::open().ok()?;
        let source_tree=refs::Fixture::open(source).ok()?;
        let source_snapshot=source_tree.snapshot(&guest,&policy,until).ok()?;
        if !source_snapshot.locks.is_empty()||source_snapshot.tip(source_branch).is_none_or(|r|r.value!=expected_source){
            return Some(Outcome::Conflict)
        }
        let fixture=refs::Fixture::open(destination).ok()?;
        let packs=if destination.named_dynamic(){PackedObjects::open_initial(fixture.objects(),until)}
            else{PackedObjects::open(fixture.objects(),until)}.ok()?;
        if packs.pin()!=pack_pin{return Some(Outcome::Uncertain)}
        let journal=ledger::Journal{f:&fixture,guest:&guest,policy:&policy,packs:&packs,until};
        let auth=Anchor::open(destination.auth_path().ok()?.to_owned())?;
        let db=open_guard(&auth,false)?;
        db.signed_id()?;
        if pr_sql::pending(&db,destination.slug())?.is_some()||journal.validate_reviewed(&db,destination.slug()).is_err(){
            return Some(Outcome::Uncertain)
        }
        let Ok(Ok(current))=journal.recover(false)else{return Some(Outcome::Uncertain)};
        finish(&auth,db)?;
        if current.snap.tip(destination_pin_branch).is_none_or(|r|r.value!=expected_destination){return Some(Outcome::Conflict)}
        let destination_tip=current.snap.tip(destination_branch).map(|r|r.value);
        if request.action==Action::Review&&destination_tip==Some(expected_source)&&
            journal.has_review_import(destination_branch,expected_source,fork_witness.0,parent_pin).ok()?{
            return Some(Outcome::Created)
        }
        if destination_tip!=old||current.consumed>=ledger::LIMIT
            ||current.snap.check_candidate(destination_branch,&policy,until).is_err(){return Some(Outcome::Conflict)}

        let old_oid=old.unwrap_or([0;20]);
        let proof=if old.is_some(){
            graph::check(fixture.objects(),fixture.mid,current.snap.retained_tips(),old_oid,expected_source,&guest,&packs,until)
        }else{
            graph::check_new_branch_retaining(fixture.objects(),fixture.mid,current.snap.refs.values().map(|r|r.value),
                current.snap.archives.values().map(|r|r.value),expected_source,&guest,&packs,until)
        };
        let Ok(proof)=proof else{return Some(Outcome::Conflict)};
        if journal.snapshot().ok()?!=current.snap||source_tree.snapshot(&guest,&policy,until).ok()?!=source_snapshot{
            return Some(Outcome::Conflict)
        }

        let db=open_guard(&auth,true)?;
        db.signed_id()?;
        if !authorize(&db,request)?||!super::automation::direct(destination,destination_branch)?{return Some(Outcome::Denied)}
        if pr_sql::pending(&db,destination.slug())?.is_some(){return Some(Outcome::Uncertain)}
        proof.recheck(fixture.objects(),fixture.mid,old_oid,expected_source,&packs,until).ok()?;
        let stage=match request.action{
            Action::Sync=>journal.prepare_fork_sync(&current,expected_source,request.session.username.as_bytes()),
            Action::Review=>journal.prepare_fork_review(&current,destination_branch,expected_source,request.session.username.as_bytes(),fork_witness.0,parent_pin),
        };
        let Ok(mut stage)=stage else{return Some(Outcome::Uncertain)};
        if stage.ready().is_err()||proof.recheck(fixture.objects(),fixture.mid,old_oid,expected_source,&packs,until).is_err()
            ||source_tree.snapshot(&guest,&policy,until).ok().as_ref()!=Some(&source_snapshot){return Some(Outcome::Uncertain)}
        match authorize(&db,request){
            Some(true)=>{},
            Some(false)=>return Some(if stage.cancel().is_ok()&&finish(&auth,db).is_some(){Outcome::Denied}else{Outcome::Uncertain}),
            None=>return Some(Outcome::Uncertain),
        }
        if gate.verify(destination).is_err()||packs.verify_live(fixture.objects(),until).is_err()
            ||stage.rename().is_err()||stage.durable().is_err()||finish(&auth,db).is_none(){return Some(Outcome::Uncertain)}
        super::automation::pushed(destination,destination_branch,expected_source,request.session.username);
        Some(Outcome::Created)
    })().unwrap_or(Outcome::Unavailable)
}
