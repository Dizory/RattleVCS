// SPDX-License-Identifier: MIT
//! Candidate stopped-state witness for the admitted ordinary repositories.
//! No receipt or rebind is written. Calling this does not prove a trusted
//! stop signal, dead PID or operator fence; those are separate requirements.
use crate::{Admission,Anchor,Db,ROW,DONE,TEXT,core::{self,Core},files::{self,bad},graph,ledger::Journal,packed::PackedObjects,policy::Policy,refs::Fixture,stop_census::{Budget,Digest}};
use std::{ffi::c_void,fs::File,io::{self,Read},os::unix::fs::MetadataExt,path::Path,time::{Duration,Instant}};
extern "C"{fn sqlite3_progress_handler(db:*mut c_void,n:i32,callback:Option<unsafe extern "C" fn(*mut c_void)->i32>,ctx:*mut c_void);}
// SQLite receives a pointer to the deadline for the lifetime of Progress.
unsafe extern "C" fn expired(p:*mut c_void)->i32{ i32::from(Instant::now()>=unsafe{*(p.cast::<Instant>())}) }
struct Progress<'a>(&'a Db);
impl Drop for Progress<'_>{fn drop(&mut self){unsafe{sqlite3_progress_handler(self.0.0,0,None,std::ptr::null_mut())}}}
fn with_database<T>(root:&Path,until:Instant,consume:impl FnOnce(&Db)->io::Result<T>)->io::Result<T>{
 core::time(until)?;
 let home=files::bare_dir(root)?;let mid=files::mount(&home)?;
 let auth=files::directory(&home,"auth",mid)?;
 {let f=files::at(&auth,"auth.sqlite3",files::RD)?;let m=files::owned(&f,false,mid)?;
 if m.mode()&0o7777!=0o600||!(100..=8*1024*1024).contains(&m.len()){return Err(bad());}}
 let anchor=Anchor::open(root.join("auth/auth.sqlite3")).ok_or_else(bad)?;
 let db=crate::open_guard(&anchor,false).ok_or_else(bad)?;
 db.signed_id().ok_or_else(bad)?;
 unsafe{sqlite3_progress_handler(db.0,1000,Some(expired),(&until as *const Instant).cast_mut().cast())};
 let progress=Progress(&db);
 let check=db.query(b"PRAGMA integrity_check\0").ok_or_else(bad)?;
 if check.step()!=ROW||check.field(0,TEXT,64).as_deref()!=Some(b"ok")||check.step()!=DONE{return Err(bad());}
 check.finish().ok_or_else(bad)?;
 let fk=db.query(b"PRAGMA foreign_key_check\0").ok_or_else(bad)?;
 if fk.step()!=DONE{return Err(bad());}fk.finish().ok_or_else(bad)?;
 for sql in [
  b"SELECT count(*) FROM main.pull_request_merges\0".as_slice(),
  b"SELECT count(*) FROM main.forge_merge_event_gates\0",
  b"SELECT count(*) FROM main.forge_wake_subscriptions WHERE disabled_at IS NULL\0",
  b"SELECT count(*) FROM main.forge_wake_jobs WHERE state IN ('pending','leased')\0",
  b"SELECT count(*) FROM main.forge_webhooks WHERE enabled=1\0",
  b"SELECT count(*) FROM main.forge_webhook_deliveries WHERE state IN ('queued','leased')\0",
 ]{
  core::time(until)?;if db.integer(sql)!=Some(0){return Err(bad());}
 }
 let result=consume(&db)?;
 db.signed_id().ok_or_else(bad)?;
 drop(progress);crate::finish(&anchor,db).ok_or_else(bad)?;
 Ok(result)
}
fn database(root:&Path,until:Instant)->io::Result<()>{
 with_database(root,until,|_|Ok(()))
}

fn control_scope(control:&Path,application:bool)->io::Result<()>{
 let c=files::bare_dir(control)?;let mid=files::mount(&c)?;
 if files::list(&c,4)?!=[".rv-native-catalogue-plan",".rv-native-registered-binding","native-enrolled-v2","native-journals-v2"]{return Err(bad());}
 if !application{
  for name in ["native-enrolled-v2","native-journals-v2"]{if !files::list(&files::directory(&c,name,mid)?,1)?.is_empty(){return Err(bad());}}
 }
 Ok(())
}
fn scope(control:&Path)->io::Result<()>{
 control_scope(control,false)?;
 // Refuse runtime mounts belonging to LFS, PR writers, external Wake
 // recipients, or an unrecognized profile. This is intentionally narrow.
 let mut mounts=String::new();File::open("/proc/self/mountinfo")?.take(1024*1024+1).read_to_string(&mut mounts)?;
 if mounts.len()>1024*1024{return Err(bad());}
 for line in mounts.lines(){let path=line.split_whitespace().nth(4).ok_or_else(bad)?;
  if let Some(sub)=path.strip_prefix("/srv/rattlevcs/"){
   if !matches!(sub,"legacy"|"active"|"journal"|"control"|"active-ro"|"reader-trust"|"trust-setup"){return Err(bad());}
  }
 }
 Ok(())
}
fn pack_baseline(root:&Path,slug:&str,until:Instant)->io::Result<[u8;32]>{
 let top=files::bare_dir(root)?;let mid=files::mount(&top)?;
 let repos=files::directory(&top,"repos",mid)?;
 let repo=files::directory(&repos,&format!("{slug}.git"),mid)?;
 let names=files::list(&repo,6)?;
 if [".rv-forge-registration","HEAD","config","objects","refs"].iter().any(|name|!names.iter().any(|n|n==name))||
  names.iter().any(|n|!matches!(n.as_str(),".rv-forge-registration"|"HEAD"|"config"|"objects"|"refs"|"packed-refs")){return Err(bad());}
 let objects=files::directory(&repo,"objects",mid)?;
 let d=Digest::new(b"RATTLE-STOP-PACK-BASELINE-V1\0")?;let mut budget=Budget::default();
 for name in ["info","pack"] {let f=files::directory(&objects,name,mid)?;super::stop_census::subtree(&d,&f,mid,name,false,&mut budget,until)?;}
 if let Some(f)=files::optional(&repo,"packed-refs")?{d.add(b"packed\0")?;super::stop_census::subtree(&d,&f,mid,"packed-refs",false,&mut budget,until)?;}else{d.add(b"none\0")?;}
 d.done()
}
fn census(paths:[&Path;4],pin:[u8;32],until:Instant)->io::Result<[u8;32]>{
 let d=Digest::new(b"RATTLE-STOPPED-ORDINARY-STATE-V1\0")?;d.add(&pin)?;let mut budget=Budget::default();
 for (path,label) in paths.into_iter().zip(["legacy","active","journal","control"]){
  let root=files::bare_dir(path)?;let mid=files::mount(&root)?;let id=files::inode(&root,true,mid)?;
  super::stop_census::subtree(&d,&root,mid,label,true,&mut budget,until)?;
  if files::inode(&files::bare_dir(path)?,true,mid)?!=id{return Err(bad());}
 }
 d.done()
}
// Only fixed categories are exported. Never propagate an underlying path,
// SQLite message, row, IO detail or credential to diagnostic output.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum StopStage{MountScope,Admission,ReceiptPrRow,BaselineGraph,Database,Census,Lfs,Deadline}
impl StopStage{
 fn label(self)->&'static str{match self{
  Self::MountScope=>"mount-scope",Self::Admission=>"admission",Self::ReceiptPrRow=>"receipt-pr-row",
  Self::BaselineGraph=>"baseline-graph",Self::Database=>"database",Self::Census=>"census",Self::Lfs=>"lfs",Self::Deadline=>"deadline",
 }}
}
impl std::fmt::Display for StopStage{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str(self.label())}}
impl std::error::Error for StopStage{}
/// Static allowlisted category for full stopped-inspector errors only.
pub fn full_stopped_inspection_stage(error:&io::Error)->Option<&'static str>{
 error.get_ref()?.downcast_ref::<StopStage>().map(|stage|stage.label())
}
fn classified<T>(profile:Profile,stage:StopStage,result:io::Result<T>)->io::Result<T>{
 result.map_err(|e|if matches!(profile,Profile::FullAnchor|Profile::Application)&&full_stopped_inspection_stage(&e).is_none(){io::Error::other(stage)}else{e})
}
#[derive(Clone,Copy)]
enum Profile{Minimal,FullAnchor,Application}
impl Profile{
 fn scope(self,control:&Path)->io::Result<()>{
  match self{Self::Minimal=>scope(control),Self::FullAnchor=>{control_scope(control,false)?;crate::stop_full_scope::verify()},
   Self::Application=>{control_scope(control,true)?;crate::stop_full_scope::verify_application()}}
 }
}
/// Inspect a detached, ordinary single anchor under existing admission, both
/// lifetime leases, read gate and inner lock. The callback runs WHILE fenced
/// and must not mutate any inspected path, launch a process or release leases.
/// Requires externally excluded noncooperating writers and a verified stop.
/// A returned digest is not itself a durable handback or operator permit.
pub fn with_inspected_stop_state<T>(source:&Path,target:&Path,state:&Path,control:&Path,slug:&str,deadline:Instant,consume:impl FnOnce([u8;32])->io::Result<T>)->io::Result<T>{
 with_scoped_inspection(source,target,state,control,slug,deadline,Profile::Minimal,|_,digest|consume(digest))
}
/// Exact detached full-anchor scope. No fallback to minimal or grant of
/// authority. The trusted callback may acquire LFS leases (Forge -> LFS)
/// and check its existing binding and READY witness before combining digests.
/// Old ephemeral plan/trust evidence and durable receipt are independent.
pub fn with_inspected_full_anchor_state<T>(source:&Path,target:&Path,state:&Path,control:&Path,slug:&str,deadline:Instant,consume:impl FnOnce(&Admission,[u8;32])->io::Result<T>)->io::Result<T>{
 with_scoped_inspection(source,target,state,control,slug,deadline,Profile::FullAnchor,consume)
}
/// For a quiescent Docker Application only. The caller must retain the
/// exclusive process lock and validate the sealed grants and mount witnesses
/// before and after the callback. Never relax the detached operator scope.
pub fn with_inspected_application_state<T>(slug:&str,deadline:Instant,consume:impl FnOnce(&Admission,[u8;32])->io::Result<T>)->io::Result<T>{
 let p=crate::stop_full_scope::PATHS.map(Path::new);
 with_scoped_inspection(p[0],p[1],p[2],p[3],slug,deadline,Profile::Application,consume)
}
/// Versioned, fixed-width composition; this function alone proves nothing.
pub fn combine_stopped_full_anchor_digests(forge:[u8;32],lfs:[u8;32])->io::Result<[u8;32]>{
 let d=Digest::new(b"RATTLE-STOPPED-FULL-ANCHOR-V1\0")?;d.add(&forge)?;d.add(&lfs)?;d.done()
}
fn inspect_members(owners:&[Admission],anchor:&Admission,guest:&Core,policy:&Policy,until:Instant)->io::Result<()>{
 for member in owners.iter().filter(|member|member.slug()!=anchor.slug()){
  core::time(until)?;
  if !anchor.same_roster(member)||!member.named_dynamic(){return Err(bad())}
  let gate=member.enter_read()?;
  let fixture=Fixture::open(member)?;
  let packs=PackedObjects::open_initial(fixture.objects(),until)?;
  let ledger=Journal{f:&fixture,guest,policy,packs:&packs,until};
  let snapshot=ledger.inspect_copy_born_complete()?;
  member.receipts_complete_read(&gate,packs.pin(),until)?;
  if let Some(tip)=snapshot.tip("main"){
   let graph=graph::check(fixture.objects(),fixture.mid,snapshot.refs.values().map(|r|r.value),[0;20],tip.value,guest,&packs,until)?;
   graph.recheck(fixture.objects(),fixture.mid,[0;20],tip.value,&packs,until)?;
  }else{
   graph::inventory(fixture.objects(),fixture.mid,&packs,until)?;
  }
  packs.verify_live(fixture.objects(),until)?;
  fixture.verify()?;
  gate.verify()?;
 }
 Ok(())
}
fn with_scoped_inspection<T>(source:&Path,target:&Path,state:&Path,control:&Path,slug:&str,deadline:Instant,profile:Profile,consume:impl FnOnce(&Admission,[u8;32])->io::Result<T>)->io::Result<T>{
 use StopStage::*;
 let until=deadline.min(Instant::now()+Duration::from_secs(30));
 let paths=[source,target,state,control];
 let refuse=|stage|classified(profile,stage,Err::<T,_>(bad()));
 if paths!=["/srv/rattlevcs/legacy","/srv/rattlevcs/active","/srv/rattlevcs/journal","/srv/rattlevcs/control"].map(Path::new){return refuse(MountScope);}
 classified(profile,MountScope,profile.scope(control))?;
 let owners=classified(profile,Admission,crate::Admission::cold_registry_named_existing(source,target,state,control,slug,until))?;
 if !matches!(profile,Profile::Application)&&owners.len()!=1{return refuse(Admission);}
 let claim=classified(profile,Admission,owners.iter().find(|member|member.slug()==slug).ok_or_else(bad))?;
 if claim.slug()!=slug||claim.dynamic_new()||claim.initial_main()||claim.followup_main(){return refuse(Admission);}
 let gate=classified(profile,Admission,claim.enter_read())?;classified(profile,MountScope,profile.scope(control))?;
 let fixture=classified(profile,Admission,Fixture::open(claim))?;
 let guest=classified(profile,BaselineGraph,Core::open())?;let policy=classified(profile,BaselineGraph,Policy::open())?;
 let packs=classified(profile,BaselineGraph,PackedObjects::open(fixture.objects(),until))?;
 let old=classified(profile,BaselineGraph,fixture.original_snapshot(&guest,&policy,until))?;
 let ledger=Journal{f:&fixture,guest:&guest,policy:&policy,packs:&packs,until};
 // Hold each SQLite snapshot only while querying typed rows under the
 // lifetime/read/inner fences. Close it before raw DB hashing: closing
 // an ordinary same-process FD would otherwise drop SQLite fcntl locks.
 let inspect=||->io::Result<_>{
  match profile{
   Profile::Minimal=>Ok((ledger.inspect_ordinary_complete(&old)?,crate::stop_pr_history::History::default())),
   Profile::FullAnchor|Profile::Application=>classified(profile,Database,with_database(target,until,|db|classified(profile,ReceiptPrRow,ledger.inspect_full_ordinary_complete(&old,db,slug)))),
  }
 };
 let (snap,history)=inspect()?;
 classified(profile,ReceiptPrRow,inspect_members(&owners,claim,&guest,&policy,until))?;
 classified(profile,ReceiptPrRow,claim.receipts_complete_read(&gate,packs.pin(),until))?;
 if classified(profile,BaselineGraph,pack_baseline(source,slug,until))?!=classified(profile,BaselineGraph,pack_baseline(target,slug,until))?{return refuse(BaselineGraph);}
 let tip=classified(profile,BaselineGraph,snap.tip("main").ok_or_else(bad))?.value;
 let proof=classified(profile,BaselineGraph,graph::check(fixture.objects(),fixture.mid,snap.refs.values().map(|r|r.value),[0;20],tip,&guest,&packs,until))?;
 match profile{
  Profile::Minimal=>{database(source,until)?;database(target,until)?;}
  Profile::FullAnchor|Profile::Application=>classified(profile,Database,with_database(source,until,|db|{
   // Legacy merged history needs a separate immutable baseline proof.
   if db.integer(b"SELECT count(*) FROM main.pull_requests WHERE status='merged'\0")!=Some(0){return Err(bad());}Ok(())
  }))?,
 }
 let digest=classified(profile,Census,census(paths,packs.pin(),until))?;
 if classified(profile,Census,census(paths,packs.pin(),until))?!=digest{return refuse(Census);}
 let (again,again_history)=inspect()?;if again!=snap||again_history!=history{return refuse(ReceiptPrRow);}
 classified(profile,BaselineGraph,packs.verify_live(fixture.objects(),until))?;
 classified(profile,BaselineGraph,proof.recheck(fixture.objects(),fixture.mid,[0;20],tip,&packs,until))?;
 classified(profile,MountScope,profile.scope(control))?;classified(profile,Admission,claim.verify())?;classified(profile,Admission,gate.verify())?;classified(profile,Deadline,core::time(until))?;
 let result=classified(profile,Lfs,consume(claim,digest))?;
 if matches!(profile,Profile::FullAnchor|Profile::Application){
  classified(profile,MountScope,profile.scope(control))?;classified(profile,Admission,claim.verify())?;classified(profile,Admission,gate.verify())?;classified(profile,Admission,fixture.verify())?;
  if classified(profile,Census,census(paths,packs.pin(),until))?!=digest{return refuse(Census);}
  let (again,again_history)=inspect()?;if again!=snap||again_history!=history{return refuse(ReceiptPrRow);}
  classified(profile,ReceiptPrRow,inspect_members(&owners,claim,&guest,&policy,until))?;
  classified(profile,Deadline,core::time(until))?;
 }
 Ok(result)
}

pub fn inspect_stop_state(source:&Path,target:&Path,state:&Path,control:&Path,slug:&str,deadline:Instant)->io::Result<[u8;32]>{
 with_inspected_stop_state(source,target,state,control,slug,deadline,Ok)
}

#[cfg(test)]mod stage_tests{
 use super::*;
 #[test]fn stage_errors_are_allowlisted_and_inner_stage_preserved(){
  let detailed=io::Error::other("sensitive path must never be shown");
  let full=classified(Profile::FullAnchor,StopStage::ReceiptPrRow,Err::<(),_>(detailed)).unwrap_err();
  assert_eq!(full_stopped_inspection_stage(&full),Some("receipt-pr-row"));
  assert_eq!(full.to_string(),"receipt-pr-row");
  let outer=classified(Profile::FullAnchor,StopStage::Database,Err::<(),_>(full)).unwrap_err();
  assert_eq!(full_stopped_inspection_stage(&outer),Some("receipt-pr-row"));
  let minimal=classified(Profile::Minimal,StopStage::ReceiptPrRow,Err::<(),_>(bad())).unwrap_err();
  assert_eq!(full_stopped_inspection_stage(&minimal),None);
 }
}
