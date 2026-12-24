// SPDX-License-Identifier: MIT
//! Explicit Classic Large Fast-Forward lane on a previously admitted roster.
//! Requires physically bound offline operator grant; does not auto-enrol.
//! This staged implementation supports an existing main ref, no tags, and
//! no merge inference. Lost/ambiguous receipt makes the owner fail closed.
use super::{bad, classic, exact, files, id, roster_census, sha256, Id, Stamp};
use crate::Admission;
use super::journal_fd::JournalFd;
use super::write_journal::{self as j, Enrollment, FileId, Intent, Journal, RefWitness, Terminal, VerifiedHead};
use crate::{authorize,finish,open_guard,ordinary_permit,pr_sql,safe_pat,safe_user,Anchor,FixtureOutcome};
use rv_large::{repo::{hex,oid},LargeRepo,Oid};
use std::{collections::BTreeMap,fs::File,io::{self,Write},os::unix::fs::MetadataExt,sync::Arc,time::Instant};

const MAGIC:&str="RATTLE-CLASSIC-ROSTER-FF-MAIN-V1";
fn id_wire(i:Id)->String { format!("{} {}",i.0,i.1) }
fn identity(i:Id)->FileId { FileId{dev:i.0,ino:i.1} }
fn hash(data:&[u8])->j::Digest { sha256(data).map_or([0;32],|x|x.0) }
fn nonzero(bytes:&[u8])->bool { bytes.iter().any(|b|*b!=0) }
fn integer<T:std::str::FromStr+ToString>(v:&str)->io::Result<T>{
 let n:T=v.parse().map_err(|_|bad())?;if n.to_string()!=v{return Err(bad())}Ok(n)
}
fn lower_hex<const N:usize>(v:&str)->io::Result<[u8;N]>{
 if v.len()!=2*N||!v.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')){return Err(bad())}
 let mut bytes=[0;N];
 for (i,p) in v.as_bytes().chunks_exact(2).enumerate(){
  let decode=|x:u8| if x<=b'9'{x-b'0'}else{x-b'a'+10};
  bytes[i]=decode(p[0])*16+decode(p[1]);
 }
 Ok(bytes)
}
fn reference(heads:&File,name:&str,mid:u64)->io::Result<(RefWitness,Stamp)>{
 let f=files::at(heads,name,files::RD)?;let meta=files::owned(&f,false,mid)?;
 let (raw,stamp)=files::content(&f,41,mid)?;
 if raw.len()!=41||raw[40]!=b'\n'||Stamp::of(&meta)!=stamp||
    meta.mode()&0o7777!=0o600||meta.gid()!=heads.metadata()?.gid(){return Err(bad())}
 let nanos=u32::try_from(meta.mtime_nsec()).map_err(|_|bad())?;
 if nanos>=1_000_000_000{return Err(bad())}
 Ok((RefWitness{oid:oid(&raw[..40])?,id:identity(Id::of(&meta)),mtime_sec:meta.mtime(),mtime_nsec:nanos},stamp))
}

pub struct ClassicRosterWriter{
 claim:Arc<Admission>, enrollment:Enrollment, initial:RefWitness,
 operator_dir:Id, pinned_grant:Stamp,
}

impl ClassicRosterWriter{
 pub fn open(claim:Arc<Admission>,until:Instant)->io::Result<Self>{
  let guard=claim.enter()?;
  if !claim.is_roster_classic()?{return Err(bad())}
  let (dir,mid)=claim.roster_classic_write_dir()?;
  exact(&dir,vec!["grant","journal"])?;
  let journal=files::directory(&dir,"journal",mid)?;
  let grant=files::at(&dir,"grant",files::RD)?;let m=files::owned(&grant,false,mid)?;
  if m.mode()&0o7777!=0o400||m.gid()!=dir.metadata()?.gid(){return Err(bad())}
  let (raw,pinned_grant)=files::content(&grant,1024,mid)?;
  let (repo,heads)=Self::handles_for(&claim)?;
  let repo_id=id(&repo)?;let db=claim.db_id()?;let parent=id(&heads)?;let journal_id=id(&journal)?;
  // The protected operator grant is materialized by offline provisioning:
  // it is tied to this exact selected roster member and four live identities.
  let binding=hash(&claim.binding);let grant_digest=hash(&raw);
  if !nonzero(&binding)||!nonzero(&grant_digest){return Err(bad())}
  let prefix=format!("{MAGIC}\n{}\n{}\n{}\n{}\n{}\n{}\n",claim.slug(),hex(&binding),
      id_wire(repo_id),id_wire(db),id_wire(parent),id_wire(journal_id));
  let tail=raw.strip_prefix(prefix.as_bytes()).ok_or_else(bad)?;
  let tail=std::str::from_utf8(tail).map_err(|_|bad())?.strip_suffix('\n').ok_or_else(bad)?;
  let fields:Vec<_>=tail.split('\n').collect();
  if fields.len()!=5{return Err(bad())}
  let initial=RefWitness{oid:lower_hex(fields[0])?,id:FileId{dev:parent.0,ino:integer(fields[1])?},
      mtime_sec:integer(fields[2])?,mtime_nsec:integer(fields[3])?};
  let enrollment=Enrollment{grant:grant_digest,initial_census:lower_hex(fields[4])?,
      repository:identity(repo_id),database:identity(db),ref_parent:identity(parent),journal:identity(journal_id)};
  let this=Self{claim:Arc::clone(&claim),enrollment,initial,operator_dir:id(&dir)?,pinned_grant};
  this.current(&repo,&heads,until)?;
  guard.verify(&claim)?;
  Ok(this)
 }
 fn handles_for(claim:&Admission)->io::Result<(File,File)>{
  claim.verify()?;
  let repo=claim.copy.selected_repo(claim.slug())?;
  if id(&repo)?!=claim.repo||classic(&repo,claim.copy.mid,claim.slug())?!=claim.reg{return Err(bad())}
  let refs=files::directory(&repo,"refs",claim.copy.mid)?;
  let heads=files::directory(&refs,"heads",claim.copy.mid)?;
  Ok((repo,heads))
 }
 fn directory(&self)->io::Result<(File,u64)>{
  let (dir,mid)=self.claim.roster_classic_write_dir()?;
  exact(&dir,vec!["grant","journal"])?;
  let grant=files::at(&dir,"grant",files::RD)?;
  if id(&dir)?!=self.operator_dir||files::owned(&grant,false,mid)?.mode()&0o7777!=0o400{return Err(bad())}
  let (raw,stamp)=files::content(&grant,1024,mid)?;
  if stamp!=self.pinned_grant||hash(&raw)!=self.enrollment.grant{return Err(bad())}
  let journal=files::directory(&dir,"journal",mid)?;
  if identity(id(&journal)?)!=self.enrollment.journal{return Err(bad())}
  Ok((journal,mid))
 }
 fn history(&self,dir:&File,mid:u64)->io::Result<Vec<Journal>>{
  let mut records=BTreeMap::new();
  let fd=JournalFd::verified(dir,mid,self.enrollment)?;
  let list=files::list(dir,2*j::MAX_RECORDS)?;
  if list.len()%2!=0{return Err(bad())}
  for name in &list{
   let Some((op,suffix))=name.split_once('.')else{return Err(bad())};
   let op=lower_hex::<16>(op)?;
   if suffix=="t"{
    let intent=j::record_name(op,false).ok_or_else(bad)?;
    if list.binary_search(&intent).is_err(){return Err(bad())}
    continue;
   }
   if suffix!="i"{return Err(bad())}
   let record=fd.load(op)?;
   let Journal::Ended{intent,terminal}=record else{return Err(bad())};
   let current=hash(&terminal.canonical());
   if !nonzero(&current)||records.insert(intent.previous_terminal(),(record,current)).is_some(){return Err(bad())}
  }
  let mut chain=Vec::new();let mut head=None;
  while let Some((record,next))=records.remove(&head){chain.push(record);head=Some(next);}
  if !records.is_empty()||2*chain.len()!=list.len(){return Err(bad())}
  Ok(chain)
 }
 fn current(&self,repo:&File,heads:&File,until:Instant)->io::Result<(VerifiedHead,usize)>{
  exact(heads,vec!["main"])?;
  let (dir,mid)=self.directory()?;
  let chain=self.history(&dir,mid)?;
  let current=reference(heads,"main",self.claim.copy.mid)?.0;
  let large=LargeRepo::registered(repo.try_clone()?,self.claim.registration())?;
  let snapshot=large.snapshot(until)?;
  if snapshot.heads.len()!=1||snapshot.heads.get("main")!=Some(&current.oid)||!snapshot.tags.is_empty(){return Err(bad())}
  if let Some(Journal::Ended{intent,terminal:Terminal::Published{..}})=chain.last(){
   large.verify_landed_main_ff(intent.old_oid(),current.oid,until)?;
  }
  let _=large.prepare_advertisement(&snapshot,until)?;
  let census_digest=lower_hex(&roster_census(repo,self.claim.copy.mid,self.claim.slug(),until)?)?;
  let no_pending_pr=crate::pending_pr_guard(&self.claim).ok_or_else(bad)?;
  let obs=j::ColdObservation{enrollment:self.enrollment,current,staged_ref_absent:true,census_digest,
      graph_verified:true,no_pending_pr};
  Ok((j::verify_chain(self.initial,&chain,obs,hash).ok_or_else(bad)?,chain.len()))
 }
 pub fn verify(&self,until:Instant)->io::Result<()>{
  let gate=self.claim.enter_read()?;
  let (repo,heads)=Self::handles_for(&self.claim)?;
  self.current(&repo,&heads,until)?;gate.verify()
 }
 pub fn permit_write(&self,user:&[u8],pat:&[u8],until:Instant)->FixtureOutcome{
  if !safe_user(user)||!safe_pat(pat){return FixtureOutcome::Denied}
  let res=(||{
   let gate=self.claim.enter_read().ok()?;
   self.directory().ok()?;
   let anchor=Anchor::open(self.claim.auth_path().ok()?.to_owned())?;
   let digest=sha256(pat)?;
   let allowed=ordinary_permit(&anchor,self.claim.slug().as_bytes(),user,&digest.0,until)?;
   gate.verify().ok()?;Some(allowed)
  })();
  match res{Some(true)=>FixtureOutcome::Permitted,Some(false)=>FixtureOutcome::Denied,None=>FixtureOutcome::Refused}
 }
 pub fn scratch(&self,user:&[u8],pat:&[u8],until:Instant)->io::Result<File>{
  if self.permit_write(user,pat,until)!=FixtureOutcome::Permitted{return Err(io::ErrorKind::PermissionDenied.into())}
  let gate=self.claim.enter_roster_classic_read()?;
  let file=LargeRepo::registered(gate.repo()?,gate.registration())?.scratch()?;
  gate.verify()?;Ok(file)
 }
 pub fn publish_main(&self,user:&[u8],pat:&[u8],old:Oid,new:Oid,pack:&File,offset:u64,until:Instant)->FixtureOutcome{
  use FixtureOutcome::*;
  if !safe_user(user)||!safe_pat(pat){return Denied}
  let mut mutation=false;
  let result=(||->Option<FixtureOutcome>{
   let guard=self.claim.enter().ok()?;
   let (root,heads)=Self::handles_for(&self.claim).ok()?;
   let (state,count)=self.current(&root,&heads,until).ok()?;
   if state.reference.oid!=old||old==new||!nonzero(&new)||count>=j::MAX_RECORDS{return Some(Refused)}
   let anchor=Anchor::open(self.claim.auth_path().ok()?.to_owned())?;
   let pass=sha256(pat)?;
   if !ordinary_permit(&anchor,self.claim.slug().as_bytes(),user,&pass.0,until)?{return Some(Denied)}
   let repo=LargeRepo::registered(root,self.claim.registration()).ok()?;
   let prepared=match repo.prepare_push("main",Some(old),new,pack,offset,until){Ok(p)=>p,Err(_)=>return Some(Refused)};
   if prepared.expected_refs()!=("main",Some(old),new){return Some(Refused)}
   let db=open_guard(&anchor,true)?;db.signed_id()?;
   if pr_sql::pending(&db,self.claim.slug())?.is_some(){finish(&anchor,db)?;return Some(Refused)}
   let allows=||authorize(&db,user,self.claim.slug().as_bytes(),&pass.0,until)==Some(true);
   if !allows(){finish(&anchor,db)?;return Some(Denied)}
   let actor=hash(user);if !nonzero(&actor){return Some(Refused)}
   let mut operation_bytes=b"Rattle Classic roster ff operation v1\0".to_vec();
   operation_bytes.extend(self.enrollment.grant);operation_bytes.extend(actor);operation_bytes.extend(old);operation_bytes.extend(new);
   if let Some(prior)=state.terminal_digest{operation_bytes.extend(prior);}
   let op=hash(&operation_bytes)[..16].try_into().ok()?;
   let (journal,mid)=self.directory().ok()?;
   let jf=JournalFd::verified(&journal,mid,self.enrollment).ok()?;
   if jf.load(op).ok()?!=Journal::Empty{return Some(Refused)}
   let before=reference(&heads,"main",self.claim.copy.mid).ok()?;
   if before.0!=state.reference{return Some(Refused)}
   // Staging is bounded by the Large pack decoder. After immutable install
   // begins, any error is uncertain; a mismatched census blocks cold reopen.
   mutation=true;
   prepared.install(&repo,self.claim.registration(),until,||guard.verify(&self.claim).is_ok()&&allows()).ok()?;
   let (root,fresh)=Self::handles_for(&self.claim).ok()?;
   exact(&fresh,vec!["main"]).ok()?;
   if reference(&fresh,"main",self.claim.copy.mid).ok()?!=before{return Some(Uncertain)}
   let graph=LargeRepo::registered(root,self.claim.registration()).ok()?.prepare_installed_main_ff(old,new,until).ok()?;
   let mut lock=files::at(&fresh,"main.lock",files::WR|files::CREATE|files::EXCL).ok()?;
   lock.write_all(format!("{}\n",hex(&new)).as_bytes()).ok()?;lock.sync_all().ok()?;fresh.sync_all().ok()?;
   let staged=reference(&fresh,"main.lock",self.claim.copy.mid).ok()?;
   if staged.0.oid!=new||staged.0.id!=identity(id(&lock).ok()?){return Some(Uncertain)}
   let intent=Intent::new(self.enrollment,op,actor,before.0,staged.0,state.terminal_digest)?;
   jf.save_new_intent(intent).ok()?;
   let (root,again)=Self::handles_for(&self.claim).ok()?;
   exact(&again,vec!["main","main.lock"]).ok()?;
   if reference(&again,"main",self.claim.copy.mid).ok()?!=before||
      reference(&again,"main.lock",self.claim.copy.mid).ok()?!=staged||!allows(){return Some(Uncertain)}
   let reread=LargeRepo::registered(root,self.claim.registration()).ok()?;
   graph.recheck(&reread,false,until).ok()?;
   guard.verify(&self.claim).ok()?;anchor.verify()?;db.signed_id()?;
   if !allows(){return Some(Uncertain)}
   files::rename(&again,"main.lock","main",false).ok()?;again.sync_all().ok()?;
   let (root,landed_heads)=Self::handles_for(&self.claim).ok()?;
   exact(&landed_heads,vec!["main"]).ok()?;
   let landed=reference(&landed_heads,"main",self.claim.copy.mid).ok()?.0;
   if landed!=staged.0{return Some(Uncertain)}
   let large=LargeRepo::registered(root.try_clone().ok()?,self.claim.registration()).ok()?;
   graph.recheck(&large,true,until).ok()?;
   guard.verify(&self.claim).ok()?;db.signed_id()?;finish(&anchor,db)?;
   let census_digest=lower_hex(&roster_census(&root,self.claim.copy.mid,self.claim.slug(),until).ok()?).ok()?;
   let intent_digest=hash(&intent.canonical());
   if !nonzero(&intent_digest)||!nonzero(&census_digest){return Some(Uncertain)}
   let terminal=Terminal::Published{intent_digest,published:landed,census_digest};
   guard.verify(&self.claim).ok()?;
   let (live,live_mid)=self.directory().ok()?;
   if live_mid!=mid||id(&live).ok()?!=id(&journal).ok()?{return Some(Uncertain)}
   jf.save_new_terminal(intent,terminal).ok()?;
   Some(Durable)
  })();
  result.unwrap_or(if mutation{Uncertain}else{Refused})
 }
}
