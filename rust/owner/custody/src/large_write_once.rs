// SPDX-License-Identifier: MIT
//! Explicit synthetic staged Classic Large single-main FF writer. Shares
//! the already proven LargeAdmission's exact source/copy leases and gate.
//! No ordinary Admission conversion, no automatic recovery or replay.
use super::{LargeAdmission,LargeReadGate,files,Id,Stamp,id,exact,read,lock_file,sha256,bad,GATE,core,census};
use crate::{Anchor,FixtureOutcome,safe_user,safe_pat,ordinary_permit,authorize,open_guard,finish,pr_sql};
use rv_large::{LargeRepo,Profile,Oid,repo::{hex,oid}};
use std::{fs::File,io::{self,Write},os::unix::fs::MetadataExt,path::Path,sync::atomic::{AtomicBool,Ordering},time::Instant};

const MARK:&str=".rv-native-large-write-v1";
const DIR:&str=".rv-native-large-write-journal-v1";
const INTENT:&str="0001.i";
const PUBLISHED:&str="0001.p";
const ABORTED:&str="0001.a";
struct RefWitness{value:Oid,stamp:Stamp}
fn read_main(heads:&File,name:&str,mid:u64)->io::Result<RefWitness>{
 let (b,s)=files::get(heads,name,41,mid)?;
 let f=files::at(heads,name,files::RD)?;let m=files::owned(&f,false,mid)?;
 if m.mode()&0o7777!=0o600||m.gid()!=heads.metadata()?.gid()||Stamp::of(&m)!=s||
   b.len()!=41||b[40]!=b'\n'{return Err(bad())}
 Ok(RefWitness{value:oid(&b[..40])?,stamp:s})
}
fn metaeq(a:&RefWitness,b:&RefWitness)->bool{a.value==b.value&&a.stamp==b.stamp}
fn landed_eq(a:&RefWitness,b:&RefWitness)->bool{
 // Rename may change ctime, but not the staged inode, value, length or mtime.
 a.value==b.value&&a.stamp.0==b.stamp.0&&a.stamp.1==b.stamp.1&&a.stamp.4==b.stamp.4&&a.stamp.5==b.stamp.5
}
pub struct LargeWriteAdmission{
 core:LargeAdmission,grant:Vec<u8>,grant_stamp:Stamp,journal:Id,parent:Id,
 old:RefWitness,binding_digest:[u8;32],used:AtomicBool,
}
impl LargeWriteAdmission{
 pub fn cold_fixture(source:&Path,copy:&Path,state:&Path,control:&Path,slug:&str,until:Instant)->io::Result<Self>{
  // Until production recovery is formally integrated, reject all fixed
  // /srv paths and require the specifically named disposable QA shape.
  let root=copy.parent().and_then(Path::parent).ok_or_else(bad)?;
  if root.parent()!=Some(Path::new("/tmp"))||
    !root.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rv-large-owner-write-")){return Err(bad())}
  // The target may be nonpristine only after an exact durable receipt
  // has been independently checked below. A missing/ambiguous record is
  // not recovery authority and the owner never starts listening.
  let core=LargeAdmission::cold_large_paired(source,copy,state,control,slug,until,false)?;
  let ctl=files::bare_dir(control)?;let journal=files::directory(&ctl,DIR,core.control_mid)?;
  let jid=id(&journal)?;
  if [core.side_id,core.control_id,core.copy.id,core.original.id,core.receipts].contains(&jid){return Err(bad())}
  let source_repo=core.original.repo(slug)?;let source_refs=files::directory(&source_repo,"refs",core.original.mid)?;
  let source_heads=files::directory(&source_refs,"heads",core.original.mid)?;
  exact(&source_heads,vec!["main"])?;let baseline=read_main(&source_heads,"main",core.original.mid)?;
  let repo=core.copy.repo(slug)?;let refs=files::directory(&repo,"refs",core.copy.mid)?;
  let heads=files::directory(&refs,"heads",core.copy.mid)?;
  exact(&heads,vec!["main"])?;let parent=id(&heads)?;let old=read_main(&heads,"main",core.copy.mid)?;
  let binding_digest=sha256(&core.binding).ok_or_else(bad)?.0;
  let grant=format!("RATTLEVCS-RUST-CLASSIC-LARGE-WRITE-ONCE-V1\n{slug}\n{}\n{}\n{} {}\n",
    hex(&binding_digest),hex(&baseline.value),jid.0,jid.1).into_bytes();
  let (actual,grant_stamp)=files::get(&ctl,MARK,512,core.control_mid)?;
  if actual!=grant||read(&ctl,MARK,core.control_mid,512)?!=grant{return Err(bad())}
  let entries=files::list(&journal,2)?;
  let landed=entries==[INTENT,PUBLISHED];
  let this=Self{core,grant,grant_stamp,journal:jid,parent,old,binding_digest,used:AtomicBool::new(landed)};
  let gate=this.new_gate()?;
  if landed{
   this.verify_landed(&journal,baseline.value,until)?;
  }else{
   if !entries.is_empty()||this.old.value!=baseline.value||
      census(&this.core.copy.fd,this.core.copy.mid,slug,until)?!=
      census(&this.core.original.fd,this.core.original.mid,slug,until)?{return Err(bad())}
   this.verify_base(false)?;
  }
  this.verify_gate(&gate)?;
  Ok(this)
 }
 fn verify_landed(&self,j:&File,expected_old:Oid,until:Instant)->io::Result<()>{
  exact(j,vec![INTENT,PUBLISHED])?;
  let intent=read(j,INTENT,self.core.control_mid,512)?;
  let receipt=read(j,PUBLISHED,self.core.control_mid,512)?;
  let n=intent.len();
  if n<190||intent.get(..4)!=Some(b"RLB2")||intent.get(4..36)!=Some(&self.binding_digest)||
     receipt.len()!=1+n+64||receipt[0]!=b'p'||receipt[1..1+n]!=intent||self.old.value==expected_old{return Err(bad())}
  let num=|i:usize|u64::from_be_bytes(intent[i..i+8].try_into().expect("fixed witness offsets"));
  let fid=|i:usize|Id(num(i),num(i+8));
  let db=Id::of(&self.core.new_db.metadata()?);
  if fid(36)!=self.core.repo||fid(52)!=db||fid(68)!=self.parent||
     fid(84)==fid(100)||fid(84).0!=self.parent.0||
     fid(100)!=self.old.stamp.0||intent[116..136]!=expected_old||
     intent[136..156]!=self.old.value||num(172) as i64!=self.old.stamp.4||
     num(180) as i64!=self.old.stamp.5||188+1+intent[188] as usize!=n||
     !safe_user(&intent[189..]){return Err(bad())}
  if census(&self.core.copy.fd,self.core.copy.mid,self.slug(),until)?.as_bytes()!=&receipt[1+n..]{
   return Err(bad())
  }
  let (root,head)=self.handles()?;exact(&head,vec!["main"])?;
  if !metaeq(&self.old,&read_main(&head,"main",self.core.copy.mid)?){return Err(bad())}
  LargeRepo::registered(root,self.core.registration())?.verify_landed_main_ff(expected_old,self.old.value,until)?;
  self.verify_base(false)?;
  Ok(())
 }

 pub fn read_owner(&self)->&LargeAdmission{&self.core}
 pub fn slug(&self)->&str{self.core.slug()}
 pub fn consumed(&self)->bool{self.used.load(Ordering::Acquire)}
 fn verify_grant(&self)->io::Result<File>{
  self.core.verify()?;
  let ctl=files::bare_dir(&self.core.control)?;
  if id(&ctl)?!=self.core.control_id||files::mount(&ctl)?!=self.core.control_mid{return Err(bad())}
  let (value,stamp)=files::get(&ctl,MARK,512,self.core.control_mid)?;
  if value!=self.grant||stamp!=self.grant_stamp||read(&ctl,MARK,self.core.control_mid,512)?!=self.grant{return Err(bad())}
  let journal=files::directory(&ctl,DIR,self.core.control_mid)?;
  if id(&journal)?!=self.journal{return Err(bad())}Ok(journal)
 }
 fn handles(&self)->io::Result<(File,File)>{
  self.core.verify()?;
  let repo=self.core.copy.repo(self.slug())?;
  if id(&repo)?!=self.core.repo{return Err(bad())}
  let refs=files::directory(&repo,"refs",self.core.copy.mid)?;
  let heads=files::directory(&refs,"heads",self.core.copy.mid)?;
  if id(&heads)?!=self.parent{return Err(bad())}
  Ok((repo,heads))
 }
 fn verify_base(&self,staged:bool)->io::Result<(File,File,File)>{
  let journal=self.verify_grant()?;let (repo,heads)=self.handles()?;
  exact(&heads,if staged{vec!["main","main.lock"]}else{vec!["main"]})?;
  if !metaeq(&self.old,&read_main(&heads,"main",self.core.copy.mid)?){return Err(bad())}
  Ok((repo,heads,journal))
 }
 fn new_gate(&self)->io::Result<File>{
  self.core.verify()?;let side=files::bare_dir(&self.core.state)?;
  let f=lock_file(&side,GATE,self.core.side_mid)?;
  if id(&f)?!=self.core.gate{return Err(bad())}files::lock(&f)?;
  self.verify_gate(&f)?;Ok(f)
 }
 fn verify_gate(&self,f:&File)->io::Result<()>{
  self.core.verify()?;
  if id(f)?!=self.core.gate{return Err(bad())}Ok(())
 }
 pub fn permit_write(&self,user:&[u8],pat:&[u8],until:Instant)->FixtureOutcome{
  if !safe_user(user)||!safe_pat(pat){return FixtureOutcome::Denied}
  if self.consumed(){return FixtureOutcome::Refused}
  let allowed=(||{
   let (_,_,j)=self.verify_base(false).ok()?;exact(&j,vec![]).ok()?;
   let gate=self.core.enter_read().ok()?;let anchor=Anchor::open(self.core.new_db.path().ok()?.to_owned())?;
   let digest=sha256(pat)?;let yes=ordinary_permit(&anchor,self.slug().as_bytes(),user,&digest.0,until)?;
   gate.verify().ok()?;Some(yes)
  })();
  match allowed{Some(true)=>FixtureOutcome::Permitted,Some(false)=>FixtureOutcome::Denied,None=>FixtureOutcome::Refused}
 }
 /// Anonymous scratch in admitted root. No persistent file is visible.
 /// The actual publish path revalidates the complete request and credential.
 pub fn scratch(&self,user:&[u8],pat:&[u8],until:Instant)->io::Result<File>{
  if self.permit_write(user,pat,until)!=FixtureOutcome::Permitted{return Err(io::ErrorKind::PermissionDenied.into())}
  let gate=self.core.enter_read()?;let repo=LargeRepo::registered(gate.repo()?,gate.registration())?;
  let out=repo.scratch()?;gate.verify()?;Ok(out)
 }
 fn intent(&self,user:&[u8],new:&RefWitness,db:Id)->Vec<u8>{
  let mut v=b"RLB2".to_vec();v.extend(self.binding_digest);
  for x in [self.core.repo,db,self.parent,self.old.stamp.0,new.stamp.0]{
   v.extend(x.0.to_be_bytes());v.extend(x.1.to_be_bytes());
  }
  v.extend(self.old.value);v.extend(new.value);
  for x in [self.old.stamp.4,self.old.stamp.5,new.stamp.4,new.stamp.5]{v.extend(x.to_be_bytes())}
  v.push(user.len() as u8);v.extend(user);v
 }
 fn receipt(&self,j:&File,intent:&[u8],terminal:&str,tag:u8,census:Option<&str>)->io::Result<()>{
  let (live,_)=files::get(j,INTENT,512,self.core.control_mid)?;
  if live!=intent{return Err(bad())}
  let mut out=vec![tag];out.extend_from_slice(intent);
  if let Some(proof)=census{out.extend_from_slice(proof.as_bytes());}
  files::write_once(j,terminal,self.core.control_mid,&out)?;Ok(())
 }
 /// Only existing main, one fast-forward, one transaction. This is a staged
 /// QA writer, not a recovery engine. Once immutable installation starts an
 /// I/O error may leave orphan objects; no success or retry on uncertainty.
 pub fn publish_main(&self,user:&[u8],pat:&[u8],old:Oid,new:Oid,pack:&File,offset:u64,until:Instant)->FixtureOutcome{
  if !safe_user(user)||!safe_pat(pat){return FixtureOutcome::Denied}
  if self.consumed()||old!=self.old.value||new==old||new==[0;20]{return FixtureOutcome::Refused}
  use FixtureOutcome::*;
  let result=(||->Option<FixtureOutcome>{
   let gate=self.new_gate().ok()?;
   let (root,_,journal)=self.verify_base(false).ok()?;exact(&journal,vec![]).ok()?;
   let anchor=Anchor::open(self.core.new_db.path().ok()?.to_owned())?;
   let digest=sha256(pat)?;
   if !ordinary_permit(&anchor,self.slug().as_bytes(),user,&digest.0,until)?{return Some(Denied)}
   let repo=LargeRepo::registered(root,self.core.registration()).ok()?;
   if repo.profile!=Profile::Classic{return Some(Refused)}
   // Complete, bounded graph/pack/FF validation is before any data install.
   let prepared=match repo.prepare_push("main",Some(old),new,pack,offset,until){Ok(p)=>p,Err(_)=>return Some(Refused)};
   if prepared.expected_refs()!=("main",Some(old),new){return Some(Refused)}
   self.verify_gate(&gate).ok()?;
   let (_,_,fresh_journal)=self.verify_base(false).ok()?;exact(&fresh_journal,vec![]).ok()?;
   let db=open_guard(&anchor,true)?;db.signed_id()?;
   if pr_sql::pending(&db,self.slug())?.is_some(){finish(&anchor,db)?;return Some(Refused)}
   if !authorize(&db,user,self.slug().as_bytes(),&digest.0,until)?{finish(&anchor,db)?;return Some(Denied)}
   // All subsequent operations are one attempt only. The DB's immediate
   // transaction and actual publication gate jointly fence revocation.
   if self.used.swap(true,Ordering::AcqRel){finish(&anchor,db)?;return Some(Refused)}
   if prepared.install(&repo,self.core.registration(),until,||
      self.verify_gate(&gate).is_ok()&&authorize(&db,user,self.slug().as_bytes(),&digest.0,until)==Some(true)).is_err(){
      return Some(Uncertain)
   }
   let (fresh,heads,j)=self.verify_base(false).ok()?;exact(&j,vec![]).ok()?;
   let fresh=LargeRepo::registered(fresh,self.core.registration()).ok()?;
   let graph=fresh.prepare_installed_main_ff(old,new,until).ok()?;
   let mut lock=files::at(&heads,"main.lock",files::WR|files::CREATE|files::EXCL).ok()?;
   lock.write_all(format!("{}\n",hex(&new)).as_bytes()).ok()?;lock.sync_all().ok()?;heads.sync_all().ok()?;
   let staged=read_main(&heads,"main.lock",self.core.copy.mid).ok()?;
   if staged.value!=new||id(&lock).ok()?!=staged.stamp.0{return Some(Uncertain)}
   let db_id=Id::of(&self.core.new_db.metadata().ok()?);
   let intent=self.intent(user,&staged,db_id);
   files::write_once(&j,INTENT,self.core.control_mid,&intent).ok()?;
   let (check,checked_heads,checked_journal)=self.verify_base(true).ok()?;
   exact(&checked_journal,vec![INTENT]).ok()?;
   if !metaeq(&staged,&read_main(&checked_heads,"main.lock",self.core.copy.mid).ok()?){return Some(Uncertain)}
   let check_repo=LargeRepo::registered(check,self.core.registration()).ok()?;
   graph.recheck(&check_repo,false,until).ok()?;
   self.verify_gate(&gate).ok()?;anchor.verify()?;db.signed_id()?;
   match authorize(&db,user,self.slug().as_bytes(),&digest.0,until){
    Some(true)=>{},
    Some(false)=>{
     // Only exact staged witness, never guess from OID or replace a journal.
     self.receipt(&j,&intent,ABORTED,b'a',None).ok()?;
     files::unlink_same(&heads,"main.lock",self.core.copy.mid,staged.stamp.0).ok()?;
     finish(&anchor,db)?;return Some(Denied)
    },
    None=>return Some(Uncertain),
   }
   core::time(until).ok()?;
   self.verify_gate(&gate).ok()?;
   let (_,again,_) = self.verify_base(true).ok()?;
   if !metaeq(&staged,&read_main(&again,"main.lock",self.core.copy.mid).ok()?){return Some(Uncertain)}
   // Existing-main replacement under the exact cooperating lock/DB fence,
   // same physical parent and old inode. All intent/terminal creation is EXCL.
   files::rename(&heads,"main.lock","main",false).ok()?;heads.sync_all().ok()?;
   let (root,head)=self.handles().ok()?;exact(&head,vec!["main"]).ok()?;
   let live=read_main(&head,"main",self.core.copy.mid).ok()?;
   if !landed_eq(&staged,&live){return Some(Uncertain)}
   let after=LargeRepo::registered(root,self.core.registration()).ok()?;
   graph.recheck(&after,true,until).ok()?;
   self.verify_gate(&gate).ok()?;db.signed_id()?;
   finish(&anchor,db)?;
   let current=census(&self.core.copy.fd,self.core.copy.mid,self.slug(),until).ok()?;
   self.verify_gate(&gate).ok()?;
   self.receipt(&j,&intent,PUBLISHED,b'p',Some(&current)).ok()?;
   Some(Durable)
  })();
  result.unwrap_or(if self.consumed(){Uncertain}else{Refused})
 }
}
