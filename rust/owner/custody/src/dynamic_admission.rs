// SPDX-License-Identifier: MIT
//! Restart-only, bounded discovery from the same native owner registry.
//! Share the original volume leases and the old real publication gate.
#[path="../../host_layout.rs"]
mod host_layout;
use super::*;
use std::str;
use std::collections::{BTreeMap,BTreeSet};
use std::sync::Arc;
use crate::repository_limits::MAX_REPOSITORIES;

const REGISTRY:&str="native-enrolled-v2";
const JOURNALS:&str="native-journals-v2";
#[derive(Clone)]
struct Member{identity:Id,reg:Vec<u8>,entry:Option<(Id,Vec<u8>)>}
pub(super) struct Root{
 pub(super) original:Arc<Volume>,pub(super) copy:Arc<Volume>,
 pub(super) old_db:Arc<AuthWitness>,pub(super) new_db:Arc<AuthWitness>,
 pub(super) mark:Vec<u8>,pub(super) nonce:Vec<u8>,pub(super) anchor:String,
 old_repo:Id, old_parent:Id, new_parent:Id, old_binding:Vec<u8>,
 old_side:PathBuf, old_side_id:Id, old_mid:u64, gate:Id,
 control:PathBuf, control_id:Id, control_mid:u64,
 registry_id:Id, journals_id:Id, slots:BTreeMap<String,Member>,
}
impl Root{
 pub(super) fn load(source:&Path,target:&Path,old_state:&Path,control:&Path,anchor:&str,until:Instant,existing_only:bool)
 ->io::Result<Vec<Admission>>{
  if !safe_slug(anchor.as_bytes())||[source,target,old_state,control].iter().enumerate().any(|(i,a)|
       [source,target,old_state,control].iter().enumerate().any(|(j,b)|i!=j&&a.starts_with(b))){return Err(bad());}
  if host_layout::selected(source,target){
   if !host_layout::permitted(source,target,old_state,control){return Err(bad());}
  }else{
  let temp=target.parent().and_then(Path::parent).ok_or_else(bad)?;
  if temp.parent()!=Some(Path::new("/tmp"))||!temp.file_name().and_then(|n|n.to_str()).is_some_and(|n|n.starts_with("rv-newrepo-"))||
     source!=temp.join("fixture/original")||target!=temp.join("fixture/copy")||control!=temp.join("control"){return Err(bad());}
  }
  let original=Arc::new(Volume::open(source)?);let copy=Arc::new(Volume::open(target)?);
  original.cold_auth()?;copy.auth_files(true)?;
  let old_db=Arc::new(AuthWitness::open(&original.path.join("auth/auth.sqlite3"))?);
  let new_db=Arc::new(AuthWitness::open(&copy.path.join("auth/auth.sqlite3"))?);
  let db=Id::of(&new_db.metadata()?);
  if original.id==copy.id||db==Id::of(&old_db.metadata()?){return Err(bad());}
  let (mark,nonce)=copy.marks()?;
  if original.marks()?!=(mark.clone(),nonce.clone()){return Err(bad());}
  let a=original.repo(anchor)?;let ar=copy.selected_repo(anchor)?;
  let old_repo=id(&a)?;let repo=id(&ar)?;let reg=registration(&a,anchor,original.mid)?;
  if repo==old_repo||registration(&ar,anchor,copy.mid)?!=reg{return Err(bad());}
  let old=files::bare_dir(old_state)?;let old_mid=files::mount(&old)?;
  Admission::side_layout(&old,false,false)?;
  let gate=id(&lock_file(&old,GATE,old_mid)?)?;
  let (o,c)=(original.id,copy.id);
  let source_digest=census(&original.fd,original.mid,until)?;
  let old_binding=format!("RattleVCS Registered isolated cutover v1\n{anchor}\n{} {}\n{} {}\n{} {}\n{} {}\n{}\n{}{}\n",
   o.0,o.1,c.0,c.1,repo.0,repo.1,db.0,db.1,str::from_utf8(&reg).map_err(|_|bad())?,
   str::from_utf8(&nonce).map_err(|_|bad())?,source_digest).into_bytes();
  if read(&old,"binding",old_mid,512)?!=old_binding{return Err(bad());}
  let ctl=files::bare_dir(control)?;let control_mid=files::mount(&ctl)?;
  let ctl_id=id(&ctl)?;let old_side_id=id(&old)?;
  if [o,c,old_side_id].contains(&ctl_id)||[o,c].contains(&old_side_id)||
     read(&ctl,".rv-native-registered-binding",control_mid,512)?!=old_binding{return Err(bad());}
  let rg=files::directory(&ctl,REGISTRY,control_mid)?;
  let names=files::list(&rg,MAX_REPOSITORIES-1)?;
  let mut slots=BTreeMap::from([(anchor.to_owned(),Member{identity:repo,reg,entry:None})]);
  let mut nonce_set=BTreeSet::new();
  nonce_set.insert(registration(&a,anchor,original.mid)?.splitn(2,|b|*b==b':').nth(1).ok_or_else(bad)?.to_vec());
  let mut ids=vec![o,c,old_repo,repo,db,ctl_id,old_side_id,id(&rg)?];
  for slug in names{
   core::time(until)?;
   if !safe_slug(slug.as_bytes())||slots.contains_key(&slug){return Err(bad());}
   let file=copy.selected_repo(&slug)?;let identity=id(&file)?;
   if ids.contains(&identity){return Err(bad());} ids.push(identity);
   let mark=registration(&file,&slug,copy.mid)?;
   if !nonce_set.insert(mark.splitn(2,|b|*b==b':').nth(1).ok_or_else(bad)?.to_vec()){return Err(bad());}
   let proof=format!("RATTLE-COLD-NATIVE-MEMBER-V2\n{}\n{} {}\n",
      str::from_utf8(&mark).map_err(|_|bad())?,identity.0,identity.1).into_bytes();
   let entry=files::at(&rg,&slug,files::RD)?;
   if read(&rg,&slug,control_mid,220)?!=proof{return Err(bad());}
   slots.insert(slug,Member{identity,reg:mark,entry:Some((id(&entry)?,proof))});
  }
  super::catalogue::rows(&old_db,&[anchor],until)?;
  super::catalogue::rows(&new_db,&slots.keys().map(String::as_str).collect::<Vec<_>>(),until)?;
  let expected=slots.keys().map(|n|format!("{n}.git")).collect::<Vec<_>>();
  exact(&copy.repo_parent()?,expected.iter().map(String::as_str).collect())?;
  let journalroot=match files::directory(&ctl,JOURNALS,control_mid){
   Ok(f)=>f,Err(e) if !existing_only&&e.kind()==io::ErrorKind::NotFound=>files::mkdir(&ctl,JOURNALS,control_mid)?,
   Err(e)=>return Err(e)
  };
  let fresh_names=files::list(&journalroot,MAX_REPOSITORIES-1)?;
  if fresh_names.iter().any(|n|n==anchor||!slots.contains_key(n)){return Err(bad());}
  let r=Arc::new(Self{old_parent:id(&original.repo_parent()?)?,new_parent:id(&copy.repo_parent()?)?,original,copy,old_db,new_db,
   mark,nonce,anchor:anchor.to_owned(),old_repo,old_binding,old_side:old_state.to_owned(),old_side_id,old_mid,gate,
   control:control.to_owned(),control_id:ctl_id,control_mid,registry_id:id(&rg)?,journals_id:id(&journalroot)?,slots});
  let mut out=Vec::new();
  // Repository-slug journal paths are derived locally from protected
  // registration rows, never from a caller's filesystem parameter.
  for (slug,entry) in &r.slots{
   let is_old=slug==anchor;
   let signature=if is_old{r.old_binding.clone()}else{
    let mark=str::from_utf8(&entry.reg).map_err(|_|bad())?;
    let sig=core::hex(&sha256(&r.old_binding).ok_or_else(bad)?.0);
    format!("RATTLE-DYNAMIC-WRITER-V2\n{slug}\n{mark}\n{sig}\n{} {}\n",entry.identity.0,entry.identity.1).into_bytes()
   };
   let path=if is_old{old_state.to_owned()}else{control.join(JOURNALS).join(slug)};
   let side=if is_old{files::bare_dir(&path)?}else{match files::directory(&journalroot,slug,control_mid){
    Ok(f)=>f,
    Err(e) if !existing_only&&e.kind()==io::ErrorKind::NotFound=>{
     assert_unborn_source(&r.copy.selected_repo(slug)?,r.copy.mid)?;
     let f=files::mkdir(&journalroot,slug,control_mid)?;
     files::write_once(&f,"binding",control_mid,&signature)?;
     let l=files::at(&f,INNER,files::WR|files::CREATE|files::EXCL)?;l.sync_all()?;
     files::mkdir(&f,RECEIPTS,control_mid)?;f.sync_all()?;f
    },
    Err(e)=>return Err(e)
   }};
   let side_mid=files::mount(&side)?;
   let inner=id(&lock_file(&side,INNER,side_mid)?)?;
   let ledger=id(&files::directory(&side,RECEIPTS,side_mid)?)?;
   if inner==r.gate{return Err(bad());}
   let v=Admission{original:r.original.clone(),copy:r.copy.clone(),old_db:r.old_db.clone(),new_db:r.new_db.clone(),
    side_id:id(&side)?,side,side_mid,side_path:path,slug:slug.clone(),path:r.copy.path.join("repos").join(format!("{slug}.git")),
    old_repo:r.old_repo,repo:entry.identity,mark:r.mark.clone(),nonce:r.nonce.clone(),reg:entry.reg.clone(),binding:signature,
    gate:r.gate,inner,ledger,catalogue:None,initial:false,followup:false,dynamic:Some(r.clone()),named_dynamic:false};
   out.push(v);
  }
  // Every journal has a distinct durable witness. The volumes, registry,
  // database and repository parent are one shared witness for this batch.
  for a in &out{core::time(until)?;a.verify_dynamic_side(&a.verified_side()?)?;}
  r.verify()?;
  core::time(until)?;
  Ok(out)
 }
 pub(super) fn verify(&self)->io::Result<()>{
  self.original.verify()?;self.copy.verify()?;self.old_db.path()?;self.new_db.path()?;
  for volume in [&self.original,&self.copy]{
   if volume.marks()?!=(self.mark.clone(),self.nonce.clone()){return Err(bad());}
  }
  if host_layout::selected(&self.original.path,&self.copy.path)&&
     !host_layout::permitted(&self.original.path,&self.copy.path,&self.old_side,&self.control){return Err(bad());}
  let ctl=files::bare_dir(&self.control)?;
  if id(&ctl)?!=self.control_id||files::mount(&ctl)?!=self.control_mid||
     read(&ctl,".rv-native-registered-binding",self.control_mid,512)?!=self.old_binding{return Err(bad());}
  let rg=files::directory(&ctl,REGISTRY,self.control_mid)?;
  let journals=files::directory(&ctl,JOURNALS,self.control_mid)?;
  if id(&rg)?!=self.registry_id||id(&journals)?!=self.journals_id{return Err(bad());}
  exact(&rg,self.slots.keys().filter(|n|*n!=&self.anchor).map(String::as_str).collect())?;
  exact(&journals,self.slots.keys().filter(|n|*n!=&self.anchor).map(String::as_str).collect())?;
  let old_parent=self.original.repo_parent()?;
  let new_parent=self.copy.repo_parent()?;
  if id(&old_parent)?!=self.old_parent||id(&new_parent)?!=self.new_parent{return Err(bad());}
  let anchor_dir=format!("{}.git",self.anchor);
  exact(&old_parent,vec![&anchor_dir])?;
  let existing=files::directory(&old_parent,&anchor_dir,self.original.mid)?;
  if id(&existing)?!=self.old_repo||registration(&existing,&self.anchor,self.original.mid)?!=self.slots[&self.anchor].reg{return Err(bad());}
  let expected=self.slots.keys().map(|n|format!("{n}.git")).collect::<Vec<_>>();
  exact(&new_parent,expected.iter().map(String::as_str).collect())?;
  for (slug,m) in &self.slots{
   let f=files::directory(&new_parent,&format!("{slug}.git"),self.copy.mid)?;
   if id(&f)?!=m.identity||registration(&f,slug,self.copy.mid)?!=m.reg{return Err(bad());}
   if let Some((entry,proof))=&m.entry{
    if id(&files::at(&rg,slug,files::RD)?)?!=*entry||read(&rg,slug,self.control_mid,220)?!=*proof{return Err(bad());}
   }
  }
  if id(&self.original.repo_parent()?)?!=self.old_parent||id(&self.copy.repo_parent()?)?!=self.new_parent{return Err(bad());}
  self.gate_fd().map(|_|())
 }
 pub(super) fn gate_fd(&self)->io::Result<File>{
  let old=files::bare_dir(&self.old_side)?;
  if id(&old)?!=self.old_side_id||files::mount(&old)?!=self.old_mid||
     read(&old,"binding",self.old_mid,512)?!=self.old_binding{return Err(bad());}
  let fd=lock_file(&old,GATE,self.old_mid)?;
  if id(&fd)?!=self.gate{return Err(bad());}Ok(fd)
 }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum RosterMember { PairedAnchor, CopyBorn }
impl RosterMember {
 pub(crate) fn tag(self)->&'static str{match self{
  Self::PairedAnchor=>"paired-anchor",Self::CopyBorn=>"copy-born",
 }}
}
#[derive(Clone,Copy,PartialEq,Eq)]
pub struct RosterSelector{pub member:RosterMember,pub digest:[u8;32]}

impl Admission{
 fn roster_selector(&self)->io::Result<RosterSelector>{
  let root=self.dynamic.as_deref().ok_or_else(bad)?;
  let member=root.slots.get(&self.slug).ok_or_else(bad)?;
  if member.identity!=self.repo||member.reg!=self.reg||root.gate!=self.gate{return Err(bad());}
  // Allow exactly the genuine historical anchor on the original volume.
  // An original placeholder or twin for a COPY-born slug is a hard stop.
  exact(&root.original.repo_parent()?,vec![format!("{}.git",root.anchor).as_str()])?;
  if self.slug!=root.anchor{
   return Ok(RosterSelector{member:RosterMember::CopyBorn,digest:self.copy_born_selector()?});
  }
  let old=root.original.repo(&self.slug)?;
  if member.entry.is_some()||id(&old)?!=root.old_repo||root.old_repo!=self.old_repo||
      registration(&old,&self.slug,root.original.mid)?!=self.reg||root.old_repo==member.identity{return Err(bad());}
  let mut proof=b"RattleVCS cold paired-anchor scoped selector v2\0".to_vec();
  for x in [root.original.id,root.copy.id,root.old_repo,self.db_id()?, member.identity,
      root.control_id,root.registry_id,root.gate,self.side_id]{
   proof.extend_from_slice(&x.0.to_be_bytes());
   proof.extend_from_slice(&x.1.to_be_bytes());
  }
  for x in [&root.old_binding,&self.reg,&root.nonce]{proof.extend_from_slice(&sha256(x).ok_or_else(bad)?.0);}
  Ok(RosterSelector{member:RosterMember::PairedAnchor,digest:sha256(&proof).ok_or_else(bad)?.0})
 }
 pub fn roster_read_selector(&self,gate:&ReadGate<'_>)->io::Result<RosterSelector>{
  if !std::ptr::eq(self,gate.owner){return Err(bad());}
  gate.verify()?;
  self.roster_selector()
 }
 pub fn roster_boot_selector(&self,gate:&PublishGate<'_>)->io::Result<RosterSelector>{
  gate.verify(self)?;
  self.roster_selector()
 }
 pub fn catalogue_browser_bundle(&self,g:&PublishGate<'_>)->io::Result<(File,File,PathBuf,[u64;5])>{
  if self.roster_boot_selector(g)?.member!=RosterMember::PairedAnchor{return Err(bad());}
  let r=self.dynamic.as_deref().ok_or_else(bad)?;
  Ok((self.original.lease.try_clone()?,self.copy.lease.try_clone()?,r.old_side.clone(),
      [r.old_mid,r.old_side_id.0,r.old_side_id.1,r.gate.0,r.gate.1]))
 }
 /// Browser split-trust ABI may only receive the already-admitted control
 /// directory witness under the same live paired-anchor publication gate.
 pub fn catalogue_browser_control_witness(&self,g:&PublishGate<'_>)->io::Result<(PathBuf,[u64;3])>{
  if self.roster_boot_selector(g)?.member!=RosterMember::PairedAnchor{return Err(bad())}
  let r=self.dynamic.as_deref().ok_or_else(bad)?;
  let ctrl=files::bare_dir(&r.control)?;
  if id(&ctrl)?!=r.control_id||files::mount(&ctrl)?!=r.control_mid{return Err(bad())}
  Ok((r.control.clone(),[r.control_id.0,r.control_id.1,r.control_mid]))
 }
 pub fn roster_write_bundle(&self,g:&PublishGate<'_>)->io::Result<(File,File,File,PathBuf,[u64;15],String)>{
  self.roster_boot_selector(g)?;
  let d=self.dynamic.as_deref().ok_or_else(bad)?;
  let old=id(&self.original.lease)?;let copy=id(&self.copy.lease)?;let db=self.db_id()?;
  let nonce=std::str::from_utf8(&self.nonce).map_err(|_|bad())?.strip_suffix('\n').ok_or_else(bad)?.to_owned();
  Ok((self.original.lease.try_clone()?,self.copy.lease.try_clone()?,g.fd.try_clone()?,d.old_side.join(GATE),
      [d.old_mid,d.old_side_id.0,d.old_side_id.1,self.gate.0,self.gate.1,
       old.0,old.1,copy.0,copy.1,self.copy.id.0,self.copy.id.1,self.repo.0,self.repo.1,db.0,db.1],nonce))
 }
 fn copy_born_selector(&self)->io::Result<[u8;32]>{
  let d=self.dynamic.as_deref().ok_or_else(bad)?;
  if self.slug==d.anchor{return Err(bad());}
  let slot=d.slots.get(&self.slug).ok_or_else(bad)?;
  let (entry,receipt)=slot.entry.as_ref().ok_or_else(bad)?;
  if slot.identity!=self.repo||slot.reg!=self.reg||self.gate!=d.gate{return Err(bad());}
  // Inputs are all verified from the active admission under the same
  // actual shared lock, not a blob supplied by a route or a caller.
  // The old volume contributes lease/instance custody only.
  let mut proof=b"RattleVCS cold COPY-born scoped selector v1\0".to_vec();
  for value in [d.original.id,d.copy.id,self.db_id()?,slot.identity,*entry,d.registry_id,d.control_id,d.gate,self.side_id]{
   proof.extend_from_slice(&value.0.to_be_bytes());proof.extend_from_slice(&value.1.to_be_bytes());
  }
  proof.extend_from_slice(&sha256(&d.old_binding).ok_or_else(bad)?.0);
  proof.extend_from_slice(&sha256(receipt).ok_or_else(bad)?.0);
  proof.extend_from_slice(&d.nonce);
  Ok(sha256(&proof).ok_or_else(bad)?.0)
 }
 pub(crate) fn cold_read_selector(&self,gate:&ReadGate<'_>)->io::Result<[u8;32]>{
  if !std::ptr::eq(self,gate.owner){return Err(bad());}
  gate.verify()?;
  self.copy_born_selector()
 }
 pub(crate) fn cold_boot_selector(&self,gate:&PublishGate<'_>)->io::Result<[u8;32]>{
  gate.verify(self)?;
  self.copy_born_selector()
 }
}

impl Admission {
 pub fn registered_slugs(&self)->io::Result<Vec<String>> {
  self.verify()?;
  let roster=self.dynamic.as_ref().ok_or_else(bad)?;
  Ok(roster.slots.keys().cloned().collect())
 }

 pub fn verify_created_member(&self,gate:&ReadGate<'_>)->io::Result<()> {
  if !self.named_dynamic()||!std::ptr::eq(self,gate.owner){return Err(bad())}
  gate.verify()?;
  assert_unborn_source(&self.copy.selected_repo(&self.slug)?,self.copy.mid)?;
  exact(&files::directory(&self.side,RECEIPTS,self.side_mid)?,vec![])?;
  gate.verify()
 }

 pub(super) fn roster_classic_write_dir(&self)->io::Result<(File,u64)>{
  if !self.named_dynamic()||!self.dynamic_new(){return Err(bad())}
  self.verify()?;
  let root=self.dynamic.as_ref().ok_or_else(bad)?;
  let ctrl=files::bare_dir(&root.control)?;
  if id(&ctrl)?!=root.control_id||files::mount(&ctrl)?!=root.control_mid{return Err(bad())}
  let classic=files::directory(&ctrl,"native-classic-write-v1",root.control_mid)?;
  let selected=files::directory(&classic,self.slug(),root.control_mid)?;
  Ok((selected,root.control_mid))
 }
}
