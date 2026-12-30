// SPDX-License-Identifier: MIT
//! Offline-enrolled schema6 copy only. Native state never enters the .29 roots.
use crate::{auth_witness::AuthWitness,core,files::{self,bad,Id,Stamp},safe_slug,sha256};
use std::{fs::File,io::{self,Read},os::unix::fs::MetadataExt,path::{Path,PathBuf},time::Instant};
#[path="catalogue.rs"]
mod catalogue;
use std::sync::Arc;
#[path="dynamic_admission.rs"]
mod dynamic_admission;
use catalogue::{Catalogue,FILE as CATALOGUE};
pub const GATE:&str=".rv-native-publish.lock";
pub const INNER:&str=".rv-private-writer.lock";
pub const RECEIPTS:&str="receipts";
pub(crate) const MAX_NAMED_REPOSITORIES:usize=8;
const LEASE:&str=".rv-forge.lock";
#[path="../../../workspace_file.rs"]
mod workspace_file;
fn exact(fd:&File,mut names:Vec<&str>)->io::Result<()>{
 names.sort_unstable(); if files::list(fd,names.len())?!=names{return Err(bad());} Ok(())
}
fn id(f:&File)->io::Result<Id>{Ok(Id::of(&f.metadata()?))}
fn hex64(s:&[u8])->bool{s.len()==64&&s.iter().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(x))}
fn read(d:&File,name:&str,mid:u64,max:usize)->io::Result<Vec<u8>>{
 let f=files::at(d,name,files::RD)?;let m=files::owned(&f,false,mid)?;
 if !matches!(m.mode()&0o7777,0o400|0o600)||m.gid()!=d.metadata()?.gid(){return Err(bad());}
 Ok(files::content(&f,max,mid)?.0)
}
fn lock_file(d:&File,name:&str,mid:u64)->io::Result<File>{
 let f=files::at(d,name,files::RD)?;let m=files::owned(&f,false,mid)?;
 if m.mode()&0o7777!=0o600||m.gid()!=d.metadata()?.gid()||m.len()!=0{return Err(bad());}Ok(f)
}
struct Volume{path:PathBuf,fd:File,mid:u64,id:Id,lease:File}
impl Volume{
 fn open(path:&Path)->io::Result<Self>{
  let fd=files::bare_dir(path)?;
  let mid=files::mount(&fd)?;let id=id(&fd)?;let lease=lock_file(&fd,LEASE,mid)?;
  files::lock(&lease)?;Ok(Self{path:path.to_owned(),fd,mid,id,lease})
 }
 fn verify(&self)->io::Result<()>{
  let f=files::bare_dir(&self.path)?;
  if id(&f)?!=self.id||files::mount(&f)?!=self.mid||
     id(&lock_file(&f,LEASE,self.mid)?)?!=id(&self.lease)?{return Err(bad());}Ok(())
 }
 fn repo_parent(&self)->io::Result<File>{files::directory(&self.fd,"repos",self.mid)}
 fn selected_repo(&self,slug:&str)->io::Result<File>{
  files::directory(&self.repo_parent()?,&format!("{slug}.git"),self.mid)
 }
 fn repo(&self,slug:&str)->io::Result<File>{
  let p=self.repo_parent()?;let name=format!("{slug}.git");
  exact(&p,vec![&name])?;files::directory(&p,&name,self.mid)
 }
 fn cold_auth(&self)->io::Result<()>{
  self.auth_files(false)
 }
 fn auth_files(&self,workspace:bool)->io::Result<()>{
  let auth=files::directory(&self.fd,"auth",self.mid)?;
  if workspace{workspace_file::check(&auth,self.mid)?}else{exact(&auth,vec![".rv-lfs-instance-v1","auth.sqlite3"])?;}
  let mut file=files::at(&auth,"auth.sqlite3",files::RD)?;
  let meta=files::owned(&file,false,self.mid)?;
  if meta.mode()&0o7777!=0o600||meta.gid()!=auth.metadata()?.gid()||meta.len()<100{return Err(bad());}
  let mut h=[0u8;20];file.read_exact(&mut h)?;
  if &h[..16]!=b"SQLite format 3\0"||h[18..20]!=[1,1]{return Err(bad());}
  Ok(())
 }
 fn marks(&self)->io::Result<(Vec<u8>,Vec<u8>)>{
  exact(&self.fd,vec![LEASE,".rv-forge-v1",".rv-forge-schema6",".rv-v011-source",".rv-v027-copy-receipt","auth","repos"])?;
  let mark=read(&self.fd,".rv-forge-v1",self.mid,128)?;
  if !mark.strip_prefix(b"RattleVCS Forge v1\n").and_then(|x|x.strip_suffix(b"\n")).is_some_and(hex64)||
   read(&self.fd,".rv-forge-schema6",self.mid,128)?!=b"RattleVCS Forge: witnessed PR merge outbox v6\n"||
   read(&self.fd,".rv-v011-source",self.mid,128)?!=b"fresh-v027\n"||
   read(&self.fd,".rv-v027-copy-receipt",self.mid,128)?!=b"RattleVCS Forge 0.27 fresh; no rollback source\n"{return Err(bad());}
  let a=files::directory(&self.fd,"auth",self.mid)?;
  let nonce=read(&a,".rv-lfs-instance-v1",self.mid,65)?;
  if !nonce.strip_suffix(b"\n").is_some_and(hex64){return Err(bad());}Ok((mark,nonce))
 }
}
fn registration(d:&File,slug:&str,mid:u64)->io::Result<Vec<u8>>{
 let r=read(d,".rv-forge-registration",mid,160)?;
 if !r.strip_prefix(format!("{slug}:").as_bytes()).is_some_and(hex64){return Err(bad());}Ok(r)
}
// Only during cold start under both real Forge locks, *before* admitting
// connections or opening SQLite. Bounded contents and no symbolic links.
const COPY_NODES:usize=rv_kernel::ordinary_limits::STORED_OBJECTS+2048;
const COPY_BYTES:u64=rv_kernel::ordinary_limits::STORED_BYTES+16*1024*1024;
const COPY_FILE:usize=rv_kernel::ordinary_limits::INDEXED_PACK;
fn census(root:&File,mid:u64,until:Instant)->io::Result<String>{
 struct Walk{wire:Vec<u8>,n:usize,bytes:u64,until:Instant}
 fn visit(f:&File,p:&str,m:u64,depth:u8,s:&mut Walk)->io::Result<()>{
  core::time(s.until)?;
  let cur=f.metadata()?;
  let dir=cur.is_dir();files::owned(f,dir,m)?;
  if depth>16||p.len()>1024||s.n>=COPY_NODES{return Err(bad());}
  s.n+=1;let stamp=Stamp::of(&cur);
  s.wire.push(if dir{b'D'}else{b'F'});
  s.wire.extend_from_slice(&(p.len() as u16).to_be_bytes());s.wire.extend_from_slice(p.as_bytes());
  s.wire.extend_from_slice(&(cur.mode()&0o7777).to_be_bytes());
  if dir{
   for n in files::list(f,COPY_NODES-s.n)?{
    if !n.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)){return Err(bad());}
    let child=files::at(f,&n,files::RD)?;
    if child.metadata()?.gid()!=cur.gid(){return Err(bad());}
    let path=if p.is_empty(){n}else{format!("{p}/{n}")};
    visit(&child,&path,m,depth+1,s)?;
   }
  }else{
   s.bytes=s.bytes.checked_add(cur.len()).ok_or_else(bad)?;
   if s.bytes>COPY_BYTES{return Err(bad());}
   let (raw,before)=files::content(f,COPY_FILE,m)?;
   if before!=stamp{return Err(bad());}
   s.wire.extend_from_slice(&cur.len().to_be_bytes());
   s.wire.extend_from_slice(&sha256(&raw).ok_or_else(bad)?.0);
  }
  if Stamp::of(&f.metadata()?)!=stamp{return Err(bad());}Ok(())
 }
 let mut s=Walk{wire:b"Rattle registered offline copy census v1\0".to_vec(),n:0,bytes:0,until};
 visit(root,"",mid,0,&mut s)?;
 Ok(core::hex(&sha256(&s.wire).ok_or_else(bad)?.0))
}
// A deliberate new cold publisher, never an implicit promotion of an
// inactive member. Exact ordinary source tree must remain unborn.
fn assert_unborn_source(root:&File,mid:u64)->io::Result<()>{
 exact(root,vec![".rv-forge-registration","HEAD","config","objects","refs"])?;
 if read(root,"HEAD",mid,64)?!=b"ref: refs/heads/main\n"||
    read(root,"config",mid,128)?!=b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"{return Err(bad());}
 for (name,next) in [("objects",["info","pack"]),("refs",["heads","tags"])]{
  let f=files::directory(root,name,mid)?;
  exact(&f,next.to_vec())?;
  for n in next{exact(&files::directory(&f,n,mid)?,vec![])?;}
 }
 Ok(())
}
fn check_initial(side:&File,mid:u64,slug:&str,binding:&[u8])->io::Result<()>{
 let h=core::hex(&sha256(binding).ok_or_else(bad)?.0);
 let exact=format!("RattleVCS isolated initial main v1\n{slug}\n{h}\n");
 if read(side,"initial-main-v1",mid,256)?!=exact.as_bytes(){return Err(bad());}
 Ok(())
}
pub struct Admission{
 original:Arc<Volume>,copy:Arc<Volume>,old_db:Arc<AuthWitness>,new_db:Arc<AuthWitness>,
 side:File,side_mid:u64,side_path:PathBuf,side_id:Id,
 slug:String,path:PathBuf,old_repo:Id,repo:Id,
 mark:Vec<u8>,nonce:Vec<u8>,reg:Vec<u8>,binding:Vec<u8>,gate:Id,inner:Id,ledger:Id,
 catalogue:Option<Catalogue>,initial:bool,followup:bool,dynamic:Option<Arc<dynamic_admission::Root>>,named_dynamic:bool,
}
pub struct PublishGate<'a>{owner:&'a Admission,fd:File}
pub struct ReadGate<'a>{owner:&'a Admission,fd:File}
pub struct CatalogueReadMember {
 pub slug:String,pub path:PathBuf,pub registration:Vec<u8>,pub dev:u64,pub ino:u64,
}
impl Admission{
 pub fn cold_registry(source:&Path,target:&Path,state:&Path,control:&Path,anchor:&str,until:Instant)->io::Result<Vec<Self>>{
  dynamic_admission::Root::load(source,target,state,control,anchor,until,false)
 }
 pub fn cold_registry_named(source:&Path,target:&Path,state:&Path,control:&Path,anchor:&str,until:Instant)->io::Result<Vec<Self>>{
  let mut claims=Self::cold_registry(source,target,state,control,anchor,until)?;
  for claim in &mut claims{claim.named_dynamic=claim.dynamic_new();}
  Ok(claims)
 }
 /// Exact cold named roster admission with no journal initialization.
 /// Intended for detached operator grant emission; all missing state is
 /// refused even if it disappears between an outer check and lease entry.
 pub fn cold_registry_named_existing(source:&Path,target:&Path,state:&Path,control:&Path,anchor:&str,until:Instant)->io::Result<Vec<Self>>{
  let mut claims=dynamic_admission::Root::load(source,target,state,control,anchor,until,true)?;
  for claim in &mut claims{claim.named_dynamic=claim.dynamic_new();}
  Ok(claims)
 }
 pub fn named_dynamic(&self)->bool{self.named_dynamic}
 pub fn same_roster(&self,other:&Self)->bool{match (&self.dynamic,&other.dynamic){(Some(a),Some(b))=>Arc::ptr_eq(a,b),_=>false}}
 pub fn dynamic_new(&self)->bool{self.dynamic.as_ref().is_some_and(|scope|scope.anchor!=self.slug)}
 pub fn open(source:&Path,target:&Path,state:&Path,slug:&str,until:Instant)->io::Result<Self>{
  Self::admit(source,target,state,slug,false,false,false,until)
 }
 pub fn open_catalogue(source:&Path,target:&Path,state:&Path,slug:&str,until:Instant)->io::Result<Self>{
  Self::admit(source,target,state,slug,true,false,false,until)
 }
 pub fn open_initial(source:&Path,target:&Path,state:&Path,slug:&str,until:Instant)->io::Result<Self>{
  Self::admit(source,target,state,slug,true,true,false,until)
 }
 pub fn open_followup(source:&Path,target:&Path,state:&Path,slug:&str,until:Instant)->io::Result<Self>{
  Self::admit(source,target,state,slug,true,true,true,until)
 }
 pub fn followup_main(&self)->bool{self.followup}
 fn handoff_rows(&self)->io::Result<Vec<String>>{
  if !self.followup{return Err(bad());}
  let dir=files::directory(&self.side,RECEIPTS,self.side_mid)?;
  if id(&dir)?!=self.ledger{return Err(bad());}
  files::list(&dir,4)
 }
 // Cheap precheck only; proved branch, old/new witness and actor from
 // the journal are independently verified under the publisher gate.
 pub fn followup_ready(&self)->io::Result<bool>{
  Ok(self.handoff_rows()?==["0001.i","0001.p"])
 }
 pub fn followup_booted(&self)->io::Result<bool>{
  let rows=self.handoff_rows()?;
  Ok(rows==["0001.i","0001.p"]||rows==["0001.i","0001.p","0002.i","0002.p"])
 }
 pub fn initial_main(&self)->bool{self.initial}
 pub fn initial_unused(&self)->io::Result<bool>{
  if !self.initial{return Err(bad());}
  let dir=files::directory(&self.side,RECEIPTS,self.side_mid)?;
  if id(&dir)?!=self.ledger{return Err(bad());}
  Ok(files::list(&dir,2)?.is_empty())
 }
 fn side_layout(side:&File,multi:bool,initial:bool)->io::Result<()>{
  let mut expect=vec!["binding",GATE,INNER,RECEIPTS];
  if multi{expect.push(CATALOGUE);}
  if initial{expect.push("initial-main-v1");}
  exact(side,expect)
 }
 fn admit(source:&Path,target:&Path,state:&Path,slug:&str,multi:bool,initial:bool,followup:bool,until:Instant)->io::Result<Self>{
  if !safe_slug(slug.as_bytes())||[source,target,state].iter().enumerate().any(|(i,a)|
   [source,target,state].iter().enumerate().any(|(j,b)|i!=j&&a.starts_with(b))){return Err(bad());}
  let original=Volume::open(source)?;let copy=Volume::open(target)?;
  let side=files::bare_dir(state)?;let side_mid=files::mount(&side)?;let side_id=id(&side)?;
  if original.id==copy.id||original.id==side_id||copy.id==side_id{return Err(bad());}
  Self::side_layout(&side,multi,initial)?;
  let gate=id(&lock_file(&side,GATE,side_mid)?)?;let inner=id(&lock_file(&side,INNER,side_mid)?)?;
  if gate==inner{return Err(bad());}
  let led=files::directory(&side,RECEIPTS,side_mid)?;let ledger=id(&led)?;
  let pristine=files::list(&led,2*crate::ledger::LIMIT as usize)?.is_empty();
  let (mark,nonce)=copy.marks()?;
  if original.marks()?!=(mark.clone(),nonce.clone()){return Err(bad());}
  let (of,rf)=if multi{(original.selected_repo(slug)?,copy.selected_repo(slug)?)}
                else{(original.repo(slug)?,copy.repo(slug)?)};
  if initial{assert_unborn_source(&of,original.mid)?;}
  let old_repo=id(&of)?;let repo=id(&rf)?;
  let reg=registration(&rf,slug,copy.mid)?;
  if old_repo==repo||registration(&of,slug,original.mid)?!=reg{return Err(bad());}
  original.cold_auth()?;copy.auth_files(true)?;
  let old_db=AuthWitness::open(&original.path.join("auth/auth.sqlite3"))?;
  let new_db=AuthWitness::open(&copy.path.join("auth/auth.sqlite3"))?;
  let db=Id::of(&new_db.metadata()?);
  if Id::of(&old_db.metadata()?)==db{return Err(bad());}
  // Subsequent writable restarts require a legitimate durable ledger;
  // the original volume is independently re-censused on *every* boot.
  let digest=census(&original.fd,original.mid,until)?;
  if pristine&&census(&copy.fd,copy.mid,until)?!=digest{return Err(bad());}
  let (o,c)=(original.id,copy.id);
  let binding=format!("RattleVCS Registered isolated cutover v1\n{slug}\n{} {}\n{} {}\n{} {}\n{} {}\n{}\n{}{}\n",
   o.0,o.1,c.0,c.1,repo.0,repo.1,db.0,db.1,std::str::from_utf8(&reg).map_err(|_|bad())?,std::str::from_utf8(&nonce).map_err(|_|bad())?,digest).into_bytes();
  if read(&side,"binding",side_mid,512)?!=binding{return Err(bad());}
  if initial{check_initial(&side,side_mid,slug,&binding)?;}
  let catalogue=if multi {
   let cat=Catalogue::admit(&original,&copy,&old_db,&new_db,&side,side_mid,&binding,slug,pristine,until)?;
   if cat.active(slug)?!=([old_repo,repo],reg.clone()){return Err(bad());}
   Some(cat)
  }else{None};
  let path=copy.path.join("repos").join(format!("{slug}.git"));
  let s=Self{original:Arc::new(original),copy:Arc::new(copy),old_db:Arc::new(old_db),new_db:Arc::new(new_db),side,side_mid,side_path:state.to_owned(),side_id,slug:slug.to_owned(),path,
    old_repo,repo,mark,nonce,reg,binding,gate,inner,ledger,catalogue,initial,followup,dynamic:None,named_dynamic:false};
  s.verify()?;Ok(s)
 }
 pub fn slug(&self)->&str{&self.slug}
 pub fn source_forge_path(&self)->&Path{&self.original.path}
 pub fn copy_forge_path(&self)->&Path{&self.copy.path}
 pub fn repo_path(&self)->&Path{&self.path}
 pub fn auth_path(&self)->io::Result<&Path>{self.new_db.path()}
 pub(crate) fn db_id(&self)->io::Result<Id>{Ok(Id::of(&self.new_db.metadata()?))}
 pub fn registration(&self)->&[u8]{&self.reg}
 pub fn registration_witness(&self)->Option<[u8;32]>{Some(sha256(&self.reg)?.0)}
 pub(crate) fn side(&self)->(&File,u64){(&self.side,self.side_mid)}
 fn verified_side(&self)->io::Result<File>{
  let side=files::bare_dir(&self.side_path)?;
  if id(&side)?!=self.side_id||files::mount(&side)?!=self.side_mid{return Err(bad());}
  Ok(side)
 }
 fn verify_dynamic_side(&self,side:&File)->io::Result<()>{
  exact(side,if self.dynamic_new(){vec!["binding",INNER,RECEIPTS]}else{vec!["binding",GATE,INNER,RECEIPTS]})?;
  if read(side,"binding",self.side_mid,512)?!=self.binding||id(&lock_file(side,INNER,self.side_mid)?)?!=self.inner||
     id(&files::directory(side,RECEIPTS,self.side_mid)?)?!=self.ledger{return Err(bad());}
  Ok(())
 }
 pub fn verify(&self)->io::Result<()>{
  let side=self.verified_side()?;
  if let Some(d)=&self.dynamic {
   self.verify_dynamic_side(&side)?;
   return d.verify();
  }
  self.original.verify()?;self.copy.verify()?;self.old_db.path()?;self.new_db.path()?;
  Self::side_layout(&side,self.catalogue.is_some(),self.initial)?;
  if self.initial{check_initial(&side,self.side_mid,&self.slug,&self.binding)?;}
  if read(&side,"binding",self.side_mid,512)?!=self.binding||id(&lock_file(&side,GATE,self.side_mid)?)?!=self.gate||
   id(&lock_file(&side,INNER,self.side_mid)?)?!=self.inner||id(&files::directory(&side,RECEIPTS,self.side_mid)?)?!=self.ledger{return Err(bad());}
  for v in [&self.original,&self.copy]{
   if v.marks()?!=(self.mark.clone(),self.nonce.clone()){return Err(bad());}
  }
  if let Some(catalogue)=&self.catalogue {
   catalogue.verify(&self.original,&self.copy,&side,self.side_mid)?;
  }else{
   for (v,want) in [(&self.original,self.old_repo),(&self.copy,self.repo)]{
    let f=v.repo(&self.slug)?;
    if id(&f)?!=want||registration(&f,&self.slug,v.mid)?!=self.reg{return Err(bad());}
   }
  }
  Ok(())
 }
 /// A receipt-only, non-mutating check before activating or retiring a
 /// registered multi-member owner. No pending record is ever repaired here.
 fn receipts_complete(&self,pin:[u8;32],until:Instant)->io::Result<()> {
  self.verify()?;
  let dir=files::directory(&self.side,RECEIPTS,self.side_mid)?;
  if id(&dir)?!=self.ledger{return Err(bad());}
  crate::ledger::complete_receipts(&dir,self.side_mid,self.repo,self.db_id()?,pin,self.dynamic_new(),self.named_dynamic(),until)?;
  self.verify()
 }
 pub fn receipts_complete_read(&self,gate:&ReadGate<'_>,pin:[u8;32],until:Instant)->io::Result<()> {
  if !std::ptr::eq(self,gate.owner){return Err(bad());}gate.verify()?;
  self.receipts_complete(pin,until)?;gate.verify()
 }
 pub fn receipts_complete_publish(&self,gate:&PublishGate<'_>,pin:[u8;32],until:Instant)->io::Result<()> {
  gate.verify(self)?;self.receipts_complete(pin,until)?;gate.verify(self)
 }
 pub fn read_members(&self)->io::Result<Vec<CatalogueReadMember>>{
  self.verify()?;
  let cat=self.catalogue.as_ref().ok_or_else(bad)?;
  Ok(cat.read_members().map(|(slug,reg,Id(dev,ino))|CatalogueReadMember {
      slug:slug.to_owned(),path:self.copy.path.join("repos").join(format!("{slug}.git")),
      registration:reg.to_vec(),dev,ino
  }).collect())
 }
 pub fn enter_read(&self)->io::Result<ReadGate<'_>>{
  if self.catalogue.is_none()&&self.dynamic.is_none(){return Err(bad());}
  self.verify()?;
  let fd=if let Some(d)=&self.dynamic{d.gate_fd()?}else{lock_file(&self.side,GATE,self.side_mid)?};
  if id(&fd)?!=self.gate{return Err(bad());}
  // Same inode as the exclusive publication guard. Independent requests
  // can stage read responses together; the response is sent after drop.
  files::lock_shared(&fd)?;
  let token=ReadGate{owner:self,fd};token.verify()?;Ok(token)
 }
 pub fn enter(&self)->io::Result<PublishGate<'_>>{
  self.verify()?;
  let fd=if let Some(d)=&self.dynamic{d.gate_fd()?}else{lock_file(&self.side,GATE,self.side_mid)?};
  if id(&fd)?!=self.gate{return Err(bad());}
  files::lock(&fd)?;
  let token=PublishGate{owner:self,fd};token.verify(self)?;Ok(token)
 }
}
impl ReadGate<'_>{
 pub fn verify(&self)->io::Result<()>{
  if id(&self.fd)?!=self.owner.gate{return Err(bad());}
  self.owner.verify()
 }
}
impl PublishGate<'_>{
 pub(crate) fn verify(&self,claim:&Admission)->io::Result<()>{
  if !std::ptr::eq(self.owner,claim)||id(&self.fd)?!=claim.gate{return Err(bad());}
  claim.verify()
 }
}

pub use dynamic_admission::{RosterMember,RosterSelector};
#[path="large_admission.rs"]
mod large_admission;
pub use large_admission::{LargeAdmission,LargeReadGate,LargeWriteAdmission,ClassicRosterWriter};
#[path="pair_setup.rs"]
mod setup_pair;
pub use setup_pair::{enroll_ordinary_pair,preflight_ordinary_pair};

#[path="fresh_copy.rs"]
mod fresh_copy;
pub use fresh_copy::{copy_fresh,cold_ordinary};
