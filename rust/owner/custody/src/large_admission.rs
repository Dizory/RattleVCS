// SPDX-License-Identifier: MIT
//! Explicit alternate, read-only owner boot for a genuine Classic Large
//! source and pristine copy. Cannot create an ordinary Admission or
//! PublishGate, and therefore cannot be passed to any ordinary write route.
use super::{Volume,exact,id,read,lock_file,registration,files,bad,core,Stamp,Id,GATE,INNER,RECEIPTS,sha256,safe_slug};
use super::AuthWitness;
use crate::{Anchor,open_guard,Worker,snapshot,finish,safe_user,safe_pat,FixtureOutcome};
use std::{ffi::c_void,fs::File,io::{self,Read},os::unix::fs::MetadataExt,path::{Path,PathBuf},time::Instant};
#[path="../../host_layout.rs"]
mod host_layout;

const CLASSIC:&[u8]=b"[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n[extensions]\n\tobjectformat = sha1\n";
const GRANT:&str=".rv-native-large-read-v1";
const BIND:&str=".rv-native-registered-binding";
const MIB:u64=1024*1024;
extern "C"{
 fn EVP_MD_CTX_new()->*mut c_void;
 fn EVP_MD_CTX_free(p:*mut c_void);
 fn EVP_sha256()->*const c_void;
 fn EVP_DigestInit_ex(p:*mut c_void,md:*const c_void,imp:*mut c_void)->i32;
 fn EVP_DigestUpdate(p:*mut c_void,buf:*const c_void,n:usize)->i32;
 fn EVP_DigestFinal_ex(p:*mut c_void,buf:*mut u8,len:*mut u32)->i32;
}
struct Sha(*mut c_void);
impl Drop for Sha{fn drop(&mut self){unsafe{EVP_MD_CTX_free(self.0)}}}
fn file_hash(file:&File,witness:Stamp,until:Instant)->io::Result<[u8;32]>{
 let digest=Sha(unsafe{EVP_MD_CTX_new()});
 if digest.0.is_null()||unsafe{EVP_DigestInit_ex(digest.0,EVP_sha256(),std::ptr::null_mut())}!=1{return Err(bad());}
 let mut buf=[0u8;64*1024];let mut r=file.take(witness.1+1);let mut n=0u64;
 loop{
  core::time(until)?;let k=r.read(&mut buf)?;if k==0{break}
  n=n.checked_add(k as u64).ok_or_else(bad)?;
  if n>witness.1||unsafe{EVP_DigestUpdate(digest.0,buf.as_ptr().cast(),k)}!=1{return Err(bad());}
 }
 let mut out=[0u8;64];let mut length=0;
 if n!=witness.1||Stamp::of(&file.metadata()?)!=witness||
    unsafe{EVP_DigestFinal_ex(digest.0,out.as_mut_ptr(),&mut length)}!=1||length!=32{return Err(bad());}
 out[..32].try_into().map_err(|_|bad())
}
fn object_path(path:&str,slug:&str)->bool{
 let prefix=format!("repos/{slug}.git/objects/");
 let Some(p)=path.strip_prefix(&prefix)else{return false;};
 let Some((a,b))=p.split_once('/')else{return false;};
 let good=|s:&str,n:usize|s.len()==n&&s.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c));
 good(a,2)&&good(b,38)
}
// The serialized wire is intentionally identical to the existing ordinary
// census: same header, D/F, BE path length, mode, size and SHA-256. Only
// a verified selected Large object's compressed file receives the wider
// per-file quota and streaming read. Ordinary census code is untouched.
fn census(root:&File,mid:u64,slug:&str,until:Instant)->io::Result<String>{
 census_inner(root,mid,slug,"",until)
}
fn roster_census(root:&File,mid:u64,slug:&str,until:Instant)->io::Result<String>{
 census_inner(root,mid,slug,&format!("repos/{slug}.git"),until)
}
fn census_inner(root:&File,mid:u64,slug:&str,prefix:&str,until:Instant)->io::Result<String>{
 struct Walk<'a>{wire:Vec<u8>,n:usize,small:u64,large:u64,objects:usize,slug:&'a str,until:Instant}
 fn visit(f:&File,p:&str,m:u64,depth:u8,s:&mut Walk<'_>)->io::Result<()>{
  core::time(s.until)?;
  let cur=f.metadata()?;let dir=cur.is_dir();files::owned(f,dir,m)?;
  if depth>16||p.len()>1024||s.n>=2048{return Err(bad());}
  s.n+=1;let stamp=Stamp::of(&cur);
  s.wire.push(if dir{b'D'}else{b'F'});
  s.wire.extend_from_slice(&(p.len() as u16).to_be_bytes());s.wire.extend_from_slice(p.as_bytes());
  s.wire.extend_from_slice(&(cur.mode()&0o7777).to_be_bytes());
  if dir{
   for n in files::list(f,2048-s.n)?{
    if !n.bytes().all(|b|b.is_ascii_alphanumeric()||b"._-".contains(&b)){return Err(bad());}
    let child=files::at(f,&n,files::RD)?;
    if child.metadata()?.gid()!=cur.gid(){return Err(bad());}
    let path=if p.is_empty(){n}else{format!("{p}/{n}")};
    visit(&child,&path,m,depth+1,s)?;
   }
  }else{
   if object_path(p,s.slug){
    if cur.len()==0||cur.len()>33*MIB{return Err(bad());}
    s.large=s.large.checked_add(cur.len()).ok_or_else(bad)?;s.objects+=1;
    if s.large>96*MIB||s.objects>384{return Err(bad());}
   }else{
    if cur.len()>2*MIB{return Err(bad());}
    s.small=s.small.checked_add(cur.len()).ok_or_else(bad)?;
    if s.small>16*MIB{return Err(bad());}
   }
   s.wire.extend_from_slice(&cur.len().to_be_bytes());
   s.wire.extend_from_slice(&file_hash(f,stamp,s.until)?);
  }
  if Stamp::of(&f.metadata()?)!=stamp{return Err(bad());}Ok(())
 }
 let mut s=Walk{wire:b"Rattle registered offline copy census v1\0".to_vec(),n:0,small:0,large:0,objects:0,slug,until};
 visit(root,prefix,mid,0,&mut s)?;
 Ok(core::hex(&sha256(&s.wire).ok_or_else(bad)?.0))
}

fn classic(root:&File,mid:u64,slug:&str)->io::Result<Vec<u8>>{
 exact(root,vec![".rv-forge-registration","HEAD","config","objects","refs"])?;
 if read(root,"HEAD",mid,64)?!=b"ref: refs/heads/main\n"||read(root,"config",mid,256)?!=CLASSIC{return Err(bad());}
 let objects=files::directory(root,"objects",mid)?;
 for name in ["info","pack"]{exact(&files::directory(&objects,name,mid)?,vec![])?;}
 let refs=files::directory(root,"refs",mid)?;exact(&refs,vec!["heads","tags"])?;
 exact(&files::directory(&refs,"tags",mid)?,vec![])?;
 registration(root,slug,mid)
}
fn scope(source:&Path,copy:&Path,state:&Path,control:&Path)->bool{
 if host_layout::selected(source,copy){return host_layout::permitted(source,copy,state,control)}
 let Some(temp)=copy.parent().and_then(Path::parent)else{return false;};
 temp.parent()==Some(Path::new("/tmp"))&&temp.file_name().and_then(|n|n.to_str()).is_some_and(|s|s.starts_with("rv-large-owner-"))&&
 source==temp.join("fixture/original")&&copy==temp.join("fixture/copy")&&state==temp.join("state")&&control==temp.join("control")
}

pub struct LargeAdmission{
 original:Volume,copy:Volume,old_db:AuthWitness,new_db:AuthWitness,
 state:PathBuf,control:PathBuf,side_id:Id,control_id:Id,side_mid:u64,control_mid:u64,
 gate:Id,inner:Id,receipts:Id,slug:String,old_repo:Id,repo:Id,
 mark:Vec<u8>,nonce:Vec<u8>,reg:Vec<u8>,binding:Vec<u8>,grant:Vec<u8>,
}
enum ReadAuthority<'a>{
 Separate{owner:&'a LargeAdmission,fd:File},
 Roster{owner:&'a super::Admission,gate:super::ReadGate<'a>},
}
pub struct LargeReadGate<'a>{authority:ReadAuthority<'a>}

impl LargeAdmission{
 /// Exclusive real volume leases shared by this sole selected owner. This
 /// alternative path never instantiates the ordinary writable owner.
 pub fn cold_large_registry(source:&Path,copy:&Path,state:&Path,control:&Path,slug:&str,until:Instant)->io::Result<Self>{
  Self::cold_large_paired(source,copy,state,control,slug,until,true)
 }
 fn cold_large_paired(source:&Path,copy:&Path,state:&Path,control:&Path,slug:&str,until:Instant,pristine:bool)->io::Result<Self>{
  if !scope(source,copy,state,control)||!safe_slug(slug.as_bytes()){return Err(bad());}
  if [source,copy,state,control].iter().enumerate().any(|(i,a)|[source,copy,state,control].iter().enumerate().any(|(j,b)|i!=j&&a.starts_with(b))){return Err(bad());}
  let original=Volume::open(source)?;let target=Volume::open(copy)?;
  original.cold_auth()?;target.cold_auth()?;
  let old_db=AuthWitness::open(&original.path.join("auth/auth.sqlite3"))?;
  let new_db=AuthWitness::open(&target.path.join("auth/auth.sqlite3"))?;
  let db=Id::of(&new_db.metadata()?);
  if original.id==target.id||Id::of(&old_db.metadata()?)==db{return Err(bad());}
  let (mark,nonce)=target.marks()?;
  if original.marks()?!=(mark.clone(),nonce.clone()){return Err(bad());}
  // Only a genuine paired, pristine, single registered Classic repo.
  // Never synthesize a counterpart or allow an unrelated active member.
  super::catalogue::rows(&old_db,&[slug],until)?;
  super::catalogue::rows(&new_db,&[slug],until)?;
  let old=original.repo(slug)?;let current=target.repo(slug)?;
  let old_repo=id(&old)?;let repo=id(&current)?;
  let reg=classic(&old,original.mid,slug)?;
  if old_repo==repo||classic(&current,target.mid,slug)?!=reg{return Err(bad());}
  let side=files::bare_dir(state)?;let side_id=id(&side)?;let side_mid=files::mount(&side)?;
  let ctl=files::bare_dir(control)?;let control_id=id(&ctl)?;let control_mid=files::mount(&ctl)?;
  if [original.id,target.id,side_id].contains(&control_id)||[original.id,target.id].contains(&side_id){return Err(bad());}
  exact(&side,vec!["binding",GATE,INNER,RECEIPTS])?;
  let gate=id(&lock_file(&side,GATE,side_mid)?)?;let inner=id(&lock_file(&side,INNER,side_mid)?)?;
  if gate==inner{return Err(bad());}
  let led=files::directory(&side,RECEIPTS,side_mid)?;let receipts=id(&led)?;
  // Read-only mode has no way to reconcile a prior interrupted writer.
  exact(&led,vec![])?;
  let digest=census(&original.fd,original.mid,slug,until)?;
  if pristine&&census(&target.fd,target.mid,slug,until)?!=digest{return Err(bad());}
  let (o,c)=(original.id,target.id);
  let binding=format!("RattleVCS Registered isolated cutover v1\n{slug}\n{} {}\n{} {}\n{} {}\n{} {}\n{}\n{}{}\n",
   o.0,o.1,c.0,c.1,repo.0,repo.1,db.0,db.1,std::str::from_utf8(&reg).map_err(|_|bad())?,
   std::str::from_utf8(&nonce).map_err(|_|bad())?,digest).into_bytes();
  if read(&side,"binding",side_mid,512)?!=binding||read(&ctl,BIND,control_mid,512)?!=binding{return Err(bad());}
  let grant=format!("RATTLEVCS-RUST-CLASSIC-LARGE-READ-V1\n{slug}\n{}\n",core::hex(&sha256(&binding).ok_or_else(bad)?.0)).into_bytes();
  if read(&ctl,GRANT,control_mid,256)?!=grant{return Err(bad());}
  let claim=Self{original,copy:target,old_db,new_db,state:state.to_owned(),control:control.to_owned(),side_id,control_id,
   side_mid,control_mid,gate,inner,receipts,slug:slug.to_owned(),old_repo,repo,mark,nonce,reg,binding,grant};
  claim.verify()?;Ok(claim)
 }
 pub fn slug(&self)->&str{&self.slug}
 pub fn registration(&self)->&[u8]{&self.reg}
 fn verify(&self)->io::Result<()>{
  if !scope(&self.original.path,&self.copy.path,&self.state,&self.control){return Err(bad());}
  self.original.verify()?;self.copy.verify()?;self.old_db.path()?;self.new_db.path()?;
  let side=files::bare_dir(&self.state)?;let ctl=files::bare_dir(&self.control)?;
  if id(&side)?!=self.side_id||files::mount(&side)?!=self.side_mid||id(&ctl)?!=self.control_id||files::mount(&ctl)?!=self.control_mid{return Err(bad());}
  exact(&side,vec!["binding",GATE,INNER,RECEIPTS])?;
  if read(&side,"binding",self.side_mid,512)?!=self.binding||read(&ctl,BIND,self.control_mid,512)?!=self.binding||read(&ctl,GRANT,self.control_mid,256)?!=self.grant{return Err(bad());}
  if id(&lock_file(&side,GATE,self.side_mid)?)?!=self.gate||id(&lock_file(&side,INNER,self.side_mid)?)?!=self.inner{return Err(bad());}
  let receipts=files::directory(&side,RECEIPTS,self.side_mid)?;
  if id(&receipts)?!=self.receipts{return Err(bad());}
  exact(&receipts,vec![])?;
  for (v,want) in [(&self.original,self.old_repo),(&self.copy,self.repo)]{
   if v.marks()?!=(self.mark.clone(),self.nonce.clone()){return Err(bad());}
   let r=v.repo(&self.slug)?;
   if id(&r)?!=want||classic(&r,v.mid,&self.slug)?!=self.reg{return Err(bad());}
  }
  Ok(())
 }
 pub fn enter_read(&self)->io::Result<LargeReadGate<'_>>{
  self.verify()?;
  let side=files::bare_dir(&self.state)?;
  let fd=lock_file(&side,GATE,self.side_mid)?;
  if id(&fd)?!=self.gate{return Err(bad());}
  files::lock_shared(&fd)?;
  let gate=LargeReadGate{authority:ReadAuthority::Separate{owner:self,fd}};gate.verify()?;Ok(gate)
 }
}
// SPDX-License-Identifier: MIT
// Extension of the existing gate, borrowing the already enrolled owner.
// No extra Volume::open or second .rv-forge.lock is admissible here.
impl super::Admission{
 pub fn is_roster_classic(&self)->io::Result<bool>{
  self.verify()?;
  if !self.dynamic_new()||!self.named_dynamic(){return Ok(false)}
  let root=self.copy.selected_repo(self.slug())?;
  if id(&root)?!=self.repo{return Err(bad())}
  let mode=read(&root,"config",self.copy.mid,256)?;
  if mode==CLASSIC{
   if classic(&root,self.copy.mid,self.slug())?!=self.reg{return Err(bad())}
   let j=files::directory(&self.side,RECEIPTS,self.side_mid)?;
   if id(&j)?!=self.ledger{return Err(bad())}
   // A previous write cannot be trusted without verified recovery. This
   // overlay exposes no Classic write and must not interpret a ledger.
   exact(&j,vec![])?;
   return Ok(true)
  }
  Ok(false)
 }
 pub fn enter_roster_classic_read(&self)->io::Result<LargeReadGate<'_>>{
  let gate=self.enter_read()?;
  if !self.is_roster_classic()?{return Err(bad())}
  let token=LargeReadGate{authority:ReadAuthority::Roster{owner:self,gate}};
  token.verify()?;Ok(token)
 }
}
impl LargeReadGate<'_>{
 pub fn verify(&self)->io::Result<()>{
  match &self.authority{
   ReadAuthority::Separate{owner,fd}=>{
    if id(fd)?!=owner.gate{return Err(bad())}
    owner.verify()
   },
   ReadAuthority::Roster{owner,gate}=>{
    if !std::ptr::eq(*owner,gate.owner)||!owner.is_roster_classic()?{return Err(bad())}
    gate.verify()
   },
  }
 }
 pub fn registration(&self)->&[u8]{
  match &self.authority{
   ReadAuthority::Separate{owner,..}=>owner.registration(),
   ReadAuthority::Roster{owner,..}=>owner.registration(),
  }
 }
 pub fn repo(&self)->io::Result<File>{
  self.verify()?;
  let (v,slug,want)=match &self.authority{
   ReadAuthority::Separate{owner,..}=>(&owner.copy,owner.slug(),owner.repo),
   ReadAuthority::Roster{owner,..}=>(owner.copy.as_ref(),owner.slug(),owner.repo),
  };
  let root=v.selected_repo(slug)?;
  if id(&root)?!=want{return Err(bad())}
  Ok(root)
 }
 pub fn permit_read(&self,user:&[u8],pat:&[u8],deadline:Instant)->FixtureOutcome{
  if !safe_user(user)||!safe_pat(pat){return FixtureOutcome::Denied}
  let outcome=(||{
   self.verify().ok()?;
   let (witness,slug)=match &self.authority{
    ReadAuthority::Separate{owner,..}=>(&owner.new_db,owner.slug()),
    ReadAuthority::Roster{owner,..}=>(owner.new_db.as_ref(),owner.slug()),
   };
   let anchor=Anchor::open(witness.path().ok()?.to_owned())?;
   let digest=sha256(pat)?;
   let db=open_guard(&anchor,false)?;
   let worker=Worker::connect(deadline.min(Instant::now()+std::time::Duration::from_secs(2)))?;
   let params=snapshot(&db,&worker.statements,&digest.0,user,slug.as_bytes())?;
   let allowed=worker.permission(&params,false)?;
   finish(&anchor,db)?;
   self.verify().ok()?;Some(allowed)
  })();
  match outcome{Some(true)=>FixtureOutcome::Permitted,Some(false)=>FixtureOutcome::Denied,None=>FixtureOutcome::Refused}
 }
}


#[path="large_write_once.rs"]mod large_write_once;
pub use large_write_once::LargeWriteAdmission;

#[path="write_journal.rs"] mod write_journal;
#[path="journal_fd.rs"] mod journal_fd;
#[path="roster_write.rs"] mod roster_write;
pub use roster_write::ClassicRosterWriter;
