// SPDX-License-Identifier: MIT
//! Offline-enrolled schema6 copy only. Native state never enters the .29 roots.
use crate::{auth_witness::AuthWitness,core,files::{self,bad,Id,Stamp},safe_slug,sha256};
use std::{fs::File,io::{self,Read},os::unix::fs::MetadataExt,path::{Path,PathBuf},time::Instant};
pub const GATE:&str=".rv-native-publish.lock";
pub const INNER:&str=".rv-private-writer.lock";
pub const RECEIPTS:&str="receipts";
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
 fn repo(&self,slug:&str)->io::Result<File>{
  let p=files::directory(&self.fd,"repos",self.mid)?;let name=format!("{slug}.git");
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
fn census(root:&File,mid:u64,until:Instant)->io::Result<String>{
 struct Walk{wire:Vec<u8>,n:usize,bytes:u64,until:Instant}
 fn visit(f:&File,p:&str,m:u64,depth:u8,s:&mut Walk)->io::Result<()>{
  core::time(s.until)?;
  let cur=f.metadata()?;
  let dir=cur.is_dir();files::owned(f,dir,m)?;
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
   s.bytes=s.bytes.checked_add(cur.len()).ok_or_else(bad)?;
   if s.bytes>16*1024*1024{return Err(bad());}
   let (raw,before)=files::content(f,2*1024*1024,m)?;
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
pub struct Admission{
 original:Volume,copy:Volume,old_db:AuthWitness,new_db:AuthWitness,
 side:File,side_mid:u64,side_path:PathBuf,side_id:Id,
 slug:String,path:PathBuf,old_repo:Id,repo:Id,
 mark:Vec<u8>,nonce:Vec<u8>,reg:Vec<u8>,binding:Vec<u8>,gate:Id,inner:Id,ledger:Id,
}
pub struct PublishGate<'a>{owner:&'a Admission,fd:File}
impl Admission{
 pub fn open(source:&Path,target:&Path,state:&Path,slug:&str,until:Instant)->io::Result<Self>{
  if !safe_slug(slug.as_bytes())||[source,target,state].iter().enumerate().any(|(i,a)|
   [source,target,state].iter().enumerate().any(|(j,b)|i!=j&&a.starts_with(b))){return Err(bad());}
  let original=Volume::open(source)?;let copy=Volume::open(target)?;
  let side=files::bare_dir(state)?;let side_mid=files::mount(&side)?;let side_id=id(&side)?;
  if original.id==copy.id||original.id==side_id||copy.id==side_id{return Err(bad());}
  exact(&side,vec!["binding",GATE,INNER,RECEIPTS])?;
  let gate=id(&lock_file(&side,GATE,side_mid)?)?;let inner=id(&lock_file(&side,INNER,side_mid)?)?;
  if gate==inner{return Err(bad());}
  let led=files::directory(&side,RECEIPTS,side_mid)?;let ledger=id(&led)?;
  let pristine=files::list(&led,64)?.is_empty();
  let (mark,nonce)=copy.marks()?;
  if original.marks()?!=(mark.clone(),nonce.clone()){return Err(bad());}
  let of=original.repo(slug)?;let rf=copy.repo(slug)?;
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
  let path=copy.path.join("repos").join(format!("{slug}.git"));
  let s=Self{original,copy,old_db,new_db,side,side_mid,side_path:state.to_owned(),side_id,slug:slug.to_owned(),path,
    old_repo,repo,mark,nonce,reg,binding,gate,inner,ledger};
  s.verify()?;Ok(s)
 }
 pub fn slug(&self)->&str{&self.slug}
 pub fn repo_path(&self)->&Path{&self.path}
 pub fn auth_path(&self)->io::Result<&Path>{self.new_db.path()}
 pub(crate) fn db_id(&self)->io::Result<Id>{Ok(Id::of(&self.new_db.metadata()?))}
 pub fn registration(&self)->&[u8]{&self.reg}
 pub(crate) fn side(&self)->(&File,u64){(&self.side,self.side_mid)}
 pub fn verify(&self)->io::Result<()>{
  self.original.verify()?;self.copy.verify()?;self.old_db.path()?;self.new_db.path()?;
  let side=files::bare_dir(&self.side_path)?;
  if id(&side)?!=self.side_id||files::mount(&side)?!=self.side_mid{return Err(bad());}
  exact(&side,vec!["binding",GATE,INNER,RECEIPTS])?;
  if read(&side,"binding",self.side_mid,512)?!=self.binding||id(&lock_file(&side,GATE,self.side_mid)?)?!=self.gate||
   id(&lock_file(&side,INNER,self.side_mid)?)?!=self.inner||id(&files::directory(&side,RECEIPTS,self.side_mid)?)?!=self.ledger{return Err(bad());}
  for (v,want) in [(&self.original,self.old_repo),(&self.copy,self.repo)]{
   let f=v.repo(&self.slug)?;
   if id(&f)?!=want||registration(&f,&self.slug,v.mid)?!=self.reg||v.marks()?!=(self.mark.clone(),self.nonce.clone()){
    return Err(bad());
   }
  }
  Ok(())
 }
 pub fn enter(&self)->io::Result<PublishGate<'_>>{
  self.verify()?;
  let fd=lock_file(&self.side,GATE,self.side_mid)?;
  if id(&fd)?!=self.gate{return Err(bad());}
  files::lock(&fd)?;
  let token=PublishGate{owner:self,fd};token.verify(self)?;Ok(token)
 }
}
impl PublishGate<'_>{
 pub(crate) fn verify(&self,claim:&Admission)->io::Result<()>{
  if !std::ptr::eq(self.owner,claim)||id(&self.fd)?!=claim.gate{return Err(bad());}
  claim.verify()
 }
}
