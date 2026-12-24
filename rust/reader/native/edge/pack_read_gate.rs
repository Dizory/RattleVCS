// SPDX-License-Identifier: MIT
//! Optional trusted RO enrollment on the exact native writer gate. Open
//! only protected sidecar data; the SQLite inode remains metadata-only.
use super::{at,bytes,decimal,directory,file_meta,id,mount,open,safe_path,same,Live,Plan,DIR};
use std::{fs::File,io,os::fd::AsRawFd,path::{Path,PathBuf}};

const CFG:&str=".rv-packed-read-enrollment";
const BIND:&str="binding";
const GATE:&str=".rv-native-publish.lock";
unsafe extern "C" {fn flock(fd:i32,op:i32)->i32;}

pub struct Grant{config:File,config_bytes:Vec<u8>,side_path:PathBuf,side:File,mid:u64,gate:(u64,u64),binding:File,bound:Vec<u8>}
pub struct Guard{fd:File}
fn pair(s:&str)->Option<(u64,u64)>{
 let (l,r)=s.split_once(' ')?;
 Some((decimal(l)?,decimal(r)?))
}
fn nonce(raw:&str)->bool{raw.len()==64&&raw.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn matches_binding(raw:&[u8],plan:&Plan,volume:&Live)->Option<()>{
 let mut lines=std::str::from_utf8(raw).ok()?.strip_suffix('\n')?.split('\n');
 if lines.next()!=Some("RattleVCS Registered isolated cutover v1")||lines.next()!=Some(plan.slug.as_str()){return None}
 let old=pair(lines.next()?)?;
 let copy=pair(lines.next()?)?;
 if copy!=id(&volume.root)?||old==copy||pair(lines.next()?)?!=id(&volume.repo)?||
  pair(lines.next()?)?!=volume.db.identity||lines.next()?.as_bytes()!=plan.registration{return None}
 let signed_nonce=lines.next()?;
 if !nonce(signed_nonce)||!nonce(lines.next()?)||lines.next().is_some(){return None}
 let n=bytes(&at(&volume.auth,".rv-lfs-instance-v1",0).ok()?,plan.mid,65)?;
 if n.as_slice().strip_suffix(b"\n")?!=signed_nonce.as_bytes(){return None}
 Some(())
}
impl Grant{
 pub(super) fn load(cwd:&File,plan:&Plan,volume:&Live)->Option<Option<Self>>{
  let mid=mount(cwd)?;
  let config= match at(cwd,CFG,0){
   Ok(f)=>f,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Some(None),_=>return None,
  };
  let config_bytes=bytes(&config,mid,4096)?;
  let mut lines=std::str::from_utf8(&config_bytes).ok()?.strip_suffix('\n')?.split('\n');
  if lines.next()!=Some("RATTLE-FORGE029-SHARED-PACK-READ-V1"){return None}
  let path=lines.next()?;
  if !safe_path(path){return None}
  let side_path=PathBuf::from(path);
  let trust=std::fs::canonicalize(".").ok()?;let data=Path::new(&plan.root);
  if side_path.starts_with(&trust)||trust.starts_with(&side_path)||side_path.starts_with(data)||data.starts_with(&side_path)||
   side_path.canonicalize().ok()?!=side_path{return None}
  let mut fields=lines.next()?.split(':');
  let mid=decimal(fields.next()?)?;
  let side_id=(decimal(fields.next()?)?,decimal(fields.next()?)?);
  let gate=(decimal(fields.next()?)?,decimal(fields.next()?)?);
  if fields.next().is_some()||lines.next().is_some()||gate==volume.db.identity{return None}
  let side=open(path,DIR).ok()?;directory(&side,mid)?;
  if id(&side)?!=side_id{return None}
  let bound_file=at(&side,BIND,0).ok()?;
  let bound=bytes(&bound_file,mid,512)?;matches_binding(&bound,plan,volume)?;
  if id(&bound_file)?==gate{return None}
  let x=Self{config,config_bytes,side_path,side,mid,gate,binding:bound_file,bound};
  x.verify(cwd,plan,volume)?;
  x.file()?;
  Some(Some(x))
 }
 fn file(&self)->Option<File>{
  let f=at(&self.side,GATE,0).ok()?;
  file_meta(&f,self.mid,0)?;
  (id(&f)?==self.gate).then_some(f)
 }
 fn verify(&self,cwd:&File,plan:&Plan,volume:&Live)->Option<()>{
  let cf=at(cwd,CFG,0).ok()?;same(&cf,&self.config)?;
  if bytes(&cf,mount(cwd)?,4096)?!=self.config_bytes||
      self.side_path.canonicalize().ok()?!=self.side_path{return None}
  let side=open(self.side_path.to_str()?,DIR).ok()?;directory(&side,self.mid)?;same(&side,&self.side)?;
  let b=at(&side,BIND,0).ok()?;same(&b,&self.binding)?;
  if bytes(&b,self.mid,512)?!=self.bound{return None}
  matches_binding(&self.bound,plan,volume)
 }
 pub(super) fn enter(&self,cwd:&File,plan:&Plan,v:&Live)->Option<Guard>{
  self.verify(cwd,plan,v)?;
  let fd=self.file()?;
  if unsafe {flock(fd.as_raw_fd(),1|4)}!=0{return None}
  let hold=Guard{fd};self.still(cwd,plan,v,&hold)?;Some(hold)
 }
 pub(super) fn still(&self,cwd:&File,plan:&Plan,v:&Live,guard:&Guard)->Option<()>{
  self.verify(cwd,plan,v)?;same(&guard.fd,&self.file()?)
 }
}
