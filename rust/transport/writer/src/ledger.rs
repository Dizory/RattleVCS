// SPDX-License-Identifier: MIT
//! Repo/DB/full-branch/parent-inode bound append-only journal. No valid
//! terminal state inferred from tip equality; only a physical inode witness.
use crate::{core::{self,Core},files::{self,bad,Id},policy::Policy,refs::{self,Fixture,Ref,Snapshot},safe_user,Oid,PackedObjects};
use std::{collections::BTreeMap,fs::File,io::{self,Write},time::Instant};

pub const LIMIT:u32=32;
const RECORD:usize=421;
const REF:usize=53;
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum NamedRecovery{
 Ready(BTreeMap<String,Oid>), PreparedNeedsCleanup, Ambiguous, Refused,
}
#[derive(Clone)]
struct Intent{n:u32,root:Id,db:Id,parent:Id,branch:String,old:Option<Ref>,new:Ref,actor:Vec<u8>,packs:[u8;32]}
impl Intent{
 fn bytes(&self)->Vec<u8>{
  let mut body=b"RPB1".to_vec();
  body.extend_from_slice(&self.n.to_be_bytes());
  for i in [self.root,self.db,self.parent]{body.extend_from_slice(&i.0.to_be_bytes());body.extend_from_slice(&i.1.to_be_bytes());}
  encode_ref(&mut body,self.old);
  encode_ref(&mut body,Some(self.new));
  body.push(self.actor.len() as u8);body.extend_from_slice(&self.actor);body.resize(195,0);
  body.extend_from_slice(&(self.branch.len() as u16).to_be_bytes());
  body.extend_from_slice(self.branch.as_bytes());body.resize(389,0);
  body.extend_from_slice(&self.packs);
  body
 }
 fn read(bytes:&[u8])->io::Result<Self>{
  if bytes.len()!=RECORD||!bytes.starts_with(b"RPB1"){return Err(bad());}
  let n=u32::from_be_bytes(bytes[4..8].try_into().unwrap());
  let root=id(&bytes[8..24]);let db=id(&bytes[24..40]);let parent=id(&bytes[40..56]);
  let old=decode_ref(&bytes[56..109])?;
  let new=decode_ref(&bytes[109..162])?.filter(|r|r.loose).ok_or_else(bad)?;
  let a_len=bytes[162] as usize;
  let n_len=u16::from_be_bytes(bytes[195..197].try_into().unwrap()) as usize;
  if !(1..=LIMIT).contains(&n)||!(1..=32).contains(&a_len)||!(1..=192).contains(&n_len)
   ||bytes[163+a_len..195].iter().any(|&v|v!=0)||!safe_user(&bytes[163..163+a_len])
   ||bytes[197+n_len..389].iter().any(|&v|v!=0)
   ||new.inode.0!=root.0||parent.0!=root.0||[root.1,db.1,parent.1,new.inode.1].contains(&0)
   ||old.is_some_and(|r|r.inode.0!=root.0||r.value==new.value||r.inode==new.inode){return Err(bad());}
  let branch=std::str::from_utf8(&bytes[197..197+n_len]).map_err(|_|bad())?.to_owned();
  Ok(Self{n,root,db,parent,old,new,branch,actor:bytes[163..163+a_len].to_vec(),packs:bytes[389..].try_into().unwrap()})
 }
 fn terminal(&self,phase:u8)->Vec<u8>{
  let mut out=vec![phase];out.extend_from_slice(&self.bytes());out
 }
}
fn id(raw:&[u8])->Id{
 Id(u64::from_be_bytes(raw[..8].try_into().unwrap()),u64::from_be_bytes(raw[8..16].try_into().unwrap()))
}
fn encode_ref(out:&mut Vec<u8>,value:Option<Ref>){
 if let Some(r)=value{
  out.push(if r.loose{2}else{1});
  out.extend_from_slice(&r.value);
  for n in [r.inode.0,r.inode.1]{out.extend_from_slice(&n.to_be_bytes());}
  for n in [r.mtime.0,r.mtime.1]{out.extend_from_slice(&n.to_be_bytes());}
 }else{out.resize(out.len()+REF,0);}
}
fn decode_ref(bytes:&[u8])->io::Result<Option<Ref>>{
 if bytes.len()!=REF{return Err(bad());}
 if bytes[0]==0{
  return if bytes.iter().all(|&v|v==0){Ok(None)}else{Err(bad())};
 }
 if !matches!(bytes[0],1|2){return Err(bad());}
 let value:Oid=bytes[1..21].try_into().unwrap();
 let inode=id(&bytes[21..37]);
 let t=|i|i64::from_be_bytes(bytes[i..i+8].try_into().unwrap());
 let mtime=(t(37),t(45));
 if value==[0;20]||inode.1==0||!(0..1_000_000_000).contains(&mtime.1){return Err(bad());}
 Ok(Some(Ref{value,inode,mtime,loose:bytes[0]==2}))
}
fn filename(n:u32,phase:u8)->String{format!("{n:04}.{}",phase as char)}
fn entry(name:&str)->io::Result<u32>{
 let b=name.as_bytes();
 if b.len()!=6||b[4]!=b'.'||!b[..4].iter().all(u8::is_ascii_digit)||!matches!(b[5],b'i'|b'p'|b'a'){return Err(bad());}
 name[..4].parse::<u32>().ok().filter(|n|(1..=LIMIT).contains(n)).ok_or_else(bad)
}
pub struct Current{pub snap:Snapshot,pub consumed:u32,last:BTreeMap<String,Intent>}
impl Current{
 pub fn replay(&self,branch:&str,old:Option<Oid>,new:Oid,actor:&[u8])->bool{
  self.last.get(branch).is_some_and(|r|r.old.map(|old|old.value)==old&&r.new.value==new&&
      self.snap.tip(branch)==Some(r.new)&&r.actor==actor)
 }
}
pub struct Journal<'a>{
 pub f:&'a Fixture<'a>,pub guest:&'a Core,pub policy:&'a Policy,pub packs:&'a PackedObjects,pub until:Instant,
}
impl Journal<'_>{
 pub fn snapshot(&self)->io::Result<Snapshot>{
  self.f.verify()?;
  self.packs.verify_live(self.f.objects(),self.until)?;
  let snap=self.f.snapshot(self.guest,self.policy,self.until)?;
  self.packs.verify_live(self.f.objects(),self.until)?;
  Ok(snap)
 }
 fn select(&self,n:u32)->io::Result<(Intent,Option<u8>)>{
  let base=&self.f.ledger;let mid=self.f.state_mid;
  let file=files::at(base,&filename(n,b'i'),files::RD)?;
  use std::os::unix::fs::MetadataExt;
  if files::owned(&file,false,mid)?.mode()&0o7777!=0o400{return Err(bad());}
  let r=Intent::read(&files::content(&file,RECORD,mid)?.0)?;
  if r.n!=n||r.root!=self.f.root_id()?||r.db!=self.f.db||r.packs!=self.packs.pin()||!self.policy.good(&r.branch,self.until)?{return Err(bad());}
  file.sync_all()?;
  let mut pending=None;
  for phase in [b'p',b'a']{
   if let Some(f)=files::optional(base,&filename(n,phase))?{
    if pending.is_some()||files::owned(&f,false,mid)?.mode()&0o7777!=0o400
     ||files::content(&f,RECORD+1,mid)?.0!=r.terminal(phase){return Err(bad());}
    f.sync_all()?;
    pending=Some(phase);
   }
  }
  Ok((r,pending))
 }
 fn terminal(&self,r:&Intent,phase:u8)->io::Result<()>{
  let (again,status)=self.select(r.n)?;
  if status.is_some()||again.bytes()!=r.bytes(){return Err(bad());}
  files::write_once(&self.f.ledger,&filename(r.n,phase),self.f.state_mid,&r.terminal(phase))?;
  Ok(())
 }
 fn sync_parent(&self,r:&Intent)->io::Result<()>{self.f.sync_parent(&r.branch,r.parent)}
 fn abort_lock(&self,r:&Intent)->io::Result<()>{
  let (dir,leaf)=self.f.parent(&r.branch,false)?;
  if files::inode(&dir,true,self.f.mid)?!=r.parent{return Err(bad());}
  files::unlink_same(&dir,&format!("{leaf}.lock"),self.f.mid,r.new.inode)
 }
 pub fn recover(&self,offline_abort:bool)->io::Result<Result<Current,NamedRecovery>>{
  enum Plan{Finish(Intent),Abort(Intent,bool),Wait}
  let mut snap=self.snapshot()?;
  let listed=files::list(&self.f.ledger,2*LIMIT as usize)?;
  let mut high=0;
  for item in &listed{high=high.max(entry(item)?);}
  let mut tips=BTreeMap::<String,(Option<Ref>,Id)>::new();
  let mut last=BTreeMap::new();
  let mut records=0;
  let mut plan=None;
  for n in 1..=high{
   core::time(self.until)?;
   let (r,state)=self.select(n)?;
   if tips.get(&r.branch).is_some_and(|(old,parent)|*old!=r.old||*parent!=r.parent){return Err(bad());}
   let known=r.branch.clone();
   tips.insert(known.clone(),(r.old,r.parent));
   records+=1;
   if state.is_some(){records+=1;}
   match state{
    Some(b'p')=>{tips.insert(known.clone(),(Some(r.new),r.parent));last.insert(known,r);},
    Some(b'a') if n!=high||snap.locks.is_empty()=>{},
    Some(b'a')|None if n==high=>{
     let locked=snap.locks.get(&r.branch).copied();
     if state.is_none()&&snap.tip(&r.branch)==Some(r.new)&&snap.locks.is_empty()&&!offline_abort{
      tips.insert(known.clone(),(Some(r.new),r.parent));
      last.insert(known,r.clone());
      plan=Some(Plan::Finish(r));
     }else if snap.tip(&r.branch)==r.old&&locked==Some(r.new)&&snap.locks.len()==1{
      plan=Some(if offline_abort{Plan::Abort(r,state.is_none())}else{Plan::Wait});
     }else{return Err(bad());}
    },
    _=>return Err(bad()),
   }
  }
  if records!=listed.len()||(!snap.locks.is_empty()&&plan.is_none()){return Err(bad());}
  for (branch,(witness,parent)) in tips {
   if snap.tip(&branch)!=witness{return Err(bad());}
   let (dir,_)=self.f.parent(&branch,false)?;
   if files::inode(&dir,true,self.f.mid)?!=parent{return Err(bad());}
  }
  // Do not mutate an otherwise attributable latest receipt until all
  // journal rows and all recorded branch witnesses are consistent.
  if self.snapshot()?!=snap{return Err(bad());}
  match plan{
   Some(Plan::Wait)=>return Ok(Err(NamedRecovery::PreparedNeedsCleanup)),
   Some(Plan::Finish(r))=>{
    self.sync_parent(&r)?;
    if self.snapshot()?!=snap{return Err(bad());}
    self.terminal(&r,b'p')?;
   },
   Some(Plan::Abort(r,write))=>{
    self.sync_parent(&r)?;
    if self.snapshot()?!=snap{return Err(bad());}
    if write{self.terminal(&r,b'a')?;}
    self.abort_lock(&r)?;
    if snap.locks.remove(&r.branch)!=Some(r.new){return Err(bad());}
    snap.entries=snap.entries.checked_sub(1).ok_or_else(bad)?;
   },
   None=>{},
  }
  self.f.ledger.sync_all()?;
  if self.snapshot()?!=snap{return Err(bad());}
  Ok(Ok(Current{snap,consumed:high,last}))
 }
 pub fn prepare(&self,cur:&Current,branch:&str,new:Oid,actor:&[u8])->io::Result<Stage<'_>>{
  if !safe_user(actor)||cur.consumed>=LIMIT||self.snapshot()?!=cur.snap{return Err(bad());}
  cur.snap.check_candidate(branch,self.policy,self.until)?;
  let (dir,leaf)=self.f.parent(branch,true)?;
  let parent=files::inode(&dir,true,self.f.mid)?;
  let before=self.snapshot()?;
  // Only missing prefix directories may be added by the operation above.
  let mut allowed=cur.snap.dirs.clone();
  for (i,_) in branch.rmatch_indices('/'){
   let path=&branch[..i];
   let identity=*before.dirs.get(path).ok_or_else(bad)?;
   if allowed.insert(path.to_owned(),identity).is_some_and(|was|was!=identity){return Err(bad());}
  }
  if before.dirs!=allowed||before.refs!=cur.snap.refs||before.packed!=cur.snap.packed||!before.locks.is_empty(){return Err(bad());}
  let n=cur.consumed+1;
  for phase in [b'i',b'p',b'a']{
   if files::optional(&self.f.ledger,&filename(n,phase))?.is_some(){return Err(bad());}
  }
  let lock=format!("{leaf}.lock");
  let mut stage=files::at(&dir,&lock,files::WR|files::CREATE|files::EXCL)?;
  let inode=files::inode(&stage,false,self.f.mid)?;
  let mut clean=PreIntent{dir:&dir,name:&lock,mid:self.f.mid,inode,owned:true};
  stage.write_all(format!("{}\n",core::hex(&new)).as_bytes())?;
  stage.sync_all()?;
  dir.sync_all()?;
  let at=refs::candidate(&files::at(&dir,&lock,files::RD)?,self.f.mid)?;
  if at.value!=new||at.inode!=inode{return Err(bad());}
  let r=Intent{n,root:self.f.root_id()?,db:self.f.db,parent,branch:branch.to_owned(),
     old:before.tip(branch),new:at,actor:actor.to_vec(),packs:self.packs.pin()};
  clean.owned=false;drop(clean);
  files::write_once(&self.f.ledger,&filename(n,b'i'),self.f.state_mid,&r.bytes())?;
  Ok(Stage{j:self,r,dir,leaf,lock,before,moved:false})
 }
}
struct PreIntent<'a>{dir:&'a File,name:&'a str,mid:u64,inode:Id,owned:bool}
impl Drop for PreIntent<'_>{
 fn drop(&mut self){if self.owned{let _=files::unlink_same(self.dir,self.name,self.mid,self.inode);}}
}
pub struct Stage<'a>{j:&'a Journal<'a>,r:Intent,dir:File,lock:String,leaf:String,before:Snapshot,moved:bool}
impl Stage<'_>{
 fn check_parent(&self)->io::Result<()>{
  let (again,_)=self.j.f.parent(&self.r.branch,false)?;
  if files::inode(&again,true,self.j.f.mid)?!=self.r.parent||
     files::inode(&self.dir,true,self.j.f.mid)?!=self.r.parent{return Err(bad());}
  Ok(())
 }
 pub fn ready(&self)->io::Result<()>{
  let (same,phase)=self.j.select(self.r.n)?;
  if phase.is_some()||same.bytes()!=self.r.bytes()||self.moved{return Err(bad());}
  let mut now=self.j.snapshot()?;
  if now.locks.remove(&self.r.branch)!=Some(self.r.new){return Err(bad());}
  now.entries=now.entries.checked_sub(1).ok_or_else(bad)?;
  if now!=self.before{return Err(bad());}
  self.check_parent()
 }
 pub fn cancel(&self)->io::Result<()>{
  self.ready()?;
  self.j.terminal(&self.r,b'a')?;
  self.j.abort_lock(&self.r)
 }
 pub fn rename(&mut self)->io::Result<()>{
  core::time(self.j.until)?;
  self.check_parent()?;
  // An absent loose target (including a flat packed old target) cannot be
  // overwritten, even if changed by an unsupported independent writer.
  files::rename(&self.dir,&self.lock,&self.leaf,!self.r.old.is_some_and(|r|r.loose))?;
  self.moved=true;Ok(())
 }
 pub fn durable(&self)->io::Result<()>{
  self.dir.sync_all()?;
  self.check_parent()?;
  let mut now=self.j.snapshot()?;
  if !self.moved||!now.locks.is_empty()||now.refs.remove(&self.r.branch)!=Some(self.r.new){return Err(bad());}
  if let Some(old)=self.r.old{now.refs.insert(self.r.branch.clone(),old);}
  if !self.r.old.is_some_and(|r|r.loose){now.entries=now.entries.checked_sub(1).ok_or_else(bad)?;}
  if now!=self.before{return Err(bad());}
  self.j.terminal(&self.r,b'p')
 }
}
