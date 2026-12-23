// SPDX-License-Identifier: MIT
//! Protected, bounded receipt chain. No records are pruned. Inode evidence,
//! not tip equality, decides recovery. Not a damaged-disk/root threat model.
use crate::{core,files::{self,bad,Id},safe_user};
use std::fs::File;
use std::io::{self,Write};
use std::path::{Path,PathBuf};
use std::os::unix::fs::MetadataExt;

const LIMIT:u32=32;
const RECORD:usize=177;
const LOCK:&str="main.lock";
const MARK:&[u8]=b"Rattle reusable Git writer fixture v1\npush-demo\n";
const REF_MARK:&[u8]=b"Rattle synthetic branch publication v1\n";
const CONFIG:&[u8]=b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n";

pub type Oid=[u8;20];
#[derive(Clone,Copy,PartialEq,Eq)]
pub struct Ref{pub value:Oid,pub inode:Id,mtime:(i64,i64)}

struct Intent{n:u32,root:Id,db:Id,old:Ref,new:Ref,actor:Vec<u8>}
impl Intent{
 fn encoded(&self)->Vec<u8>{
  let mut out=b"RWR2".to_vec();
  out.extend_from_slice(&self.n.to_be_bytes());
  for id in [self.root,self.db,self.old.inode,self.new.inode]{
   out.extend_from_slice(&id.0.to_be_bytes());out.extend_from_slice(&id.1.to_be_bytes());
  }
  for time in [self.old.mtime,self.new.mtime]{
   out.extend_from_slice(&time.0.to_be_bytes());out.extend_from_slice(&time.1.to_be_bytes());
  }
  out.extend_from_slice(&self.old.value);
  out.extend_from_slice(&self.new.value);
  out.push(self.actor.len() as u8);
  out.extend_from_slice(&self.actor);
  out.resize(RECORD,0);
  out
 }
 fn decode(raw:&[u8])->io::Result<Self>{
  if raw.len()!=RECORD||!raw.starts_with(b"RWR2"){return Err(bad());}
  let n=u32::from_be_bytes(raw[4..8].try_into().map_err(|_|bad())?);
  let mut p=8;
  let mut next=||{
   let a=u64::from_be_bytes(raw[p..p+8].try_into().unwrap());p+=8;
   let b=u64::from_be_bytes(raw[p..p+8].try_into().unwrap());p+=8;Id(a,b)
  };
  let root=next();let db=next();let old_inode=next();let new_inode=next();
  let t=|i|i64::from_be_bytes(raw[i..i+8].try_into().unwrap());
  let old_time=(t(72),t(80));let new_time=(t(88),t(96));
  let old:Oid=raw[104..124].try_into().map_err(|_|bad())?;
  let new:Oid=raw[124..144].try_into().map_err(|_|bad())?;
  let len=raw[144] as usize;
  if n==0||n>LIMIT||len==0||len>32||old==new||old==[0;20]||new==[0;20]
   ||old_inode==new_inode||root.0!=old_inode.0||root.0!=new_inode.0
   ||[root.1,db.1,old_inode.1,new_inode.1].contains(&0)
   || !(0..1_000_000_000).contains(&old_time.1) || !(0..1_000_000_000).contains(&new_time.1)
   ||raw[145+len..].iter().any(|&b|b!=0)||!safe_user(&raw[145..145+len]){return Err(bad());}
  Ok(Self{n,root,db,old:Ref{value:old,inode:old_inode,mtime:old_time},new:Ref{value:new,inode:new_inode,mtime:new_time},
   actor:raw[145..145+len].to_vec()})
 }
 fn done(&self,flag:u8)->Vec<u8>{
  let mut out=vec![flag];out.extend_from_slice(&self.encoded());out
 }
}
fn filename(n:u32,mark:u8)->String{format!("{n:04}.{}",mark as char)}
fn entry(name:&str)->io::Result<(u32,u8)>{
 let b=name.as_bytes();
 if b.len()!=6||b[4]!=b'.'||!b[..4].iter().all(|x|x.is_ascii_digit())||!matches!(b[5],b'i'|b'p'|b'a'){return Err(bad());}
 let n=name[..4].parse::<u32>().map_err(|_|bad())?;
 if n==0||n>LIMIT{return Err(bad());}Ok((n,b[5]))
}

pub enum Recovery{Clear(Oid),Durable(Oid),PreparedNeedsCleanup,Ambiguous,Refused}
pub struct Current{pub tip:Ref,pub consumed:u32,last:Option<(Ref,Ref)>}
impl Current{
 pub fn replay(&self,old:Oid,new:Oid)->bool{
  self.last.is_some_and(|(a,b)|a.value==old&&b.value==new&&b==self.tip)
 }
}

pub struct Fixture {
 path:PathBuf,root:File,refs:File,heads:File,objects:File,ledger:File,guard:File,
 pub mid:u64,db:Id,
}
fn bind(db:Id)->Vec<u8>{format!("push-demo\n{}\n{}\n",db.0,db.1).into_bytes()}
fn row(oid:Oid)->Vec<u8>{
 let mut out=core::hex(&oid).into_bytes();out.push(b'\n');out
}
fn candidate(file:&File,mid:u64)->io::Result<Ref>{
 let (raw,x)=files::content(file,41,mid)?;
 if raw.len()!=41||raw[40]!=b'\n'{return Err(bad());}
 Ok(Ref{value:core::oid(&raw[..40]).ok_or_else(bad)?,inode:x.0,mtime:(x.4,x.5)})
}

impl Fixture{
 pub fn open(path:&Path,auth:&Path,db:Id)->io::Result<Self>{
  let root=files::bare_dir(path)?;
  let mid=files::mount(&root)?;
  let auth_dir=files::bare_dir(auth)?;
  let auth_mid=files::mount(&auth_dir)?;
  if files::get(&auth_dir,".rv-reusable-writer-auth",128,auth_mid)?.0!=MARK||
     files::get(&root,".rv-reusable-writer",128,mid)?.0!=MARK||
     files::get(&root,".rv-ref-cas-fixture",128,mid)?.0!=REF_MARK||
     files::get(&root,".rv-reusable-bind-v1",128,mid)?.0!=bind(db)||
     files::get(&root,"config",128,mid)?.0!=CONFIG||
     files::get(&root,"HEAD",64,mid)?.0!=b"ref: refs/heads/main\n"{return Err(bad());}
  let guard=files::at(&root,".rv-write-repo-lock",files::RD)?;
  let data=files::owned(&guard,false,mid)?;
  if data.mode()&0o7777!=0o600||data.len()!=0{return Err(bad());}
  files::lock(&guard)?;
  let refs=files::directory(&root,"refs",mid)?;
  let heads=files::directory(&refs,"heads",mid)?;
  let objects=files::directory(&root,"objects",mid)?;
  let ledger=files::directory(&root,".rv-writer-ledger",mid)?;
  let f=Self{path:path.to_owned(),root,refs,heads,objects,ledger,guard,mid,db};
  f.verify()?;
  Ok(f)
 }
 pub fn objects(&self)->&File{&self.objects}
 pub fn live(&self)->io::Result<Ref>{candidate(&files::at(&self.heads,"main",files::RD)?,self.mid)}
 fn locked(&self)->io::Result<Option<Ref>>{
  files::optional(&self.heads,LOCK)?.map(|f|candidate(&f,self.mid)).transpose()
 }
 pub fn verify(&self)->io::Result<()>{
  let root=files::bare_dir(&self.path)?;
  let refs=files::directory(&root,"refs",self.mid)?;
  let heads=files::directory(&refs,"heads",self.mid)?;
  let objects=files::directory(&root,"objects",self.mid)?;
  let ledger=files::directory(&root,".rv-writer-ledger",self.mid)?;
  let guard=files::at(&root,".rv-write-repo-lock",files::RD)?;
  for (a,b,dir) in [(&root,&self.root,true),(&refs,&self.refs,true),(&heads,&self.heads,true),
       (&objects,&self.objects,true),(&ledger,&self.ledger,true),(&guard,&self.guard,false)]{
   if files::inode(a,dir,self.mid)?!=files::inode(b,dir,self.mid)?{return Err(bad());}
  }
  if files::get(&root,".rv-reusable-bind-v1",128,self.mid)?.0!=bind(self.db)
     || files::get(&root,".rv-reusable-writer",128,self.mid)?.0!=MARK
     || files::get(&root,"HEAD",64,self.mid)?.0!=b"ref: refs/heads/main\n"
     || files::get(&root,"config",128,self.mid)?.0!=CONFIG {return Err(bad());}
  Ok(())
 }
 fn select(&self,n:u32)->io::Result<(Intent,Option<u8>)>{
  let file=files::at(&self.ledger,&filename(n,b'i'),files::RD)?;
  if files::owned(&file,false,self.mid)?.mode()&0o7777!=0o400{return Err(bad());}
  let intent=Intent::decode(&files::content(&file,RECORD,self.mid)?.0)?;
  file.sync_all()?; // an interrupted writer may have left valid bytes before its fsync
  if intent.n!=n||intent.root!=files::inode(&self.root,true,self.mid)?||intent.db!=self.db{return Err(bad());}
  let mut disposition=None;
  for mark in [b'p',b'a']{
   if let Some(f)=files::optional(&self.ledger,&filename(n,mark))?{
    if disposition.is_some()||files::owned(&f,false,self.mid)?.mode()&0o7777!=0o400
       ||files::content(&f,RECORD+1,self.mid)?.0!=intent.done(mark){return Err(bad());}
    f.sync_all()?;
    disposition=Some(mark);
   }
  }
  Ok((intent,disposition))
 }
 fn terminal(&self,intent:&Intent,mark:u8)->io::Result<()>{
  if !matches!(mark,b'p'|b'a'){return Err(bad());}
  let (again,known)=self.select(intent.n)?;
  if again.encoded()!=intent.encoded()||known.is_some(){return Err(bad());}
  files::write_once(&self.ledger,&filename(intent.n,mark),self.mid,&intent.done(mark))?;
  Ok(())
 }

 /// Finish an unambiguous *landed* receipt after syncing. No auto-abort,
 /// no main rename, and no repair of unexplained locks on startup.
 pub fn recover(&self,offline_abort:bool)->io::Result<Result<Current,Recovery>>{
  self.verify()?;
  let listed=files::list(&self.ledger,(LIMIT*2) as usize)?;
  let mut high=0;
  for item in &listed{high=high.max(entry(item)?.0);}
  let mut tip=None;
  let mut last=None;
  let mut records=0;
  for n in 1..=high{
   let (intent,status)=self.select(n)?;
   if tip.is_some_and(|at|at!=intent.old){return Ok(Err(Recovery::Ambiguous));}
   tip=Some(intent.old);
   records+=1;
   match status{
    Some(b'p')=>{records+=1;tip=Some(intent.new);last=Some((intent.old,intent.new));},
    Some(b'a')=>{
     records+=1;
     if n==high&&files::optional(&self.heads,LOCK)?.is_some(){
      if self.live()?!=intent.old||self.locked()?!=Some(intent.new){return Ok(Err(Recovery::Ambiguous));}
      if !offline_abort{return Ok(Err(Recovery::PreparedNeedsCleanup));}
      files::unlink_same(&self.heads,LOCK,self.mid,intent.new.inode)?;
     }
    },
    Some(_)=>return Err(bad()),
    None if n!=high=>return Ok(Err(Recovery::Ambiguous)),
    None=>{
     if self.live()?==intent.new&&files::optional(&self.heads,LOCK)?.is_none(){
      if offline_abort{return Ok(Err(Recovery::Ambiguous));}
      self.heads.sync_all()?;
      self.verify()?;
      if self.live()?!=intent.new{return Ok(Err(Recovery::Ambiguous));}
      self.terminal(&intent,b'p')?;
      tip=Some(intent.new);last=Some((intent.old,intent.new));
     }else if self.live()?==intent.old&&self.locked()?==Some(intent.new){
      if !offline_abort{return Ok(Err(Recovery::PreparedNeedsCleanup));}
      // Terminal precedes unlink: a killed cleanup leaves an attributable
      // lock, not an anonymous missing prepared file.
      self.terminal(&intent,b'a')?;
      files::unlink_same(&self.heads,LOCK,self.mid,intent.new.inode)?;
     }else{return Ok(Err(Recovery::Ambiguous));}
    },
   }
  }
  // Original directory snapshot, not counting a terminal we created here.
  if records!=listed.len()||files::optional(&self.heads,LOCK)?.is_some(){return Ok(Err(Recovery::Ambiguous));}
  let live=self.live()?;
  if tip.is_some_and(|r|r!=live){return Ok(Err(Recovery::Ambiguous));}
  self.ledger.sync_all()?;
  self.heads.sync_all()?;
  self.verify()?;
  if self.live()?!=live{return Ok(Err(Recovery::Ambiguous));}
  Ok(Ok(Current{tip:live,consumed:high,last}))
 }
 pub fn state(&self,offline_abort:bool)->io::Result<Recovery>{
  Ok(match self.recover(offline_abort)?{
   Ok(cur) if cur.last.is_some()=>Recovery::Durable(cur.tip.value),
   Ok(cur)=>Recovery::Clear(cur.tip.value),
   Err(e)=>e
  })
 }
 pub fn prepare(&self,state:&Current,new:Oid,actor:&[u8])->io::Result<Stage<'_>>{
  self.verify()?;
  if state.consumed>=LIMIT||self.live()?!=state.tip||new==state.tip.value||new==[0;20]||!safe_user(actor){return Err(bad());}
  let generation=state.consumed+1;
  for name in [b'i',b'a',b'p']{
   if files::optional(&self.ledger,&filename(generation,name))?.is_some(){return Err(bad());}
  }
  let mut stage=files::at(&self.heads,LOCK,files::WR|files::CREATE|files::EXCL)?;
  let inode=files::inode(&stage,false,self.mid)?;
  let mut clean=PreIntent{f:self,inode,owned:true};
  if self.live()?!=state.tip{return Err(bad());}
  stage.write_all(&row(new))?;stage.sync_all()?;self.heads.sync_all()?;
  let meta=files::owned(&stage,false,self.mid)?;
  let intent=Intent{n:generation,root:files::inode(&self.root,true,self.mid)?,db:self.db,
   old:state.tip,new:Ref{value:new,inode,mtime:(meta.mtime(),meta.mtime_nsec())},actor:actor.to_vec()};
  // Never blindly unlink our staging file once an intent might be visible.
  clean.owned=false;
  files::write_once(&self.ledger,&filename(generation,b'i'),self.mid,&intent.encoded())?;
  Ok(Stage{f:self,intent,moved:false})
 }
}

struct PreIntent<'a>{f:&'a Fixture,inode:Id,owned:bool}
impl Drop for PreIntent<'_>{
 fn drop(&mut self){if self.owned{let _=files::unlink_same(&self.f.heads,LOCK,self.f.mid,self.inode);}}
}
pub struct Stage<'a>{f:&'a Fixture,intent:Intent,moved:bool}
impl Stage<'_>{
 fn ready(&self)->io::Result<()>{
  self.f.verify()?;
  let (same,status)=self.f.select(self.intent.n)?;
  if status.is_some()||same.encoded()!=self.intent.encoded()||self.moved||
   self.f.live()?!=self.intent.old||self.f.locked()?!=Some(self.intent.new){return Err(bad());}
  Ok(())
 }
 pub fn cancel(&mut self)->io::Result<()>{
  self.ready()?;
  self.f.terminal(&self.intent,b'a')?;
  files::unlink_same(&self.f.heads,LOCK,self.f.mid,self.intent.new.inode)
 }
 pub fn rename(&mut self)->io::Result<()>{
  self.ready()?;
  files::rename(&self.f.heads,c"main.lock",c"main")?;self.moved=true;Ok(())
 }
 pub fn durable(&self)->io::Result<()>{
  self.f.heads.sync_all()?;
  self.f.verify()?;
  if !self.moved||self.f.live()?!=self.intent.new||files::optional(&self.f.heads,LOCK)?.is_some(){return Err(bad());}
  self.f.terminal(&self.intent,b'p')
 }
}
