// SPDX-License-Identifier: MIT
//! Existing .29 private LFS store: anchored descriptors, exact markers and
//! standard streaming digest. Does not provision, migrate or auto-recover.
use crate::{auth::{self,Credential,Digest,Gate},core,files::{self,Id,Stamp},Fail,Result};
use std::{ffi::{c_char,c_int,c_ulong,CString},fs::File,io::{Read,Seek,Write},
 os::{fd::AsRawFd,unix::fs::{MetadataExt,PermissionsExt}},path::{Path,PathBuf},time::Instant};

pub const LIMIT:u64=64*1024*1024;
pub const CHUNK:usize=256*1024;
const MIB:u64=1024*1024;
const MARK:&[u8]=b"RattleVCS Forge: private per-repository LFS objects v1\n";
const LFS_MARK:&str=".rv-lfs-binding-v1";
const STORE_MARK:&str=".rv-lfs-object-store-v1";
const WRITER:&str=".rv-lfs-writer.lock";

pub fn good_oid(s:&str)->bool{s.len()==64&&s.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c))}
pub fn check_time(end:Instant)->Result<()>{if Instant::now()>=end{Err(Fail(408))}else{Ok(())}}
fn exact(dir:&File,mut names:Vec<&str>)->Result<()>{
 names.sort_unstable();
 if files::list(dir,names.len())?!=names{return Err(Fail(503));}
 Ok(())
}
fn read_small(dir:&File,leaf:&str,mid:u64,max:usize)->Result<Vec<u8>>{
 let fd=files::at(dir,leaf,files::RD)?;
 let m=files::owned(&fd,false,mid)?;
 if !matches!(m.mode()&0o7777,0o400|0o600){return Err(Fail(503));}
 Ok(files::content(&fd,max,mid)?.0)
}
fn id(file:&File)->Result<Id>{Ok(Id::of(&file.metadata()?))}
fn pair(dir:&File,name:&str,mid:u64)->Result<(File,Id)>{
 let f=files::directory(dir,name,mid)?;
 let i=id(&f)?;Ok((f,i))
}
fn leaf(fd:&File,name:&str,mode:u32,links:u64,mid:u64)->Result<(File,Stamp)>{
 let f=files::at(fd,name,files::RD)?;
 let m=f.metadata()?;
 let parent=fd.metadata()?;
 if !m.is_file()||m.uid()!=parent.uid()||m.gid()!=parent.gid()||m.mode()&0o7777!=mode||
    m.nlink()!=links||files::mount(&f)?!=mid{return Err(Fail(503));}
 Ok((f,Stamp::of(&m)))
}
fn checked_open(repos:&File,slug:&str,oid:&str,mid:u64)->Result<Option<(File,Stamp)>>{
 if !auth::safe_slug(slug.as_bytes())||!good_oid(oid){return Err(Fail(400));}
 let owner=match files::directory(repos,slug,mid){
  Ok(x)=>x,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into()),
 };
 if files::optional(&owner,oid)?.is_none(){return Ok(None);}
 let (f,s)=leaf(&owner,oid,0o400,1,mid)?;
 if s.1>LIMIT{return Err(Fail(503));}
 Ok(Some((f,s)))
}
fn prefixed(raw:&[u8],prefix:&[u8])->bool{
 raw.strip_prefix(prefix).and_then(|x|x.strip_suffix(b"\n")).is_some_and(|x|
   std::str::from_utf8(x).ok().is_some_and(good_oid))
}
fn copy_receipt(raw:&[u8],prefix:&[u8])->bool{
 let Some(body)=raw.strip_prefix(prefix) else{return false;};
 let mut payload=body.split_inclusive(|&x|x==b'\n');
 for key in [b"legacy ".as_slice(),b"original ",b"converted ",b"lfs "]{
  let Some(row)=payload.next() else{return false;};
  if !(prefixed(row,key)||(key==b"lfs "&&row==b"lfs absent\n")){return false;}
 }
 payload.next().is_none()
}
fn forge_origin(f:&File,mid:u64)->Result<Vec<u8>>{
 let src=read_small(f,".rv-v011-source",mid,128)?;
 let v6=read_small(f,".rv-v027-copy-receipt",mid,384)?;
 if read_small(f,".rv-forge-schema6",mid,128)?!=b"RattleVCS Forge: witnessed PR merge outbox v6\n"{return Err(Fail(503));}
 let mut names=vec![".rv-forge.lock",".rv-forge-v1",".rv-v011-source",".rv-v027-copy-receipt",".rv-forge-schema6","auth","repos"];
 if v6==b"RattleVCS Forge 0.27 fresh; no rollback source\n"{
  if src!=b"fresh-v027\n"{return Err(Fail(503));}
 }else{
  if !copy_receipt(&v6,b"RattleVCS Forge 0.27 copied schema5\n")||
     read_small(f,".rv-forge-schema5",mid,128)?!=b"RattleVCS Forge: isolated agent integrations, discussions and events v5\n"{return Err(Fail(503));}
  let before=read_small(f,".rv-v025-copy-receipt",mid,384)?;
  if before==b"RattleVCS Forge 0.25 fresh; no rollback source\n"{
   if src!=b"fresh-v025\n"{return Err(Fail(503));}
  }else if !copy_receipt(&before,b"RattleVCS Forge 0.25 copied schema4\n")||
     !(src==b"fresh-v011\n"||prefixed(&src,b"copied-v010 ")){return Err(Fail(503));}
  names.extend([".rv-forge-schema5",".rv-v025-copy-receipt"]);
 }
 exact(f,names)?;
 Ok(src)
}
fn layout_marker(f:&File,l:&File,fmid:u64,lmid:u64)->Result<()>{
 let fm=read_small(f,".rv-forge-v1",fmid,128)?;
 if !prefixed(&fm,b"RattleVCS Forge v1\n"){return Err(Fail(503));}
 let src=forge_origin(f,fmid)?;
 let auth=files::directory(f,"auth",fmid)?;
 let nonce=read_small(&auth,".rv-lfs-instance-v1",fmid,65)?;
 if !prefixed(&nonce,b""){return Err(Fail(503));}
 let mut logical=fm;logical.push(0);logical.extend_from_slice(&src);logical.push(0);logical.extend_from_slice(&nonce);
 let hash=auth::sha256(&logical).ok_or(Fail(503))?;
 let expected=format!("RattleVCS Forge LFS binding v1\n{}\n",core::hex(&hash.0));
 if read_small(l,LFS_MARK,lmid,128)?!=expected.as_bytes(){return Err(Fail(503));}
 Ok(())
}
pub struct Store{
 forge_path:PathBuf,lfs_path:PathBuf,enroll_path:PathBuf,
 forge:File,lfs:File,enroll:File,lease:File,lfstore:File,
 data:Id,repo_id:Id,stage_id:Id,lock_id:Id,
 pub gate:Gate,fmid:u64,lmid:u64,
}
pub struct Layout{pub repos:File,pub stage:File,pub lock:File,pub mid:u64}
impl Store{
 pub fn open(forge:&Path,lfs:&Path,enrolled:&Path)->Result<Self>{
  let f=files::bare_dir(forge)?;let l=files::bare_dir(lfs)?;let e=files::bare_dir(enrolled)?;
  if id(&f)?==id(&l)?||id(&f)?==id(&e)?||id(&l)?==id(&e)?||
    forge.starts_with(lfs)||lfs.starts_with(forge)||enrolled.starts_with(forge)||enrolled.starts_with(lfs)||
    forge.starts_with(enrolled)||lfs.starts_with(enrolled){return Err(Fail(503));}
  let fmid=files::mount(&f)?;let lmid=files::mount(&l)?;
  let (lease,meta)=leaf(&f,".rv-forge.lock",0o600,1,fmid)?;
  if meta.1!=0{return Err(Fail(503));}
  files::lock(&lease)?;
  layout_marker(&f,&l,fmid,lmid)?;
  let gate=Gate::open(&forge.join("auth/auth.sqlite3"))?;
  let fr=id(&f)?;let ir=id(&l)?;let db=gate.id()?;
  let bound=format!("RattleVCS LFS isolated fixture v1\n{} {}\n{} {}\n{} {}\n",fr.0,fr.1,ir.0,ir.1,db.0,db.1);
  exact(&e,vec!["binding"])?;
  if read_small(&e,"binding",files::mount(&e)?,256)?!=bound.as_bytes(){return Err(Fail(503));}
  let (store,data)=pair(&l,"store",lmid)?;
  let (_,repo_id)=pair(&store,"repos",lmid)?;
  let (_,stage_id)=pair(&store,"staging",lmid)?;
  let (_,lock)=leaf(&store,WRITER,0o600,1,lmid)?;
  if lock.1!=0{return Err(Fail(503));}
  let s=Self{forge_path:forge.to_owned(),lfs_path:lfs.to_owned(),enroll_path:enrolled.to_owned(),
   forge:f,lfs:l,enroll:e,lease,lfstore:store,data,repo_id,stage_id,lock_id:lock.0,gate,fmid,lmid};
  let layout=s.layout()?;
  files::lock(&layout.lock)?;
  exact(&layout.stage,vec![])?;
  inventory(&layout,None,Instant::now()+std::time::Duration::from_secs(8))?;
  Ok(s)
 }
 pub fn layout(&self)->Result<Layout>{
  for (path,prior) in [(&self.forge_path,&self.forge),(&self.lfs_path,&self.lfs),(&self.enroll_path,&self.enroll)]{
   let current=files::bare_dir(path)?;
   if id(&current)?!=id(prior)?||files::mount(&current)?!=files::mount(prior)?{return Err(Fail(503));}
  }
  exact(&self.lfs,vec![LFS_MARK,"store"])?;
  let (ls,_)=leaf(&self.forge,".rv-forge.lock",0o600,1,self.fmid)?;
  if id(&ls)?!=id(&self.lease)?{return Err(Fail(503));}
  layout_marker(&self.forge,&self.lfs,self.fmid,self.lmid)?;
  let f=id(&self.forge)?;let l=id(&self.lfs)?;let db=self.gate.id()?;
  let bound=format!("RattleVCS LFS isolated fixture v1\n{} {}\n{} {}\n{} {}\n",f.0,f.1,l.0,l.1,db.0,db.1);
  if read_small(&self.enroll,"binding",files::mount(&self.enroll)?,256)?!=bound.as_bytes(){return Err(Fail(503));}
  let (_,data)=pair(&self.lfs,"store",self.lmid)?;
  if data!=self.data{return Err(Fail(503));}
  exact(&self.lfstore,vec![STORE_MARK,WRITER,"repos","staging"])?;
  if read_small(&self.lfstore,STORE_MARK,self.lmid,128)?!=MARK{return Err(Fail(503));}
  let (repos,r)=pair(&self.lfstore,"repos",self.lmid)?;
  let (stage,s)=pair(&self.lfstore,"staging",self.lmid)?;
  let (lock,w)=leaf(&self.lfstore,WRITER,0o600,1,self.lmid)?;
  if r!=self.repo_id||s!=self.stage_id||w.0!=self.lock_id||w.1!=0{return Err(Fail(503));}
  Ok(Layout{repos,stage,lock,mid:self.lmid})
 }
 pub fn repo(&self,slug:&str)->Result<()>{
  if !auth::safe_slug(slug.as_bytes()){return Err(Fail(404));}
  let base=files::directory(&self.forge,"repos",self.fmid)?;
  match files::directory(&base,&format!("{slug}.git"),self.fmid){
   Ok(_)=>Ok(()),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Err(Fail(404)),Err(e)=>Err(e.into()),
  }
 }
 pub fn query(&self,layout:&Layout,slug:&str,oid:&str)->Result<Option<u64>>{
  Ok(checked_open(&layout.repos,slug,oid,layout.mid)?.map(|(_,s)|s.1))
 }
 pub fn download(&self,slug:&str,oid:&str,end:Instant)->Result<(File,Stamp)>{
  let v=self.layout()?;
  let (mut file,stamp)=checked_open(&v.repos,slug,oid,v.mid)?.ok_or(Fail(404))?;
  let sum=digest_stream(stamp.1,end,|buf|Ok(file.read(buf)?),None)?;
  if sum!=oid||Stamp::of(&file.metadata()?)!=stamp{return Err(Fail(503));}
  file.rewind()?;
  self.recheck(slug,oid,&file,stamp)?;
  Ok((file,stamp))
 }
 pub fn recheck(&self,slug:&str,oid:&str,held:&File,stamp:Stamp)->Result<()>{
  let fresh=self.layout()?;
  let (_,seen)=checked_open(&fresh.repos,slug,oid,fresh.mid)?.ok_or(Fail(503))?;
  if stamp!=seen||Stamp::of(&held.metadata()?)!=stamp{return Err(Fail(503));}
  Ok(())
 }
 pub fn upload(&self,slug:&str,oid:&str,size:u64,who:&Credential,end:Instant,
               source:impl FnMut(&mut[u8])->Result<usize>,barrier:impl FnOnce()->Result<()>)->Result<()>{
  if !auth::safe_slug(slug.as_bytes())||!good_oid(oid)||size>LIMIT{return Err(Fail(422));}
  let v=self.layout()?;
  files::lock(&v.lock).map_err(|e|if e.kind()==std::io::ErrorKind::WouldBlock{Fail(429)}else{Fail(503)})?;
  exact(&v.stage,vec![])?;
  if let Some((fd,known))=checked_open(&v.repos,slug,oid,v.mid)?{
   if size!=known.1||digest_stream(size,end,source,None)?!=oid{return Err(Fail(422));}
   return self.gate.commit(who,slug,end,||self.recheck(slug,oid,&fd,known));
  }
  let quota=inventory(&v,Some(slug),end)?;
  if quota.bytes+size>512*MIB||quota.files>=1024||quota.repo_bytes+size>256*MIB||
     quota.repo_files>=256||(!quota.exists&&quota.repos>=256){return Err(Fail(507));}
  space(&self.lfstore,size)?;
  let part=format!("{slug}.{oid}.part");
  let mut fd=files::at(&v.stage,&part,files::WR|files::CREATE|files::EXCL)?;
  let owned=id(&fd)?;
  let mut cleanup=Cleanup{stage:&v.stage,name:&part,mid:v.mid,owned,armed:true};
  if digest_stream(size,end,source,Some(&mut fd))?!=oid{return Err(Fail(422));}
  fd.set_permissions(std::fs::Permissions::from_mode(0o400))?;
  if fd.metadata()?.len()!=size{return Err(Fail(503));}
  fd.sync_all()?;v.stage.sync_all()?;
  barrier()?;
  self.gate.commit(who,slug,end,||{
   let fresh=self.layout()?;
   let (same,s)=leaf(&fresh.stage,&part,0o400,1,v.mid)?;
   if id(&same)?!=owned||s!=Stamp::of(&fd.metadata()?)||s.1!=size{return Err(Fail(503));}
   self.repo(slug)?;
   check_time(end)?;
   space(&self.lfstore,0)?;
   let r=match files::directory(&fresh.repos,slug,v.mid){
    Ok(x) if quota.exists=>x,
    Err(e) if !quota.exists&&e.kind()==std::io::ErrorKind::NotFound=>files::mkdir(&fresh.repos,slug,v.mid)?,
    _=>return Err(Fail(503)),
   };
   // No-replace transition. Once visible, a failure preserves the exact
   // staging witness; startup does not guess or erase a possible commit.
   link(&fresh.stage,&part,&r,oid)?;
   cleanup.armed=false;
   after_link_qa();
   let (_,landed)=leaf(&r,oid,0o400,2,v.mid)?;
   if landed.0!=owned||landed.1!=size{return Err(Fail(503));}
   r.sync_all()?;
   remove(&fresh.stage,&part,v.mid,owned,2)?;
   Ok(())
  })
 }
}
#[derive(Default)]
struct Quota{bytes:u64,files:usize,repo_bytes:u64,repo_files:usize,repos:usize,exists:bool}
fn inventory(v:&Layout,target:Option<&str>,end:Instant)->Result<Quota>{
 let mut q=Quota::default();
 for name in files::list(&v.repos,256)?{
  check_time(end)?;
  if !auth::safe_slug(name.as_bytes()){return Err(Fail(503));}
  let sub=files::directory(&v.repos,&name,v.mid)?;
  q.repos+=1;
  let mut bytes=0;let mut count=0;
  for key in files::list(&sub,256)?{
   check_time(end)?;
   if !good_oid(&key){return Err(Fail(503));}
   let (_,stat)=leaf(&sub,&key,0o400,1,v.mid)?;
   if stat.1>LIMIT{return Err(Fail(503));}
   bytes+=stat.1;count+=1;q.bytes+=stat.1;q.files+=1;
   if bytes>256*MIB||q.bytes>512*MIB||q.files>1024{return Err(Fail(503));}
  }
  if target==Some(&name){q.repo_bytes=bytes;q.repo_files=count;q.exists=true;}
 }
 Ok(q)
}
fn digest_stream(mut left:u64,end:Instant,mut get:impl FnMut(&mut[u8])->Result<usize>,mut out:Option<&mut File>)->Result<String>{
 let mut hash=Digest::new()?;
 let mut buf=vec![0;CHUNK];
 while left!=0{
  check_time(end)?;
  let amount=CHUNK.min(left as usize);
  let n=get(&mut buf[..amount])?;
  check_time(end)?;
  if n==0||n>amount{return Err(Fail(422));}
  hash.update(&buf[..n])?;
  if let Some(dst)=&mut out{dst.write_all(&buf[..n])?;}
  left-=n as u64;
 }
 Ok(core::hex(&hash.finish()?))
}
#[repr(C)]
struct Vfs{block:c_ulong,frag:c_ulong, blocks:c_ulong,bfree:c_ulong,bavail:c_ulong,
          files:c_ulong,ffree:c_ulong,favail:c_ulong,fsid:c_ulong,flags:c_ulong,namemax:c_ulong, spare:[c_int;6]}
extern "C"{
 fn linkat(a:i32,old:*const c_char,b:i32,new:*const c_char,flags:i32)->i32;
 fn unlinkat(fd:i32,name:*const c_char,flags:i32)->i32;
 fn fstatvfs(fd:i32,info:*mut Vfs)->i32;
}
fn space(f:&File,extra:u64)->Result<()>{
 let mut stat=std::mem::MaybeUninit::<Vfs>::zeroed();
 if unsafe{fstatvfs(f.as_raw_fd(),stat.as_mut_ptr())}!=0{return Err(Fail(503));}
 let stat=unsafe{stat.assume_init()};
 let block=stat.frag.max(stat.block).max(4096);
 if stat.bavail.saturating_mul(stat.frag)<64*MIB+extra+block.saturating_mul(4){return Err(Fail(507));}
 Ok(())
}
fn link(from:&File,old:&str,to:&File,new:&str)->Result<()>{
 let a=CString::new(old).map_err(|_|Fail(503))?;let b=CString::new(new).map_err(|_|Fail(503))?;
 if unsafe{linkat(from.as_raw_fd(),a.as_ptr(),to.as_raw_fd(),b.as_ptr(),0)}!=0{return Err(Fail(503));}
 Ok(())
}
fn remove(from:&File,name:&str,mid:u64,expected:Id,links:u64)->Result<()>{
 let (_,s)=leaf(from,name,0o400,links,mid).or_else(|e|
  if links==1{leaf(from,name,0o600,links,mid)}else{Err(e)})?;
 if expected!=s.0{return Err(Fail(503));}
 let p=CString::new(name).map_err(|_|Fail(503))?;
 if unsafe{unlinkat(from.as_raw_fd(),p.as_ptr(),0)}!=0{return Err(Fail(503));}
 from.sync_all()?;
 Ok(())
}
struct Cleanup<'a>{stage:&'a File,name:&'a str,mid:u64,owned:Id,armed:bool}
impl Drop for Cleanup<'_>{
 fn drop(&mut self){if self.armed{let _=remove(self.stage,self.name,self.mid,self.owned,1);}}
}

#[cfg(not(feature="qa-hooks"))]
fn after_link_qa(){}
#[cfg(feature="qa-hooks")]
fn after_link_qa(){
 if std::env::var("RV_LFS_QA_PAUSE").ok().as_deref()==Some("after-link"){
  // Explicit synthetic QA build only: park the publisher thread so
  // another request actually exercises this same process and auth anchor.
  loop{std::thread::park();}
 }
}
