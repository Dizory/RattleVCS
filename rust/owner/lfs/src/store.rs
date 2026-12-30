// SPDX-License-Identifier: MIT
//! Existing .29 private LFS store: anchored descriptors, exact markers and
//! standard streaming digest. Does not provision, migrate or auto-recover.
use crate::{auth::{self,Credential,Digest,Gate},core,files::{self,Id,Stamp},Fail,Result};
use std::{ffi::{c_char,c_int,c_ulong,CString},fs::File,io::{Read,Seek,Write},
 os::{fd::AsRawFd,unix::fs::{MetadataExt,PermissionsExt}},path::{Path,PathBuf},sync::{Arc,atomic::{AtomicBool,Ordering}},time::{Duration,Instant}};
use rv_owner_custody::{self as owner,Admission,PublishGate};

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
const READY:&str=".rv-native-lfs-ready";
const READY_DATA:&[u8]=b"RattleVCS Registered LFS immutable source subset checked v1
";
struct Volume{path:PathBuf,root:File,store:File,mid:u64,data:Id,repo:Id,stage:Id,lock:Id}
impl Volume{
 fn open(p:&Path)->Result<Self>{
  let root=files::bare_dir(p)?;let mid=files::mount(&root)?;
  let (store,data)=pair(&root,"store",mid)?;
  let (_,repo)=pair(&store,"repos",mid)?;
  let (_,stage)=pair(&store,"staging",mid)?;
  let (_,lock)=leaf(&store,WRITER,0o600,1,mid)?;
  if lock.1!=0{return Err(Fail(503));}
  let s=Self{path:p.to_owned(),root,store,mid,data,repo,stage,lock:lock.0};
  s.layout()?;Ok(s)
 }
 fn layout(&self)->Result<Layout>{
  let root=files::bare_dir(&self.path)?;
  if id(&root)?!=id(&self.root)?||files::mount(&root)?!=self.mid{return Err(Fail(503));}
  exact(&self.root,vec![LFS_MARK,"store"])?;
  let (_,data)=pair(&self.root,"store",self.mid)?;
  if data!=self.data{return Err(Fail(503));}
  exact(&self.store,vec![STORE_MARK,WRITER,"repos","staging"])?;
  if read_small(&self.store,STORE_MARK,self.mid,128)?!=MARK{return Err(Fail(503));}
  let (repos,r)=pair(&self.store,"repos",self.mid)?;
  let (stage,s)=pair(&self.store,"staging",self.mid)?;
  let (lock,w)=leaf(&self.store,WRITER,0o600,1,self.mid)?;
  if r!=self.repo||s!=self.stage||w.0!=self.lock||w.1!=0{return Err(Fail(503));}
  Ok(Layout{repos,stage,lock,mid:self.mid})
 }
}
pub struct Store{
 claim:Arc<Admission>,members:std::collections::BTreeMap<String,Arc<Admission>>,release_source:File,original:Volume,active:Volume,
 halted:Arc<AtomicBool>,stopping:Arc<AtomicBool>,
 enroll_path:PathBuf,enroll:File,emid:u64,bound:Vec<u8>,ready:Id,
 pub gate:Gate,
}
pub struct Layout{pub repos:File,pub stage:File,pub lock:File,pub mid:u64}
fn ids(v:Id)->String{format!("{} {}",v.0,v.1)}
fn markers(claim:&Admission,old:&Volume,new:&Volume)->Result<()>{
 claim.verify()?;
 let orig=files::bare_dir(claim.source_forge_path())?;
 let copy=files::bare_dir(claim.copy_forge_path())?;
 layout_marker(&orig,&old.root,files::mount(&orig)?,old.mid)?;
 layout_marker(&copy,&new.root,files::mount(&copy)?,new.mid)?;
 if read_small(&old.root,LFS_MARK,old.mid,128)?!=read_small(&new.root,LFS_MARK,new.mid,128)?{return Err(Fail(503));}
 Ok(())
}
fn same_archive(old:&Layout,new:&Layout,writable:&std::collections::BTreeSet<&str>,pristine:bool,until:Instant)->Result<()>{
 let known=files::list(&old.repos,256)?;let candidate=files::list(&new.repos,256)?;
 for n in &candidate{
  if !known.contains(n)&&(pristine||!writable.contains(n.as_str())){return Err(Fail(503));}
 }
 for n in &known{
  if !candidate.contains(n){return Err(Fail(503));}
  let orig=files::directory(&old.repos,n,old.mid)?;
  let dst=files::directory(&new.repos,n,new.mid)?;
  let items=files::list(&orig,256)?;
  if (pristine||!writable.contains(n.as_str()))&&files::list(&dst,256)?!=items{return Err(Fail(503));}
  for key in items{
   check_time(until)?;
   let (mut from,old_stamp)=checked_open(&old.repos,n,&key,old.mid)?.ok_or(Fail(503))?;
   let (mut to,new_stamp)=checked_open(&new.repos,n,&key,new.mid)?.ok_or(Fail(503))?;
   if old_stamp.1!=new_stamp.1||old_stamp.0==new_stamp.0{return Err(Fail(503));}
   if digest_stream(old_stamp.1,until,|p|Ok(from.read(p)?),None)?!=key||
      digest_stream(new_stamp.1,until,|p|Ok(to.read(p)?),None)?!=key||
      Stamp::of(&from.metadata()?)!=old_stamp||Stamp::of(&to.metadata()?)!=new_stamp{return Err(Fail(503));}
  }
 }
 Ok(())
}
fn ready_data(binding:&[u8])->Result<Vec<u8>>{
 let mut data=READY_DATA.to_vec();
 data.extend_from_slice(core::hex(&auth::sha256(binding).ok_or(Fail(503))?.0).as_bytes());
 data.push(b'\n');Ok(data)
}
fn ready(d:&File,mid:u64,binding:&[u8])->Result<Id>{
 let (f,stat)=leaf(d,READY,0o400,1,mid)?;
 if files::content(&f,160,mid)?.0!=ready_data(binding)?{return Err(Fail(503));}
 Ok(stat.0)
}
// Exactly the same root identities, markers, anchor and auth witness used
// by runtime and by the offline binding writer. Locks in Layout stay live.
struct CheckedPair { old:Volume,new:Volume,e:File,emid:u64,orig:Layout,live:Layout,gate:Gate,bound:Vec<u8> }
fn checked_pair(claim:&Admission,orig_lfs:&Path,new_lfs:&Path,enrolled:&Path)->Result<CheckedPair>{
  let paths=[claim.source_forge_path(),claim.copy_forge_path(),orig_lfs,new_lfs,enrolled];
  for (i,a) in paths.iter().enumerate(){
   for (j,b) in paths.iter().enumerate(){if i!=j&&a.starts_with(b){return Err(Fail(503));}}
  }
  let (old,new,e)=(Volume::open(orig_lfs)?,Volume::open(new_lfs)?,files::bare_dir(enrolled)?);
  let emid=files::mount(&e)?;
  let ids_all=[id(&old.root)?,id(&new.root)?,id(&e)?,id(&files::bare_dir(claim.source_forge_path())?)?,id(&files::bare_dir(claim.copy_forge_path())?)?];
  for (i,x) in ids_all.iter().enumerate(){if ids_all[..i].contains(x){return Err(Fail(503));}}
  // Same original/active Forge lifetime lock pair is already owned by this
  // shared Admission. Neither this lane nor a child acquires another one.
  let orig=old.layout()?;let live=new.layout()?;
  files::lock(&orig.lock)?;
  files::lock(&live.lock)?;
  exact(&orig.stage,vec![])?;exact(&live.stage,vec![])?;
  markers(claim,&old,&new)?;
  let gate=Gate::open(claim.auth_path()?)?;
  let repo=id(&files::bare_dir(claim.repo_path())?)?;
  let registered=std::str::from_utf8(claim.registration()).map_err(|_|Fail(503))?;
  let bound=format!("RattleVCS Registered LFS isolated copy v1
{}
{}
{}
{}
{}
{}
{}
{}
",
      claim.slug(),ids(ids_all[3]),ids(ids_all[4]),ids(ids_all[0]),ids(ids_all[1]),ids(repo),ids(gate.id()?),registered).into_bytes();
 Ok(CheckedPair{old,new,e,emid,orig,live,gate,bound})
}
/// Explicit first LFS enrollment only. Do not repair stores or grant scopes;
/// a subsequent normal owner startup independently revalidates the binding
/// and creates its own immutable READY witness. Existing records are refused.
pub fn enroll_binding(claim:&Admission,siblings:&[Admission],orig_lfs:&Path,new_lfs:&Path,enrolled:&Path)->Result<()>{
 claim.verify()?;
 if claim.dynamic_new()||siblings.len()>=rv_owner_custody::repository_limits::MAX_REPOSITORIES{return Err(Fail(503))}
 let mut known=std::collections::BTreeSet::from([claim.slug()]);
 for sibling in siblings{
  sibling.verify()?;
  if !sibling.named_dynamic()||!claim.same_roster(sibling)||!known.insert(sibling.slug()){return Err(Fail(503))}
 }
 let CheckedPair{old,new,e,emid,orig,live,gate,bound}=checked_pair(claim,orig_lfs,new_lfs,enrolled)?;
 exact(&e,vec![])?;
 let end=Instant::now()+Duration::from_secs(60);
 inventory(&orig,None,end)?;inventory(&live,None,end)?;
 // No unregistered LFS repository may be adopted with the binding.
 for layout in [&orig,&live]{
  if files::list(&layout.repos,256)?.iter().any(|name|!known.contains(name.as_str())){return Err(Fail(503))}
 }
 same_archive(&orig,&live,&known,true,end)?;
 markers(claim,&old,&new)?;
 for sibling in siblings{sibling.verify()?;}
 gate.id()?;
 let current=files::bare_dir(enrolled)?;
 if id(&current)?!=id(&e)?||files::mount(&current)?!=emid{return Err(Fail(503))}
 exact(&e,vec![])?;
 let mut f=files::at(&e,"binding",files::WR|files::CREATE|files::EXCL)?;
 f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
 f.write_all(&bound)?;f.sync_all()?;e.sync_all()?;
 exact(&e,vec!["binding"])?;
 if read_small(&e,"binding",emid,512)?!=bound{return Err(Fail(503))}
 Ok(())
}
impl Store{
 pub fn open(claim:Arc<Admission>,orig_lfs:&Path,new_lfs:&Path,enrolled:&Path,
             halted:Arc<AtomicBool>,stopping:Arc<AtomicBool>)->Result<Self>{
  Self::open_roster(claim,Vec::new(),orig_lfs,new_lfs,enrolled,halted,stopping)
 }
 pub fn open_roster(claim:Arc<Admission>,siblings:Vec<Arc<Admission>>,orig_lfs:&Path,new_lfs:&Path,enrolled:&Path,
             halted:Arc<AtomicBool>,stopping:Arc<AtomicBool>)->Result<Self>{
  claim.verify()?;
  if siblings.len()>=rv_owner_custody::repository_limits::MAX_REPOSITORIES{return Err(Fail(503));}
  let mut members=std::collections::BTreeMap::new();
  for sibling in siblings {
   sibling.verify()?;
   if !sibling.named_dynamic()||!claim.same_roster(&sibling)||sibling.slug()==claim.slug()||members.insert(sibling.slug().to_owned(),sibling).is_some(){return Err(Fail(503));}
  }
  let CheckedPair{old,new,e,emid,orig,live,gate,bound}=checked_pair(&claim,orig_lfs,new_lfs,enrolled)?;
  let pristine=files::optional(&e,READY)?.is_none();
  exact(&e,if pristine{vec!["binding"]}else{vec!["binding",READY]})?;
  if read_small(&e,"binding",emid,512)?!=bound{return Err(Fail(503));}
  if !pristine{ready(&e,emid,&bound)?;}
  let until=Instant::now()+Duration::from_secs(60);
  inventory(&orig,None,until)?;inventory(&live,None,until)?;
  let writable=std::iter::once(claim.slug()).chain(members.keys().map(String::as_str)).collect();
  same_archive(&orig,&live,&writable,pristine,until)?;
  markers(&claim,&old,&new)?;
  if pristine{
   let mut file=files::at(&e,READY,files::WR|files::CREATE|files::EXCL)?;
   file.write_all(&ready_data(&bound)?)?;file.set_permissions(std::fs::Permissions::from_mode(0o400))?;
   file.sync_all()?;e.sync_all()?;
  }
  let r=ready(&e,emid,&bound)?;
  let s=Self{claim,members,release_source:orig.lock,original:old,active:new,enroll_path:enrolled.to_owned(),
       enroll:e,emid,bound,ready:r,gate,halted,stopping};
  s.layout()?;
  Ok(s)
 }
 pub fn layout(&self)->Result<Layout>{
  let current=files::bare_dir(&self.enroll_path)?;
  if id(&current)?!=id(&self.enroll)?||files::mount(&current)?!=self.emid{return Err(Fail(503));}
  exact(&self.enroll,vec!["binding",READY])?;
  if read_small(&self.enroll,"binding",self.emid,512)?!=self.bound||ready(&self.enroll,self.emid,&self.bound)?!=self.ready{
   return Err(Fail(503));
  }
  markers(&self.claim,&self.original,&self.active)?;
  if id(&self.original.layout()?.lock)?!=id(&self.release_source)?{return Err(Fail(503));}
  self.active.layout()
 }
 pub fn online(&self)->bool{!self.halted.load(Ordering::Acquire)&&!self.stopping.load(Ordering::Acquire)}
 pub fn repo(&self,slug:&str)->Result<()>{
  self.select(slug)?.verify()?;
  Ok(())
 }
 fn select(&self,slug:&str)->Result<&Admission>{
  if slug==self.claim.slug(){Ok(&self.claim)}else{self.members.get(slug).map(Arc::as_ref).ok_or(Fail(404))}
 }
 fn publish_gate(&self,slug:&str)->Result<PublishGate<'_>>{
  // Reuse the Git/PR gate only after all large input is staged. Lock order:
  // LFS store writer -> repo publish gate -> SQLite BEGIN IMMEDIATE.
  let owner=self.select(slug)?;
  let gate=owner.enter().map_err(|e|if e.kind()==std::io::ErrorKind::WouldBlock{Fail(429)}else{Fail(503)})?;
  if !self.online()||owner::pending_pr_guard(owner)!=Some(true){return Err(Fail(503));}
  Ok(gate)
 }
 pub fn locks<T>(&self,slug:&str,who:&Credential,write:bool,mutating:bool,until:Instant,
                 action:impl FnOnce(&Admission,&PublishGate<'_>,bool)->Result<T>)->Result<T>{
  let gate=self.publish_gate(slug)?;
  let claim=self.select(slug)?;
  self.gate.locks(who,slug,write,mutating,until,|owner|action(claim,&gate,owner))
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
   let _publish=self.publish_gate(slug)?;
   return self.gate.commit(who,slug,end,||self.recheck(slug,oid,&fd,known));
  }
  let quota=inventory(&v,Some(slug),end)?;
  if quota.bytes+size>512*MIB||quota.files>=1024||quota.repo_bytes+size>256*MIB||
     quota.repo_files>=256||(!quota.exists&&quota.repos>=256){return Err(Fail(507));}
  space(&self.active.store,size)?;
  let part=format!("{slug}.{oid}.part");
  let mut fd=files::at(&v.stage,&part,files::WR|files::CREATE|files::EXCL)?;
  let owned=id(&fd)?;
  let mut cleanup=Cleanup{stage:&v.stage,name:&part,mid:v.mid,owned,armed:true};
  if digest_stream(size,end,source,Some(&mut fd))?!=oid{return Err(Fail(422));}
  fd.set_permissions(std::fs::Permissions::from_mode(0o400))?;
  if fd.metadata()?.len()!=size{return Err(Fail(503));}
  fd.sync_all()?;v.stage.sync_all()?;
  barrier()?;
  let _publish=self.publish_gate(slug)?;
  let done=self.gate.commit(who,slug,end,||{
   let fresh=self.layout()?;
   let (same,s)=leaf(&fresh.stage,&part,0o400,1,v.mid)?;
   if id(&same)?!=owned||s!=Stamp::of(&fd.metadata()?)||s.1!=size{return Err(Fail(503));}
   self.repo(slug)?;
   check_time(end)?;
   space(&self.active.store,0)?;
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
  });
  // Keeping the existing LFS witness permits offline recovery. A possibly
  // durable link without an acknowledged DB fence halts the joined owner.
  if done.is_err()&&!cleanup.armed{self.halted.store(true,Ordering::Release);}
  done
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

// The selected original and empty target must be separate exact mounts,
// not merely two aliases of one filesystem directory.
fn fresh_mounts(info:&str,origin:&Path,om:u64,target:&Path,tm:u64)->Result<()>{
 if om==tm||origin.starts_with(target)||target.starts_with(origin){return Err(Fail(503))}
 let mut matches:Vec<(usize,&str,&Path)>=Vec::new();
 for row in info.lines(){
  let c:Vec<_>=row.split_ascii_whitespace().collect();
  if c.len()<10{return Err(Fail(503))}
  for (n,p,m,ro) in [(0,origin,om,true),(1,target,tm,false)]{
   let point=Path::new(c[4]);
   if point==p{
    let have=|s|c[5].split(',').any(|v|v==s);
    let backing=Path::new(c[3]);
    if c[0].parse::<u64>().ok()!=Some(m)||have("ro")!=ro||have("rw")==ro||
      !backing.is_absolute()||c[3].contains('\\')||backing.components().any(|v|matches!(v,std::path::Component::ParentDir))||
      matches.iter().any(|(i,_,_)|*i==n){return Err(Fail(503))}
    matches.push((n,c[2],backing))
   }else if point.starts_with(p){return Err(Fail(503))}
  }
 }
 if matches.len()!=2{return Err(Fail(503))}
 let (_,a,ap)=matches[0];let (_,b,bp)=matches[1];
 if a==b&&(ap.starts_with(bp)||bp.starts_with(ap)){return Err(Fail(503))}
 Ok(())
}
fn mount_snapshot(origin:&Path,om:u64,target:&Path,tm:u64)->Result<String>{
 let mut info=String::new();
 File::open("/proc/self/mountinfo")?.take(1_048_577).read_to_string(&mut info)?;
 if info.len()>1_048_576{return Err(Fail(503))}
 fresh_mounts(&info,origin,om,target,tm)?;
 Ok(info)
}
fn fresh_mark(dir:&File,name:&str,mode:u32,mid:u64,cap:usize)->Result<Vec<u8>>{
 let (f,stamp)=leaf(dir,name,mode,1,mid)?;
 let (bytes,witness)=files::content(&f,cap,mid)?;
 if stamp!=witness{return Err(Fail(503))}
 Ok(bytes)
}
fn put_fresh(dir:&File,name:&str,mode:u32,mid:u64,bytes:&[u8])->Result<Id>{
 let mut file=files::at(dir,name,files::WR|files::CREATE|files::EXCL)?;
 file.set_permissions(std::fs::Permissions::from_mode(mode))?;
 file.write_all(bytes)?;file.sync_all()?;dir.sync_all()?;
 if fresh_mark(dir,name,mode,mid,128)?!=bytes{return Err(Fail(503))}
 id(&file)
}
/// Only a native initialized, completely empty store. No arbitrary tree
/// copy; on uncertainty leave the new target nonempty and refuse retry.
pub fn copy_fresh_store(claim:&Admission,origin:&Path,target:&Path)->Result<()>{
 claim.verify()?;
 if claim.dynamic_new(){return Err(Fail(503))}
 for p in [claim.source_forge_path(),claim.copy_forge_path()]{
  if [origin,target].iter().any(|l|p.starts_with(l)||l.starts_with(p)){return Err(Fail(503))}
 }
 let (old,new)=(Volume::open(origin)?,files::bare_dir(target)?);
 let bm=files::mount(&new)?;
 let witness=mount_snapshot(origin,old.mid,target,bm)?;
 let orig=old.layout()?;
 let forge=files::bare_dir(claim.source_forge_path())?;
 let copy=files::bare_dir(claim.copy_forge_path())?;
 if forge_origin(&forge,files::mount(&forge)?)?!=b"fresh-v027\n"||
    forge_origin(&copy,files::mount(&copy)?)?!=b"fresh-v027\n"{return Err(Fail(503))}
 let all=[id(&old.root)?,id(&new)?,id(&forge)?,id(&copy)?];
 for (i,key) in all.iter().enumerate(){if all[..i].contains(key){return Err(Fail(503))}}
 files::lock(&orig.lock)?;
 exact(&orig.repos,vec![])?;exact(&orig.stage,vec![])?;
 exact(&new,vec![])?;
 layout_marker(&forge,&old.root,files::mount(&forge)?,old.mid)?;
 let binding=fresh_mark(&old.root,LFS_MARK,0o600,old.mid,128)?;
 let marker=fresh_mark(&old.store,STORE_MARK,0o400,old.mid,128)?;
 if marker!=MARK||orig.lock.metadata()?.len()!=0{return Err(Fail(503))}
 let original_mark=leaf(&old.root,LFS_MARK,0o600,1,old.mid)?.1;
 let original_store_mark=leaf(&old.store,STORE_MARK,0o400,1,old.mid)?.1;
 let original_ids=[id(&old.root)?,id(&old.store)?,id(&orig.lock)?,id(&orig.repos)?,id(&orig.stage)?,
    original_mark.0,original_store_mark.0];
 claim.verify()?;
 if mount_snapshot(origin,old.mid,target,bm)?!=witness||
    id(&files::bare_dir(target)?)?!=id(&new)?{return Err(Fail(503))}
 exact(&new,vec![])?;
 // Create the sole store directory EXCL; target is no longer an empty
 // candidate if anything subsequently fails. Lock the new writer before
 // adding staging, repos and atomic metadata. Binding is written last.
 let store=files::mkdir(&new,"store",bm)?;
 let lock=files::at(&store,WRITER,files::WR|files::CREATE|files::EXCL)?;
 lock.set_permissions(std::fs::Permissions::from_mode(0o600))?;
 files::lock(&lock)?;lock.sync_all()?;store.sync_all()?;
 let repos=files::mkdir(&store,"repos",bm)?;
 let stage=files::mkdir(&store,"staging",bm)?;
 let new_marker=put_fresh(&store,STORE_MARK,0o400,bm,&marker)?;
 let new_binding=put_fresh(&new,LFS_MARK,0o600,bm,&binding)?;
 let opened=Volume::open(target)?;
 let live=opened.layout()?;
 exact(&live.repos,vec![])?;exact(&live.stage,vec![])?;
 exact(&orig.repos,vec![])?;exact(&orig.stage,vec![])?;
 let source_ids=[id(&old.root)?,id(&old.store)?,id(&orig.lock)?,id(&orig.repos)?,id(&orig.stage)?,
    leaf(&old.root,LFS_MARK,0o600,1,old.mid)?.1.0,leaf(&old.store,STORE_MARK,0o400,1,old.mid)?.1.0];
 let target_ids=[id(&opened.root)?,id(&store)?,id(&lock)?,id(&repos)?,id(&stage)?,new_binding,new_marker];
 for (i,x) in target_ids.iter().enumerate(){if source_ids.contains(x)||target_ids[..i].contains(x){return Err(Fail(503))}}
 if source_ids!=original_ids||
 leaf(&old.root,LFS_MARK,0o600,1,old.mid)?.1!=original_mark||
 leaf(&old.store,STORE_MARK,0o400,1,old.mid)?.1!=original_store_mark||
 id(&live.lock)?!=id(&lock)?||id(&live.repos)?!=id(&repos)?||id(&live.stage)?!=id(&stage)?||
 id(&opened.root)?!=id(&new)?||opened.data!=id(&store)?||id(&old.layout()?.lock)?!=id(&orig.lock)?||
 fresh_mark(&old.root,LFS_MARK,0o600,old.mid,128)?!=binding||
 fresh_mark(&old.store,STORE_MARK,0o400,old.mid,128)?!=marker||
 fresh_mark(&opened.root,LFS_MARK,0o600,bm,128)?!=binding||
 fresh_mark(&opened.store,STORE_MARK,0o400,bm,128)?!=marker||
 mount_snapshot(origin,old.mid,target,bm)?!=witness{return Err(Fail(503))}
 markers(claim,&old,&opened)?;
 store.sync_all()?;new.sync_all()?;
 Ok(())
}
#[cfg(test)]mod fresh_copy_tests{
 use super::*;
 #[test]fn exact_non_alias_mount_roles(){
  let a=Path::new("/fresh/origin");let b=Path::new("/fresh/copy");
  let v="17 1 1:1 /a /fresh/origin ro - x x rw\n18 1 1:1 /b /fresh/copy rw - x x rw\n";
  assert!(fresh_mounts(v,a,17,b,18).is_ok());
  for bad in [v.replace("/b /fresh/copy","/a /fresh/copy"),v.replace("/b /fresh/copy","/a/nested /fresh/copy"),
   v.replace("/fresh/origin ro","/fresh/origin rw"),v.replace("/fresh/copy rw","/fresh/copy ro"),
   format!("{v}19 1 1:1 /c /fresh/copy/extra rw - x x rw\n")]{
   assert!(fresh_mounts(&bad,a,17,b,18).is_err());
  }
 }
}

#[path="stopped.rs"]mod stopped;
pub use stopped::{with_stopped_application_lfs_proof,with_stopped_lfs_proof};
