// SPDX-License-Identifier: MIT
//! Isolated .29 mount and identity fence. Do not reopen the SQLite inode
//! while a connection is live: closing any fd for that inode could release
//! this process's Unix VFS POSIX locks.
use super::{slug_ok,CRYPTO_memcmp};
mod owned;
use std::{fs::{File,Metadata,OpenOptions},io,os::unix::{fs::{MetadataExt,OpenOptionsExt,FileExt},io::AsRawFd},path::{Path,PathBuf}};
unsafe extern "C"{pub fn geteuid()->u32;pub fn umask(mask:u32)->u32;}
#[cfg(target_arch="x86_64")] const DIRECTORY:i32=0o200000;
#[cfg(target_arch="aarch64")] const DIRECTORY:i32=0o040000;
#[cfg(target_arch="x86_64")] const O_NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")] const O_NOFOLLOW:i32=0o100000;
const FLAGS:i32=O_NOFOLLOW|0o4000|0o2000000;
const MAX_DB:u64=64*1024*1024;

fn path_ok(x:&str)->bool{
 x.len()>1&&x.len()<=3072&&x.starts_with('/')&&x[1..].split('/').all(|p|!p.is_empty()&&p!="."&&p!=".."&&
  p.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'.'|b'+'|b'-')))
}
fn open(path:&Path,kind:i32)->io::Result<File>{OpenOptions::new().read(true).custom_flags(FLAGS|kind).open(path)}
fn anchor(dir:&File,leaf:&str)->PathBuf{PathBuf::from(format!("/proc/self/fd/{}/{}",dir.as_raw_fd(),leaf))}
fn at(dir:&File,leaf:&str,kind:i32)->io::Result<File>{open(&anchor(dir,leaf),kind)}
fn ident(m:&Metadata)->(u64,u64){(m.dev(),m.ino())}
fn metadata_ok(m:&Metadata,kind:i32,permission:u32)->bool{
 m.uid()==unsafe{geteuid()}&&m.mode()&0o7777==permission&&
  (if kind==DIRECTORY{m.is_dir()}else{m.is_file()&&m.nlink()==1})
}
fn fdmid(f:&File)->Option<u64>{
 use std::io::Read;
 let mut notes=String::new();
 File::open(format!("/proc/self/fdinfo/{}",f.as_raw_fd())).ok()?.take(4097).read_to_string(&mut notes).ok()?;
 if notes.len()>4096{return None}
 notes.lines().find_map(|line|line.strip_prefix("mnt_id:")).and_then(|v|decimal(v.trim()))
}
fn dir_ok(f:&File,mid:u64)->Option<Metadata>{
 let m=f.metadata().ok()?;
 (metadata_ok(&m,DIRECTORY,0o700)&&fdmid(f)?==mid).then_some(m)
}
fn exact_file(m:&Metadata,cap:u64)->Option<()>{
 (metadata_ok(m,0,0o600)&&m.len()<=cap).then_some(())
}
fn no_symlink(dir:&File,leaf:&str)->io::Result<Metadata>{std::fs::symlink_metadata(anchor(dir,leaf))}
fn by_id(dir:&File,leaf:&str,expect:(u64,u64),cap:u64)->Option<Metadata>{
 let m=no_symlink(dir,leaf).ok()?;exact_file(&m,cap)?;
 (ident(&m)==expect).then_some(m)
}
fn same(a:&File,b:&File)->Option<()>{
 (ident(&a.metadata().ok()?)==ident(&b.metadata().ok()?)&&fdmid(a)?==fdmid(b)?).then_some(())
}
fn stable_bytes(file:&File,cap:usize)->Option<Vec<u8>>{
 let first=file.metadata().ok()?;exact_file(&first,cap as u64)?;
 let mut out=vec![0u8;first.len() as usize];
 file.read_exact_at(&mut out,0).ok()?;
 let next=file.metadata().ok()?;exact_file(&next,cap as u64)?;
 (first.len()==next.len()&&first.mtime()==next.mtime()&&first.mtime_nsec()==next.mtime_nsec()).then_some(out)
}
fn kept(f:&File,dir:&File,leaf:&str,cap:usize,expect:&[u8])->Option<()>{
 by_id(dir,leaf,ident(&f.metadata().ok()?),cap as u64)?;
 (stable_bytes(f,cap)?==expect).then_some(())
}
fn decimal(s:&str)->Option<u64>{
 if s.is_empty()||!s.bytes().all(|c|c.is_ascii_digit()){return None}s.parse().ok()
}
fn pair(s:&str)->Option<(u64,u64)>{let (a,b)=s.split_once(':')?;Some((decimal(a)?,decimal(b)?))}
fn hex(x:&[u8])->bool{x.iter().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(b))}
fn no_overlap(a:&Path,b:&Path)->bool{!a.starts_with(b)&&!b.starts_with(a)}
struct Plan{slug:String,ro:PathBuf,rw:PathBuf,roid:u64,rwid:u64,ids:Vec<(u64,u64)>,reg:Vec<u8>}
impl Plan{
 fn take(v:&[u8],slug:&str)->Option<Self>{
  let mut lines=std::str::from_utf8(v).ok()?.strip_suffix('\n')?.split('\n');
  if lines.next()!=Some("RATTLE-FORGE029-COLLAB-RW-ENROLLMENT-V1")||lines.next()!=Some(slug)||!slug_ok(slug.as_bytes()){return None}
  let ro=lines.next()?;let rw=lines.next()?;if !path_ok(ro)||!path_ok(rw){return None}
  let roid=decimal(lines.next()?)?;let rwid=decimal(lines.next()?)?;if roid==rwid{return None}
  let mut ids=Vec::new();for _ in 0..6{ids.push(pair(lines.next()?)?)}
  let reg=lines.next()?.as_bytes().to_vec();
  if lines.next().is_some()||reg.len()!=slug.len()+65||!reg.starts_with(format!("{}:",slug).as_bytes())||!hex(&reg[slug.len()+1..]){return None}
  Some(Self{slug:slug.to_string(),ro:PathBuf::from(ro),rw:PathBuf::from(rw),roid,rwid,ids,reg})
 }
}
fn row_path(s:&str)->Option<&Path>{if s=="/"||path_ok(s){Some(Path::new(s))}else{None}}
fn mounts(plan:&Plan,trust:&Path,trustid:u64)->Option<()>{
 use std::io::Read;
 let mut data=String::new();
 File::open("/proc/self/mountinfo").ok()?.take(1_048_577).read_to_string(&mut data).ok()?;
 if data.len()>1_048_576{return None}
 let mut ro=None;let mut rw=None;let mut ctl=None;
 for line in data.lines(){
  let fields=line.split_ascii_whitespace().collect::<Vec<&str>>();
  if fields.len()<10{return None}
  let id=decimal(fields[0])?;
  let loc=Path::new(fields[4]);
  // Reject any nested or stacked mount beneath either trusted alias.
  if (loc.starts_with(&plan.ro)&&id!=plan.roid)||(loc.starts_with(&plan.rw)&&id!=plan.rwid){return None}
  if id==plan.roid{if ro.replace(fields.clone()).is_some(){return None}}
  if id==plan.rwid{if rw.replace(fields.clone()).is_some(){return None}}
  if id==trustid{if ctl.replace(fields).is_some(){return None}}
 }
 let ro=ro?;let rw=rw?;let ctl=ctl?;
 if row_path(ro[4])?!=plan.ro||row_path(rw[4])?!=plan.rw||
    !ro[5].split(',').any(|x|x=="ro")||!rw[5].split(',').any(|x|x=="rw")||
    ro[2]!=rw[2]||row_path(ro[3])?.join("auth")!=row_path(rw[3])?{return None}
 if ctl[2]==ro[2]{
  let mapped=row_path(ctl[3])?.join(trust.strip_prefix(row_path(ctl[4])?).ok()?);
  if !no_overlap(&mapped,row_path(ro[3])?){return None}
 }
 Some(())
}
struct Live{ro:File,rw:File,auth:File,repos:File,repo:File}
impl Live{
 fn dirs(p:&Plan)->Option<Self>{
  if std::fs::canonicalize(&p.ro).ok()?!=p.ro||std::fs::canonicalize(&p.rw).ok()?!=p.rw{return None}
  let ro=open(&p.ro,DIRECTORY).ok()?;let rw=open(&p.rw,DIRECTORY).ok()?;
  let auth=at(&ro,"auth",DIRECTORY).ok()?;
  let repos=at(&ro,"repos",DIRECTORY).ok()?;
  let repo=at(&repos,&format!("{}.git",p.slug),DIRECTORY).ok()?;
  if ident(&dir_ok(&ro,p.roid)?)!=p.ids[0]||ident(&dir_ok(&auth,p.roid)?)!=p.ids[1]||
     ident(&dir_ok(&rw,p.rwid)?)!=p.ids[1]||ident(&dir_ok(&repos,p.roid)?)!=p.ids[2]||
     ident(&dir_ok(&repo,p.roid)?)!=p.ids[3]{return None}
  Some(Self{ro,rw,auth,repos,repo})
 }
 fn same_as(&self,other:&Self)->Option<()>{
  for (a,b) in [(&self.ro,&other.ro),(&self.rw,&other.rw),(&self.auth,&other.auth),(&self.repos,&other.repos),(&self.repo,&other.repo)]{same(a,b)?}
  Some(())
 }
 fn journal(&self)->Option<()>{
  for side in ["auth.sqlite3-wal","auth.sqlite3-shm"]{
   match no_symlink(&self.rw,side){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return None}
  }
  match no_symlink(&self.rw,"auth.sqlite3-journal"){
   Ok(m)=>exact_file(&m,MAX_DB+1024*1024)?,
   Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
   _=>return None,
  }
  Some(())
 }
}
pub fn authority(v:&str)->bool{
 if v.len()>259{return false}
 let (name,port)=match v.split_once(':'){Some((n,p))=>(n,Some(p)),None=>(v,None)};
 if name.len()<3||name.len()>253||!name.contains('.')||name.bytes().all(|b|b.is_ascii_digit()||b==b'.'){return false}
 if name.split('.').any(|p|p.is_empty()||p.len()>63||p.starts_with('-')||p.ends_with('-')||
    !p.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')){return false}
 if let Some(p)=port{
  if p.starts_with('0')||p=="443"||decimal(p).and_then(|x|u16::try_from(x).ok()).is_none(){return false}
 }
 true
}

pub struct Fence{
 wake:Option<(File,Vec<u8>)>,
 owned:Option<owned::Owned>,
 cwd:File,manifest:File,key:File,db:File,reg:File,
 manifest_raw:Vec<u8>,key_raw:Vec<u8>,plan:Plan,held:Live,
 pub slug:String,pub host:String,pub origin:String,pub db_name:Vec<u8>
}
impl Fence{
 pub fn start(slug:&str,host:&str)->Option<Self>{
  if unsafe{geteuid()}==0||!authority(host){return None}
  let cwd=open(Path::new("."),DIRECTORY).ok()?;let cmid=fdmid(&cwd)?;dir_ok(&cwd,cmid)?;
  let trust=std::fs::canonicalize(".").ok()?;if !path_ok(trust.to_str()?){return None}
  let manifest=at(&cwd,".rv-collab-rw-enrollment",0).ok()?;let manifest_raw=stable_bytes(&manifest,8192)?;
  let plan=Plan::take(&manifest_raw,slug)?;
  if !no_overlap(&plan.ro,&plan.rw)||!no_overlap(&trust,&plan.ro)||!no_overlap(&trust,&plan.rw){return None}
  if fdmid(&manifest)?!=cmid{return None}
  mounts(&plan,&trust,cmid)?;
  let key=at(&cwd,".rv-edge-key",0).ok()?;if fdmid(&key)?!=cmid{return None}
  let key_raw=stable_bytes(&key,65)?;
  if key_raw.len()!=65||key_raw[64]!=b'\n'||!hex(&key_raw[..64]){return None}
  let held=Live::dirs(&plan)?;
  // Only at process startup, before SQLite exists. Hold these descriptors
  // until every SQLite connection and transaction has been destroyed.
  let db=at(&held.rw,"auth.sqlite3",0).ok()?;if fdmid(&db)?!=plan.rwid{return None}
  let reg=at(&held.repo,".rv-forge-registration",0).ok()?;if fdmid(&reg)?!=plan.roid{return None}
  let mut db_name=plan.rw.join("auth.sqlite3").to_str()?.as_bytes().to_vec();db_name.push(0);
  let out=Self{wake:None,owned:None,cwd,manifest,key,db,reg,manifest_raw,key_raw,plan,held,slug:slug.to_string(),
   host:host.to_string(),origin:format!("https://{}",host),db_name};
  out.live()?;Some(out)
 }
 pub fn live(&self)->Option<()>{
  let cwd=open(Path::new("."),DIRECTORY).ok()?;let mid=fdmid(&cwd)?;dir_ok(&cwd,mid)?;same(&self.cwd,&cwd)?;
  let trust=std::fs::canonicalize(".").ok()?;
  mounts(&self.plan,&trust,mid)?;
  kept(&self.manifest,&cwd,".rv-collab-rw-enrollment",8192,&self.manifest_raw)?;
  kept(&self.key,&cwd,".rv-edge-key",65,&self.key_raw)?;
  let fresh=Live::dirs(&self.plan)?;self.held.same_as(&fresh)?;
  by_id(&fresh.rw,"auth.sqlite3",self.plan.ids[4],MAX_DB)?;
  by_id(&fresh.auth,"auth.sqlite3",self.plan.ids[4],MAX_DB)?;
  let own=self.db.metadata().ok()?;exact_file(&own,MAX_DB)?;
  if own.len()<100||ident(&own)!=self.plan.ids[4]{return None}
  let mut header=[0u8;20];self.db.read_exact_at(&mut header,0).ok()?;
  if &header[..16]!=b"SQLite format 3\0"||header[18]!=1||header[19]!=1{return None}
  if ident(&self.reg.metadata().ok()?)!=self.plan.ids[5]{return None}
  kept(&self.reg,&fresh.repo,".rv-forge-registration",128,&self.plan.reg)?;
  self.owned.as_ref().map(|o|o.live(self)).unwrap_or(Some(()))?;
  fresh.journal()
 }
 pub fn bind_owned(&mut self,args:&[String])->Option<()>{
  if self.owned.is_some(){return None}
  self.owned=Some(owned::Owned::take(self,args)?);self.live()
 }
 pub fn enter_owned(&self)->Option<File>{
  // Bounded waiting; the foreign shared gate may be held by a live
  // publisher. Do not reclaim an extant lease when contention escapes.
  let until=std::time::Instant::now()+std::time::Duration::from_millis(300);
  while std::time::Instant::now()<until{
   let owner=self.owned.as_ref()?;
   if !owner.alive(){return None}
   if let Some(gate)=owner.enter(self){return Some(gate)}
   std::thread::sleep(std::time::Duration::from_millis(5));
  }
  None
 }
 pub fn owner_alive(&self)->bool{self.owned.as_ref().is_some_and(owned::Owned::alive)}
 pub fn owned_notify_ready(&self)->Option<()>{self.owned.as_ref()?.notify_ready()}
 pub fn owner_signal(&self)->Option<i32>{Some(self.owned.as_ref()?.signal())}
 pub fn watch_directory(&self)->i32{self.held.rw.as_raw_fd()}
 pub fn bind_wake_instance(&mut self)->Option<()>{
  if self.wake.is_some(){return None}
  self.live()?;
  let f=at(&self.cwd,".rv-wake-instance",0).ok()?;
  if fdmid(&f)?!=fdmid(&self.cwd)?{return None}
  let raw=stable_bytes(&f,33)?;
  if raw.len()!=33||raw[32]!=b'\n'||!hex(&raw[..32])||raw[..32].iter().all(|b|*b==b'0'){return None}
  // Stable-size checks and a private nonoverlapping directory, plus the retained descriptor,
  // ensure this separate identity file is never reopened during SQLite operations.
  self.wake=Some((f,raw));self.wake_instance()?;Some(())
 }
 pub fn wake_instance(&self)->Option<&str>{
  let (f,raw)=self.wake.as_ref()?;
  kept(f,&self.cwd,".rv-wake-instance",33,raw)?;
  std::str::from_utf8(&raw[..32]).ok()
 }
 pub fn matches(&self,supplied:&[u8])->bool{
  supplied.len()==64&&unsafe{CRYPTO_memcmp(self.key_raw.as_ptr(),supplied.as_ptr(),64)}==0
 }
}
// SPDX-License-Identifier: MIT
// Appended to the established mount and DB identity fence.
pub struct HookControl{
 seed:File,ca:File,endpoint:File,
 pub seed_bytes:Vec<u8>,pub ca_bytes:Vec<u8>,port_text:Vec<u8>,pub port:u16,
 pub binding:String
}
impl HookControl{
 pub fn start(f:&Fence)->Option<Self>{
  f.live()?;
  let mid=fdmid(&f.cwd)?;
  let seed=at(&f.cwd,".rv-webhook-lab-seed",0).ok()?;
  let ca=at(&f.cwd,".rv-webhook-lab-ca",0).ok()?;
  let endpoint=at(&f.cwd,".rv-webhook-lab-port",0).ok()?;
  if [fdmid(&seed)?,fdmid(&ca)?,fdmid(&endpoint)?].iter().any(|x|*x!=mid){return None}
  let seed_bytes=stable_bytes(&seed,32)?;
  let ca_bytes=stable_bytes(&ca,8192)?;
  let port_text=stable_bytes(&endpoint,6)?;
  if seed_bytes.len()!=32||!ca_bytes.starts_with(b"-----BEGIN CERTIFICATE-----\n")||ca_bytes.iter().any(|b|*b==0){return None}
  let s=std::str::from_utf8(&port_text).ok()?.strip_suffix('\n')?;
  let port=u16::try_from(decimal(s)?).ok()?;
  if port<1024||s!=port.to_string(){return None}
  let (_,b)=std::str::from_utf8(&f.plan.reg).ok()?.split_once(':')?;
  let out=Self{seed,ca,endpoint,seed_bytes,ca_bytes,port_text,port,binding:b.to_string()};
  out.live(f)?;
  Some(out)
 }
 pub fn live(&self,f:&Fence)->Option<()>{
  f.live()?;
  kept(&self.seed,&f.cwd,".rv-webhook-lab-seed",32,&self.seed_bytes)?;
  kept(&self.ca,&f.cwd,".rv-webhook-lab-ca",8192,&self.ca_bytes)?;
  kept(&self.endpoint,&f.cwd,".rv-webhook-lab-port",6,&self.port_text)
 }
}

// SPDX-License-Identifier: MIT
pub struct LiveHook{file:File,pub raw:Vec<u8>}
impl LiveHook{
 pub fn start(f:&Fence)->Option<Self>{
  let file=at(&f.cwd,".rv-live-hook",0).ok()?;
  if fdmid(&file)?!=fdmid(&f.cwd)?{return None}
  let raw=stable_bytes(&file,4096)?;
  if raw.is_empty()||raw.len()>4096{return None}
  let selected=Self{file,raw};selected.live(f)?;Some(selected)
 }
 pub fn live(&self,f:&Fence)->Option<()>{
  kept(&self.file,&f.cwd,".rv-live-hook",4096,&self.raw)
 }
}
