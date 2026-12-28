// SPDX-License-Identifier: MIT
//! Isolated .29 mount and identity fence. Do not reopen the SQLite inode
//! while a connection is live: closing any fd for that inode could release
//! this process's Unix VFS POSIX locks.
use super::{slug_ok,CRYPTO_memcmp};
mod owned;
use std::{fs::{File,Metadata,OpenOptions},io,os::unix::{fs::{MetadataExt,OpenOptionsExt,FileExt},io::AsRawFd},path::{Path,PathBuf}};
unsafe extern "C"{pub fn geteuid()->u32;pub fn umask(mask:u32)->u32;fn flock(fd:i32,operation:i32)->i32;}
#[cfg(target_arch="x86_64")] const NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")] const NOFOLLOW:i32=0o100000;
#[cfg(target_arch="x86_64")] const DIRECTORY:i32=0o200000;
#[cfg(target_arch="aarch64")] const DIRECTORY:i32=0o040000;
const FLAGS:i32=NOFOLLOW|0o4000|0o2000000;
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
#[allow(dead_code)]
#[path="../../authority_policy.rs"] mod authority_policy;
pub fn authority(v:&str)->bool{authority_policy::canonical(v)}

pub struct Fence{
 wake:Option<(File,Vec<u8>)>,
 nonce:Option<(File,Vec<u8>)>,
 causal_lock:Option<File>,
 owned:Option<owned::Owned>,
 roster:Option<Roster>,
 cwd:File,manifest:File,key:File,db:File,reg:File,
 manifest_raw:Vec<u8>,key_raw:Vec<u8>,plan:Plan,held:Live,
 pub slug:String,pub host:String,pub origin:String,pub db_name:Vec<u8>
}
struct Grant{mask:i64,id:String,generation:i64}
struct Roster{file:File,bytes:Vec<u8>,grants:Vec<Grant>,scoped:i64,api:i64,expanded:bool}
pub struct OwnedCall<'a>{context:&'a Fence,held:File}
impl OwnedCall<'_>{
 pub fn still(&self,context:&Fence)->Option<()>{
  if !std::ptr::eq(self.context,context){return None}
  context.owned.as_ref()?.verify_guard(context,&self.held)
 }
}
impl Fence{
 pub fn bind_roster(&mut self,kind:&str)->Option<()>{
  if self.roster.is_some()||self.owned.is_none()||!matches!(kind,"paired-anchor"|"copy-born"){return None;}
  let file=at(&self.cwd,".rv-roster-write-v1",0).ok()?;
  if fdmid(&file)?!=fdmid(&self.cwd)?{return None;}
  let bytes=stable_bytes(&file,240)?;
  let mut lines=std::str::from_utf8(&bytes).ok()?.strip_suffix('\n')?.split('\n');
  let mode=lines.next()?;
  if !matches!(mode,"RATTLE-ROSTER-COLLAB-WRITE-V1"|"RATTLE-OWNER-SCOPED-WRITER-V2"|"RATTLE-OWNER-REST-WRITER-V3"|"RATTLE-RUST-COLLAB-WRITER-V1")||lines.next()!=Some(kind)||lines.next()?.as_bytes()!=self.plan.reg{return None;}
  if mode!="RATTLE-ROSTER-COLLAB-WRITE-V1"{
   let n=lines.next()?;
   let scoped=n.parse::<i64>().ok()?;
   let expanded=mode=="RATTLE-RUST-COLLAB-WRITER-V1";
   let api=if mode=="RATTLE-OWNER-REST-WRITER-V3"||expanded{
    let a=lines.next()?;
    let bits=a.parse::<i64>().ok()?;
    if bits<0||bits&!(4|16|64|256)!=0||bits.to_string()!=a{return None;}
    bits
   }else{0};
   if lines.next().is_some()||scoped<0||scoped|api==0||scoped&!(4|16|64|256)!=0||scoped.to_string()!=n{return None;}
   self.roster=Some(Roster{file,bytes,grants:Vec::new(),scoped,api,expanded});return self.live();
  }
  let mut grants:Vec<Grant>=Vec::new();
  for line in lines{
   let mut fields=line.split(' ');
   let mask=match fields.next()?{"issue.write"=>64,"discussion.write"=>4,_=>return None};
   let id=fields.next()?;
   let gen=fields.next()?;
   let generation=gen.parse::<i64>().ok()?;
   if fields.next().is_some()||id.len()!=22||!id.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')||
     !(0..=2147483647).contains(&generation)||generation.to_string()!=gen||grants.iter().any(|g|g.mask==mask||g.id==id){return None;}
   grants.push(Grant{mask,id:id.to_string(),generation});
  }
  if grants.is_empty(){return None;}
  self.roster=Some(Roster{file,bytes,grants,scoped:0,api:0,expanded:false});self.live()
 }
 pub fn roster_permits(&self,p:&crate::db::Principal)->bool{
  self.roster.as_ref().is_none_or(|r|if r.scoped!=0{
   matches!(p.mask,4|16|64|256)&&r.scoped&p.mask==p.mask
  }else{r.grants.iter().any(|g|p.mask==g.mask&&p.id==g.id&&p.generation==g.generation)})
 }
 pub fn roster_permits_for(&self,p:&crate::db::Principal,aud:crate::db::Audience)->bool{
  match aud{
   crate::db::Audience::Mcp=>self.roster_permits(p),
   crate::db::Audience::Api=>self.roster.as_ref().is_some_and(|r|matches!(p.mask,4|16|64|256)&&r.api&p.mask==p.mask),
  }
 }
 pub fn expanded_roster(&self)->bool{self.roster.as_ref().is_some_and(|r|r.expanded)}
 pub fn scoped_roster(&self)->bool{self.roster.as_ref().is_some_and(|r|r.scoped!=0)}
 pub fn borrow_typed_owned(&self,fd:&str)->Option<OwnedCall<'_>>{
  if self.roster.is_none(){return None;}
  let held=self.owned.as_ref()?.borrow(self,fd)?;
  let proof=OwnedCall{context:self,held};proof.still(self)?;Some(proof)
 }
 pub fn enter_typed_owned(&self)->Option<OwnedCall<'_>>{
  let held=self.owned.as_ref()?.enter(self)?;
  let proof=OwnedCall{context:self,held};proof.still(self)?;Some(proof)
 }
 pub fn start(slug:&str,host:&str)->Option<Self>{
  if unsafe{geteuid()}==0||!authority(host){return None}
  let cwd=open(Path::new("."),DIRECTORY).ok()?;let cmid=fdmid(&cwd)?;dir_ok(&cwd,cmid)?;
  let trust=std::fs::canonicalize(".").ok()?;if !path_ok(trust.to_str()?){return None}
  let manifest=at(&cwd,".rv-collab-rw-enrollment",0).ok()?;let manifest_raw=stable_bytes(&manifest,8192)?;
  let bound=docker_enrollment::resolve(&manifest_raw,&trust)?;
  let plan=Plan::take(&bound,slug)?;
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
  let out=Self{wake:None,nonce:None,causal_lock:None,owned:None,roster:None,cwd,manifest,key,db,reg,manifest_raw,key_raw,plan,held,slug:slug.to_string(),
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
  if let Some(lock)=&self.causal_lock{
   kept(lock,&fresh.ro,".rv-forge.lock",0,b"")?;
  }
  by_id(&fresh.rw,"auth.sqlite3",self.plan.ids[4],MAX_DB)?;
  by_id(&fresh.auth,"auth.sqlite3",self.plan.ids[4],MAX_DB)?;
  let own=self.db.metadata().ok()?;exact_file(&own,MAX_DB)?;
  if own.len()<100||ident(&own)!=self.plan.ids[4]{return None}
  let mut header=[0u8;20];self.db.read_exact_at(&mut header,0).ok()?;
  if &header[..16]!=b"SQLite format 3\0"||header[18]!=1||header[19]!=1{return None}
  if ident(&self.reg.metadata().ok()?)!=self.plan.ids[5]{return None}
  kept(&self.reg,&fresh.repo,".rv-forge-registration",128,&self.plan.reg)?;
  if let Some(owner)=&self.owned{owner.live(self)?;}
  if let Some(r)=&self.roster{kept(&r.file,&cwd,".rv-roster-write-v1",240,&r.bytes)?;}
  if let Some((nonce,value))=&self.nonce{kept(nonce,&fresh.auth,".rv-lfs-instance-v1",65,value)?;}
  fresh.journal()
 }
 pub fn bind_nonce(&mut self,expected:&str)->Option<()>{
  if self.nonce.is_some()||expected.len()!=64||!hex(expected.as_bytes()){return None}
  let nonce=at(&self.held.auth,".rv-lfs-instance-v1",0).ok()?;
  if fdmid(&nonce)?!=self.plan.roid{return None}
  let raw=format!("{expected}\n").into_bytes();
  kept(&nonce,&self.held.auth,".rv-lfs-instance-v1",65,&raw)?;
  self.nonce=Some((nonce,raw));self.live()
 }
 pub fn bind_owned(&mut self, args:&[String])->Option<()>{
  if self.owned.is_some()||self.causal_lock.is_some(){return None}
  self.owned=Some(owned::Owned::take(self,args)?);self.live()
 }
 pub fn enter_owned(&self)->Option<Option<File>>{
  match &self.owned{Some(o)=>Some(Some(o.enter(self)?)),None=>Some(None)}
 }
 pub fn owned_ready(&self,port:u16)->Option<bool>{
  match &self.owned{Some(o)=>{o.ready(port)?;Some(true)},None=>Some(false)}
 }
 pub fn owner_alive(&self)->bool{self.owned.as_ref().is_none_or(owned::Owned::alive)}
 pub fn bind_causal_lock(&mut self)->Option<()>{
  if self.causal_lock.is_some(){return None}
  self.live()?;
  let lock=at(&self.held.ro,".rv-forge.lock",0).ok()?;
  if fdmid(&lock)?!=self.plan.roid||lock.metadata().ok()?.gid()!=self.held.ro.metadata().ok()?.gid(){return None}
  kept(&lock,&self.held.ro,".rv-forge.lock",0,b"")?;
  // Linux flock targets the same actual .29 lease inode, even on the RO alias.
  if unsafe{flock(lock.as_raw_fd(),2|4)}!=0{return None}
  self.causal_lock=Some(lock);self.live()
 }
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

#[path="../../docker_enrollment.rs"]
mod docker_enrollment;
