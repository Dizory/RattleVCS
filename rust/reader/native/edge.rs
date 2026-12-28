// SPDX-License-Identifier: MIT
//! Operator-bound read-only view of actual public .29 storage layout.
use super::{slug_ok,storage,CRYPTO_memcmp};
mod pack_read_gate;
mod owned_read;
enum Packed{Offline(pack_read_gate::Grant),Owned(owned_read::Grant)}
pub enum Guard{Offline(pack_read_gate::Guard),Owned(owned_read::Guard)}
use std::{fs::{File,Metadata,OpenOptions},io::{self,Read},os::unix::{fs::{MetadataExt,OpenOptionsExt},io::AsRawFd}};
unsafe extern "C" {fn geteuid()->u32;}
// Native Rust comparison only. Both target UAPI layouts preserve all three guards.
#[cfg(all(target_os="linux",target_arch="x86_64"))]
const FLAGS:i32=0o400000|0o4000|0o2000000;
#[cfg(all(target_os="linux",target_arch="aarch64"))]
const FLAGS:i32=0o100000|0o4000|0o2000000;
#[cfg(all(target_os="linux",target_arch="x86_64"))]
const DIR:i32=0o200000;
#[cfg(all(target_os="linux",target_arch="aarch64"))]
const DIR:i32=0o40000;
const MAX_DB:u64=64*1024*1024;
#[derive(PartialEq,Eq)]
struct DatabaseId{identity:(u64,u64),mount:u64}

// A second data descriptor would risk releasing this process's SQLite
// POSIX locks when it closes. The VFS owns the database descriptor.
// lstat (symlink_metadata) is metadata-only, with its leaf anchored to an
// already pinned directory. has_ro proves no child mount shadows the leaf.
fn sqlite_metadata(dir:&File,name:&str)->io::Result<Metadata>{
 std::fs::symlink_metadata(format!("/proc/self/fd/{}/{}",dir.as_raw_fd(),name))
}
fn sqlite_regular(stat:&Metadata,mid:u64,min:u64,cap:u64)->Option<DatabaseId>{
 if !stat.is_file()||stat.mode()&0o7777!=0o600||stat.nlink()!=1||
    stat.uid()!=unsafe{geteuid()}||stat.len()<min||stat.len()>cap{return None}
 Some(DatabaseId{identity:(stat.dev(),stat.ino()),mount:mid})
}

fn mount(file:&File)->Option<u64>{
 let mut text=String::new();
 File::open(format!("/proc/self/fdinfo/{}",file.as_raw_fd())).ok()?.take(4096).read_to_string(&mut text).ok()?;
 text.lines().find_map(|line|line.strip_prefix("mnt_id:")).and_then(|value|value.trim().parse().ok())
}

fn mode(file:&File,kind:i32,required:u32)->Option<Metadata>{
 let m=file.metadata().ok()?;
 if m.uid()!=unsafe{geteuid()}||m.mode()&0o7777!=required{return None}
 if kind==DIR&&!m.is_dir()||kind!=DIR&&(!m.is_file()||m.nlink()!=1){return None}
 Some(m)
}
fn open(path:&str,kind:i32)->io::Result<File>{OpenOptions::new().read(true).custom_flags(FLAGS|kind).open(path)}
fn at(dir:&File,name:&str,kind:i32)->io::Result<File>{open(&format!("/proc/self/fd/{}/{}",dir.as_raw_fd(),name),kind)}
fn directory(file:&File,mid:u64)->Option<()>{
 mode(file,DIR,0o700)?;
 (mount(file)?==mid).then_some(())
}
fn file_meta(file:&File,mid:u64,cap:u64)->Option<Metadata>{
 let m=mode(file,0,0o600)?;
 (mount(file)?==mid&&m.len()<=cap).then_some(m)
}
fn bytes(file:&File,mid:u64,cap:usize)->Option<Vec<u8>>{
 let m=file_meta(file,mid,cap as u64)?;
 let mut buf=Vec::new();
 file.take((cap+1) as u64).read_to_end(&mut buf).ok()?;
 let after=file_meta(file,mid,cap as u64)?;
 (buf.len() as u64==m.len()&&m.len()==after.len()&&m.mtime()==after.mtime()&&m.mtime_nsec()==after.mtime_nsec()).then_some(buf)
}
fn id(file:&File)->Option<(u64,u64)>{
 let m=file.metadata().ok()?;Some((m.dev(),m.ino()))
}
fn same(a:&File,b:&File)->Option<()>{(id(a)?==id(b)?&&mount(a)?==mount(b)?).then_some(())}
fn has_ro(root:&str,mid:u64)->Option<()>{
 let mut text=String::new();
 File::open("/proc/self/mountinfo").ok()?.take(1048577).read_to_string(&mut text).ok()?;
 if text.len()>1048576{return None}
 let target=mid.to_string();
 let slash=format!("{}/",root);
 let mut found=false;
 for line in text.lines(){
  let fields:Vec<&str>=line.split_ascii_whitespace().collect();
  if fields.len()<8{return None}
  if fields[0]!=target{
   // No mount (including a bind of the SAME inode) can shadow any
   // file under the enrolled view. The safe ASCII root is literal in
   // mountinfo; special chars in descendants cannot hide this prefix.
   if fields[4]==root||fields[4].starts_with(&slash){return None}
   continue
  }
  if found||fields[4]!=root||!fields[5].split(',').any(|x|x=="ro"){return None}
  found=true;
 }
 found.then_some(())
}

fn distinct(root:&str,mid:u64,trust:&std::path::Path,tid:u64)->Option<()>{
 let mut text=String::new();
 File::open("/proc/self/mountinfo").ok()?.take(1048577).read_to_string(&mut text).ok()?;
 if text.len()>1048576{return None}
 let data_id=mid.to_string();let trust_id=tid.to_string();
 let wanted=|id:&str|{
  text.lines().find(|line|line.split_ascii_whitespace().next()==Some(id))
   .map(|line|line.split_ascii_whitespace().collect::<Vec<&str>>())
 };
 let data=wanted(&data_id)?;let operator=wanted(&trust_id)?;
 if data.len()<8||operator.len()<8||data[4]!=root{return None}
 if data[2]==operator[2]{
  // Compare actual backing mount paths, not only the two visible names.
  let dr=std::path::Path::new(data[3]);let tr=std::path::Path::new(operator[3]);let tm=std::path::Path::new(operator[4]);
  for value in [data[3],operator[3],operator[4]]{
   if value!="/"&&!safe_path(value){return None}
  }
  let logical=trust.strip_prefix(tm).ok()?;
  let physical=tr.join(logical);
  if physical.starts_with(dr)||dr.starts_with(&physical){return None}
 }
 Some(())
}

fn key(file:&File,mid:u64)->Option<[u8;64]>{
 let raw=bytes(file,mid,65)?;
 if raw.len()!=65||raw[64]!=b'\n'||!hex(&raw[..64]){return None}
 raw[..64].try_into().ok()
}
fn hex(raw:&[u8])->bool{raw.iter().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(b))}
fn decimal(raw:&str)->Option<u64>{
 if raw.is_empty()||!raw.bytes().all(|b|b.is_ascii_digit()){return None}
 raw.parse().ok()
}
fn parse_id(raw:&str)->Option<(u64,u64)>{
 let (a,b)=raw.split_once(':')?;Some((decimal(a)?,decimal(b)?))
}
fn safe_path(root:&str)->bool{
 root.len()>1&&root.len()<=3072&&root.starts_with('/')&&
 root[1..].split('/').all(|x|!x.is_empty()&&x!="."&&x!=".."&&
 x.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'.'|b'+'|b'-')))
}
struct Plan{slug:String,root:String,mid:u64,ids:Vec<(u64,u64)>,registration:Vec<u8>}
impl Plan{
 fn parse(raw:&[u8],slug:&str)->Option<Self>{
  let mut lines=std::str::from_utf8(raw).ok()?.strip_suffix('\n')?.split('\n');
  if lines.next()!=Some("RATTLE-FORGE029-RO-ENROLLMENT-V1")||lines.next()!=Some(slug)||!slug_ok(slug.as_bytes()){return None}
  let root=lines.next()?.to_string();if !safe_path(&root){return None}
  let mid=decimal(lines.next()?)?;
  let mut ids=Vec::new();
  for _ in 0..5{ids.push(parse_id(lines.next()?)?)}
  let registration=lines.next()?.as_bytes().to_vec();
  if !registration.starts_with(format!("{}:",slug).as_bytes())||registration.len()!=slug.len()+65||!hex(&registration[slug.len()+1..])
     ||lines.next().is_some(){return None}
  Some(Self{slug:slug.to_string(),root,mid,ids,registration})
 }
}

struct Live{root:File,auth:File,db:DatabaseId,repos:File,repo:File}
impl Live{
 fn open(plan:&Plan)->Option<Self>{
  if std::fs::canonicalize(&plan.root).ok()?.to_str()?!=plan.root{return None}
  let root=open(&plan.root,DIR).ok()?;directory(&root,plan.mid)?;has_ro(&plan.root,plan.mid)?;
  let auth=at(&root,"auth",DIR).ok()?;directory(&auth,plan.mid)?;
  let repos=at(&root,"repos",DIR).ok()?;directory(&repos,plan.mid)?;
  let repo=at(&repos,&format!("{}.git",plan.slug),DIR).ok()?;directory(&repo,plan.mid)?;
  let db=sqlite_regular(&sqlite_metadata(&auth,"auth.sqlite3").ok()?,plan.mid,100,MAX_DB)?;
  let actual=[id(&root)?,id(&auth)?,db.identity,id(&repos)?,id(&repo)?];
  for (found,expected) in actual.into_iter().zip(&plan.ids){if found!=*expected{return None}}
  for name in ["auth.sqlite3-wal","auth.sqlite3-shm"]{
   match sqlite_metadata(&auth,name){Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return None}
  }
  match sqlite_metadata(&auth,"auth.sqlite3-journal"){
   Ok(st)=>{sqlite_regular(&st,plan.mid,0,MAX_DB)?;},
   Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
   _=>return None,
  }
  let reg=at(&repo,".rv-forge-registration",0).ok()?;
  if bytes(&reg,plan.mid,128)?!=plan.registration{return None}
  has_ro(&plan.root,plan.mid)?;
  Some(Self{root,auth,db,repos,repo})
 }
 fn same(&self,other:&Self)->Option<()>{
  if self.db!=other.db{return None}
  for (a,b) in [(&self.root,&other.root),(&self.auth,&other.auth),(&self.repos,&other.repos),(&self.repo,&other.repo)]{same(a,b)?;}
  Some(())
 }
}

#[allow(dead_code)]
#[path="../../authority_policy.rs"] mod authority_policy;
pub fn canonical_authority(value:&str)->bool{authority_policy::canonical(value)}

pub struct Fence{
 cwd:File,key_file:File,manifest_file:File,manifest_bytes:Vec<u8>,plan:Plan,held:Live,repo:storage::Repo,
 packed:Option<Packed>,secret:[u8;64],pub slug:String,pub host:String,pub origin:String,pub db_name:Vec<u8>
}
impl Fence{
 pub fn start(slug:&str,host:&str,owner:Option<(&str,&[String])>)->Option<Self>{
  if !canonical_authority(host){return None}
  let cwd=open(".",DIR).ok()?;let mid=mount(&cwd)?;directory(&cwd,mid)?;
  let manifest_file=at(&cwd,".rv-cutover-enrollment",0).ok()?;
  let manifest_bytes=bytes(&manifest_file,mid,4096)?;
  let bound=docker_enrollment::resolve(&manifest_bytes,&std::fs::canonicalize(".").ok()?)?;
  let plan=Plan::parse(&bound,slug)?;
  // The operator control directory and mounted data must be disjoint trees.
  let trust=std::fs::canonicalize(".").ok()?;
  let data=std::path::Path::new(&plan.root);
  if trust.starts_with(data)||data.starts_with(&trust){return None}
  distinct(&plan.root,plan.mid,&trust,mid)?;
  let held=Live::open(&plan)?;
  let key_file=at(&cwd,".rv-edge-key",0).ok()?;let secret=key(&key_file,mid)?;
  let repo=storage::Repo::registered(held.repo.try_clone().ok()?,&plan.registration)?;
  let mut db_name=format!("{}/auth/auth.sqlite3",plan.root).into_bytes();db_name.push(0);
  let packed=if let Some((nonce,args))=owner{
   match sqlite_metadata(&cwd,".rv-packed-read-enrollment"){
    Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return None
   }
   Some(Packed::Owned(owned_read::Grant::take(&plan,&held,args,nonce)?))
  }else{pack_read_gate::Grant::load(&cwd,&plan,&held)?.map(Packed::Offline)};
  let out=Self{cwd,key_file,manifest_file,manifest_bytes,plan,held,repo,packed,secret,
   slug:slug.to_string(),host:host.to_string(),origin:format!("https://{}",host),db_name};
  out.live()?;Some(out)
 }
 fn checked_mount(&self)->Option<Live>{
  let cwd=open(".",DIR).ok()?;let mid=mount(&cwd)?;directory(&cwd,mid)?;same(&self.cwd,&cwd)?;
  let mf=at(&cwd,".rv-cutover-enrollment",0).ok()?;same(&self.manifest_file,&mf)?;
  if bytes(&mf,mid,4096)?!=self.manifest_bytes{return None}
  let k=at(&cwd,".rv-edge-key",0).ok()?;same(&self.key_file,&k)?;
  if !self.matches(&key(&k,mid)?){return None}
  let state=Live::open(&self.plan)?;self.held.same(&state)?;
  if let Some(Packed::Owned(owner))=&self.packed{owner.live(&self.plan,&state)?;}
  Some(state)
 }
 // Private registration bytes already validated by checked_mount;
 // graph caller freshly checks registered root and actual shared gate.
 pub(super) fn git_registration(&self)->&[u8]{&self.plan.registration}
 pub fn current_repo(&self)->Option<storage::Repo>{
  let frame=self.checked_mount()?;
  let repo=storage::Repo::registered(frame.repo,&self.plan.registration)?;
  self.repo.same_registered(&repo)?;Some(repo)
 }
 pub fn live(&self)->Option<()>{self.current_repo().map(|_|())}
 pub fn has_packed(&self)->bool{self.packed.is_some()}
 pub fn owner_alive(&self)->bool{match &self.packed{Some(Packed::Owned(own))=>own.alive(),_=>true}}
 pub fn announce_owner(&self,port:u16)->Option<bool>{match &self.packed{Some(Packed::Owned(own))=>{own.ready(port)?;Some(true)},_=>Some(false)}}
 pub fn read_gate(&self)->Option<Option<Guard>>{
  match &self.packed{
   Some(Packed::Offline(grant))=>Some(Some(Guard::Offline(grant.enter(&self.cwd,&self.plan,&self.checked_mount()?)?))),
   Some(Packed::Owned(grant))=>Some(Some(Guard::Owned(grant.enter(&self.plan,&self.checked_mount()?)?))),
   None=>Some(None),
  }
 }
 pub fn same_gate(&self,guard:Option<&Guard>)->Option<()>{
  match (&self.packed,guard){
   (Some(Packed::Offline(grant)),Some(Guard::Offline(hold)))=>grant.still(&self.cwd,&self.plan,&self.checked_mount()?,hold),
   (Some(Packed::Owned(grant)),Some(Guard::Owned(hold)))=>grant.still(&self.plan,&self.checked_mount()?,hold),
   (None,None)=>Some(()),
   _=>None,
  }
 }
 pub fn matches(&self,supplied:&[u8])->bool{
  supplied.len()==self.secret.len()&&unsafe{CRYPTO_memcmp(self.secret.as_ptr(),supplied.as_ptr(),self.secret.len())}==0
 }
}

#[path="../../docker_enrollment.rs"]
mod docker_enrollment;
