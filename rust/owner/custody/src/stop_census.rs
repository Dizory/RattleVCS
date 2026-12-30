// SPDX-License-Identifier: MIT
//! Bounded, streaming, read-only census. The caller must fence ALL writers.
use crate::{core,files::{self,bad,Stamp}};
use std::{ffi::c_void,fs::File,io::{self,Read},os::unix::fs::MetadataExt,time::Instant};
use rv_kernel::ordinary_limits::{BRANCH_TRANSACTIONS, INDEXED_PACK, STORED_OBJECTS, STORED_BYTES};
// Detached or Application handback streams the immutable source and active
// stores. Account separately for the intent, terminal and possible retained
// loose ref for every transaction in the registered roster.
const TRANSACTIONS:usize=BRANCH_TRANSACTIONS as usize*crate::repository_limits::MAX_REPOSITORIES;
const LOOSE_REF_BYTES:usize=40+1; // hexadecimal SHA-1 object ID and newline
const RECEIPT_BYTES:usize=2*crate::browser_fork::RECEIPT_BYTES+1+LOOSE_REF_BYTES;
const MAX_NODES:usize=2*STORED_OBJECTS+4096+3*TRANSACTIONS;
const MAX_FILE:u64=INDEXED_PACK as u64;
const MAX_BYTES:u64=2*STORED_BYTES+32*1024*1024+(TRANSACTIONS*RECEIPT_BYTES) as u64;
extern "C" {
 fn EVP_MD_CTX_new()->*mut c_void;
 fn EVP_MD_CTX_free(ctx:*mut c_void);
 fn EVP_sha256()->*const c_void;
 fn EVP_DigestInit_ex(ctx:*mut c_void,md:*const c_void,engine:*mut c_void)->i32;
 fn EVP_DigestUpdate(ctx:*mut c_void,data:*const c_void,len:usize)->i32;
 fn EVP_DigestFinal_ex(ctx:*mut c_void,data:*mut u8,len:*mut u32)->i32;
}
pub(crate) struct Digest(*mut c_void);
impl Drop for Digest{fn drop(&mut self){unsafe{EVP_MD_CTX_free(self.0)}}}
impl Digest {
 pub(crate) fn new(domain:&[u8])->io::Result<Self>{
  let ctx=unsafe{EVP_MD_CTX_new()};if ctx.is_null(){return Err(bad());}
  let d=Self(ctx);if unsafe{EVP_DigestInit_ex(ctx,EVP_sha256(),std::ptr::null_mut())}!=1{return Err(bad());}
  d.add(domain)?;Ok(d)
 }
 pub(crate) fn add(&self,data:&[u8])->io::Result<()>{
  if unsafe{EVP_DigestUpdate(self.0,data.as_ptr().cast(),data.len())}!=1{Err(bad())}else{Ok(())}
 }
 fn value(&self,n:u64)->io::Result<()>{self.add(&n.to_be_bytes())}
 pub(crate) fn done(self)->io::Result<[u8;32]>{
  let mut result=[0;32];let mut len=0;
  if unsafe{EVP_DigestFinal_ex(self.0,result.as_mut_ptr(),&mut len)}!=1||len!=32{return Err(bad());}Ok(result)
 }
}
#[derive(Default)]
pub(crate) struct Budget{nodes:usize,bytes:u64}
fn visit(d:&Digest,f:&File,mid:u64,path:&str,gid:u32,identity:bool,b:&mut Budget,depth:usize,until:Instant)->io::Result<()>{
 core::time(until)?;
 if depth>16||path.len()>1024||b.nodes>=MAX_NODES{return Err(bad());}b.nodes+=1;
 let dir=f.metadata()?.is_dir();let m=files::owned(f,dir,mid)?;
 let stamp=Stamp::of(&m);let mode=m.mode()&0o7777;
 if m.gid()!=gid||(!dir&&!matches!(mode,0o400|0o600)){return Err(bad());}
 d.value(path.len() as u64)?;d.add(path.as_bytes())?;d.value(u64::from(dir))?;d.value(mode as u64)?;
 if identity{
  for v in [m.dev(),m.ino(),m.nlink(),m.uid() as u64,m.gid() as u64,m.ctime() as u64,m.ctime_nsec() as u64,m.mtime() as u64,m.mtime_nsec() as u64,m.len()]{d.value(v)?;}
 }
 if dir {
  let names=files::list(f,MAX_NODES-b.nodes)?;
  d.value(names.len() as u64)?;
  for name in &names{
   if name.is_empty()||name=="."||name==".."||!name.bytes().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'.'|b'-'|b'_')){return Err(bad());}
   let child=files::at(f,name,files::RD)?; let child_before=Stamp::of(&child.metadata()?);
   visit(d,&child,mid,&format!("{path}/{name}"),gid,identity,b,depth+1,until)?;
   let reopen=files::at(f,name,files::RD)?;
   if files::mount(&reopen)?!=mid||Stamp::of(&reopen.metadata()?)!=child_before{return Err(bad());}
  }
  if names!=files::list(f,MAX_NODES)?{return Err(bad());}
 }else{
  if m.len()>MAX_FILE||m.len()>MAX_BYTES-b.bytes{return Err(bad());}b.bytes+=m.len();d.value(m.len())?;
  let mut left=m.len();let mut reader=f;let mut buf=[0;65536];
  while left!=0{core::time(until)?;let n=left.min(buf.len() as u64) as usize; reader.read_exact(&mut buf[..n])?;d.add(&buf[..n])?;left-=n as u64;}
  if reader.read(&mut buf[..1])?!=0{return Err(bad());}
 }
 let after=files::owned(f,dir,mid)?;
 if Stamp::of(&after)!=stamp||after.mode()!=m.mode()||after.uid()!=m.uid()||after.gid()!=gid||after.nlink()!=m.nlink(){return Err(bad());}
 Ok(())
}
pub(crate) fn subtree(d:&Digest,root:&File,mid:u64,label:&str,identity:bool,b:&mut Budget,until:Instant)->io::Result<()>{
 visit(d,root,mid,label,root.metadata()?.gid(),identity,b,0,until)
}
#[cfg(test)]
#[path = "../../../test_scratch.rs"]
mod dirs;
#[cfg(test)]
mod tests{
 use super::*; use std::{path::{Path,PathBuf},os::unix::fs::{PermissionsExt,symlink},time::Duration};
 struct Temp(PathBuf);impl Temp{fn new()->Self{Self(dirs::scratch("stop-census"))}}
 impl Drop for Temp{fn drop(&mut self){let _=std::fs::remove_dir_all(&self.0);}}
 fn file(p:&Path,bytes:&[u8]){std::fs::write(p,bytes).unwrap();std::fs::set_permissions(p,std::fs::Permissions::from_mode(0o600)).unwrap();}
 fn hash(p:&Path,identity:bool)->io::Result<[u8;32]>{let f=files::bare_dir(p)?;let d=Digest::new(b"CENSUS\0")?;subtree(&d,&f,files::mount(&f)?,"root",identity,&mut Budget::default(),Instant::now()+Duration::from_secs(5))?;d.done()}
 #[test]fn stable_and_mutation(){let a=Temp::new();let p=a.0.join("x");file(&p,b"abc");let v=hash(&a.0,true).unwrap();assert_eq!(v,hash(&a.0,true).unwrap());file(&p,b"def");assert_ne!(v,hash(&a.0,true).unwrap());}
 #[test]fn content_vs_identity(){let a=Temp::new();let b=Temp::new();file(&a.0.join("x"),b"abc");file(&b.0.join("x"),b"abc");assert_eq!(hash(&a.0,false).unwrap(),hash(&b.0,false).unwrap());assert_ne!(hash(&a.0,true).unwrap(),hash(&b.0,true).unwrap());}
 #[test]fn refuses_symlinks_and_oversize(){let a=Temp::new();let p=a.0.join("x");file(&p,b"a");let q=a.0.join("y");symlink("x",&q).unwrap();assert!(hash(&a.0,true).is_err());std::fs::remove_file(&q).unwrap();std::fs::OpenOptions::new().write(true).open(p).unwrap().set_len(MAX_FILE+1).unwrap();assert!(hash(&a.0,true).is_err());}
 #[test]fn refuses_hardlinks(){let a=Temp::new();let p=a.0.join("x");file(&p,b"a");let q=a.0.join("y");std::fs::hard_link(&p,&q).unwrap();assert!(hash(&a.0,true).is_err());}

}
