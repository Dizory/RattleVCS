// SPDX-License-Identifier: MIT
use crate::linux;
use std::{ffi::c_void,fs::{File,Permissions},io::{self,Read,Write,Seek},os::{fd::AsRawFd,unix::fs::{MetadataExt,PermissionsExt}},path::Path,process::Command};
#[cfg(target_arch="x86_64")]const MACHINE:u16=62;
#[cfg(target_arch="aarch64")]const MACHINE:u16=183;
#[link(name="crypto")]extern "C"{
 fn EVP_MD_CTX_new()->*mut c_void;fn EVP_MD_CTX_free(c:*mut c_void);fn EVP_sha256()->*const c_void;
 fn EVP_DigestInit_ex(c:*mut c_void,md:*const c_void,imp:*mut c_void)->i32;
 fn EVP_DigestUpdate(c:*mut c_void,b:*const c_void,n:usize)->i32;
 fn EVP_DigestFinal_ex(c:*mut c_void,out:*mut u8,n:*mut u32)->i32;
}
struct Sha(*mut c_void);
impl Sha{fn new()->io::Result<Self>{let p=unsafe{EVP_MD_CTX_new()};if p.is_null(){return Err(linux::invalid())}let s=Self(p);if unsafe{EVP_DigestInit_ex(p,EVP_sha256(),std::ptr::null_mut())}!=1{return Err(linux::invalid())}Ok(s)}
 fn update(&self,b:&[u8])->io::Result<()>{if unsafe{EVP_DigestUpdate(self.0,b.as_ptr().cast(),b.len())}!=1{Err(linux::invalid())}else{Ok(())}}
 fn end(&self)->io::Result<[u8;32]>{let mut b=[0;32];let mut n=0;if unsafe{EVP_DigestFinal_ex(self.0,b.as_mut_ptr(),&mut n)}!=1||n!=32{return Err(linux::invalid())}Ok(b)}}
impl Drop for Sha{fn drop(&mut self){unsafe{EVP_MD_CTX_free(self.0)}}}
/// Read and hash a pinned local release executable without running it. The
/// operator launch uses this independently; the supervisor's actual program
/// admission still repeats ELF/digest/sealed-memfd verification.
pub fn source_digest(path:&Path)->io::Result<[u8;32]>{
 let mut src=linux::secure_source(path)?;let first=src.metadata()?;
 let witness=|m:&std::fs::Metadata|(m.dev(),m.ino(),m.len(),m.uid(),m.gid(),m.mode(),m.nlink(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
 let mut head=[0u8;64];src.read_exact(&mut head)?;
 if &head[..6]!=b"\x7fELF\x02\x01"||u16::from_le_bytes([head[18],head[19]])!=MACHINE||!matches!(u16::from_le_bytes([head[16],head[17]]),2|3){return Err(linux::invalid())}
 let digest=Sha::new()?;digest.update(&head)?;let mut total=64u64;let mut b=[0u8;65536];
 loop{let n=src.read(&mut b)?;if n==0{break}total=total.checked_add(n as u64).filter(|x|*x<=first.len()).ok_or_else(linux::invalid)?;digest.update(&b[..n])?;}
 if total!=first.len()||witness(&first)!=witness(&src.metadata()?)||witness(&first)!=witness(&linux::secure_source(path)?.metadata()?){return Err(linux::invalid())}
 digest.end()
}
pub struct Pinned(File);
impl Pinned{
 pub fn new(path:&Path,expected:[u8;32])->io::Result<Self>{let mut src=linux::secure_source(path)?;let first=src.metadata()?;
  let stamp=|m:&std::fs::Metadata|(m.dev(),m.ino(),m.len(),m.uid(),m.mode(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
  let mut head=[0u8;64];src.read_exact(&mut head)?;
  if &head[..6]!=b"\x7fELF\x02\x01"||u16::from_le_bytes([head[18],head[19]])!=MACHINE||!matches!(u16::from_le_bytes([head[16],head[17]]),2|3){return Err(linux::invalid())}
  let mut dst=linux::memfd()?;let digest=Sha::new()?;digest.update(&head)?;dst.write_all(&head)?;
  let mut total=64u64;let mut b=[0u8;65536];loop{let n=src.read(&mut b)?;if n==0{break}total=total.checked_add(n as u64).filter(|x|*x<=first.len()).ok_or_else(linux::invalid)?;digest.update(&b[..n])?;dst.write_all(&b[..n])?;}
  if total!=first.len()||stamp(&first)!=stamp(&src.metadata()?)||digest.end()?!=expected{return Err(linux::invalid())}
  dst.set_permissions(Permissions::from_mode(0o500))?;dst.rewind()?;linux::seal(dst.as_raw_fd())?;Ok(Self(dst))
 }
 pub fn command(&self)->io::Result<Command>{linux::verify_seal(self.0.as_raw_fd())?;Ok(Command::new(format!("/proc/self/fd/{}",self.0.as_raw_fd())))}
}
