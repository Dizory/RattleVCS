// SPDX-License-Identifier: MIT
//! Executable pin from the operator's release manifest, never a request.
//! Execute only this verified sealed snapshot; do not rely on an executable's pathname after hashing.
use std::{ffi::c_void,fs::{File,OpenOptions},io::{self,Read,Write,Seek},os::{fd::{AsRawFd,FromRawFd},unix::fs::{MetadataExt,OpenOptionsExt,PermissionsExt}},path::Path,process::Command};
type P=*mut c_void;
#[link(name="crypto")]unsafe extern "C"{
 fn EVP_Q_digest(ctx:P,algo:*const u8,props:*const u8,data:*const u8,n:usize,out:*mut u8,len:*mut usize)->i32;
 fn memfd_create(n:*const u8,flags:u32)->i32;fn fcntl(fd:i32,cmd:i32,...)->i32;fn geteuid()->u32;
}
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"native worker release pin denied")}
#[cfg(target_arch="x86_64")]const NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")]const NOFOLLOW:i32=0o100000;
#[cfg(target_arch="x86_64")]const MACHINE:u16=62;
#[cfg(target_arch="aarch64")]const MACHINE:u16=183;
pub struct Program(File);
impl Program{
 pub fn from_operator(path:&Path,pin:[u8;32])->io::Result<Self>{
  if !path.is_absolute()||path.canonicalize()?!=path{return Err(bad())}
  let mut src=OpenOptions::new().read(true).custom_flags(NOFOLLOW|0o4000).open(path)?;let m=src.metadata()?;
  if !m.is_file()||m.nlink()!=1||!matches!(m.uid(),0) && m.uid()!=unsafe{geteuid()} ||m.mode()&0o022!=0||m.mode()&0o111==0||!(64..=8*1024*1024).contains(&m.len()){return Err(bad())}
  let mut buf=Vec::new();(&mut src).take(8*1024*1024+1).read_to_end(&mut buf)?;
  if buf.len()as u64!=m.len()||buf.get(..6)!=Some(b"\x7fELF\x02\x01")||buf.get(18..20)!=Some(&MACHINE.to_le_bytes()){return Err(bad())}
  let mut digest=[0u8;32];let mut len=0;let nil=std::ptr::null_mut();
  if unsafe{EVP_Q_digest(nil,b"SHA256\0".as_ptr(),std::ptr::null(),buf.as_ptr(),buf.len(),digest.as_mut_ptr(),&mut len)}!=1||len!=32||digest!=pin{return Err(bad())}
  let fd=unsafe{memfd_create(b"rv-pinned-collab\0".as_ptr(),1|2)};if fd<0{return Err(io::Error::last_os_error())}
  let mut f=unsafe{File::from_raw_fd(fd)};f.write_all(&buf)?;f.rewind()?;f.set_permissions(std::fs::Permissions::from_mode(0o500))?;
  if unsafe{fcntl(fd,1033,15)}<0||unsafe{fcntl(fd,1034)}!=15{return Err(bad())}Ok(Self(f))
 }
 pub fn command(&self)->io::Result<Command>{
  let fd=self.0.as_raw_fd();if unsafe{fcntl(fd,1034)}!=15{return Err(bad())}
  Ok(Command::new(format!("/proc/self/fd/{fd}")))
 }
}
