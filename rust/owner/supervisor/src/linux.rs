// SPDX-License-Identifier: MIT
use std::{ffi::{c_void,CString,OsStr},fs::{File,Metadata},io,os::{fd::{AsRawFd,FromRawFd,RawFd},unix::{ffi::OsStrExt,fs::MetadataExt}},path::{Path,Component},sync::atomic::{AtomicBool,Ordering}};
const O_CLOEXEC:i32=0o2000000;const O_NONBLOCK:i32=0o4000;
#[cfg(target_arch="x86_64")]const O_NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")]const O_NOFOLLOW:i32=0o100000;
#[cfg(target_arch="x86_64")]const O_DIRECTORY:i32=0o200000;
#[cfg(target_arch="aarch64")]const O_DIRECTORY:i32=0o040000;
const F_DUPFD_CLOEXEC:i32=1030;const F_ADD_SEALS:i32=1033;const F_GET_SEALS:i32=1034;const ALL_SEALS:i32=15;
const PR_SET_PDEATHSIG:i32=1;const PR_SET_NO_NEW_PRIVS:i32=38;
pub const SIGTERM:i32=15;pub const SIGKILL:i32=9;const SIGINT:i32=2;const SIGHUP:i32=1;
pub static STOP:AtomicBool=AtomicBool::new(false);
#[repr(C)]struct UCred{pid:i32,uid:u32,gid:u32}
#[repr(C,align(8))]struct SigInfo([u64;16]);
extern "C"{
 fn openat(d:i32,path:*const std::os::raw::c_char,flags:i32,...)->i32;
 fn memfd_create(name:*const std::os::raw::c_char,flags:u32)->i32;
 fn fcntl(fd:i32,cmd:i32,...)->i32;fn dup2(a:i32,b:i32)->i32;
 fn getpid()->i32;fn getppid()->i32;fn getuid()->u32;fn geteuid()->u32;fn getgid()->u32;fn getegid()->u32;
 fn prctl(option:i32,...)->i32;fn setpgid(pid:i32,pgid:i32)->i32;fn kill(pid:i32,sig:i32)->i32;
 fn signal(sig:i32,handler:usize)->usize;
 fn waitid(which:i32,pid:u32,info:*mut c_void,options:i32)->i32;
 fn getsockopt(fd:i32,level:i32,name:i32,out:*mut c_void,len:*mut u32)->i32;
}
pub fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid owner supervisor contract")}
fn cvt(n:i32)->io::Result<i32>{if n<0{Err(io::Error::last_os_error())}else{Ok(n)}}
pub fn uid()->u32{unsafe{geteuid()}}
pub fn pid()->i32{unsafe{getpid()}}
extern "C" fn stop(_:i32){STOP.store(true,Ordering::SeqCst);}
pub fn initialize()->io::Result<()>{unsafe{
 // A root or set-ID service launcher does not satisfy this contract.
 if geteuid()==0||geteuid()!=getuid()||getegid()!=getgid(){return Err(invalid())}
 cvt(prctl(PR_SET_NO_NEW_PRIVS,1usize,0usize,0usize,0usize))?;
 for sig in [SIGTERM,SIGINT,SIGHUP]{if signal(sig,stop as usize)==usize::MAX{return Err(io::Error::last_os_error())}}
 }Ok(())}
pub fn stopped()->bool{STOP.load(Ordering::SeqCst)}
fn open_leaf(dir:RawFd,n:&OsStr,flags:i32)->io::Result<File>{
 let b=n.as_bytes();if b.is_empty()||b.len()>255||b.contains(&b'/')||b==b"."||b==b".."{return Err(invalid())}
 let c=CString::new(b).map_err(|_|invalid())?;let fd=cvt(unsafe{openat(dir,c.as_ptr(),flags|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK)})?;
 Ok(unsafe{File::from_raw_fd(fd)})
}
fn trusted_release_owner(owner:u32,current:u32,mode:u32,links:u64)->bool{(owner==0||owner==current)&&mode&0o7022==0&&mode&0o111!=0&&links==1}
fn directory(m:&Metadata)->bool{m.is_dir()&&(m.uid()==0||m.uid()==uid())&&(m.mode()&0o022==0||m.uid()==0&&m.mode()&0o1000!=0)}
pub fn secure_source(p:&Path)->io::Result<File>{
 if !p.is_absolute()||p.as_os_str().as_bytes().len()>1024||p.canonicalize()?!=p{return Err(invalid())}
 let mut dir=File::open("/")?;let mut parts=p.components().peekable();if parts.next()!=Some(Component::RootDir){return Err(invalid())}
 while let Some(c)=parts.next(){let Component::Normal(name)=c else{return Err(invalid())};if parts.peek().is_none(){let f=open_leaf(dir.as_raw_fd(),name,0)?;let m=f.metadata()?;
  if !m.is_file()||!trusted_release_owner(m.uid(),uid(),m.mode(),m.nlink())||!(64..=64*1024*1024).contains(&m.len()){return Err(invalid())}return Ok(f)
 }dir=open_leaf(dir.as_raw_fd(),name,O_DIRECTORY)?;if !directory(&dir.metadata()?){return Err(invalid())}}
 Err(invalid())
}
pub fn high_fd(fd:RawFd)->io::Result<File>{Ok(unsafe{File::from_raw_fd(cvt(fcntl(fd,F_DUPFD_CLOEXEC,200))?)})}
pub fn memfd()->io::Result<File>{let f=unsafe{File::from_raw_fd(cvt(memfd_create(b"rv-supervised-owner\0".as_ptr().cast(),3))?)};high_fd(f.as_raw_fd())}
pub fn seal(fd:RawFd)->io::Result<()>{cvt(unsafe{fcntl(fd,F_ADD_SEALS,ALL_SEALS)})?;verify_seal(fd)}
pub fn verify_seal(fd:RawFd)->io::Result<()>{if unsafe{fcntl(fd,F_GET_SEALS)}!=ALL_SEALS{Err(invalid())}else{Ok(())}}
pub fn peer_is_self(s:RawFd)->io::Result<()>{let mut c=UCred{pid:0,uid:0,gid:0};let mut n=std::mem::size_of::<UCred>() as u32;
 cvt(unsafe{getsockopt(s,1,17,(&mut c as *mut UCred).cast(),&mut n)})?;
 if n as usize!=std::mem::size_of::<UCred>()||c.pid!=pid()||c.uid!=uid()||c.gid!=unsafe{getegid()}{return Err(invalid())}Ok(())
}
/// A host listener opened by the system service manager is outside the
/// container PID namespace. Never accept another in-namespace process.
pub fn peer_is_operator(s:RawFd)->io::Result<()>{
 let mut c=UCred{pid:-1,uid:u32::MAX,gid:u32::MAX};let mut n=std::mem::size_of::<UCred>() as u32;
 cvt(unsafe{getsockopt(s,1,17,(&mut c as *mut UCred).cast(),&mut n)})?;
 if n as usize!=std::mem::size_of::<UCred>()||c.pid!=0||c.uid!=0||c.gid!=0{return Err(invalid())}
 Ok(())
}
/// Only async-signal-safe syscalls after fork. Source descriptors are >=200 and CLOEXEC.
pub fn child_group(parent:i32)->io::Result<()>{unsafe{
 cvt(setpgid(0,0))?;cvt(prctl(PR_SET_PDEATHSIG,SIGTERM as usize,0usize,0usize,0usize))?;
 if getppid()!=parent{return Err(io::Error::from_raw_os_error(1))}}Ok(())}
pub fn nonblocking(fd:RawFd)->io::Result<()>{unsafe{let old=cvt(fcntl(fd,3))?;cvt(fcntl(fd,4,old|O_NONBLOCK))?;}Ok(())}
pub fn child_setup(parent:i32,listen:RawFd,status:RawFd)->io::Result<()>{child_group(parent)?;unsafe{cvt(dup2(listen,198))?;cvt(dup2(status,199))?;
 }Ok(())}
/// WNOWAIT leaves the leader PID reserved until the group has been handled.
pub fn exited(pid:u32)->io::Result<bool>{let mut inf=SigInfo([0;16]);loop {
 let r=unsafe{waitid(1,pid,(&mut inf as *mut SigInfo).cast(),4|1|0x01000000)};
 if r==0{return Ok((inf.0[0] as u32)!=0)}
 let e=io::Error::last_os_error();if e.kind()!=io::ErrorKind::Interrupted{return Err(e)}
}}
pub fn group_signal(id:u32,sig:i32){if id>1&&id<=i32::MAX as u32{unsafe{kill(-(id as i32),sig);kill(id as i32,sig);}}}

#[cfg(test)]mod tests{use super::*;
 #[test]fn release_owner_policy(){for owner in [0,65532]{assert!(trusted_release_owner(owner,65532,0o755,1));assert!(trusted_release_owner(owner,65532,0o500,1));assert!(!trusted_release_owner(owner,65532,0o775,1));assert!(!trusted_release_owner(owner,65532,0o757,1));assert!(!trusted_release_owner(owner,65532,0o4755,1));assert!(!trusted_release_owner(owner,65532,0o2755,1));assert!(!trusted_release_owner(owner,65532,0o644,1));assert!(!trusted_release_owner(owner,65532,0o755,2));}assert!(!trusted_release_owner(1000,65532,0o755,1));}
}
