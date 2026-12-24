// SPDX-License-Identifier: MIT
//! Non-authorizing Linux inotify hints only. No DB, no shell, no sockets.
use std::{ffi::{c_int,c_char,CString},fs::File,io::{self,Read},
   os::fd::{AsRawFd,FromRawFd,RawFd}};
#[repr(C)]struct PollFd{fd:c_int,events:i16,revents:i16}
unsafe extern "C"{
 fn inotify_init1(flags:c_int)->c_int;
 fn inotify_add_watch(fd:c_int,pathname:*const c_char,mask:u32)->c_int;
 fn poll(p:*mut PollFd,n:usize,ms:c_int)->c_int;
}
const IN_DELETE:u32=0x200;
const IN_MOVED_FROM:u32=0x40;
const IN_DELETE_SELF:u32=0x400;
const IN_MOVE_SELF:u32=0x800;
const IN_IGNORED:u32=0x8000;
const IN_Q_OVERFLOW:u32=0x4000;
const IN_ONLYDIR:u32=0x01000000;
const EDGE:u32=IN_DELETE|IN_MOVED_FROM;
const LOST:u32=IN_MOVE_SELF|IN_DELETE_SELF|IN_IGNORED;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Signal{Closed,Due,Hint,Ignore}
pub struct Watch(File);
fn decode(mut data:&[u8])->Option<Signal>{
 let mut hint=false;
 while !data.is_empty(){
  if data.len()<16{return None}
  let mask=u32::from_ne_bytes(data[4..8].try_into().ok()?);
  let length=u32::from_ne_bytes(data[12..16].try_into().ok()?) as usize;
  let end=16usize.checked_add(length)?;
  if end>data.len(){return None}
  if mask&LOST!=0{return Some(Signal::Closed)}
  if mask&IN_Q_OVERFLOW!=0{hint=true}
  if mask&EDGE!=0&&length>0{
   let name=&data[16..end];if name.split(|b|*b==0).next()==Some(b"auth.sqlite3-journal"){hint=true}
  }
  data=&data[end..];
 }
 Some(if hint{Signal::Hint}else{Signal::Ignore})
}
impl Watch{
 pub fn open(dir:RawFd)->Option<Self>{
  let path=CString::new(format!("/proc/self/fd/{dir}")).ok()?;
  let fd=unsafe{inotify_init1(0o4000|0o2000000)};
  if fd<0{return None}
  let hold=unsafe{File::from_raw_fd(fd)};
  if unsafe{inotify_add_watch(fd,path.as_ptr(),IN_ONLYDIR|EDGE|IN_DELETE_SELF|IN_MOVE_SELF)}<0{return None}
  Some(Self(hold))
 }
 pub fn wait(&mut self,owner:RawFd,ms:i32)->Option<Signal>{
  if ms< -1{return None}
  let mut f=[PollFd{fd:self.0.as_raw_fd(),events:1,revents:0},PollFd{fd:owner,events:1,revents:0}];
  let code=unsafe{poll(f.as_mut_ptr(),f.len(),ms)};
  if code<0{return match io::Error::last_os_error().kind(){io::ErrorKind::Interrupted=>Some(Signal::Due),_=>None}}
  if code==0{return Some(Signal::Due)}
  if f[1].revents!=0||f[0].revents&(8|16|32)!=0{return Some(Signal::Closed)}
  if f[0].revents&1==0{return None}
  let mut buffer=[0u8;8192];
  match self.0.read(&mut buffer){
   Ok(0)=>None,
   Ok(n)=>decode(&buffer[..n]),
   Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::Interrupted)=>Some(Signal::Ignore),
   _=>None
  }
 }
}
#[cfg(test)] mod tests{
 use super::*;
 fn event(mask:u32,name:&[u8])->Vec<u8>{
  let mut b=vec![0;16];b[4..8].copy_from_slice(&mask.to_ne_bytes());
  b[12..16].copy_from_slice(&(name.len() as u32).to_ne_bytes());b.extend(name);b
 }
 #[test]fn exact_bounded_records(){
  assert_eq!(decode(&event(IN_DELETE,b"auth.sqlite3-journal\0")),Some(Signal::Hint));
  assert_eq!(decode(&event(IN_DELETE,b"auth.sqlite3-journal.other\0")),Some(Signal::Ignore));
  assert_eq!(decode(&event(IN_Q_OVERFLOW,b"")),Some(Signal::Hint));
  assert_eq!(decode(&event(IN_IGNORED,b"")),Some(Signal::Closed));
  let mut truncated=event(IN_DELETE,b"a\0");truncated.pop();assert_eq!(decode(&truncated),None);
 }
}
