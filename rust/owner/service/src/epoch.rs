// SPDX-License-Identifier: MIT
//! Opt-in private socket activation for bounded epochs. Not an HTTP protocol.
//! Every epoch performs the normal cold owner/ACL admission. The listen socket
//! may survive a clean rollover; lease or transaction uncertainty never does.
mod idle;
use std::{io::{self,Read,Write},net::{Ipv4Addr,Shutdown,SocketAddr,TcpListener},
 os::{fd::{AsRawFd,FromRawFd},unix::net::UnixStream},time::{Duration,Instant}};
const LISTEN:i32=198;const CONTROL:i32=199;
#[repr(C)]struct Cred{pid:i32,uid:u32,gid:u32}
unsafe extern "C"{fn getsockopt(fd:i32,level:i32,name:i32,out:*mut std::ffi::c_void,len:*mut u32)->i32;
 fn recv(fd:i32,buf:*mut std::ffi::c_void,len:usize,flags:i32)->isize;
 fn fcntl(fd:i32,cmd:i32,...)->i32;fn getppid()->i32;fn geteuid()->u32;fn getegid()->u32;}
fn bad()->io::Error{io::Error::other("supervised owner epoch refused")}
fn scalar(fd:i32,name:i32)->io::Result<i32>{let mut n=0i32;let mut size=4;
 if unsafe{getsockopt(fd,1,name,(&mut n as *mut i32).cast(),&mut size)}!=0||size!=4{return Err(bad())}Ok(n)}
fn secure(fd:i32)->io::Result<()>{let f=unsafe{fcntl(fd,1)};if f<0||unsafe{fcntl(fd,2,f|1)}!=0||unsafe{fcntl(fd,1)}&1!=1{return Err(bad())}Ok(())}
fn remaining(until:Instant)->io::Result<Duration>{until.checked_duration_since(Instant::now()).filter(|d|!d.is_zero()).ok_or_else(bad)}
// RVS1 is an authenticated one-shot stop on the existing parent-owned socket.
// Partial input suspends request admission, not merely after full decoding.
// A half-close proves exactly one frame; trailing bytes/early EOF fail closed.
const STOP_FRAME_TIMEOUT:Duration=Duration::from_secs(2);
const MSG_DONTWAIT:i32=0x40; // Linux UAPI on x86_64 and aarch64.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]pub enum StopPoll{Continue,Pending,Stop}
#[derive(Default)]struct StopState{used:usize,deadline:Option<Instant>,done:bool}
impl StopState{
 fn check(&self,now:Instant)->io::Result<()>{
  if self.deadline.is_some_and(|end|now>=end){Err(bad())}else{Ok(())}
 }
 fn feed(&mut self,bytes:&[u8],nonce:&[u8;32],now:Instant)->io::Result<()>{
  self.check(now)?;
  if bytes.is_empty()||self.done||bytes.len()>36-self.used{return Err(bad())}
  if self.deadline.is_none(){self.deadline=Some(now+STOP_FRAME_TIMEOUT)}
  for &b in bytes{
   let expected=if self.used<4{b"RVS1"[self.used]}else{nonce[self.used-4]};
   if b!=expected{return Err(bad())}self.used+=1
  }Ok(())
 }
 fn eof(&mut self,now:Instant)->io::Result<StopPoll>{
  self.check(now)?;
  if self.used!=36||self.done{return Err(bad())}
  self.done=true;self.deadline=None;Ok(StopPoll::Stop)
 }
 fn poll(&mut self,channel:&UnixStream,nonce:&[u8;32])->io::Result<StopPoll>{
  if self.done{return Ok(StopPoll::Stop)}
  loop{
   self.check(Instant::now())?;
   let mut b=[0u8;37];
   // Per-call flag: outbound ready/done retains its existing blocking timeout.
   let n=unsafe{recv(channel.as_raw_fd(),b.as_mut_ptr().cast(),b.len(),MSG_DONTWAIT)};
   if n>0{self.feed(&b[..n as usize],nonce,Instant::now())?;}
   else if n==0{return self.eof(Instant::now())}
   else{
    let e=io::Error::last_os_error();match e.kind(){
     io::ErrorKind::Interrupted=>continue,
     io::ErrorKind::WouldBlock=>return Ok(if self.used==0{StopPoll::Continue}else{StopPoll::Pending}),
     _=>return Err(e)
    }
   }
  }
 }
}
pub struct Epoch{listener:Option<TcpListener>,channel:UnixStream,nonce:[u8;32],announced:bool,verified_stop:bool,stop:StopState}
impl Drop for Epoch{fn drop(&mut self){self.nonce.fill(0)}}
impl Epoch{
 pub fn open(port:u16,verified_stop:bool)->io::Result<Self>{
  if port==0||unsafe{geteuid()}==0{return Err(bad())}
  // Do not hand either borrowed descriptor to an agent, web UI or tool.
  secure(LISTEN)?;secure(CONTROL)?;
  if scalar(LISTEN,39)?!=2||scalar(LISTEN,3)?!=1||scalar(LISTEN,30)?!=1||
     scalar(CONTROL,39)?!=1||scalar(CONTROL,3)?!=1||scalar(CONTROL,30)?!=0{return Err(bad())}
  let mut c=Cred{pid:0,uid:0,gid:0};let mut n=std::mem::size_of::<Cred>()as u32;
  if unsafe{getsockopt(CONTROL,1,17,(&mut c as *mut Cred).cast(),&mut n)}!=0||n!=12||c.pid!=unsafe{getppid()}||c.pid<=0||
    c.uid!=unsafe{geteuid()}||c.gid!=unsafe{getegid()}{return Err(bad())}
  let listener=unsafe{TcpListener::from_raw_fd(LISTEN)};
  let channel=unsafe{UnixStream::from_raw_fd(CONTROL)};
  if listener.local_addr()?!=SocketAddr::from((Ipv4Addr::LOCALHOST,port)){return Err(bad())}
  channel.peer_addr()?;let mut v=Self{listener:Some(listener),channel,nonce:[0;32],announced:false,verified_stop,stop:StopState::default()};
  let mut frame=[0;36];let mut k=0;let end=Instant::now()+Duration::from_secs(2);
  while k<36{v.channel.set_read_timeout(Some(remaining(end)?))?;let n=v.channel.read(&mut frame[k..])?;if n==0{return Err(bad())}k+=n}
  if frame[..4]!=*b"RVE1"||frame[4..].iter().all(|b|*b==0){return Err(bad())}v.nonce.copy_from_slice(&frame[4..]);frame.fill(0);Ok(v)
 }
 pub fn listener(&mut self)->io::Result<TcpListener>{self.listener.take().ok_or_else(bad)}
 fn send(&mut self,tag:&[u8;4])->io::Result<()>{let mut f=[0;36];f[..4].copy_from_slice(tag);f[4..].copy_from_slice(&self.nonce);
  let mut k=0;let end=Instant::now()+Duration::from_secs(2);while k<36{self.channel.set_write_timeout(Some(remaining(end)?))?;
  let n=self.channel.write(&f[k..])?;if n==0{return Err(bad())}k+=n}f.fill(0);Ok(())}
 pub fn ready(&mut self)->io::Result<()>{if self.announced||self.listener.is_some(){return Err(bad())}self.send(b"RVR1")?;self.announced=true;Ok(())}
 // Even a natural rollover in this opt-in mode must prove full retained
 // ordinary receipt completeness before reporting a clean local handback.
 pub fn verified_stop_enabled(&self)->bool{self.verified_stop}
 pub fn poll_stop(&mut self)->io::Result<StopPoll>{
  if !self.verified_stop{return Ok(StopPoll::Continue)}
  if !self.announced||self.listener.is_some(){return Err(bad())}
  self.stop.poll(&self.channel,&self.nonce)
 }
 pub fn done(mut self)->io::Result<()>{
  if !self.announced||self.listener.is_some(){return Err(bad())}
  if self.verified_stop {
   // Final checks and worker shutdown have completed. A request limit or
   // timeout can coincide with SIGTERM. Closing with an unread RVS1 would
   // reset the parent's socket and lose a valid receipt. Rendezvous on the
   // same one-shot stop frame, whether it came early or in reply to RVF1.
   self.send(b"RVF1")?;
   let until=Instant::now()+Duration::from_secs(8);
   while self.poll_stop()?!=StopPoll::Stop {
    std::thread::sleep(remaining(until)?.min(Duration::from_millis(5)));
   }
  }
  self.send(b"RVD1")?;
  self.channel.shutdown(Shutdown::Write)
 }
}

#[cfg(test)]mod stop_tests{
 use super::*;
 fn frame(n:[u8;32])->[u8;36]{let mut f=[0;36];f[..4].copy_from_slice(b"RVS1");f[4..].copy_from_slice(&n);f}
 #[test]fn no_bytes_partial_then_exact_eof(){
  let (mut parent,child)=UnixStream::pair().unwrap();let n=[7;32];let f=frame(n);let mut s=StopState::default();
  assert_eq!(s.poll(&child,&n).unwrap(),StopPoll::Continue);
  parent.write_all(&f[..1]).unwrap();
  assert_eq!(s.poll(&child,&n).unwrap(),StopPoll::Pending);
  parent.write_all(&f[1..]).unwrap();
  assert_eq!(s.poll(&child,&n).unwrap(),StopPoll::Pending);
  parent.shutdown(Shutdown::Write).unwrap();
  assert_eq!(s.poll(&child,&n).unwrap(),StopPoll::Stop);
  assert_eq!(s.poll(&child,&n).unwrap(),StopPoll::Stop);
 }
 #[test]fn malformed_unexpected_eof_and_extra_refused(){
  let n=[7;32];let f=frame(n);
  for input in [vec![],f[..35].to_vec(),frame([8;32]).to_vec(),[&f[..],b"X"].concat(),[&f[..],&f[..]].concat()]{
   let(mut parent,child)=UnixStream::pair().unwrap();parent.write_all(&input).unwrap();parent.shutdown(Shutdown::Write).unwrap();
   assert!(StopState::default().poll(&child,&n).is_err());
  }
 }
 #[test]fn split_trailing_and_partial_deadline(){
  let n=[7;32];let f=frame(n);let t=Instant::now();let mut s=StopState::default();
  s.feed(&f,&n,t).unwrap();assert!(s.feed(b"X",&n,t).is_err());
  let mut s=StopState::default();s.feed(&f[..1],&n,t).unwrap();
  assert!(s.feed(&f[1..],&n,t+STOP_FRAME_TIMEOUT).is_err());
  let mut s=StopState::default();s.feed(&f,&n,t).unwrap();
  assert!(s.eof(t+STOP_FRAME_TIMEOUT).is_err());
 }
 fn verified_pair()->(UnixStream,Epoch){
  let (parent,channel)=UnixStream::pair().unwrap();
  parent.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
  (parent,Epoch{listener:None,channel,nonce:[7;32],announced:true,verified_stop:true,stop:StopState::default()})
 }
 #[test]
 fn verified_done_drains_exactly_one_stop_before_returning_the_receipt(){
  for when in ["admission","during checks","natural limit"]{
   let (mut parent,mut child)=verified_pair();
   let request=frame([7;32]);
   if when!="natural limit"{
    parent.write_all(&request).unwrap();
    parent.shutdown(Shutdown::Write).unwrap();
   }
   if when=="admission"{assert_eq!(child.poll_stop().unwrap(),StopPoll::Stop);}
   let owner=std::thread::spawn(move||child.done());
   let mut notice=[0;36];
   parent.read_exact(&mut notice).unwrap();
   assert_eq!(&notice[..4],b"RVF1");assert_eq!(&notice[4..],&[7;32]);
   if when=="natural limit"{
    parent.write_all(&request[..7]).unwrap();
    parent.write_all(&request[7..]).unwrap();
    parent.shutdown(Shutdown::Write).unwrap();
   }
   let mut receipt=Vec::new();
   parent.read_to_end(&mut receipt).unwrap();
   assert_eq!(receipt,[b"RVD1".as_slice(),&[7;32]].concat());
   owner.join().unwrap().unwrap();
  }
 }
 #[test]
 fn invalid_control_at_natural_limit_never_gets_done(){
  let valid=frame([7;32]);
  for invalid in [vec![],valid[..35].to_vec(),frame([9;32]).to_vec(),[valid.as_slice(),b"x"].concat()]{
   let (mut parent,child)=verified_pair();
   parent.write_all(&invalid).unwrap();parent.shutdown(Shutdown::Write).unwrap();
   assert!(child.done().is_err());
   let mut data=Vec::new();
   parent.read_to_end(&mut data).unwrap();
   assert_eq!(data,[b"RVF1".as_slice(),&[7;32]].concat());
  }
 }
 #[test]fn default_epoch_does_not_read_stop_control(){
  let(mut parent,channel)=UnixStream::pair().unwrap();parent.write_all(b"wrong").unwrap();
  let mut e=Epoch{listener:None,channel,nonce:[7;32],announced:true,verified_stop:false,stop:StopState::default()};
  assert_eq!(e.poll_stop().unwrap(),StopPoll::Continue);
  assert!(!e.verified_stop_enabled());
  let (_parent,channel)=UnixStream::pair().unwrap();
  let e=Epoch{listener:None,channel,nonce:[7;32],announced:true,verified_stop:true,stop:StopState::default()};
  assert!(e.verified_stop_enabled());
 }
}
