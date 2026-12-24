// SPDX-License-Identifier: MIT
//! In-process bounded Rust implementation of the exact old read policy contract.
use super::{pure,Reply,Instant,Duration};
use std::io;
const INPUT:usize=32768;
const OUTPUT:usize=4096+11;
const DISCOVERY_OUTPUT:usize=8192+11;
const READ_OUTPUT:usize=2*1024*1024+11;
const READ_FACT_MAX:usize=1024*1024+1024;
const READ_FRAME:usize=5+1+1+2+1+13+4+INPUT+4+READ_FACT_MAX;
const FRAME:usize=32867;

pub(super) struct Policy;
impl Policy {
 pub fn new()->io::Result<Self>{Ok(Self)}
 pub fn request(&self)->Request<'_>{
  Request{_policy:self,stop:Instant::now()+Duration::from_secs(2),render_stop:std::cell::Cell::new(None)}
 }
}
pub(super) enum Outcome{Pure(Reply),Delegate}
pub(super) struct Request<'a>{_policy:&'a Policy,stop:Instant,render_stop:std::cell::Cell<Option<Instant>>}
impl Request<'_>{
 pub fn reply(&self,body:&[u8])->Option<Outcome>{
  if body.len()>INPUT{return None}
  let mut input=b"RMP1B".to_vec();input.extend_from_slice(&(body.len() as u32).to_be_bytes());input.extend_from_slice(body);
  let bytes=self.run_frame(&input)?;
  if bytes==b"RMR1D"{return Some(Outcome::Delegate)}
  Some(Outcome::Pure(decode_reply(&bytes,true)?))
 }
 pub fn run_frame(&self,frame:&[u8])->Option<Vec<u8>>{
  if frame.len()<5||frame.len()>FRAME||frame.get(..4)!=Some(b"RMP1")||
      !matches!(frame[4],b'B'|b'I'|b'F'){return None}
  let cap=if frame[4]==b'I'{DISCOVERY_OUTPUT}else{OUTPUT};
  self.run_frame_until(frame,self.stop,cap)
 }
 pub fn run_read_fact_frame(&self,frame:&[u8])->Option<Vec<u8>>{
  if frame.len()<6||frame.len()>READ_FRAME||frame.get(..5)!=Some(b"RMP1F")||!(0x81..=0x8a).contains(&frame[5]){return None}
  let stop=match self.render_stop.get(){Some(s)=>s,None=>{let s=Instant::now()+Duration::from_secs(2);self.render_stop.set(Some(s));s}};
  self.run_frame_until(frame,stop,READ_OUTPUT)
 }
 fn run_frame_until(&self,frame:&[u8],stop:Instant,cap:usize)->Option<Vec<u8>>{
  if Instant::now()>=stop{return None}
  let out=pure::run(frame)?;
  (out.len()<=cap&&Instant::now()<stop).then_some(out)
 }
}
pub(super) fn decode_reply(bytes:&[u8],allow_notification:bool)->Option<Reply>{
  if bytes.get(..5)!=Some(b"RMR1R"){return None}
  let status=u16::from_be_bytes(bytes.get(5..7)?.try_into().ok()?);
  let size=u32::from_be_bytes(bytes.get(7..11)?.try_into().ok()?) as usize;
  let body=bytes.get(11..)?;
  if size>4096||body.len()!=size{return None}
  if status==202{
   if !allow_notification||size!=0{return None}
  }else if !matches!(status,200|400)||size==0{return None}
  Some((status,String::from_utf8(body.to_vec()).ok()?))
}

pub(super) fn decode_discovery_reply(bytes:&[u8])->Option<Reply>{decode_bounded(bytes,8192)}
pub(super) fn decode_read_reply(bytes:&[u8])->Option<Reply>{decode_bounded(bytes,2*1024*1024)}
fn decode_bounded(bytes:&[u8],cap:usize)->Option<Reply>{
 if bytes.get(..5)!=Some(b"RMR1R"){return None}
 let status=u16::from_be_bytes(bytes.get(5..7)?.try_into().ok()?);
 let size=u32::from_be_bytes(bytes.get(7..11)?.try_into().ok()?) as usize;
 let body=bytes.get(11..)?;
 if status!=200||size==0||size>cap||body.len()!=size{return None}
 Some((status,String::from_utf8(body.to_vec()).ok()?))
}
