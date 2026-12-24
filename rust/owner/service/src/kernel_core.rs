//! Rust-only kernel calls.
fn bad()->std::io::Error{std::io::Error::new(std::io::ErrorKind::InvalidData,"native kernel refused")} use std::{io,time::Instant};
pub fn time(stop:Instant)->io::Result<()>{
 if Instant::now()>=stop{Err(io::Error::new(io::ErrorKind::TimedOut,"fixture bound"))}else{Ok(())}
}
pub fn hex(input:&[u8])->String{
 let mut bytes=String::with_capacity(input.len()*2);let h=b"0123456789abcdef";
 for &byte in input{bytes.push(h[(byte>>4) as usize] as char);bytes.push(h[(byte&15) as usize] as char);}
 bytes
}
pub fn oid(raw:&[u8])->Option<[u8;20]>{
 if raw.len()!=40{return None;}
 let n=|v| match v{b'0'..=b'9'=>Some(v-b'0'),b'a'..=b'f'=>Some(v-b'a'+10),_=>None};
 let mut id=[0;20];for i in 0..20{id[i]=n(raw[2*i])?*16+n(raw[2*i+1])?;}
 (id!=[0;20]).then_some(id)
}

pub struct Core;
impl Core {
 pub fn open()->io::Result<Self>{Ok(Self)}
 pub fn call(&self,cmd:&[u8],body:&[u8],cap:usize,deadline:Instant)->io::Result<Vec<u8>>{
  time(deadline)?;
  if body.len()>1_100_000||cap>2_097_152||cmd.is_empty()||cmd.len()>2{return Err(bad())}
  let mut raw=cmd.to_vec();raw.extend_from_slice(body);
  let mut out=rv_kernel::dispatch(&raw).ok_or_else(bad)?;
  time(deadline)?;
  if out.first()!=Some(&b'+')||out.len()>cap+1{return Err(bad())}
  Ok(out.split_off(1))
 }
}
pub fn pair(frame:&[u8],verb:&str,id:Option<&[u8;20]>,limit:usize,until:Instant)->io::Result<Vec<u8>>{
 time(until)?;
 if frame.get(..4)!=Some(b"RPO1")||frame.len()<12{return Err(bad())}
 let n=u32::from_be_bytes(frame[4..8].try_into().unwrap())as usize;
 let p=u32::from_be_bytes(frame[8..12].try_into().unwrap())as usize;
 if 12usize.checked_add(n).and_then(|v|v.checked_add(p))!=Some(frame.len()){return Err(bad())}
 let (idx,pack)=frame[12..].split_at(n);
 let out=match (verb,id){
  ("list",None)=>{let mut b=vec![b'+',0];b.extend(rv_kernel::pack_reader::names(idx,pack).ok_or_else(bad)?);b},
  ("get",Some(oid))=>{let (tag,value)=rv_kernel::pack_reader::read(idx,pack,oid).ok_or_else(bad)?;let mut b=vec![b'+',tag];b.extend(value);b},
  _=>return Err(bad())
 };
 time(until)?;if out.len()>limit{return Err(bad())}Ok(out)
}
