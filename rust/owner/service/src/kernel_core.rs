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
  let max=rv_kernel::ordinary_limits::LOOSE_BYTES;
  if body.len()>max||cap>max||cmd.is_empty()||cmd.len()>2{return Err(bad())}
  let mut raw=cmd.to_vec();raw.extend_from_slice(body);
  let mut out=rv_kernel::dispatch(&raw).ok_or_else(bad)?;
  time(deadline)?;
  if out.first()!=Some(&b'+')||out.len()>cap+1{return Err(bad())}
  Ok(out.split_off(1))
 }
}
