// SPDX-License-Identifier: MIT
//! Internal reader transport to one admitted loopback endpoint. No proxy forwarding or routing from requests.
use crate::{Reply,api_bearer,bearer,MAX_REPLY};
use std::{io::{Read,Write},net::{SocketAddrV4,Ipv4Addr,TcpStream,SocketAddr},time::{Duration,Instant}};
pub struct ReaderSocket{address:SocketAddrV4,authority:String,slug:String,key:String}
impl ReaderSocket{
 pub fn new(port:u16,authority:String,slug:String,key:String)->Option<Self>{
  if port<1024||!crate::route(&format!("/repos/{slug}/mcp"),&slug)||
    authority.is_empty()||authority.len()>255||!authority.bytes().all(|b|b.is_ascii_alphanumeric()||b".-:".contains(&b))||
    key.len()!=64||!key.bytes().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(&x)){return None}
  Some(Self{address:SocketAddrV4::new(Ipv4Addr::LOCALHOST,port),authority,slug,key})
 }
 pub fn invoke(&self,token:&str,body:&[u8],until:Instant)->Option<Reply>{
  if !bearer(token){return None}
  self.request("mcp-read-v2",token,body,until)
 }
 pub fn invoke_api(&self,token:&str,body:&[u8],until:Instant)->Option<Reply>{
  if !api_bearer(token){return None}
  self.request("api-read-v1",token,body,until)
 }
 fn request(&self,route:&'static str,token:&str,body:&[u8],until:Instant)->Option<Reply>{
  if body.len()>32768{return None}
  let mut s=TcpStream::connect_timeout(&SocketAddr::V4(self.address),left(until)?.min(Duration::from_secs(2))).ok()?;
  let mut raw=format!("POST /repos/{}/{route} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nX-Rattle-Edge-Key: {}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMCP-Protocol-Version: 2025-11-25\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",self.slug,self.authority,token,self.key,body.len()).into_bytes();
  raw.extend_from_slice(body);
  let result=(||{let mut offset=0;while offset<raw.len(){s.set_write_timeout(Some(left(until)?)).ok()?;let n=s.write(&raw[offset..]).ok()?;if n==0{return None}offset+=n}Some(())})();
  raw.fill(0);result?;
  let mut buf=Vec::new();let mut temp=[0u8;8192];
  let at=loop{
   s.set_read_timeout(Some(left(until)?)).ok()?;
   let n=s.read(&mut temp).ok()?;if n==0{return None}
   buf.extend_from_slice(&temp[..n]);
   if let Some(i)=buf.windows(4).position(|x|x==b"\r\n\r\n"){if i>8192{return None}break i}
   if buf.len()>8192{return None}
  };
  let h=std::str::from_utf8(&buf[..at]).ok()?;if !h.is_ascii(){return None}
  let mut rows=h.split("\r\n");let mut first=rows.next()?.split_ascii_whitespace();
  if first.next()!=Some("HTTP/1.1"){return None}
  let status=first.next()?.parse::<u16>().ok()?;
  let mut size=None;let mut mime=None;
  for row in rows{
   let(k,v)=row.split_once(':')?;let v=v.trim_matches(' ');
   if k.eq_ignore_ascii_case("transfer-encoding")||k.eq_ignore_ascii_case("content-encoding"){return None}
   if k.eq_ignore_ascii_case("content-length"){if size.is_some(){return None}size=Some(v.parse::<usize>().ok()?)}
   if k.eq_ignore_ascii_case("content-type"){if mime.is_some(){return None}mime=Some(v)}
  }
  if mime!=Some("application/json"){return None}
  let size=size?;if size>MAX_REPLY||(status==202)!=(size==0){return None}
  let mut bytes=buf.split_off(at+4);
  if bytes.len()>size{return None}
  while bytes.len()<size{
   s.set_read_timeout(Some(left(until)?)).ok()?;
   let n=s.read(&mut temp).ok()?;if n==0||bytes.len()+n>size{return None}
   bytes.extend_from_slice(&temp[..n]);
  }
  s.set_read_timeout(Some(left(until)?)).ok()?;
  if s.read(&mut temp[..1]).ok()?!=0{return None}
  Some(Reply{status,body:bytes})
 }
}
fn left(stop:Instant)->Option<Duration>{stop.checked_duration_since(Instant::now()).filter(|x|!x.is_zero())}
