// SPDX-License-Identifier: MIT
//! QA ONLY: explicit private inherited owner transport; no service deployment.
use rv_mcp_gateway::{Gateway,Lanes,Lane,Reply,rwc1_frame,rwc1_response,reader_socket::ReaderSocket};
use std::{io::{Read,Write},net::{TcpListener,TcpStream},os::{fd::FromRawFd,unix::net::UnixStream},sync::Mutex,time::{Instant,Duration}};
struct Owner{reader:ReaderSocket,channel:Mutex<UnixStream>}
impl Lanes for Owner{
 fn available(&self,l:Lane)->bool{matches!(l,Lane::Reader|Lane::OwnedWrite)}
 fn call(&self,l:Lane,token:&str,body:&[u8],until:Instant)->Option<Reply>{
  match l{
   Lane::Reader=>self.reader.invoke(token,body,until),
   Lane::OwnedWrite=>{
    let mut frame=rwc1_frame(token,body)?;
    let mut chan=self.channel.lock().ok()?;
    let time=until.checked_duration_since(Instant::now())?.min(Duration::from_secs(8));
    chan.set_read_timeout(Some(time)).ok()?;chan.set_write_timeout(Some(time)).ok()?;
    let result=(||{chan.write_all(&(frame.len()as u32).to_be_bytes()).ok()?;chan.write_all(&frame).ok()?;let mut size=[0;4];chan.read_exact(&mut size).ok()?;
     let n=u32::from_be_bytes(size)as usize;if !(8..=24584).contains(&n){return None}let mut data=vec![0;n];chan.read_exact(&mut data).ok()?;rwc1_response(&data)})();
    frame.fill(0);result
   }
   _=>None,
  }
 }
}
fn request(s:&mut TcpStream,g:&Gateway<Owner>,authority:&str)->Option<Reply>{
 s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
 let mut buf=Vec::new();let mut temp=[0;1024];
 let at=loop{let n=s.read(&mut temp).ok()?;if n==0{return None}
  buf.extend_from_slice(&temp[..n]);
  if let Some(i)=buf.windows(4).position(|x|x==b"\r\n\r\n"){if i>8192{return None}break i}
  if buf.len()>8192{return None}
 };
 let h=std::str::from_utf8(&buf[..at]).ok()?;if !h.is_ascii(){return None}
 let mut rows=h.split("\r\n");let mut first=rows.next()?.split_ascii_whitespace();
 let m=first.next()?;let path=first.next()?;if first.next()!=Some("HTTP/1.1")||first.next().is_some(){return None}
 let mut host=None;let mut origin=None;let mut token=None;let mut length=None;let mut ct=None;let mut accept=false;
 for row in rows{
  let(k,v)=row.split_once(':')?;let v=v.trim_matches(' ');
  let n=k.to_ascii_lowercase();
  match n.as_str(){
   "host" if host.is_none()=>host=Some(v),
   "origin" if origin.is_none()=>origin=Some(v),
   "authorization" if token.is_none()=>token=v.strip_prefix("Bearer "),
   "content-length" if length.is_none()=>length=Some(v.parse::<usize>().ok()?),
   "content-type" if ct.is_none()=>ct=Some(v),
   "accept"=>accept|=v.split(',').any(|x|x.trim()=="application/json")&&v.split(',').any(|x|x.trim()=="text/event-stream"),
   "mcp-protocol-version" if v=="2025-11-25"=>{},
   "host"|"origin"|"authorization"|"content-length"|"content-type"|"mcp-protocol-version"|"transfer-encoding"|"content-encoding"|"cookie"|"forwarded"|"upgrade"=>return None,
   _=>{},
  }
 }
 if host!=Some(authority)||origin.is_some_and(|x|x!=format!("http://{authority}")){return Some(Reply{status:403,body:br#"{"error":"untrusted origin"}"#.to_vec()})}
 if m!="POST"{return Some(Reply{status:405,body:br#"{"error":"stateless POST only"}"#.to_vec()})}
 if !accept||!matches!(ct,Some("application/json")|Some("application/json; charset=utf-8")){return None}
 let n=length?;if n>32768{return None}
 let token=token.unwrap_or("").to_string();let path=path.to_string();
 let mut raw=buf.split_off(at+4);
 if raw.len()>n{return None}
 while raw.len()<n{let n2=s.read(&mut temp[..(n-raw.len()).min(1024)]).ok()?;if n2==0{return None}raw.extend_from_slice(&temp[..n2])}
 Some(g.dispatch(&path,&token,&raw,Instant::now()+Duration::from_secs(12)))
}
fn main(){
 let a=std::env::args().skip(1).collect::<Vec<_>>();assert_eq!(a.len(),4);
 let key={let mut r=std::io::stdin().lock();let mut k=[0;64];r.read_exact(&mut k).unwrap();String::from_utf8(k.to_vec()).unwrap()};
 let reader=ReaderSocket::new(a[0].parse().unwrap(),a[1].clone(),a[2].clone(),key).unwrap();
 let fd=a[3].parse::<i32>().unwrap();assert!(fd>=3);
 let channel=unsafe{UnixStream::from_raw_fd(fd)};
 let g=Gateway::new(a[2].clone(),Owner{reader,channel:Mutex::new(channel)}).unwrap();
 let listener=TcpListener::bind("127.0.0.1:0").unwrap();let address=listener.local_addr().unwrap().to_string();
 println!("LISTEN {address}");
 for stream in listener.incoming().take(180){
  let Ok(mut s)=stream else{break};
  let r=request(&mut s,&g,&address).unwrap_or(Reply{status:400,body:br#"{"error":"bad request"}"#.to_vec()});
  let extra=if r.status==401{"WWW-Authenticate: Bearer\r\n"}else{""};
  let _=s.set_write_timeout(Some(Duration::from_secs(3)));
  let _=write!(s,"HTTP/1.1 {} response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n",r.status,r.body.len(),extra);let _=s.write_all(&r.body);
 }
}
