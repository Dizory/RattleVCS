// SPDX-License-Identifier: MIT
//! Fixed, registered, owner-provisioned loopback webhook. TLS/PKI is
//! entirely provided by system OpenSSL; schema-6 signing stays in db.rs.
//! No external DNS, redirect, environment proxy, URL from events or CA store.
use std::{ffi::{c_int,c_long,c_void},net::{Ipv4Addr,SocketAddr,TcpStream},os::fd::AsRawFd,ptr,time::{Duration,Instant}};
type P=*mut c_void;
const NAME:&[u8]=b"fixture-webhook.invalid\0";
#[link(name="ssl")]#[link(name="crypto")]
unsafe extern "C"{
 fn TLS_client_method()->P;fn SSL_CTX_new(method:P)->P;fn SSL_CTX_free(ctx:P);
 fn SSL_CTX_set_verify(ctx:P,mode:c_int,cb:Option<extern "C" fn(c_int,P)->c_int>);
 fn SSL_CTX_ctrl(ctx:P,cmd:c_int,l:c_long,p:P)->c_long;fn SSL_CTX_get_cert_store(ctx:P)->P;
 fn BIO_new_mem_buf(data:*const u8,len:c_int)->P;fn BIO_free(b:P)->c_int;
 fn PEM_read_bio_X509(b:P,v:P,callback:P,userdata:P)->P;fn X509_free(x:P);fn X509_STORE_add_cert(store:P,x:P)->c_int;
 fn SSL_new(ctx:P)->P;fn SSL_free(ssl:P);fn SSL_ctrl(ssl:P,cmd:c_int,l:c_long,p:P)->c_long;
 fn SSL_set1_host(ssl:P,h:*const u8)->c_int;fn SSL_set_fd(ssl:P,fd:c_int)->c_int;
 fn SSL_connect(ssl:P)->c_int;fn SSL_get_verify_result(ssl:P)->c_long;fn SSL_get_error(ssl:P,r:c_int)->c_int;
 fn SSL_read(ssl:P,buf:*mut u8,n:c_int)->c_int;fn SSL_write(ssl:P,buf:*const u8,n:c_int)->c_int;
 fn ERR_clear_error();
 fn poll(fd:*mut PollFd,count:usize,ms:c_int)->c_int;
}
#[repr(C)]struct PollFd{fd:c_int,events:i16,revents:i16}
macro_rules! resource{($n:ident,$free:ident)=>{struct $n(P);impl Drop for $n{fn drop(&mut self){unsafe{$free(self.0);}}}}}
resource!(Ctx,SSL_CTX_free);resource!(Session,SSL_free); resource!(Bio,BIO_free);resource!(Cert,X509_free);
fn pointer(p:P)->Option<P>{(!p.is_null()).then_some(p)}
fn drive(fd:c_int,ssl:P,deadline:Instant,mut op:impl FnMut()->i32)->Option<i32>{
 loop{
  let left=deadline.checked_duration_since(Instant::now())?;if left.is_zero(){return None}
  unsafe{ERR_clear_error()};let r=op();if r>0{return Some(r)}
  let kind=unsafe{SSL_get_error(ssl,r)};
  let events=match kind{2=>1,3=>4,_=>return None};
  let mut d=PollFd{fd,events,revents:0};
  loop{
   let ms=deadline.checked_duration_since(Instant::now())?.as_millis().min(5000) as i32;
   if ms<1{return None}
   let r=unsafe{poll(&mut d,1,ms)};
   if r>0 && d.revents&events!=0{break}
   if r<0&&std::io::Error::last_os_error().kind()==std::io::ErrorKind::Interrupted{continue}
   return None
  }
 }
}
fn request(port:u16,body:&[u8],eid:&str,stamp:&str,sig:&str)->Option<Vec<u8>>{
 let hex=|c:u8|c.is_ascii_digit()||matches!(c,b'a'..=b'f');
 if port<1024||body.is_empty()||body.len()>1024||eid.len()!=32||!eid.bytes().all(hex)||sig.len()!=64||!sig.bytes().all(hex)||
 stamp.is_empty()||stamp.len()>19||!stamp.bytes().all(|c|c.is_ascii_digit()){return None}
 let mut v=format!("POST /sink HTTP/1.1\r\nHost: fixture-webhook.invalid:{port}\r\nContent-Type: application/json\r\nConnection: close\r\nX-Rattle-Event-Id: {eid}\r\nX-Rattle-Timestamp: {stamp}\r\nX-Rattle-Signature: v1={sig}\r\nContent-Length: {}\r\n\r\n",body.len()).into_bytes();v.extend(body);Some(v)
}
fn status(v:&[u8])->Option<i32>{
 let n=v.windows(4).position(|w|w==b"\r\n\r\n")?+4;if n>8192{return None}
 let line=&v[..v.windows(2).position(|w|w==b"\r\n")?];
 let rest=line.strip_prefix(b"HTTP/1.1 ").or_else(||line.strip_prefix(b"HTTP/1.0 "))?;
 let digits=rest.get(..3)?;
 if !digits.iter().all(u8::is_ascii_digit)||rest.get(3).is_some_and(|x|*x!=b' '){return None}
 let n=std::str::from_utf8(digits).ok()?.parse::<i32>().ok()?;(200..600).contains(&n).then_some(n)
}
fn try_send(port:u16,ca:&[u8],wire:&[u8],fresh:impl FnOnce()->bool)->Option<i32>{
 if !(64..=8192).contains(&ca.len()){return None}
 let deadline=Instant::now()+Duration::from_secs(5);
 let addr=SocketAddr::from((Ipv4Addr::LOCALHOST,port));
 let sock=TcpStream::connect_timeout(&addr,Duration::from_millis(2500)).ok()?;
 if sock.peer_addr().ok()?!=addr||sock.local_addr().ok()?.ip()!=Ipv4Addr::LOCALHOST{return None}
 sock.set_nonblocking(true).ok()?;let fd=sock.as_raw_fd();
 unsafe{
  let ctx=Ctx(pointer(SSL_CTX_new(pointer(TLS_client_method())?))?);
  if SSL_CTX_ctrl(ctx.0,123,0x0303,ptr::null_mut())!=1{return None}
  SSL_CTX_set_verify(ctx.0,1,None);
  let bio=Bio(pointer(BIO_new_mem_buf(ca.as_ptr(),ca.len() as i32))?);
  let cert=Cert(pointer(PEM_read_bio_X509(bio.0,ptr::null_mut(),ptr::null_mut(),ptr::null_mut()))?);
  if X509_STORE_add_cert(pointer(SSL_CTX_get_cert_store(ctx.0))?,cert.0)!=1{return None}
  let s=Session(pointer(SSL_new(ctx.0))?);
  if SSL_set_fd(s.0,fd)!=1||SSL_set1_host(s.0,NAME.as_ptr())!=1||SSL_ctrl(s.0,55,0,NAME.as_ptr() as P)!=1{return None}
  drive(fd,s.0,deadline,||SSL_connect(s.0))?;
  if SSL_get_verify_result(s.0)!=0{return None}
  if !fresh(){return Some(-1)}
  let mut at=0;while at<wire.len(){at+=drive(fd,s.0,deadline,||SSL_write(s.0,wire[at..].as_ptr(),(wire.len()-at) as i32))? as usize;}
  let mut bytes=Vec::new();let mut buf=[0u8;512];
  while bytes.len()<8192{
   let n=drive(fd,s.0,deadline,||SSL_read(s.0,buf.as_mut_ptr(),buf.len() as i32))? as usize;
   bytes.extend_from_slice(&buf[..n]);if bytes.windows(4).any(|s|s==b"\r\n\r\n"){return status(&bytes)}
  }
  None
 }
}
pub fn send(port:u16,ca:&[u8],body:&[u8],id:&str,stamp:&str,sig:&str,fresh:impl FnOnce()->bool)->i32{
 let Some(wire)=request(port,body,id,stamp,sig)else{return 0};try_send(port,ca,&wire,fresh).unwrap_or(0)
}
#[cfg(test)]mod tests{use super::*;
 #[test]fn headers(){let x=request(1100,b"{}",&"a".repeat(32),"10",&"0".repeat(64)).unwrap();assert!(x.ends_with(b"Content-Length: 2\r\n\r\n{}"));assert_eq!(status(b"HTTP/1.1 204 No Content\r\n\r\n"),Some(204));assert_eq!(status(b"HTTP/1.1 2x0\r\n\r\n"),None)}
}
