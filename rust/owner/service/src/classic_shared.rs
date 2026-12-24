// SPDX-License-Identifier: MIT
//! Strict bounded stock Git receive/upload for a disposable one-main writer.
//! A TLS terminator may forward this exact route. No external listeners,
//! cookies, forwarded headers, request retries or fallback.
use rv_large::{LargeRepo,repo::Snapshot};
use rv_owner_custody::{Admission,ClassicRosterWriter,LargeReadGate,FixtureOutcome};
use std::sync::{Arc,Mutex};
use rv_owner_large_bridge::{ClassicReadOnly,wire::UploadReply};
use std::{fs::File,io::{self,Read,Write,Seek,SeekFrom},net::TcpStream,time::{Duration,Instant}};

const HEADER:usize=8192;
const CONTROL:usize=256*1024;
const MAX_PACK:usize=57*1024*1024;
const MAX_RECEIVE:usize=40*1024*1024+4096;
const RECEIVE_ADVERT:&str="application/x-git-receive-pack-advertisement";
const RECEIVE_RESULT:&str="application/x-git-receive-pack-result";
const ADVERT:&str="application/x-git-upload-pack-advertisement";
const UPLOAD:&str="application/x-git-upload-pack-result";
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Failure{Request,Size,Missing,Method,Content,Auth,Untrusted,Unavailable,Stale}
impl Failure{
 fn line(self)->(&'static str,&'static str){
  match self{
   Self::Request=>("400 Bad Request",""),
   Self::Size=>("413 Content Too Large",""),
   Self::Missing=>("404 Not Found",""),
   Self::Method=>("405 Method Not Allowed","Allow: GET, POST\r\n"),
   Self::Content=>("415 Unsupported Media Type",""),
   Self::Auth=>("401 Unauthorized","WWW-Authenticate: Basic realm=\"RattleVCS Classic Large\"\r\n"),
   Self::Untrusted=>("403 Forbidden",""),
   Self::Unavailable=>("503 Service Unavailable",""),
   Self::Stale=>("409 Conflict",""),
  }
 }
}
type Result<T>=std::result::Result<T,Failure>;
struct Wipe(Vec<u8>);
impl Drop for Wipe{fn drop(&mut self){self.0.fill(0)}}
struct Credentials{user:Wipe,pat:Wipe}
fn val(c:u8)->Option<u8>{match c{b'A'..=b'Z'=>Some(c-b'A'),b'a'..=b'z'=>Some(c-b'a'+26),b'0'..=b'9'=>Some(c-b'0'+52),b'+'=>Some(62),b'/'=>Some(63),_=>None}}
fn basic(text:&str)->Result<Credentials>{
 let (scheme,encoded)=text.split_once(' ').ok_or(Failure::Auth)?;
 if !scheme.eq_ignore_ascii_case("Basic")||!(64..=108).contains(&encoded.len())||encoded.len()%4!=0{return Err(Failure::Auth)}
 let mut raw=Wipe(Vec::with_capacity(81));
 for (i,p) in encoded.as_bytes().chunks_exact(4).enumerate(){
  let last=i+1==encoded.len()/4;
  let a=val(p[0]).ok_or(Failure::Auth)?;let b=val(p[1]).ok_or(Failure::Auth)?;
  raw.0.push(a<<2|b>>4);
  if p[2]==b'='{
   if !last||p[3]!=b'='||b&15!=0{return Err(Failure::Auth)}continue
  }
  let c=val(p[2]).ok_or(Failure::Auth)?;raw.0.push(b<<4|c>>2);
  if p[3]==b'='{
   if !last||c&3!=0{return Err(Failure::Auth)}continue
  }
  raw.0.push(c<<6|val(p[3]).ok_or(Failure::Auth)?);
 }
 let at=raw.0.iter().position(|b|*b==b':').ok_or(Failure::Auth)?;
 let user=&raw.0[..at];let pat=&raw.0[at+1..];
 if user.is_empty()||user.len()>32||!user.iter().all(|b|b.is_ascii_graphic())||
   pat.len()!=47||!pat.starts_with(b"rvp_")||!pat[4..].iter().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(b)){return Err(Failure::Auth)}
 Ok(Credentials{user:Wipe(user.to_vec()),pat:Wipe(pat.to_vec())})
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Route{Advertise,Upload,ReceiveAdvertise,Receive}
fn route(method:&str,path:&str,slug:&str)->Result<Route>{
 let advert=format!("/git/{slug}.git/info/refs?service=git-upload-pack");
 let upload=format!("/git/{slug}.git/git-upload-pack");
 let write_advert=format!("/git/{slug}.git/info/refs?service=git-receive-pack");
 let write_upload=format!("/git/{slug}.git/git-receive-pack");
 if path==write_advert{return if method=="GET"{Ok(Route::ReceiveAdvertise)}else{Err(Failure::Method)}}
 if path==write_upload{return if method=="POST"{Ok(Route::Receive)}else{Err(Failure::Method)}}
 if path==advert{return if method=="GET"{Ok(Route::Advertise)}else{Err(Failure::Method)}}
 if path==upload{return if method=="POST"{Ok(Route::Upload)}else{Err(Failure::Method)}}
 Err(Failure::Missing)
}
fn remaining(stop:Instant)->io::Result<Duration>{stop.checked_duration_since(Instant::now()).filter(|d|!d.is_zero()).ok_or(io::ErrorKind::TimedOut.into())}
fn read_deadline(s:&mut TcpStream,data:&mut[u8],stop:Instant)->io::Result<usize>{
 loop{s.set_read_timeout(Some(remaining(stop)?))?;match s.read(data){
  Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,r=>return r
 }}
}
struct Request{route:Route,who:Credentials,version1:bool,body:Wipe,length:usize}
fn parse(s:&mut TcpStream,host:&str,slug:&str,epoch_stop:Instant)->Result<Request>{
 let stop=epoch_stop.min(Instant::now()+Duration::from_secs(3));
 let mut raw=Wipe(Vec::with_capacity(HEADER+512));let mut chunk=[0;512];
 let at=loop{
  let n=read_deadline(s,&mut chunk,stop).map_err(|_|Failure::Request)?;
  if n==0{return Err(Failure::Request)}
  raw.0.extend_from_slice(&chunk[..n]);chunk.fill(0);
  if let Some(at)=raw.0.windows(4).position(|w|w==b"\r\n\r\n"){
   if at+4>HEADER{return Err(Failure::Size)}break at
  }
  if raw.0.len()>HEADER{return Err(Failure::Size)}
 };
 let head=std::str::from_utf8(&raw.0[..at]).map_err(|_|Failure::Request)?;
 if !head.is_ascii(){return Err(Failure::Request)}
 let mut lines=head.split("\r\n");let mut first=lines.next().ok_or(Failure::Request)?.split(' ');
 let method=first.next().ok_or(Failure::Request)?;let path=first.next().ok_or(Failure::Request)?;
 if first.next()!=Some("HTTP/1.1")||first.next().is_some(){return Err(Failure::Request)}
 let route=route(method,path,slug)?;
 let (mut h,mut who,mut size,mut content,mut protocol)=(false,None,None,None,None);
 let mut seen=std::collections::BTreeSet::new();
 for (i,line) in lines.enumerate(){
  if i>=48{return Err(Failure::Size)}
  let (k,v)=line.split_once(':').ok_or(Failure::Request)?;
  if k.is_empty()||k.len()>64||!k.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')||
    !v.bytes().all(|b|b==b'\t'||(32..127).contains(&b)){return Err(Failure::Request)}
  let k=k.to_ascii_lowercase();let v=v.trim_matches([' ','\t']);
  if !seen.insert(k.clone()){return Err(Failure::Request)}
  match k.as_str(){
   "host" if v==host=>h=true,
   "origin" if v.strip_prefix("http://")==Some(host)=>{},
   "authorization" if v.len()<=128=>who=Some(basic(v)?),
   "content-length" if (1..=8).contains(&v.len())&&v.bytes().all(|b|b.is_ascii_digit())=>size=Some(v.parse::<usize>().map_err(|_|Failure::Request)?),
   "content-type"=>content=Some(v),
   "git-protocol" if matches!(v,"version=0"|"version=1"|"version=2")=>protocol=Some(v),
   "host"|"origin"|"authorization"|"proxy-authorization"|"proxy-connection"|"cookie"|"forwarded"|"x-real-ip"|"expect"|"upgrade"=>return Err(Failure::Untrusted),
   "content-length"|"git-protocol"|"transfer-encoding"|"content-encoding"|"content-range"|"range"=>return Err(Failure::Request),
   other if other.starts_with("x-forwarded-")=>return Err(Failure::Untrusted),
   _=>{}
  }
 }
 if !h{return Err(Failure::Untrusted)}
 let who=who.ok_or(Failure::Auth)?;
 let n=size.unwrap_or(0);let version1=protocol==Some("version=1");
 let mut body=Wipe(raw.0[at+4..].to_vec());
 if body.0.len()>n{return Err(Failure::Request)}
 match route{
  Route::Advertise|Route::ReceiveAdvertise=>if n!=0||!body.0.is_empty(){return Err(Failure::Request)},
  Route::Upload=>{
   if content!=Some("application/x-git-upload-pack-request"){return Err(Failure::Content)}
   if n==0||n>CONTROL{return Err(Failure::Size)}
   let stop=epoch_stop.min(Instant::now()+Duration::from_secs(5));
   while body.0.len()<n{
    let cap=(n-body.0.len()).min(chunk.len());
    let k=read_deadline(s,&mut chunk[..cap],stop).map_err(|_|Failure::Request)?;
    if k==0{return Err(Failure::Request)}
    body.0.extend_from_slice(&chunk[..k]);chunk.fill(0)
   }
  },
  Route::Receive=>{
   if content!=Some("application/x-git-receive-pack-request"){return Err(Failure::Content)}
   if n==0||n>MAX_RECEIVE{return Err(Failure::Size)}
   // Only the small bounded header read-ahead is retained; the receive
   // request goes into anonymous admitted disk scratch after auth.
  }
 }
 Ok(Request{route,who,version1,body,length:n})
}
fn write_all(s:&mut TcpStream,mut data:&[u8],stop:Instant)->io::Result<()>{
 while !data.is_empty(){
  s.set_write_timeout(Some(remaining(stop)?))?;
  match s.write(data){
   Ok(0)=>return Err(io::ErrorKind::WriteZero.into()),Ok(n)=>data=&data[n..],
   Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,Err(e)=>return Err(e)
  }
 }Ok(())
}
fn head(s:&mut TcpStream,status:&str,mime:&str,len:usize,extra:&str,stop:Instant)->io::Result<()>{
 let h=format!("HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {len}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n{extra}\r\n");
 write_all(s,h.as_bytes(),stop)
}
fn reject(s:&mut TcpStream,e:Failure,epoch_stop:Instant)->io::Result<()>{
 let (status,extra)=e.line();
 head(s,status,"text/plain; charset=utf-8",0,extra,epoch_stop.min(Instant::now()+Duration::from_secs(2)))
}
enum Reply{Bytes(&'static str,Vec<u8>),Pack{prefix:Vec<u8>,file:File,size:usize}}
impl Reply{
 fn send(self,s:&mut TcpStream,stop:Instant)->io::Result<()>{
  match self{
   Self::Bytes(mime,body)=>{head(s,"200 OK",mime,body.len(),"",stop)?;write_all(s,&body,stop)},
   Self::Pack{prefix,mut file,size}=>{
    let total=size.checked_add(prefix.len()).ok_or(io::ErrorKind::InvalidData)?;
    if size==0||size>MAX_PACK||prefix.len()>64||file.metadata()?.len()!=size as u64{return Err(io::ErrorKind::InvalidData.into())}
    file.seek(SeekFrom::Start(0))?;
    head(s,"200 OK",UPLOAD,total,"",stop)?;write_all(s,&prefix,stop)?;
    let mut left=size;let mut buf=[0u8;64*1024];
    while left>0{
     remaining(stop)?;
     let cap=left.min(buf.len());let n=file.read(&mut buf[..cap])?;
     if n==0{return Err(io::ErrorKind::UnexpectedEof.into())}
     write_all(s,&buf[..n],stop)?;left-=n;
    }Ok(())
   }
  }
 }
}
fn permit(g:&LargeReadGate<'_>,who:&Credentials,stop:Instant)->Result<()>{
 match g.permit_read(&who.user.0,&who.pat.0,stop){
  FixtureOutcome::Permitted=>Ok(()),FixtureOutcome::Denied=>Err(Failure::Auth),_=>Err(Failure::Unavailable)
 }
}
fn bridge_error(g:&LargeReadGate<'_>,who:&Credentials,e:io::Error,stop:Instant)->Failure{
 if g.verify().is_err(){return Failure::Unavailable}
 if let Err(a)=permit(g,who,stop){return a}
 if e.kind()==io::ErrorKind::PermissionDenied{Failure::Auth}
 else if e.kind()==io::ErrorKind::InvalidData{Failure::Request}
 else{Failure::Unavailable}
}
fn prepare(g:&LargeReadGate<'_>,bridge:&ClassicReadOnly,pinned:&Snapshot,q:&Request,stop:Instant)->Result<Reply>{
 permit(g,&q.who,stop)?;
 let repo=LargeRepo::registered(g.repo().map_err(|_|Failure::Unavailable)?,g.registration()).map_err(|_|Failure::Unavailable)?;
 if repo.snapshot(stop).map_err(|_|Failure::Unavailable)?!=*pinned{return Err(Failure::Stale)}
 match q.route{
  Route::Advertise=>{
   let bytes=bridge.upload_advertisement(g,&q.who.user.0,&q.who.pat.0,pinned,q.version1,stop)
           .map_err(|e|bridge_error(g,&q.who,e,stop))?;
   Ok(Reply::Bytes(ADVERT,bytes))
  },
  Route::Upload=>{
   match bridge.upload(g,&q.who.user.0,&q.who.pat.0,pinned,&q.body.0,stop)
           .map_err(|e|bridge_error(g,&q.who,e,stop))?{
    UploadReply::Continue{packet}=>Ok(Reply::Bytes(UPLOAD,packet)),
    UploadReply::Pack{prefix,file,size}=>Ok(Reply::Pack{prefix,file,size}),
   }
  },
  _=>Err(Failure::Untrusted),
 }
}
fn serve(mut s:TcpStream,host:&str,owner:&Admission,writer:Option<&ClassicRosterWriter>,bridge:&ClassicReadOnly,pinned:&mut Snapshot,epoch_stop:Instant)->io::Result<bool>{
 let q=match parse(&mut s,host,owner.slug(),epoch_stop){Ok(q)=>q,Err(e)=>{reject(&mut s,e,epoch_stop)?;return Ok(false)}};
 let stop=epoch_stop.min(Instant::now()+Duration::from_secs(120));
 match q.route{
  Route::ReceiveAdvertise|Route::Receive=>{
   let Some(writer)=writer else{reject(&mut s,Failure::Untrusted,epoch_stop)?;return Ok(false)};
   match writer.permit_write(&q.who.user.0,&q.who.pat.0,stop){
    FixtureOutcome::Permitted=>{},FixtureOutcome::Denied=>{reject(&mut s,Failure::Auth,epoch_stop)?;return Ok(false)},
    _=>{reject(&mut s,Failure::Stale,epoch_stop)?;return Ok(false)},
   }
   if q.route==Route::ReceiveAdvertise{
    let gate=match owner.enter_roster_classic_read(){Ok(g)=>g,Err(_)=>{reject(&mut s,Failure::Unavailable,epoch_stop)?;return Ok(false)}};
    let active=bridge.advertisement(&gate,&q.who.user.0,&q.who.pat.0,pinned,stop)?;
    let value=active.heads.get("main").ok_or(io::ErrorKind::InvalidData)?;
    let mut pkt=packet(b"# service=git-receive-pack\n")?;pkt.extend_from_slice(b"0000");
    // No no-thin advertised; classic reachable external REF bases are
    // resolved by native stream/graph validation. No delete/atomic/sideband.
    pkt.extend(packet(format!("{} refs/heads/main\0report-status ofs-delta object-format=sha1\n",rv_large::repo::hex(value)).as_bytes())?);
    pkt.extend_from_slice(b"0000");Reply::Bytes(RECEIVE_ADVERT,pkt).send(&mut s,stop)?;return Ok(false)
   }
   let mut file=match writer.scratch(&q.who.user.0,&q.who.pat.0,stop){
    Ok(f)=>f,Err(_)=>{reject(&mut s,Failure::Unavailable,epoch_stop)?;return Ok(false)}
   };
   if q.length==4&&q.body.0==b"0000"{Reply::Bytes(RECEIVE_RESULT,Vec::new()).send(&mut s,stop)?;return Ok(false)}
   file.write_all(&q.body.0)?;
   let mut left=q.length.checked_sub(q.body.0.len()).ok_or(io::ErrorKind::InvalidData)?;
   let end=epoch_stop.min(Instant::now()+Duration::from_secs(30));let mut buf=[0;64*1024];
   while left!=0{
    let cap=left.min(buf.len());let n=read_deadline(&mut s,&mut buf[..cap],end)?;
    if n==0{return Err(io::ErrorKind::UnexpectedEof.into())}
    file.write_all(&buf[..n])?;left-=n
   }
   if file.metadata()?.len()!=q.length as u64{return Err(io::ErrorKind::InvalidData.into())}
   let (old,new,offset)=match receive(&mut file,q.length){
    Ok(x)=>x,Err(_)=>{reject(&mut s,Failure::Request,epoch_stop)?;return Ok(false)}
   };
   if pinned.heads.get("main")!=Some(&old){reject(&mut s,Failure::Stale,epoch_stop)?;return Ok(false)}
   let result=writer.publish_main(&q.who.user.0,&q.who.pat.0,old,new,&file,offset,stop);
   match result{
    FixtureOutcome::Durable=>{
     let gate=owner.enter_roster_classic_read()?;let fresh=LargeRepo::registered(gate.repo()?,gate.registration())?.snapshot(stop)?;
     let mut expected=pinned.clone();expected.heads.insert("main".into(),new);
     if fresh!=expected||gate.verify().is_err(){reject(&mut s,Failure::Unavailable,epoch_stop)?;return Ok(true)}
     *pinned=fresh;drop(gate);
     let mut body=packet(b"unpack ok\n")?;body.extend(packet(b"ok refs/heads/main\n")?);body.extend_from_slice(b"0000");
     Reply::Bytes(RECEIVE_RESULT,body).send(&mut s,stop)?;Ok(false)
    },
    FixtureOutcome::Denied=>{reject(&mut s,Failure::Auth,epoch_stop)?;Ok(false)},
    FixtureOutcome::Uncertain=>{reject(&mut s,Failure::Unavailable,epoch_stop)?;Ok(true)},
    _=>{
     let mut body=packet(b"unpack error\n")?;body.extend(packet(b"ng refs/heads/main refused\n")?);body.extend_from_slice(b"0000");
     Reply::Bytes(RECEIVE_RESULT,body).send(&mut s,stop)?;Ok(false)
    }
   }
  },
  _=>{
   let gate=match owner.enter_roster_classic_read(){Ok(g)=>g,Err(_)=>{reject(&mut s,Failure::Unavailable,epoch_stop)?;return Ok(false)}};
   let reply=match prepare(&gate,bridge,pinned,&q,stop){Ok(r)=>r,Err(e)=>{reject(&mut s,e,epoch_stop)?;return Ok(false)}};
   if let Err(e)=permit(&gate,&q.who,stop){reject(&mut s,e,epoch_stop)?;return Ok(false)}
   if gate.verify().is_err(){reject(&mut s,Failure::Unavailable,epoch_stop)?;return Ok(false)}
   reply.send(&mut s,stop)?;Ok(false)
  }
 }
}
fn packet(raw:&[u8])->io::Result<Vec<u8>>{
 if raw.len()>4092{return Err(io::ErrorKind::InvalidData.into())}
 let mut out=format!("{:04x}",raw.len()+4).into_bytes();out.extend_from_slice(raw);Ok(out)
}
fn receive(f:&mut File,total:usize)->io::Result<(rv_large::Oid,rv_large::Oid,u64)>{
 let bad=||io::Error::from(io::ErrorKind::InvalidData);
 f.seek(SeekFrom::Start(0))?;let mut len=[0u8;4];f.read_exact(&mut len)?;
 if !len.iter().all(u8::is_ascii_hexdigit){return Err(bad())}
 let n=usize::from_str_radix(std::str::from_utf8(&len).map_err(|_|bad())?,16).map_err(|_|bad())?;
 if !(87..=512).contains(&n)||n+4>=total{return Err(bad())}
 let mut raw=vec![0;n-4];f.read_exact(&mut raw)?;
 let raw=raw.strip_suffix(b"\n").unwrap_or(&raw);
 if raw.len()<83||raw[40]!=b' '||raw[81]!=b' '{return Err(bad())}
 let old=rv_large::repo::oid(&raw[..40])?;let new=rv_large::repo::oid(&raw[41..81])?;
 if new==old{return Err(bad())}
 let mut pieces=raw[82..].split(|b|*b==0);
 if pieces.next()!=Some(b"refs/heads/main".as_slice()){return Err(bad())}
 let caps=pieces.next().ok_or_else(bad)?;
 if pieces.next().is_some(){return Err(bad())}
 let caps=caps.strip_prefix(b" ").unwrap_or(caps);
 let mut seen=std::collections::BTreeSet::new();
 for c in caps.split(|b|*b==b' '){
  if !matches!(c,b"report-status"|b"object-format=sha1"|b"ofs-delta")||!seen.insert(c){return Err(bad())}
 }
 if !seen.contains(b"report-status".as_slice()){return Err(bad())}
 f.read_exact(&mut len)?;if &len!=b"0000"{return Err(bad())}
 let offset=(n+4) as u64;let mut magic=[0;4];f.read_exact(&mut magic)?;
 if &magic!=b"PACK"||total.checked_sub(n+4).ok_or_else(bad)?>40*1024*1024{return Err(bad())}
 Ok((old,new,offset))
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn exact_routes_and_receive_refused(){
  let slug="field-work";
  assert_eq!(route("GET","/git/field-work.git/info/refs?service=git-upload-pack",slug),Ok(Route::Advertise));
  assert_eq!(route("POST","/git/field-work.git/git-upload-pack",slug),Ok(Route::Upload));
  assert_eq!(route("GET","/git/field-work.git/info/refs?service=git-receive-pack",slug),Ok(Route::ReceiveAdvertise));
  assert_eq!(route("POST","/git/field-work.git/git-receive-pack",slug),Ok(Route::Receive));
  for p in ["/git/other.git/git-upload-pack","/git/field-work.git/git-upload-pack/","/r/field-work/mcp","/git/field-work.git/info/refs?service=git-upload-pack&x=1"]{assert_eq!(route("POST",p,slug),Err(Failure::Missing))}
 }
 #[test]fn invalid_basic(){
  for input in ["Bearer x","Basic AAAA","Basic Zm9vOg==","Basic Zm9vO===","","Basic \"abc\""]{assert!(basic(input).is_err())}
 }
}

pub(super) struct ClassicLane{owner:Arc<Admission>,writer:Option<ClassicRosterWriter>,bridge:ClassicReadOnly,pinned:Mutex<Snapshot>}
impl ClassicLane{
 pub(super) fn open(owner:Arc<Admission>,write:bool,until:Instant)->io::Result<Self>{
  let gate=owner.enter_roster_classic_read()?;
  let bridge=ClassicReadOnly::from_owner(&gate,until)?;
  let snap=LargeRepo::registered(gate.repo()?,gate.registration())?.snapshot(until)?;
  if snap.heads.is_empty(){return Err(io::ErrorKind::InvalidData.into())}
  gate.verify()?;drop(gate);
  let writer=if write{Some(ClassicRosterWriter::open(Arc::clone(&owner),until)?)}else{None};
  Ok(Self{owner,writer,bridge,pinned:Mutex::new(snap)})
 }
 pub(super) fn serve(&self,s:TcpStream,host:&str,until:Instant)->io::Result<()>{
  let mut pinned=self.pinned.lock().map_err(|_|io::ErrorKind::InvalidData)?;
  let shutdown=serve(s,host,&self.owner,self.writer.as_ref(),&self.bridge,&mut pinned,until);
  drop(pinned);
  if shutdown.unwrap_or(false){return Err(io::ErrorKind::InvalidData.into())}
  self.final_check(Instant::now()+Duration::from_secs(8))
 }
 pub(super) fn final_check(&self,until:Instant)->io::Result<()>{
  let gate=self.owner.enter_roster_classic_read()?;
  let actual=LargeRepo::registered(gate.repo()?,gate.registration())?.snapshot(until)?;
  let pinned=self.pinned.lock().map_err(|_|io::ErrorKind::InvalidData)?;
  if *pinned!=actual{return Err(io::ErrorKind::InvalidData.into())}
  gate.verify()?;drop(gate);drop(pinned);
  if let Some(writer)=&self.writer{writer.verify(until)?;}
  Ok(())
 }
}
