// SPDX-License-Identifier: MIT
//! One bounded native ingress for already-enrolled Git and MCP.
//! The operator, not HTTP, chooses repository, workers and release pins.
use crate::authority_policy;
use rv_mcp_gateway::{Gateway,Reply,api_bearer,bearer,route,reader_socket::ReaderSocket,rest_read};
use rv_owner_bridge::{OwnerLanes,pin::Program};
use rv_owner_custody::Admission;
use std::{fs::{File,OpenOptions},io::{self,Read,Write},net::{TcpListener,TcpStream},
 os::{fd::AsRawFd,unix::{fs::{MetadataExt,OpenOptionsExt},net::UnixStream,process::CommandExt}},
 path::Path,process::{Child,Stdio},sync::Arc,time::{Duration,Instant}};
unsafe extern "C"{fn fcntl(fd:i32,cmd:i32,...)->i32;fn geteuid()->u32;fn CRYPTO_memcmp(a:*const u8,b:*const u8,n:usize)->i32;}
fn bad()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"owner service refused")}
#[cfg(target_arch="x86_64")]const NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")]const NOFOLLOW:i32=0o100000;
#[derive(Clone,Copy,PartialEq,Eq)]
struct Stamp(u64,u64,u64,i64,i64);
fn stamp(m:&std::fs::Metadata)->Stamp{Stamp(m.dev(),m.ino(),m.len(),m.ctime(),m.ctime_nsec())}
fn authority(v:&str)->bool{authority_policy::canonical(v)}
pub struct Key{value:String}
impl Drop for Key{fn drop(&mut self){unsafe{self.value.as_mut_vec().fill(0)}}}
impl Key{
 pub fn from_trust(trust:&Path)->io::Result<Self>{
  if !trust.is_absolute()||trust.canonicalize()?!=trust{return Err(bad())}
  let meta=trust.metadata()?;if !meta.is_dir()||meta.uid()!=unsafe{geteuid()}||meta.mode()&0o7777!=0o700{return Err(bad())}
  let path=trust.join(".rv-edge-key");let mut file=OpenOptions::new().read(true).custom_flags(NOFOLLOW|0o4000).open(&path)?;
  let m=file.metadata()?;if !m.is_file()||m.nlink()!=1||m.uid()!=meta.uid()||m.gid()!=meta.gid()||m.mode()&0o7777!=0o600||m.len()!=65{return Err(bad())}
  let mut d=Vec::new();(&mut file).take(66).read_to_end(&mut d)?;
  if d.len()!=65||d[64]!=b'\n'||!d[..64].iter().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(x))||stamp(&m)!=stamp(&file.metadata()?)||stamp(&m)!=stamp(&std::fs::symlink_metadata(&path)?){return Err(bad())}
  d.pop();Ok(Self{value:String::from_utf8(d).map_err(|_|bad())?})
 }
 pub(super) fn same(&self,other:&Self)->bool{self.matches(&other.value)}
 fn matches(&self,s:&str)->bool{s.len()==64&&unsafe{CRYPTO_memcmp(s.as_ptr(),self.value.as_ptr(),64)}==0}
 pub fn copy(&self)->String{self.value.clone()}
}
pub struct ReaderLife{child:Child,_owner:UnixStream,_old:File,_copy:File}
impl ReaderLife{
 pub fn start(claim:&Arc<Admission>,trust:&Path,program:Program,host:&str,key:&Key,until:Instant)->io::Result<(Self,ReaderSocket)>{
  if !authority(host)||trust.canonicalize()?!=trust{return Err(bad())}
  let (old,copy,lock,path,values,nonce)={
    let g=claim.enter()?;claim.roster_write_bundle(&g)?
  };
  // reader must acquire the shared gate itself. Never hold an inherited
  // exclusive gate while waiting for the reader readiness handshake.
  drop(lock);
  let (owner,peer)=UnixStream::pair()?;
  let keep=[old.as_raw_fd(),copy.as_raw_fd(),peer.as_raw_fd()];
  let mut cmd=program.command()?;
  cmd.env_clear().current_dir(trust).arg("--serve-owned-eleven-read-reader-v1")
    .arg(claim.slug()).arg(host).arg(nonce)
    .args(keep.iter().map(|n|n.to_string())).arg(path).args(values.map(|n|n.to_string()))
    .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
  unsafe{cmd.pre_exec(move||{for fd in keep{if fcntl(fd,2,0i32)<0{return Err(io::Error::last_os_error())}}Ok(())});}
  let child=cmd.spawn()?;drop(peer);
  let mut live=Self{child,_owner:owner,_old:old,_copy:copy};
  let left=until.checked_duration_since(Instant::now()).ok_or_else(bad)?.min(Duration::from_secs(8));
  live._owner.set_read_timeout(Some(left))?;
  let mut response=[0;6];live._owner.read_exact(&mut response)?;
  if &response[..4]!=b"RVR1"||!live.alive(){return Err(bad())}
  claim.verify()?;
  let reader=ReaderSocket::new(u16::from_be_bytes([response[4],response[5]]),host.into(),claim.slug().into(),key.copy()).ok_or_else(bad)?;
  Ok((live,reader))
 }
 pub fn alive(&mut self)->bool{matches!(self.child.try_wait(),Ok(None))}
}
impl Drop for ReaderLife{
 fn drop(&mut self){
  let _=self._owner.shutdown(std::net::Shutdown::Both);
  let until=Instant::now()+Duration::from_secs(3);
  while self.alive()&&Instant::now()<until{std::thread::sleep(Duration::from_millis(5))}
  if self.alive(){let _=self.child.kill();let _=self.child.wait();}
 }
}
fn response(status:u16,text:&[u8])->Reply{Reply{status,body:text.to_vec()}}
fn denied()->Reply{response(403,br#"{"error":"untrusted origin"}"#)}
fn bad_request()->Reply{response(400,br#"{"error":"invalid request"}"#)}
fn unavailable()->Reply{response(503,br#"{"error":"service unavailable; inspect before retrying writes"}"#)}
fn auth()->Reply{response(401,br#"{"error":"authentication required"}"#)}
fn field(dst:&mut Option<String>,v:&str)->bool{if dst.is_some(){false}else{*dst=Some(v.to_owned());true}}
fn left(until:Instant)->Option<Duration>{until.checked_duration_since(Instant::now()).filter(|v|!v.is_zero())}
fn accept(h:&str)->(bool,bool){
 let mut j=false;let mut s=false;
 for part in h.split(','){
  let mut args=part.split(';');let base=args.next().unwrap_or("").trim();
  let mut positive=true;
  for arg in args{if let Some((name,v))=arg.trim().split_once('='){if name.trim().eq_ignore_ascii_case("q"){
    let n=v.trim().parse::<f64>();positive&=n.is_ok_and(|x|x>0.0&&x<=1.0);
  }}}
  if positive{j|=base.eq_ignore_ascii_case("application/json");s|=base.eq_ignore_ascii_case("text/event-stream")}
 }
 (j,s)
}
// Exact REST writes with separate authorizations for the roster writer and
// the registered PR publisher.
enum RestWrite{Roster(u8),Pull(rv_owner_pr::RestAction)}
fn rest_operation(path:&str,slug:&str)->Option<RestWrite>{
 let tail=path.strip_prefix("/repos/")?.strip_prefix(slug)?.strip_prefix("/api/v1/")?;
 Some(RestWrite::Roster(match tail{
  "issue_create"=>1,"issue_comment"=>2,"discussion_create"|"discussions"=>3,"discussion_reply"|"discussions/replies"=>4,
  "issue_close"=>5,"issue_reopen"=>6,"pr_comment"=>7,"pr_close"=>8,"discussion_answer"|"discussions/answer"=>9,
  "wake_claim"=>10,"wake_status"=>11,"wake_finish"=>12,
  "wake/claim"=>13,"wake/status"=>14,"wake/finish"=>15,
  "pr_open"=>return Some(RestWrite::Pull(rv_owner_pr::RestAction::Open)),
  "pr_review"=>return Some(RestWrite::Pull(rv_owner_pr::RestAction::Review)),
  "pr_ready"=>return Some(RestWrite::Pull(rv_owner_pr::RestAction::Ready)),
  _=>return None,
 }))
}
pub struct Mcp{slug:String,host:String,key:Key,claim:Arc<Admission>,reader:ReaderLife,gateway:Gateway<OwnerLanes>}
impl Mcp{
 pub fn new(claim:Arc<Admission>,reader:ReaderLife,lanes:OwnerLanes,host:String,key:Key)->io::Result<Self>{
  if !authority(&host){return Err(bad())}
  let slug=claim.slug().to_owned();let gateway=Gateway::new(slug.clone(),lanes).ok_or_else(bad)?;
  Ok(Self{slug,host,key,claim,reader,gateway})
 }
 pub fn alive(&mut self)->bool{self.reader.alive()&&self.claim.verify().is_ok()}
 fn read_operation(&self,path:&str)->Option<rest_read::Request>{
  if !self.gateway.backend().accepts_rest_reads(){return None}
  rest_read::Request::from_path(path,&self.slug)
 }
 pub(super) fn matches(&self,path:&str)->bool{route(path,&self.slug)||rest_operation(path,&self.slug).is_some()||self.read_operation(path).is_some()}
 fn request(&mut self,s:&mut TcpStream)->Reply{
  if !self.alive(){return unavailable()}
  let t=Instant::now()+Duration::from_secs(4);
  let mut raw=Vec::new();let mut temp=[0u8;1024];
  let at=loop{
   let Some(rem)=left(t)else{return bad_request()};
   if s.set_read_timeout(Some(rem)).is_err(){return bad_request()}
   let Ok(n)=s.read(&mut temp)else{return bad_request()};if n==0{return bad_request()}
   raw.extend_from_slice(&temp[..n]);
   if let Some(i)=raw.windows(4).position(|x|x==b"\r\n\r\n"){if i>8192{return bad_request()}break i}
   if raw.len()>8192{return bad_request()}
  };
  let Ok(h)=std::str::from_utf8(&raw[..at])else{return bad_request()};
  if !h.is_ascii(){return bad_request()}
  let mut lines=h.split("\r\n");let mut first=lines.next().unwrap_or("").split(' ');
  let method=first.next().unwrap_or("");let path=first.next().unwrap_or("");
  if first.next()!=Some("HTTP/1.1")||first.next().is_some(){return bad_request()}
  let rest=rest_operation(path,&self.slug);
  let read=self.read_operation(path);
  let api=rest.is_some()||read.is_some();
  if !route(path,&self.slug)&&!api{return response(404,br#"{"error":"not found"}"#)}
  let (mut host,mut origin,mut edge,mut authv,mut len,mut ctype,mut version)=(None,None,None,None,None,None,None);
  let(mut j,mut e)=(false,false);
  for (i,line) in lines.enumerate(){
   if i>=48||line.starts_with(' ')||line.starts_with('\t'){return bad_request()}
   let Some((name,v))=line.split_once(':')else{return bad_request()};
   if name.is_empty()||!name.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')||v.bytes().any(|b|b<32||b>=127){return bad_request()}
   let v=v.trim_matches(' ');let lower=name.to_ascii_lowercase();
   match lower.as_str(){
    "host" if field(&mut host,v)=>{},"origin" if field(&mut origin,v)=>{},"x-rattle-edge-key" if field(&mut edge,v)=>{},
    "authorization" if field(&mut authv,v)=>{},
    "content-length" if field(&mut len,v)=>{},"content-type" if field(&mut ctype,v)=>{},
    "mcp-protocol-version" if field(&mut version,v)=>{},
    "accept"=>{let(a,b)=accept(v);j|=a;e|=b;},
    "host"|"origin"|"x-rattle-edge-key"|"authorization"|"proxy-authorization"|"forwarded"|"cookie"|"x-real-ip"|"expect"|"upgrade"=>return denied(),
    "content-length"|"content-type"|"mcp-protocol-version"|"transfer-encoding"|"content-encoding"=>return bad_request(),
    other if other.starts_with("x-forwarded-")=>return denied(),
    _=>{},
   }
  }
  if host.as_deref()!=Some(&self.host)||origin.is_some_and(|o|o!=format!("https://{}",self.host))||
      !edge.as_deref().is_some_and(|v|self.key.matches(v)){return denied()}
  let Some(token)=authv.as_deref().and_then(|v|v.strip_prefix("Bearer ")).filter(|x|if api{api_bearer(x)}else{bearer(x)})else{return auth()};
  if read.is_some_and(|r|r.method()!=method){return response(404,br#"{"error":"not found"}"#)}
  if (api&&version.is_some())||version.as_deref().is_some_and(|v|v!="2025-11-25"){return bad_request()}
  if let Some(op)=read.filter(|r|r.method()=="GET"){
   if ctype.is_some()||len.as_deref().is_some_and(|n|n!="0")||raw.len()!=at+4{return bad_request()}
   let out=self.gateway.backend().rest_read(token,op,b"",Instant::now()+Duration::from_secs(22)).unwrap_or_else(unavailable);
   return if self.alive(){out}else{unavailable()}
  }
  if method!="POST"{return response(405,br#"{"error":"stateless POST only"}"#)}
  if !api&&(!j||!e){return response(406,br#"{"error":"Accept application/json and text/event-stream"}"#)}
  if !ctype.is_some_and(|v|matches!(v.to_ascii_lowercase().as_str(),"application/json"|"application/json; charset=utf-8")){return bad_request()}
  let Some(size)=len.filter(|x|!x.is_empty()&&x.len()<=6&&x.bytes().all(|b|b.is_ascii_digit())).and_then(|v|v.parse::<usize>().ok())else{return bad_request()};
  if size>32768{return response(413,br#"{"error":"too large"}"#)}
  let path=path.to_owned();let mut body=raw.split_off(at+4);raw.fill(0);
  if body.len()>size{return bad_request()}
  let t=Instant::now()+Duration::from_secs(4);
  while body.len()<size{
   let Some(rem)=left(t)else{return bad_request()};
   if s.set_read_timeout(Some(rem)).is_err(){return bad_request()}
   let n=(size-body.len()).min(temp.len());
   let Ok(n)=s.read(&mut temp[..n])else{return bad_request()};if n==0{return bad_request()}
   body.extend_from_slice(&temp[..n]);
  }
  let stop=Instant::now()+Duration::from_secs(22);
  let backend=self.gateway.backend();
  let out=match (rest,read){
   (Some(RestWrite::Roster(op)),_)=>backend.rest(token,op,&body,stop).unwrap_or_else(unavailable),
   (Some(RestWrite::Pull(action)),_)=>backend.rest_pull(action,token,&body,stop).unwrap_or_else(unavailable),
   (None,Some(op))=>backend.rest_read(token,op,&body,stop).unwrap_or_else(unavailable),
   (None,None)=>self.gateway.dispatch(&path,token,&body,stop),
  };
  if self.alive(){out}else{unavailable()}
 }
 pub fn serve(&mut self,mut stream:TcpStream){let out=self.request(&mut stream);send(&mut stream,out)}
}
fn send(s:&mut TcpStream,out:Reply){
 let reason=match out.status{200=>"OK",202=>"Accepted",400=>"Bad Request",401=>"Unauthorized",403=>"Forbidden",404=>"Not Found",405=>"Method Not Allowed",406=>"Not Acceptable",409=>"Conflict",413=>"Content Too Large",503=>"Service Unavailable",_=>"Refused"};
 let extra=if out.status==401{"WWW-Authenticate: Bearer\r\n"}else if out.status==405{"Allow: POST\r\n"}else{""};
 let header=format!("HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: same-origin\r\nConnection: close\r\nContent-Length: {}\r\n{}\r\n",out.status,reason,out.body.len(),extra);
 let until=Instant::now()+Duration::from_secs(4);
 for data in [header.as_bytes(),out.body.as_slice()]{
  let mut pending=data;while !pending.is_empty(){
   let Some(rem)=left(until)else{return};if s.set_write_timeout(Some(rem)).is_err(){return}
   let Ok(n)=s.write(pending)else{return};if n==0{return}pending=&pending[n..];
  }
 }
}
fn first_path(s:&TcpStream)->Option<(String,bool)>{
 let stop=Instant::now()+Duration::from_secs(3);let mut head=[0;8192];
 loop{
  s.set_read_timeout(Some(left(stop)?)).ok()?;let n=s.peek(&mut head).ok()?;if n==0{return None}
  if let Some(at)=head[..n].windows(2).position(|b|b==b"\r\n"){
   let line=std::str::from_utf8(&head[..at]).ok()?;let mut p=line.split(' ');
   let post=p.next()?=="POST";let path=p.next()?;if p.next()!=Some("HTTP/1.1")||p.next().is_some(){return None}
   return Some((path.to_owned(),post))
  }
  if n==head.len(){return None}std::thread::sleep(Duration::from_millis(2));
 }
}
// Do not admit work while a stop frame is partially received. The receiver
// enforces a finite frame deadline; it never changes the existing send mode.
fn stop_boundary(epoch:&mut Option<&mut crate::epoch::Epoch>)->io::Result<bool>{
 let Some(e)=epoch.as_deref_mut()else{return Ok(false)};
 loop{match e.poll_stop()?{
  crate::epoch::StopPoll::Continue=>return Ok(false),
  crate::epoch::StopPoll::Stop=>return Ok(true),
  crate::epoch::StopPoll::Pending=>std::thread::sleep(Duration::from_millis(5))
 }}
}
pub fn run(mut mcp:Mcp,git:crate::http::Smart,mut roster:crate::multi::Roster,lfs:Option<rv_owner_lfs::Lane>,mut browser:Option<crate::browser::BrowserLife>,mut hooks:Vec<crate::live_hook::LiveHook>,ssh:Option<crate::ssh_broker::Broker>,port:u16,count:usize,mut epoch:Option<&mut crate::epoch::Epoch>)->io::Result<Option<String>>{
 let listener=match epoch.as_deref_mut(){Some(e)=>e.listener()?,None=>TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,port))?};listener.set_nonblocking(true)?;
 let actual=listener.local_addr()?.to_string();
 if let Some(e)=epoch.as_deref_mut(){e.ready()?}else{println!("LISTEN {actual}");io::stdout().flush()?;}
 let deadline=Instant::now()+Duration::from_secs(240);
 let mut outbox=rv_owner_custody::Outbox::new();
 let mut used=0;let mut control_stop=false;while used<count&&Instant::now()<deadline{
  if stop_boundary(&mut epoch)?{control_stop=true;break}
  if !hooks.is_empty()&&(git.write_halted.load(std::sync::atomic::Ordering::Acquire)||!mcp.alive()||!hooks.iter_mut().all(crate::live_hook::LiveHook::alive)){
   for h in &hooks{h.withdraw()}
   return Err(bad())
  }
  if !mcp.alive()||!roster.alive()||browser.as_mut().is_some_and(|b|!b.alive())||(roster.enabled&&git.write_halted.load(std::sync::atomic::Ordering::Acquire)){return Err(bad())}
  if !git.write_halted.load(std::sync::atomic::Ordering::Acquire){outbox.tick(&git.claim);}
  if let Some(broker)=ssh.as_ref(){
   if let Some((socket,uid))=broker.accept()?{
    if stop_boundary(&mut epoch)?{control_stop=true;break}
    if crate::ssh_broker::Broker::serve(socket,uid,&git,&roster){
     used+=1;outbox.changed();
     if used>=count{break}
    }
    if stop_boundary(&mut epoch)?{control_stop=true;break}
   }
  }
  match listener.accept(){
   Ok((mut stream,_))=>{
    // Close an accepted but not yet admitted connection if stop is pending.
    if stop_boundary(&mut epoch)?{control_stop=true;break}
    used+=1;stream.set_nonblocking(false)?;
    if git.write_halted.load(std::sync::atomic::Ordering::Acquire){send(&mut stream,unavailable());continue}
    let (path,post)=first_path(&stream).unzip();
    let post=post==Some(true);
    if post {outbox.changed();}
    match path{
     Some(path) if mcp.matches(&path)=>mcp.serve(stream),
     Some(path) if roster.has_mcp(&path)=>roster.mcp_for(&path).ok_or_else(bad)?.serve(stream),
     Some(path) if lfs.as_ref().is_some_and(|lane|lane.matches(&path))=>{
      lfs.as_ref().ok_or_else(bad)?.serve_serial(stream)?;
     }
     Some(path) if roster.classic_for(&path).is_some()=>{
      roster.classic_for(&path).ok_or_else(bad)?.serve(stream,&actual,deadline)?;
     }
     Some(path) if path.starts_with("/git/")=>{
      if let Some(selected)=roster.select(&git,&path){selected.request(&mut stream,&actual).send(stream)}
      else if roster.enabled{crate::http::Reply::unauthorized().send(stream)}
      else{send(&mut stream,response(404,br#"{"error":"not found"}"#))}
     }
     Some(path) if browser.is_some()&&crate::browser::route(&path,post)=>{
      let browser=browser.as_mut().ok_or_else(bad)?;
      if browser.creates_repositories()&&crate::browser::repository_creation(&path,post){
       // The request loop is serial. Complete the old roster's ordinary
       // handback checks before admitting a potential roster transition.
       roster.final_checks(&git,Instant::now()+Duration::from_secs(8),true)?;
      }
      if let Some(created)=browser.serve(stream,&path,post,&git,&roster)?{return Ok(Some(created))}
     }
     _=>send(&mut stream,response(404,br#"{"error":"not found"}"#)),
    }
   }
   Err(e) if e.kind()==io::ErrorKind::WouldBlock=>{
    // A verified stop and an incoming connection can both wake this wait.
    // Loop back through stop_boundary and every owner check before accept.
    match epoch.as_deref() {
     Some(owner) if owner.verified_stop_enabled() && hooks.is_empty() => {
      owner.wait_idle(&listener, ssh.as_ref().map(crate::ssh_broker::Broker::fd), outbox.wake(deadline))?;
     }
     _ => std::thread::sleep(Duration::from_millis(5)),
    }
   }
   Err(e)=>return Err(e),
  }
 }
 // Close the owner's copy of the listener before consistency checks.
 if control_stop{drop(listener);}
 drop(ssh);
 if !git.write_halted.load(std::sync::atomic::Ordering::Acquire){outbox.stop(&git.claim);}
 if !hooks.is_empty(){
  let healthy=!git.write_halted.load(std::sync::atomic::Ordering::Acquire)&&mcp.alive()&&hooks.iter_mut().all(crate::live_hook::LiveHook::alive);
  // Withdraw all lanes before waiting on any individual child.
  for h in &hooks{h.withdraw()}
  if !healthy{return Err(bad())}
 }
 drop(hooks);
 if epoch.is_some()||roster.enabled{
  // This is a read-only final confirmation; do not reconcile or repair at
  // the boundary. A publication uncertainty requires an operator, not respawn.
  if git.write_halted.load(std::sync::atomic::Ordering::Acquire)||!mcp.alive()||!roster.alive()||browser.as_mut().is_some_and(|b|!b.alive()){return Err(bad())}
  let strict_receipts=epoch.as_deref().is_some_and(crate::epoch::Epoch::verified_stop_enabled);
  roster.final_checks(&git,Instant::now()+Duration::from_secs(8),strict_receipts)?;
 }
 Ok(None)
}


// Exactly the same cache and halt flag are used by the stock Git handler.
// The PR engine invokes this callback while already holding its owner's EX
// gate and supplies only a physically verified publication. Never relock.
pub struct RefCache{pub expected:Arc<std::sync::Mutex<crate::refs::BranchMap>>,pub halted:Arc<std::sync::atomic::AtomicBool>}
impl RefCache{
 pub fn new(map:crate::refs::BranchMap)->Self{Self{expected:Arc::new(std::sync::Mutex::new(map)),halted:Arc::new(std::sync::atomic::AtomicBool::new(false))}}
}
impl rv_owner_pr::EffectSink for RefCache{
 fn under_gate(&self,effect:rv_owner_pr::Effect<'_>,_:&rv_owner_custody::PublishGate<'_>)->bool{
  use std::sync::atomic::Ordering;
  match effect{
   rv_owner_pr::Effect::PublicationUncertain=>{self.halted.store(true,Ordering::Release);false},
   rv_owner_pr::Effect::RefLanded{branch,expected_before,new}=>{
    let updated=(||{
     if self.halted.load(Ordering::Acquire){return None}
     let mut map=self.expected.lock().ok()?;
     let value=map.get_mut(branch)?;
     if *value!=expected_before{return None}
     *value=new;Some(())
    })().is_some();
    if !updated{self.halted.store(true,Ordering::Release)}updated
   }
  }
 }
}
