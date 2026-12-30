// SPDX-License-Identifier: MIT
//! Registered Git LFS Basic lane: no listener or additional Forge authority.
mod auth;
mod auth_witness;
mod core;
mod files;
mod acl;
mod batch;
mod lfs_json;
mod locks;
mod store;
use std::{collections::BTreeMap,fs::File,io::{self,BufRead,BufReader,Read,Write},
 net::TcpStream,path::Path,
 sync::{Arc,atomic::{AtomicBool,AtomicUsize,Ordering}},time::{Duration,Instant}};
use rv_owner_custody::Admission;
use auth::Credential;
use store::{Store,CHUNK,LIMIT,check_time};

#[derive(Clone,Copy,Debug)]
pub struct Fail(pub u16);
pub type Result<T>=std::result::Result<T,Fail>;
impl From<io::Error> for Fail{
 fn from(e:io::Error)->Self{
  if matches!(e.kind(),io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock){Self(408)}else{Self(503)}
 }
}

/// Native offline operator enrollment. Existing cold Admission leases are
/// required and the external manifest is created only after full parity.
pub fn enroll_binding(anchor:&Admission,siblings:&[Admission],original_lfs:&Path,copy_lfs:&Path,trust:&Path)->io::Result<()>{
 store::enroll_binding(anchor,siblings,original_lfs,copy_lfs,trust)
   .map_err(|_|io::Error::other("offline LFS binding refused"))
}
const MIME:&str="application/vnd.git-lfs+json";
const MAX_BATCH:usize=12*1024;
const MAX_HEADER:usize=8*1024;
const IDLE:Duration=Duration::from_secs(12);
const TRANSFER:Duration=Duration::from_secs(180);
const ACTIVE:usize=4;
fn limit(sock:&TcpStream,end:Instant,write:bool)->Result<()>{
 let left=end.checked_duration_since(Instant::now()).filter(|t|!t.is_zero()).ok_or(Fail(408))?;
 if write{sock.set_write_timeout(Some(IDLE.min(left)))?;}else{sock.set_read_timeout(Some(IDLE.min(left)))?;}
 Ok(())
}
fn send(out:&mut TcpStream,mut bytes:&[u8],end:Instant)->Result<()>{
 while !bytes.is_empty(){
  limit(out,end,true)?;
  match out.write(bytes){
   Ok(0)=>return Err(Fail(503)),
   Ok(n)=>bytes=&bytes[n..],
   Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
   Err(e)=>return Err(e.into()),
  }
 }
 Ok(())
}
fn reason(code:u16)->(&'static str,&'static str){
 match code{
  200=>("OK",""),
  201=>("Created",""),
  400=>("Bad Request","Invalid object request"),
  401=>("Unauthorized","Credentials required"),
  403=>("Forbidden","Credentials do not permit this operation"),
  404=>("Not Found","Object unavailable"),
  405=>("Method Not Allowed","Method not supported"),
  408=>("Request Timeout","Object transfer timed out"),
  409=>("Conflict","File already locked"),
  411=>("Length Required","Content-Length required"),
  413=>("Content Too Large","Request body exceeds limit"),
  415=>("Unsupported Media Type","Expected Git LFS JSON content type"),
  416=>("Range Not Satisfiable","Download ranges are not supported"),
  417=>("Expectation Failed","Expectation not supported"),
  422=>("Unprocessable Content","Invalid object metadata, size or SHA-256"),
  429=>("Too Many Requests","Object service busy"),
  507=>("Insufficient Storage","Object storage limit reached"),
  _=>("Service Unavailable","Object storage unavailable"),
 }
}
fn head(out:&mut TcpStream,status:u16,content:&str,length:u64,extra:&str,end:Instant)->Result<()>{
 limit(out,end,true)?;
 let (phrase,_)=reason(status);
 send(out,format!("HTTP/1.1 {status} {phrase}\r\nContent-Type: {content}\r\nContent-Length: {length}\r\nConnection: close\r\nCache-Control: private, no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\n{extra}\r\n").as_bytes(),end)?;
 Ok(())
}
fn reply(out:&mut TcpStream,status:u16,body:&[u8],end:Instant)->Result<()>{
 let extra=match status{
  401=>"WWW-Authenticate: Basic realm=\"RattleVCS Forge\"\r\n",
  405=>"Allow: POST, GET, PUT\r\n",
  429=>"Retry-After: 1\r\n",
  _=>"",
 };
 head(out,status,MIME,body.len() as u64,extra,end)?;
 send(out,body,end)?;
 Ok(())
}
fn error(out:&mut TcpStream,status:u16){
 let body=format!("{{\"message\":\"{}\"}}",reason(status).1);
 let _=reply(out,status,body.as_bytes(),Instant::now()+Duration::from_secs(2));
}
struct Wipe(Vec<u8>);
impl Drop for Wipe{fn drop(&mut self){auth::clear(&mut self.0)}}
fn decode_basic(data:&[u8])->Result<Credential>{
 let at=data.iter().position(|b|*b==b' ').ok_or(Fail(401))?;
 if !data[..at].eq_ignore_ascii_case(b"Basic"){return Err(Fail(401));}
 let input=&data[at+1..];
 if input.is_empty()||input.len()>128||input.len()%4!=0{return Err(Fail(401));}
 let mut out=Wipe(Vec::with_capacity(96));
 let val=|x|match x{b'A'..=b'Z'=>Some(x-b'A'),b'a'..=b'z'=>Some(x-b'a'+26),
   b'0'..=b'9'=>Some(x-b'0'+52),b'+'=>Some(62),b'/'=>Some(63),_=>None};
 for (i,q) in input.chunks_exact(4).enumerate(){
  let last=i+1==input.len()/4;
  let x=val(q[0]).ok_or(Fail(401))?;let y=val(q[1]).ok_or(Fail(401))?;
  out.0.push(x<<2|y>>4);
  if q[2]==b'='{
   if !last||q[3]!=b'='||y&15!=0{return Err(Fail(401));}
   continue;
  }
  let z=val(q[2]).ok_or(Fail(401))?;
  out.0.push(y<<4|z>>2);
  if q[3]==b'='{
   if !last||z&3!=0{return Err(Fail(401));}
   continue;
  }
  out.0.push(z<<6|val(q[3]).ok_or(Fail(401))?);
 }
 let at=out.0.iter().position(|b|*b==b':').ok_or(Fail(401))?;
 Credential::parse(&out.0[..at],&out.0[at+1..])
}
struct Request{method:String,slug:String,target:String,headers:BTreeMap<String,Wipe>}
impl Request {
 fn h(&self,name:&str)->Option<&[u8]>{self.headers.get(name).map(|v|v.0.as_slice())}
 fn auth(&mut self)->Result<Credential>{let data=self.headers.remove("authorization").ok_or(Fail(401))?;decode_basic(&data.0)}
 fn body_policy(&self,cap:u64,upload:bool)->Result<(u64,bool)>{
  for header in ["transfer-encoding","content-encoding","content-range"]{
   if self.h(header).is_some(){return Err(Fail(400));}
  }
  let raw=self.h("content-length").ok_or(Fail(411))?;
  if raw.is_empty()||raw.len()>10||!raw.iter().all(u8::is_ascii_digit){return Err(Fail(400));}
  let n=std::str::from_utf8(raw).map_err(|_|Fail(400))?.parse::<u64>().map_err(|_|Fail(400))?;
  if n>cap{return Err(Fail(413));}
  let pending=match self.h("expect"){
   Some(v) if upload&&v.eq_ignore_ascii_case(b"100-continue")=>true,
   Some(_)=>return Err(Fail(417)),
   None=>false,
  };
  Ok((n,pending))
 }
}
fn parse(reader:&mut BufReader<TcpStream>,end:Instant)->Result<Request>{
 let mut block=Wipe(Vec::with_capacity(MAX_HEADER));
 loop {
  limit(reader.get_ref(),end,false)?;
  let data=reader.fill_buf()?;
  if data.is_empty(){return Err(Fail(400));}
  let mut n=0;
  for &b in data{
   n+=1;
   if block.0.len()>=MAX_HEADER{return Err(Fail(400));}
   block.0.push(b);
   if block.0.ends_with(b"\r\n\r\n"){break;}
  }
  reader.consume(n);
  if block.0.ends_with(b"\r\n\r\n"){break;}
 }
 let text=std::str::from_utf8(&block.0).map_err(|_|Fail(400))?;
 if !text.is_ascii(){return Err(Fail(400));}
 let mut lines=text.strip_suffix("\r\n\r\n").ok_or(Fail(400))?.split("\r\n");
 let mut top=lines.next().ok_or(Fail(400))?.split(' ');
 let method=top.next().ok_or(Fail(400))?;
 let path=top.next().ok_or(Fail(400))?;
 if top.next()!=Some("HTTP/1.1")||top.next().is_some()||method.is_empty()||!method.bytes().all(|c|c.is_ascii_uppercase()){return Err(Fail(400));}
 let (slug,target)=path.strip_prefix("/git/").and_then(|rest|rest.split_once(".git/info/lfs/")).ok_or(Fail(404))?;
 if !auth::safe_slug(slug.as_bytes()){return Err(Fail(404));}
 let target=if let Some(object)=target.strip_prefix("objects/"){
  if !(object=="batch"||store::good_oid(object)){return Err(Fail(404));}
  object
 }else if matches!(target.split('?').next(),Some("locks"))||target.starts_with("locks/"){
  target
 }else{return Err(Fail(404))};
 let mut headers=BTreeMap::new();
 for line in lines{
  let (k,v)=line.split_once(':').ok_or(Fail(400))?;
  if k.is_empty()||k.len()>64||!k.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')||
      !v.bytes().all(|c|(32..=126).contains(&c)||c==b'\t')||headers.len()>=48{return Err(Fail(400));}
  let k=k.to_ascii_lowercase();
  let v=v.trim_matches([' ','\t']).as_bytes();
  if headers.insert(k,Wipe(v.to_vec())).is_some(){return Err(Fail(400));}
 }
 if headers.get("host").map(|s|s.0.as_slice())!=Some(b"127.0.0.1"){return Err(Fail(400));}
 Ok(Request{method:method.to_owned(),slug:slug.to_owned(),target:target.to_owned(),headers})
}
struct Body<'a>{reader:&'a mut BufReader<TcpStream>,out:&'a mut TcpStream,left:u64,until:Instant,expect:bool}
impl Body<'_>{
 fn take(&mut self,buf:&mut[u8])->Result<usize>{
  let n=buf.len().min(CHUNK).min(self.left as usize);
  if n==0{return Ok(0);}
  if self.expect{
   self.expect=false;
   send(self.out,b"HTTP/1.1 100 Continue\r\n\r\n",self.until)?;
  }
  limit(self.reader.get_ref(),self.until,false)?;
  let len=self.reader.read(&mut buf[..n])?;
  if len==0{return Err(Fail(400));}
  self.left-=len as u64;
  Ok(len)
 }
}
struct Host{store:Store,origin:batch::Origin,uploads:bool}
fn json_media(request:&Request)->Result<()>{
  let media=request.h("content-type").and_then(|x|std::str::from_utf8(x).ok()).ok_or(Fail(415))?;
  let normalized=media.to_ascii_lowercase();
  let shape=match normalized.split_once(';'){
   None=>normalized==MIME,
   Some((main,extra))=>main.trim_end()==MIME&&matches!(extra.split_once('='),Some((k,v)) if k.trim()=="charset"&&
      (v.trim()=="utf-8"||v.trim()=="\"utf-8\"")),
  };
  if shape{Ok(())}else{Err(Fail(415))}
}
impl Host{
 fn batch(&self,request:&Request,who:&Credential,reader:&mut BufReader<TcpStream>,out:&mut TcpStream)->Result<()>{
  json_media(request)?;
  let (length,_)=request.body_policy(MAX_BATCH as u64,false)?;
  let until=Instant::now()+Duration::from_secs(8);
  let mut data=vec![0;length as usize];
  let mut stream=Body{reader,out,left:length,until,expect:false};
  let mut i=0;
  while i<data.len(){i+=stream.take(&mut data[i..])?;}
  let plan=batch::parse(&data).map_err(Fail)?;
  let upload=plan.operation==batch::Operation::Upload;
  self.store.gate.check(who,&request.slug,upload,until)?;
  if upload&&!self.uploads{return Err(Fail(405));}
  let storage=self.store.layout()?;
  let mut states=Vec::with_capacity(plan.objects.len());
  for row in &plan.objects {
   check_time(until)?;
   states.push(match self.store.query(&storage,&request.slug,&row.oid)? {
    Some(size) if size==u64::from(row.size)=>batch::ObjectState::Present,
    Some(_)=>batch::ObjectState::WrongSize,
    None=>batch::ObjectState::Missing,
   });
  }
  let response=batch::render(&plan,&states,&request.slug,&self.origin)?;
  self.store.gate.check(who,&request.slug,upload,until)?;
  let _=reply(out,200,&response,until);
  Ok(())
 }
 fn locks(&self,request:&Request,who:&Credential,input:&mut BufReader<TcpStream>,out:&mut TcpStream)->Result<()>{
  use locks::Operation;
  use rv_owner_custody::lfs_locks as catalogue;
  let op=Operation::from_request(&request.method,&request.target)?;
  let mutating=op.writes();
  let until=Instant::now()+Duration::from_secs(8);
  let user=std::str::from_utf8(&who.user).map_err(|_|Fail(401))?;
  let (status,response)=match op {
   Operation::List(query)=>{
    if request.h("content-length").is_some_and(|v|v!=b"0")||request.h("transfer-encoding").is_some()||
       request.h("content-encoding").is_some()||request.h("expect").is_some(){return Err(Fail(400))}
    let filters=locks::Filters::parse(query)?;
    self.store.locks(&request.slug,who,false,false,until,|claim,gate,_| {
     catalogue::list(claim,gate,filters.query()).map(|page|(200,locks::response(page,None))).or_else(locks::error)
    })?
   },
   action=>{
    json_media(request)?;
    let (length,_)=request.body_policy(locks::CAP as u64,false)?;
    let mut raw=vec![0;length as usize];
    let mut stream=Body{reader:input,out,left:length,until,expect:false};
    let mut at=0;
    while at<raw.len(){at+=stream.take(&mut raw[at..])?;}
    let params=locks::body(&raw)?;
    if matches!(action,Operation::Verify) {
     let query=locks::verify(&params)?;
     self.store.locks(&request.slug,who,true,false,until,|claim,gate,_| {
      catalogue::list(claim,gate,query).map(|page|(200,locks::response(page,Some(user)))).or_else(locks::error)
     })?
    }else{
     if !self.uploads{return Err(Fail(405))}
     let (status,mutation)=match action{
      Operation::Create=>(201,locks::create(&params)?),
      Operation::Unlock(id)=>(200,locks::unlock(id,&params)?),
      _=>return Err(Fail(405)),
     };
     self.store.locks(&request.slug,who,true,mutating,until,|claim,gate,owner| {
      catalogue::apply(claim,gate,user,owner,mutation).map(|row|(status,locks::receipt(&row))).or_else(locks::error)
     })?
    }
   }
  };
  let _=reply(out,status,response.as_bytes(),until);
  Ok(())
 }
 fn get(&self,r:&Request,who:&Credential,out:&mut TcpStream)->Result<()>{
  if r.h("content-length").is_some_and(|v|v!=b"0")||r.h("transfer-encoding").is_some()||
     r.h("content-encoding").is_some(){return Err(Fail(400));}
  if r.h("range").is_some()||r.h("if-range").is_some(){return Err(Fail(416));}
  let until=Instant::now()+TRANSFER;
  let (mut file,stamp)=self.store.download(&r.slug,&r.target,until)?;
  self.store.gate.check(who,&r.slug,false,until)?;
  self.store.recheck(&r.slug,&r.target,&file,stamp)?;
  // Once sending has begun, close on failure instead of appending JSON.
  let _=download(out,&mut file,stamp.1,until);
  Ok(())
 }
 fn serve(&self,mut input:BufReader<TcpStream>,mut out:TcpStream)->Result<()>{
  let mut request=match parse(&mut input,Instant::now()+Duration::from_secs(8)){
   Ok(r)=>r,Err(e)=>{error(&mut out,e.0); return Ok(());},
  };
  let result=(||{
   if !self.store.online(){return Err(Fail(503));}
   self.store.repo(&request.slug)?;
   if request.target.starts_with("locks"){
    let who=request.auth()?;
    return self.locks(&request,&who,&mut input,&mut out)
   }
   let batch=request.target=="batch";
   let write=request.method=="PUT";
   if (batch&&request.method!="POST")||(!batch&&!matches!(request.method.as_str(),"GET"|"PUT")){return Err(Fail(405));}
   let who=request.auth()?;
   let end=Instant::now()+if batch{Duration::from_secs(8)}else{TRANSFER};
   self.store.gate.check(&who,&request.slug,write,end)?;
   if batch{return self.batch(&request,&who,&mut input,&mut out);}
   if !write{return self.get(&request,&who,&mut out);}
   if !self.uploads{return Err(Fail(405));}
   let (size,expect)=request.body_policy(LIMIT,true)?;
   let mut source=Body{reader:&mut input,out:&mut out,left:size,until:end,expect};
   self.store.upload(&request.slug,&request.target,size,&who,end,|p|source.take(p),||Ok(()))?;
   if source.left!=0{return Err(Fail(503));}
   let _=reply(&mut out,200,b"",end);
   Ok(())
  })();
  if let Err(e)=result{error(&mut out,e.0);}
  Ok(())
 }
}
fn download(out:&mut TcpStream,file:&mut File,mut left:u64,until:Instant)->Result<()>{
 head(out,200,"application/octet-stream",left,
   "Content-Disposition: attachment\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'; sandbox\r\nAccept-Ranges: none\r\n",until)?;
 let mut buf=vec![0;CHUNK];
 while left!=0{
  check_time(until)?;
  let cap=CHUNK.min(left as usize);let n=file.read(&mut buf[..cap])?;
  if n==0||n>cap{return Err(Fail(503));}
  send(out,&buf[..n],until)?;
  left-=n as u64;
 }
 Ok(())
}
/// Operator selects real .29 source/copy/control bindings and public TLS origin.
/// Plain HTTP is accepted only from the same existing loopback ingress.
pub struct Config<'a>{
 pub original_lfs:&'a Path,
 pub copy_lfs:&'a Path,
 pub enrollment:&'a Path,
 pub public_host:&'a str,
 pub public_port:u16,
 pub uploads:bool,
}
struct Permit(Arc<AtomicUsize>);
impl Drop for Permit{fn drop(&mut self){self.0.fetch_sub(1,Ordering::AcqRel);}}
pub struct Lane{
 host:Arc<Host>,
 routes:Vec<String>,
 active:Arc<AtomicUsize>,
 stopping:Arc<AtomicBool>,
}
impl Lane{
 pub fn open(claim:Arc<Admission>,args:Config<'_>,halted:Arc<AtomicBool>)->io::Result<Self>{
  Self::open_roster(claim,Vec::new(),args,halted)
 }
 pub fn open_roster(claim:Arc<Admission>,members:Vec<Arc<Admission>>,args:Config<'_>,halted:Arc<AtomicBool>)->io::Result<Self>{
  let open=(||->Result<Self>{
   if halted.load(Ordering::Acquire){return Err(Fail(503));}
   let origin=batch::Origin::new(args.public_host,args.public_port)?;
   let routes=std::iter::once(&claim).chain(&members).map(|c|format!("/git/{}.git/info/lfs/",c.slug())).collect();
   let stopping=Arc::new(AtomicBool::new(false));
   let store=Store::open_roster(claim,members,args.original_lfs,args.copy_lfs,args.enrollment,halted,stopping.clone())?;
   Ok(Self{host:Arc::new(Host{store,origin,uploads:args.uploads}),routes,
      active:Arc::new(AtomicUsize::new(0)),stopping})
  })();
  open.map_err(|_|io::Error::new(io::ErrorKind::InvalidData,"Registered LFS admission refused"))
 }
 /// Reserve even malformed suffixes for the LFS parser, never fall back
 /// to broad Git routing on an LFS namespace.
 pub fn matches(&self,path:&str)->bool{self.routes.iter().any(|route|path.starts_with(route))}
 fn check_stream(stream:&TcpStream)->io::Result<()>{
  let local=stream.local_addr()?.ip();
  let peer=stream.peer_addr()?.ip();
  if !local.is_ipv4()||!local.is_loopback()||!peer.is_ipv4()||!peer.is_loopback(){
   return Err(io::Error::new(io::ErrorKind::PermissionDenied,"LFS requires loopback TLS ingress"));
  }
  stream.set_nonblocking(false)
 }
 /// The owner dispatches this connection serially before admitting another
 /// mutating lane. No publication guard may be held by the caller.
 pub fn serve_serial(&self,mut stream:TcpStream)->io::Result<()>{
  Self::check_stream(&stream)?;
  if !self.host.store.online(){error(&mut stream,503);return Ok(())}
  let source=stream.try_clone()?;
  self.host.serve(BufReader::with_capacity(MAX_HEADER,source),stream)
      .map_err(|_|io::Error::other("LFS stream ended unavailable"))
 }
 /// Workers are permitted only when all sibling lanes fence and recheck
 /// the shared halt flag under their own current publication gate.
 pub fn serve(&self,mut stream:TcpStream)->io::Result<()>{
  Self::check_stream(&stream)?;
  if !self.host.store.online(){error(&mut stream,503);return Ok(())}
  if self.active.fetch_update(Ordering::AcqRel,Ordering::Acquire,|n|(n<ACTIVE).then_some(n+1)).is_err(){
   error(&mut stream,429);return Ok(())
  }
  let slot=Permit(self.active.clone());
  let host=self.host.clone();
  let input=stream.try_clone()?;
  std::thread::Builder::new().stack_size(384*1024).spawn(move||{
   let _slot=slot;
   let _=host.serve(BufReader::with_capacity(MAX_HEADER,input),stream);
  })?;
  Ok(())
 }
}
impl Drop for Lane{
 fn drop(&mut self){self.stopping.store(true,Ordering::Release);}
}

/// First native LFS setup only, no enrollment and no data migration.
pub fn copy_fresh_store(claim:&Admission,original:&Path,target:&Path)->io::Result<()>{
 store::copy_fresh_store(claim,original,target).map_err(|_|io::Error::other("fresh LFS copy refused"))
}

/// Bounded, read-only proof for a stopped single-anchor installation.
/// Requires pre-existing LFS enrollment/READY and a held cold Forge Admission.
/// Both LFS writer leases remain held across the callback and recheck.
pub fn with_stopped_lfs_proof<T>(claim:&Admission,original:&Path,active:&Path,enrollment:&Path,until:Instant,
 consume:impl FnOnce([u8;32])->io::Result<T>)->io::Result<T>{
 store::with_stopped_lfs_proof(claim,original,active,enrollment,until,consume)
}

/// Application variant borrowing the verified ordinary Forge roster while
/// retaining the same writer leases and stopped-state witness format.
pub fn with_stopped_application_lfs_proof<T>(claim:&Admission,original:&Path,active:&Path,enrollment:&Path,until:Instant,
 consume:impl FnOnce([u8;32])->io::Result<T>)->io::Result<T>{
 store::with_stopped_application_lfs_proof(claim,original,active,enrollment,until,consume)
}
