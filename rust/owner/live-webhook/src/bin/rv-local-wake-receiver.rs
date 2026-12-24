// SPDX-License-Identifier: MIT
//! Explicit synthetic local receiver; no public listener, URLs from
//! requests, free text, shell commands, or provider execution.
#[path="../receiver_gate.rs"]mod receiver_gate;
#[path="../json.rs"]mod json;
#[path="../../../bridge/src/pin.rs"]mod pin;
use receiver_gate::{Grant,Kind,Pulse};
use std::{collections::BTreeMap,fs::{File,OpenOptions},io::{self,Read,Write},net::{Ipv4Addr,TcpListener,TcpStream},
 os::unix::fs::{MetadataExt,OpenOptionsExt},path::{Path,PathBuf},process::Stdio,time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
use json::{Field,Params};
use std::ffi::c_void;
#[link(name="crypto")]
unsafe extern "C"{
 fn geteuid()->u32;
 fn renameat2(oldfd:i32,old:*const std::ffi::c_char,newfd:i32,new:*const std::ffi::c_char,flags:u32)->i32;
 fn EVP_Q_digest(ctx:*mut c_void,alg:*const u8,prop:*const u8,data:*const u8,n:usize,out:*mut u8,len:*mut usize)->i32;
}
fn digest(data:&[u8])->Option<[u8;32]>{
 let mut value=[0;32];let mut len=0;
 (unsafe{EVP_Q_digest(std::ptr::null_mut(),b"SHA256\0".as_ptr(),std::ptr::null(),data.as_ptr(),data.len(),value.as_mut_ptr(),&mut len)}==1&&len==32).then_some(value)
}
fn fixture_only()->Option<()>{
 // This profile is intentionally not an installable public receiver.
 // Require the verified one-UID private loopback-only test namespace.
 let uid=std::fs::read_to_string("/proc/self/uid_map").ok()?;
 let rows=uid.lines().collect::<Vec<_>>();
 if rows.len()!=1||rows[0].split_whitespace().last()!=Some("1"){return None}
 let net=std::fs::read_to_string("/proc/net/dev").ok()?;
 let names=net.lines().filter_map(|s|s.split_once(':').map(|(n,_)|n.trim())).collect::<Vec<_>>();
 if names!=["lo"]{return None}
 let routes=std::fs::read_to_string("/proc/net/route").ok()?;
 for row in routes.lines().skip(1){
  let fields=row.split_whitespace().collect::<Vec<_>>();
  if fields.len()<2||fields[0]!="lo"||fields[1]=="00000000"{return None}
 }
 Some(())
}
#[cfg(target_arch="x86_64")]const NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")]const NOFOLLOW:i32=0o100000;
const HOST:&str="owner.example.invalid:8443";
const FIXED:&str="metadata-receipt";
fn refused()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"local receipt unavailable")}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn id(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')}
fn num(s:&str)->bool{!s.is_empty()&&s.len()<=10&&!s.starts_with('0')&&s.bytes().all(|b|b.is_ascii_digit())&&s.parse::<i32>().is_ok_and(|v|v>0)}
fn slug(s:&str)->bool{!s.is_empty()&&s.len()<=63&&!s.starts_with('-')&&!s.ends_with('-')&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')}
fn kind(s:&str)->Option<Kind>{match s{"discussion.topic.created"=>Some(Kind::Topic),"discussion.reply.created"=>Some(Kind::Reply),_=>None}}
fn label(k:Kind)->&'static str{match k{Kind::Topic=>"discussion.topic.created",Kind::Reply=>"discussion.reply.created"}}
fn entity(s:&str,k:Kind)->bool{
 let mut v=s.split(':');let tag=match k{Kind::Topic=>"topic",Kind::Reply=>"reply"};
 v.next()==Some(tag)&&v.next().is_some_and(num)&&(k==Kind::Topic||v.next().is_some_and(num))&&v.next().is_none()
}
fn directory(p:&Path)->Option<File>{
 if !p.is_absolute()||p.canonicalize().ok()?.as_path()!=p{return None}
 let f=File::open(p).ok()?;let m=f.metadata().ok()?;
 (m.is_dir()&&m.uid()==unsafe{geteuid()}&&m.mode()&0o7777==0o700).then_some(f)
}
fn read_leaf(p:&Path,n:usize)->Option<Vec<u8>>{
 let mut f=OpenOptions::new().read(true).custom_flags(NOFOLLOW|0o4000).open(p).ok()?;
 let m=f.metadata().ok()?;
 if !m.is_file()||m.nlink()!=1||m.uid()!=unsafe{geteuid()}||m.mode()&0o7777!=0o600||m.len()>n as u64{return None}
 let mut v=Vec::new();(&mut f).take(n as u64+1).read_to_end(&mut v).ok()?;
 let a=f.metadata().ok()?;let b=std::fs::symlink_metadata(p).ok()?;
 let stamp=|x:&std::fs::Metadata|(x.dev(),x.ino(),x.len(),x.ctime(),x.ctime_nsec());
 (v.len()as u64==m.len()&&stamp(&m)==stamp(&a)&&stamp(&m)==stamp(&b)).then_some(v)
}
struct LocalGrant{path:PathBuf,key:String,k:Kind}
struct Config{root:PathBuf,root_id:(u64,u64),config_hash:[u8;32],slug:String,agent:String,token:String,edge:String,sign:String,port:u16,program:pin::Program,topics:LocalGrant,replies:LocalGrant}
impl Drop for Config{fn drop(&mut self){for s in [&mut self.token,&mut self.edge,&mut self.sign]{unsafe{s.as_mut_vec().fill(0)}}}}
fn grant(path:&Path,repo:&str,agent:&str,k:Kind)->Option<LocalGrant>{
 directory(path)?;directory(&path.join("receipts"))?;
 let raw=String::from_utf8(read_leaf(&path.join("grant"),384)?).ok()?;
 let v=raw.strip_suffix('\n')?.split('\n').collect::<Vec<_>>();
 if v.len()!=7||v[0]!="RV_GRANT1"||!hex(v[1],32)||v[2]!=repo||v[3]!=agent||v[4]!="local-synthetic"||v[5]!=label(k)||v[6]!=FIXED{return None}
 Some(LocalGrant{path:path.to_owned(),key:v[1].into(),k})
}
impl Config{
 fn load(root:&Path)->Option<Self>{
  if unsafe{geteuid()}==0{return None}
  fixture_only()?;
  let root_meta=directory(root)?.metadata().ok()?;
  let root_id=(root_meta.dev(),root_meta.ino());
  directory(&root.join("acks"))?;directory(&root.join("pending"))?;
  let mut raw=String::from_utf8(read_leaf(&root.join("receiver.conf"),2048)?).ok()?;
  let config_hash=digest(raw.as_bytes())?;
  let values=raw.strip_suffix('\n')?.split('\n').collect::<Vec<_>>();
  if values.len()!=10||values[0]!="RV_LOCAL_RECEIVER1"||!slug(values[1])||!id(values[2],22)||
     !values[3].starts_with("rva_api_")||!id(&values[3][8..],43)||!hex(values[4],64)||!id(values[5],43)||
     values[6]!=HOST||!hex(values[9],64){return None}
  let port=values[7].parse::<u16>().ok()?;
  if port<1024||values[7]!=port.to_string(){return None}
  let mut checksum=[0u8;32];for(i,x)in checksum.iter_mut().enumerate(){*x=u8::from_str_radix(&values[9][2*i..2*i+2],16).ok()?}
  let program=pin::Program::from_operator(Path::new(values[8]),checksum).ok()?;
  let topics=grant(&root.join("topic-grant"),values[1],values[2],Kind::Topic)?;
  let replies=grant(&root.join("reply-grant"),values[1],values[2],Kind::Reply)?;
  let out=Self{root:root.to_owned(),root_id,config_hash,slug:values[1].into(),agent:values[2].into(),
   token:values[3].into(),edge:values[4].into(),sign:values[5].into(),port,program,topics,replies};
  drop(values);unsafe{raw.as_mut_vec().fill(0)}Some(out)
 }
 fn live(&self)->Option<()> {
  let m=directory(&self.root)?.metadata().ok()?;
  if (m.dev(),m.ino())!=self.root_id{return None}
  let mut raw=read_leaf(&self.root.join("receiver.conf"),2048)?;
  let current=digest(&raw);raw.fill(0);
  (current==Some(self.config_hash)).then_some(())
 }
 fn grant(&self,k:Kind)->&LocalGrant{match k{Kind::Topic=>&self.topics,Kind::Reply=>&self.replies}}
 fn ack_bytes(&self,eid:&str,k:Kind,ent:&str)->Vec<u8>{
  format!("RV_LOCAL_ACK1\n{}\n{}\n{}\n{}\n{}\n{}\n",self.grant(k).key,self.slug,self.agent,eid,label(k),ent).into_bytes()
 }
 fn already(&self,eid:&str,k:Kind,ent:&str)->Option<bool>{
  if !hex(eid,32)||!entity(ent,k){return None}
  directory(&self.root.join("acks"))?;
  let file=self.root.join("acks").join(eid);
  match std::fs::symlink_metadata(&file){
   Err(e) if e.kind()==io::ErrorKind::NotFound=>Some(false),
   Ok(_)=>(read_leaf(&file,384)?==self.ack_bytes(eid,k,ent)).then_some(true),
   _=>None,
  }
 }
 fn durable(&self,which:&str,eid:&str,data:&[u8])->Option<()>{
  if !hex(eid,32)||!matches!(which,"acks"|"pending")||data.len()>384{return None}
  let path=self.root.join(which);let held=directory(&path)?;
  let dest=path.join(eid);
  if let Ok(existing)=std::fs::symlink_metadata(&dest){
   if !existing.is_file(){return None}
   return (read_leaf(&dest,384)?==data).then_some(())
  }
  use std::os::fd::AsRawFd;
  let mut nonce=[0u8;16];File::open("/dev/urandom").ok()?.read_exact(&mut nonce).ok()?;
  let name=format!(".tmp-{}",nonce.iter().map(|b|format!("{b:02x}")).collect::<String>());
  let temp=path.join(&name);
  let name=std::ffi::CString::new(name).ok()?;
  let leaf=std::ffi::CString::new(eid).ok()?;
  let outcome=(||{
   let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(NOFOLLOW).open(&temp).ok()?;
   f.write_all(data).ok()?;f.sync_all().ok()?;
   if unsafe{renameat2(held.as_raw_fd(),name.as_ptr(),held.as_raw_fd(),leaf.as_ptr(),1)}!=0{return None}
   held.sync_all().ok()?;
   (read_leaf(&dest,384)?==data).then_some(())
  })();
  if outcome.is_none(){let _=std::fs::remove_file(temp);}
  outcome
 }
 fn pending_bytes(&self,eid:&str,k:Kind,ent:&str,job:i64)->Vec<u8>{
  format!("RV_LOCAL_PENDING1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",self.grant(k).key,self.slug,self.agent,eid,label(k),ent,job).into_bytes()
 }
 fn pending_job(&self,eid:&str,k:Kind,ent:&str)->Option<Option<i64>>{
  if !hex(eid,32)||!entity(ent,k){return None}
  directory(&self.root.join("pending"))?;
  let path=self.root.join("pending").join(eid);
  match std::fs::symlink_metadata(&path){
   Err(e) if e.kind()==io::ErrorKind::NotFound=>Some(None),
   Ok(_)=>{
    let bytes=read_leaf(&path,384)?;let parsed=std::str::from_utf8(&bytes).ok()?.strip_suffix('\n')?;
    let id=parsed.rsplit('\n').next()?.parse::<i64>().ok()?;
    (id>0&&bytes==self.pending_bytes(eid,k,ent,id)).then_some(Some(id))
   }
   _=>None,
  }
 }
 fn pending_record(&self,j:&Job)->Option<()>{
  self.durable("pending",&j.eid,&self.pending_bytes(&j.eid,j.kind,&j.entity,j.job))
 }
 fn receipt_valid(&self,eid:&str,k:Kind,ent:&str)->Option<()>{
  let g=self.grant(k);
  let current=grant(&g.path,&self.slug,&self.agent,g.k)?;
  if current.key!=g.key{return None}
  let expected=format!("RV_RECEIPT1\n{}\n{}\n{}\nlocal-synthetic\n{}\n{}\n{}\nmetadata-receipt\n",g.key,self.slug,self.agent,eid,label(k),ent);
  (read_leaf(&g.path.join("receipts").join(eid),384)?==expected.as_bytes()).then_some(())
 }
 fn recover(&self,eid:&str,k:Kind,ent:&str)->Option<bool>{
  let Some(job)=self.pending_job(eid,k,ent)?else{return Some(false)};
  self.receipt_valid(eid,k,ent)?;
  let r=self.api("status",&format!(r#"{{"agent_id":"{}","job_id":{job}}}"#,self.agent))?;
  if r.len()!=5||text(&r,"event_id")?!=eid{return None}
  match text(&r,"state")?{
   "completed"=>{self.ack_record(eid,k,ent)?;Some(true)},
   "leased"|"pending"=>Some(false),
   _=>None,
  }
 }
 fn ack_record(&self,eid:&str,k:Kind,ent:&str)->Option<()>{
  if self.already(eid,k,ent)?{return Some(())}
  self.durable("acks",eid,&self.ack_bytes(eid,k,ent))?;
  self.already(eid,k,ent)?.then_some(())
 }
}
type Headers=BTreeMap<String,String>;
fn message(sock:&mut TcpStream,body_cap:usize)->Option<(String,Headers,Vec<u8>)>{
 let mut buf=Vec::new();let end=Instant::now()+Duration::from_secs(5);
 let split=loop{
  let rem=end.checked_duration_since(Instant::now())?;if rem.is_zero(){return None}
  sock.set_read_timeout(Some(rem)).ok()?;let mut part=[0u8;1024];let n=sock.read(&mut part).ok()?;if n==0{return None}
  buf.extend_from_slice(&part[..n]);if let Some(i)=buf.windows(4).position(|s|s==b"\r\n\r\n"){if i>8192{return None}break i}
  if buf.len()>8192{return None}
 };
 let top=std::str::from_utf8(&buf[..split]).ok()?;if !top.is_ascii(){return None}
 let mut lines=top.split("\r\n");let first=lines.next()?.to_owned();
 let mut headers=Headers::new();
 for line in lines{
  let(k,v)=line.split_once(':')?;
  if k.is_empty()||k.len()>64||!k.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')||!v.bytes().all(|b|(32..127).contains(&b))||headers.len()>=40{return None}
  if headers.insert(k.to_ascii_lowercase(),v.trim().to_owned()).is_some(){return None}
 }
 if headers.contains_key("transfer-encoding")||headers.contains_key("content-encoding"){return None}
 let len=headers.get("content-length")?;let n=len.parse::<usize>().ok()?;
 if len!=&n.to_string()||n>body_cap{return None}
 let mut raw=buf.split_off(split+4);if raw.len()>n{return None}
 while raw.len()<n{
  let rem=end.checked_duration_since(Instant::now())?;if rem.is_zero(){return None}
  sock.set_read_timeout(Some(rem)).ok()?;let mut chunk=[0u8;1024];let cap=(n-raw.len()).min(chunk.len());let read=sock.read(&mut chunk[..cap]).ok()?;if read==0{return None}
  raw.extend_from_slice(&chunk[..read]);
 }
 Some((first,headers,raw))
}
fn field<'a>(p:&'a Params,k:&str)->Option<&'a Field>{p.iter().find(|(name,_)|name==k).map(|(_,v)|v)}
fn text<'a>(p:&'a Params,k:&str)->Option<&'a str>{match field(p,k)?{Field::Text(s)=>Some(s),_=>None}}
fn integer(p:&Params,k:&str)->Option<i64>{match field(p,k)?{Field::Int(v)=>Some(*v),_=>None}}
struct Job{eid:String,job:i64,lease:String,kind:Kind,entity:String}
impl Drop for Job{fn drop(&mut self){unsafe{self.lease.as_mut_vec().fill(0)}}}
impl Config{
 fn api(&self,op:&str,body:&str)->Option<Params>{
  self.live()?;
  if !matches!(op,"claim"|"finish"|"status"){return None}
  let address=(Ipv4Addr::LOCALHOST,self.port).into();
  let mut sock=TcpStream::connect_timeout(&address,Duration::from_secs(2)).ok()?;
  sock.set_write_timeout(Some(Duration::from_secs(3))).ok()?;
  let mut wire=format!("POST /repos/{}/api/v1/wake/{op} HTTP/1.1\r\nHost: {HOST}\r\nX-Rattle-Edge-Key: {}\r\nAuthorization: Bearer {}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",self.slug,self.edge,self.token,body.len()).into_bytes();
  let sent=sock.write_all(&wire).ok();wire.fill(0);sent?;
  let (line,headers,mut raw)=message(&mut sock,24576)?;
  if !line.starts_with("HTTP/1.1 200 ")||headers.get("content-type").map(String::as_str)!=Some("application/json"){return None}
  let p=json::params(&raw);raw.fill(0);p
 }
 fn claim(&self)->Option<Option<Job>>{
  let p=self.api("claim",&format!(r#"{{"agent_id":"{}","lease_seconds":30}}"#,self.agent))?;
  if p.len()!=1{return None}
  let q=match field(&p,"job")?{Field::Null=>return Some(None),Field::Object(v)=>v,_=>return None};
  if q.len()!=5{return None}
  let job=integer(q,"job_id")?;let lease=text(q,"lease_token")?;
  if job<=0||!hex(lease,32)||integer(q,"lease_until")?<=now()?||!(1..=5).contains(&integer(q,"attempt")?){return None}
  let Field::Object(w)=field(q,"wake")? else{return None};if w.len()!=4||text(w,"slug")?!=self.slug{return None}
  let eid=text(w,"event_id")?;let kind=kind(text(w,"kind")?)?;let ent=text(w,"entity")?;
  if !hex(eid,32)||!entity(ent,kind){return None}
  Some(Some(Job{eid:eid.into(),job,lease:lease.into(),kind,entity:ent.into()}))
 }
 fn handle_job(&self,j:&Job)->Option<()>{
  let g=self.grant(j.kind);
  // Re-open exact local grant before invoking already pinned binary.
  let current=grant(&g.path,&self.slug,&self.agent,g.k)?;
  if current.key!=g.key{return None}
  let body=format!("RV_WAKE1\n{}\n{}\n{}\n{}\n{}\n{}\n",g.key,self.slug,self.agent,j.eid,label(j.kind),j.entity);
  let mut child=self.program.command().ok()?.arg(&g.path).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
  let result=(||{
   child.stdin.take()?.write_all(body.as_bytes()).ok()?;
   let until=Instant::now()+Duration::from_secs(4);
   loop{if let Some(status)=child.try_wait().ok()?{if !status.success(){return None}break}
    if Instant::now()>=until{return None}std::thread::sleep(Duration::from_millis(5))}
   let mut out=Vec::new();child.stdout.take()?.take(129).read_to_end(&mut out).ok()?;
   if !matches!(out.as_slice(),b"RV_HARNESS_RECEIPT created\n"|b"RV_HARNESS_RECEIPT replayed\n"|b"RV_HARNESS_RECEIPT recovered\n"){return None}
   let witness=read_leaf(&g.path.join("receipts").join(&j.eid),384)?;
   let expected=format!("RV_RECEIPT1\n{}\n{}\n{}\nlocal-synthetic\n{}\n{}\n{}\nmetadata-receipt\n",g.key,self.slug,self.agent,j.eid,label(j.kind),j.entity);
   (witness==expected.as_bytes()).then_some(())
  })();
  if result.is_none(){let _=child.kill();let _=child.wait();return None}
  // Persist the job/event relation before the commit attempt. This is
  // metadata only, never the lease. Safe response-loss retry asks the
  // live singleton credential for its own exact job status.
  self.pending_record(j)?;
  let mut payload=format!(r#"{{"agent_id":"{}","job_id":{},"lease_token":"{}","outcome":"completed"}}"#,self.agent,j.job,j.lease);
  let answer=self.api("finish",&payload);unsafe{payload.as_mut_vec().fill(0)}
  let r=answer?;if r.len()!=1||text(&r,"state")? != "completed"{return None}
  // Only ACKed jobs become accepted webhook event receipts.
  self.ack_record(&j.eid,j.kind,&j.entity)
 }
 fn drain(&self,p:Pulse<'_>)->Option<bool>{
  self.live()?;
  if self.already(p.event_id,p.kind,p.entity)?{return Some(true)}
  if self.recover(p.event_id,p.kind,p.entity)?{return Some(true)}
  // Bounded work on a signed pulse, not a periodic queue scan.
  for _ in 0..4{
   let Some(job)=self.claim()?else{return Some(false)};
   self.handle_job(&job)?;
   if self.already(p.event_id,p.kind,p.entity)?{return Some(true)}
  }
  Some(false)
 }
}
fn now()->Option<i64>{SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs().try_into().ok()}
fn reply(sock:&mut TcpStream,status:u16){
 let line=match status{204=>"204 No Content",400=>"400 Bad Request",403=>"403 Forbidden",_=>"503 Service Unavailable"};
 let _=sock.set_write_timeout(Some(Duration::from_secs(2)));
 let _=sock.write_all(format!("HTTP/1.1 {line}\r\nContent-Length: 0\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n").as_bytes());
}
fn serve(cfg:&Config,mut sock:TcpStream){
 let result=(||{
  if sock.peer_addr().ok()?.ip()!=Ipv4Addr::LOCALHOST{return Some(403)}
  let Some((line,h,body))=message(&mut sock,1024)else{return Some(400)};
  if line!="POST /sink HTTP/1.1"||h.get("host").map(String::as_str)!=Some("127.0.0.1")||
     h.get("content-type").map(String::as_str)!=Some("application/json"){return Some(403)}
  let grant=Grant{slug:&cfg.slug,key:&cfg.sign,topics:true,replies:true};
  let Some(pulse)=receiver_gate::verify(grant,&body,h.get("x-rattle-event-id")?,h.get("x-rattle-timestamp")?,h.get("x-rattle-signature")?,now()?)else{return Some(403)};
  Some(if cfg.drain(pulse)?{204}else{503})
 })();
 reply(&mut sock,result.unwrap_or(503));
}
fn main()->io::Result<()>{
 let a:Vec<_>=std::env::args().skip(1).collect();
 if a.len()!=3||a[0]!="--fixture-receiver-v1"{return Err(refused())}
 let n=a[2].parse::<usize>().ok().filter(|n|(1..=32).contains(n)).ok_or_else(refused)?;
 let cfg=Config::load(Path::new(&a[1])).ok_or_else(refused)?;
 let listener=TcpListener::bind((Ipv4Addr::LOCALHOST,0))?;
 println!("READY {}",listener.local_addr()?.port());io::stdout().flush()?;
 for _ in 0..n{let(sock,_)=listener.accept()?;serve(&cfg,sock);}
 Ok(())
}
