// SPDX-License-Identifier: MIT
//! Explicit test-only initial hook enrollment, using the same actual owner
//! custody and existing native authenticated control path. No URL input.
use rv_owner_bridge::pin::Program;
use rv_owner_custody::Admission;
use std::{fs::OpenOptions,io::{self,Read,Write},os::{fd::AsRawFd,unix::{fs::{MetadataExt,OpenOptionsExt},net::UnixStream,process::CommandExt}},
 path::Path,process::Stdio,time::{Duration,Instant}};
unsafe extern "C"{fn fcntl(fd:i32,cmd:i32,...)->i32;fn geteuid()->u32;}
#[cfg(target_arch="x86_64")]const NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")]const NOFOLLOW:i32=0o100000;
#[path="json.rs"]mod json;
fn refused()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"explicit local hook enrollment refused")}
fn word(s:&str)->bool{s.len()==43&&s.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'_'||b==b'-')}
fn sealed_file(trust:&Path)->Option<Vec<u8>>{
 if !trust.is_absolute()||trust.canonicalize().ok()?.as_path()!=trust{return None}
 let d=std::fs::metadata(trust).ok()?;
 if !d.is_dir()||d.mode()&0o7777!=0o700||d.uid()!=unsafe{geteuid()}{return None}
 let path=trust.join(".rv-live-register");
 let mut f=OpenOptions::new().read(true).custom_flags(NOFOLLOW|0o4000).open(&path).ok()?;
 let m=f.metadata().ok()?;
 if !m.is_file()||m.nlink()!=1||m.uid()!=d.uid()||m.gid()!=d.gid()||m.mode()&0o7777!=0o600||m.len()>4096{return None}
 let mut v=Vec::new();(&mut f).take(4097).read_to_end(&mut v).ok()?;
 let a=f.metadata().ok()?;let b=std::fs::symlink_metadata(&path).ok()?;
 let stamp=|x:&std::fs::Metadata|(x.dev(),x.ino(),x.len(),x.ctime(),x.ctime_nsec());
 if v.len()as u64!=m.len()||stamp(&m)!=stamp(&a)||stamp(&m)!=stamp(&b){return None}
 let pairs=json::params(&v)?;if pairs.len()!=5{return None}
 let mut fields=std::collections::BTreeMap::new();
 for (k,v) in pairs{let json::Field::Text(s)=v else{return None};if fields.insert(k,s).is_some(){return None}}
 let get=|k:&str|fields.get(k).map(String::as_str);
 if get("op")!=Some("register")||get("target")!=Some("fixture-sink")||get("events")!=Some("discussion.topic.created,discussion.reply.created")||
    !get("session").is_some_and(word)||!get("csrf").is_some_and(word){return None}
 Some(v)
}
pub fn register(claim:&Admission,program:&Program,trust:&Path)->io::Result<String>{
 let mut payload=sealed_file(trust).ok_or_else(refused)?;
 let (old,copy,lock,path,values,_)={
  let gate=claim.enter()?;
  claim.roster_write_bundle(&gate)?
 };
 drop(lock);
 let (_owner,peer)=UnixStream::pair()?;
 let keep=[old.as_raw_fd(),copy.as_raw_fd(),peer.as_raw_fd()];
 let mut cmd=program.command()?;
 cmd.current_dir(trust).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
    .arg("--live-signed-owned-control-v1").arg(claim.slug())
    .args(keep.iter().map(|n|n.to_string())).arg(path).args(values.map(|n|n.to_string()));
 unsafe{cmd.pre_exec(move||{for fd in keep{if fcntl(fd,2,0i32)<0{return Err(io::Error::last_os_error())}}Ok(())});}
 let mut child=cmd.spawn()?;drop((old,copy,peer));
 let result=(||->Option<String>{
  let mut input=child.stdin.take()?;let write=input.write_all(&payload).ok();payload.fill(0);write?;drop(input);
  let stop=Instant::now()+Duration::from_secs(8);
  loop{if let Some(s)=child.try_wait().ok()?{if !s.success(){return None}break}
   if Instant::now()>=stop{return None}std::thread::sleep(Duration::from_millis(5))}
  let mut out=Vec::new();child.stdout.take()?.take(4097).read_to_end(&mut out).ok()?;
  if out.len()>4096{return None}
  let pairs=json::params(&out)?;
  if pairs.len()!=2{return None}
  let status=pairs.iter().find(|(k,_)|k=="status")?;
  if !matches!(&status.1,json::Field::Int(200)){return None}
  let (_,json::Field::Object(fields))=pairs.iter().find(|(k,_)|k=="result")? else{return None};
  if fields.len()!=2{return None}
  let (_,json::Field::Text(id))=fields.iter().find(|(k,_)|k=="hook_id")? else{return None};
  if id.len()!=32||!id.bytes().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(&x))||
     !fields.iter().any(|(k,v)|k=="generation"&&matches!(v,json::Field::Int(g) if *g>0)){return None}
  Some(id.clone())
 })();
 if result.is_none(){let _=child.kill();let _=child.wait();}
 result.ok_or_else(refused)
}
