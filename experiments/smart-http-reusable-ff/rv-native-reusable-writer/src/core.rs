// SPDX-License-Identifier: MIT
//! An exact preverified Rattle Git guest plus bounded host pipe transport.
use crate::{files,sha256};
use std::io::{self,Read,Write};
use std::fs::{File,OpenOptions};
use std::os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}};
use std::path::{Path,PathBuf};
use std::process::{Child,Command,Stdio};
use std::thread;
use std::time::{Duration,Instant};
use files::{bad,Stamp};

const PIN:&str=env!("RV_REBUILT_CORE_SHA256");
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
struct GuestFile{held:File,witness:Stamp}
impl GuestFile{
 fn open(path:&Path,checked:bool)->io::Result<Self>{
  if !path.is_absolute()||path.canonicalize()?!=path{return Err(bad());}
  let mut f=OpenOptions::new().read(true).custom_flags(files::NOFOLLOW|files::NONBLOCK).open(path)?;
  let m=f.metadata()?;let x=Stamp::of(&m);
  if !m.is_file()||m.nlink()!=1||m.mode()&0o022!=0||m.mode()&0o111==0||!(64..=32*1024*1024).contains(&m.len()){return Err(bad());}
  if checked{
   let mut raw=Vec::new();
   (&mut f).take(16*1024*1024+1).read_to_end(&mut raw)?;
   if sha256(&raw).map(|v|hex(&v.0)).as_deref()!=Some(PIN){return Err(bad());}
  }
  files::inheritable(&f)?;
  if Stamp::of(&f.metadata()?)!=x{return Err(bad());}
  Ok(Self{held:f,witness:x})
 }
 fn alias(&self)->io::Result<String>{
  if Stamp::of(&self.held.metadata()?)!=self.witness{return Err(bad());}
  Ok(format!("/proc/self/fd/{}",self.held.as_raw_fd()))
 }
}
pub struct Core{guest:GuestFile,qemu:Option<GuestFile>}
impl Core{
 pub fn open()->io::Result<Self>{
  let path=PathBuf::from(std::env::var_os("RV_REUSABLE_CORE").ok_or_else(bad)?);
  let qemu=std::env::var_os("RV_REUSABLE_CORE_QEMU").map(PathBuf::from)
   .map(|v|GuestFile::open(&v,false)).transpose()?;
  Ok(Self{guest:GuestFile::open(&path,true)?,qemu})
 }
 pub fn call(&self,cmd:&[u8],body:&[u8],cap:usize,deadline:Instant)->io::Result<Vec<u8>>{
  if body.len()>1_100_000||cap>2_097_152||cmd.is_empty()||cmd.len()>2{return Err(bad());}
  let guest=self.guest.alias()?;
  let mut command=if let Some(q)=&self.qemu{let mut c=Command::new(q.alias()?);c.arg(guest);c}else{Command::new(guest)};
  command.env_clear();
  let mut input=cmd.to_vec();input.extend_from_slice(body);
  let mut raw=run(command,&input,cap+1,deadline)?;
  if raw.first()!=Some(&b'+'){return Err(bad());}
  Ok(raw.split_off(1))
 }
}
struct Process(Child);
impl Drop for Process{
 fn drop(&mut self){if !matches!(self.0.try_wait(),Ok(Some(_))){let _=self.0.kill();let _=self.0.wait();}}
}
fn run(mut cmd:Command,input:&[u8],limit:usize,until:Instant)->io::Result<Vec<u8>>{
 let stop=until.min(Instant::now()+Duration::from_secs(2));time(stop)?;
 let mut child=Process(cmd.current_dir("/").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?);
 let mut w=child.0.stdin.take();
 let mut r=child.0.stdout.take().ok_or_else(bad)?;
 if let Some(w)=w.as_ref(){files::nonblocking(w.as_raw_fd())?;}
 files::nonblocking(r.as_raw_fd())?;
 let mut in_pos=0;let mut out=Vec::new();let mut eof=false;let mut block=[0u8;8192];
 loop{
  time(stop)?;let mut progressed=false;
  if let Some(to)=w.as_mut(){
   match to.write(&input[in_pos..]){
    Ok(0)=>return Err(bad()),
    Ok(n)=>{in_pos+=n;progressed=true;if in_pos==input.len(){w=None;}},
    Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::Interrupted)=>{},
    Err(e)=>return Err(e),
   }
  }
  if !eof{
   match r.read(&mut block){
    Ok(0)=>{eof=true;progressed=true;},
    Ok(n)=>{if out.len()+n>limit{return Err(bad());}out.extend_from_slice(&block[..n]);progressed=true;},
    Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::Interrupted)=>{},
    Err(e)=>return Err(e),
   }
  }
  if eof{if let Some(status)=child.0.try_wait()?{
   return if status.success()&&in_pos==input.len(){Ok(out)}else{Err(bad())};
  }}
  if !progressed{thread::sleep(Duration::from_micros(150));}
 }
}
