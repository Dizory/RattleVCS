// SPDX-License-Identifier: MIT
//! The publisher passes two real locked OFDs and a one-use child lifetime
//! stream. This process opens only the shared publication gate read-only;
//! it has no serving writer, RW store, or request-selected repository.
use super::{at,bytes,decimal,directory,distinct,file_meta,id,open,safe_path,same,Live,Plan,DIR};
use std::{fs::{self,File},io::{Read,Write},os::fd::{AsRawFd,FromRawFd},
          os::unix::{net::UnixStream,fs::{MetadataExt,FileExt}},path::{Path,PathBuf}};
unsafe extern "C"{
 fn fcntl(fd:i32,cmd:i32,...)->i32;
 fn flock(fd:i32,op:i32)->i32;
 fn recv(fd:i32,buf:*mut u8,size:usize,flags:i32)->isize;
 fn __errno_location()->*const i32;
}
const GATE:&str=".rv-native-publish.lock";
const LEASE:&str=".rv-forge.lock";
const NONCE:&str=".rv-lfs-instance-v1";
pub struct Grant{
 old:File,copy:File,peer:UnixStream,side:File,side_path:PathBuf,
 side_mid:u64,side_id:(u64,u64),gate_id:(u64,u64),old_id:(u64,u64),copy_id:(u64,u64),
 nonce:File,nonce_id:(u64,u64),nonce_bytes:Vec<u8>,
}
pub struct Guard(File);
fn fid(fd:i32)->Option<i32>{(fd>=3&&unsafe{fcntl(fd,1,0)}>=0).then_some(fd)}
fn metadata(dir:&File,name:&str,expected:(u64,u64),size:u64)->Option<()> {
 let value=fs::symlink_metadata(format!("/proc/self/fd/{}/{}",dir.as_raw_fd(),name)).ok()?;
 let own=dir.metadata().ok()?;
 (value.is_file()&&value.nlink()==1&&value.uid()==own.uid()&&value.gid()==own.gid()&&
  value.mode()&0o7777==0o600&&value.len()==size&&(value.dev(),value.ino())==expected).then_some(())
}
fn lock(file:&File,expected:(u64,u64),role:&str)->Option<()> {
 let meta=file.metadata().ok()?;
 if !meta.is_file()||meta.nlink()!=1||meta.mode()&0o7777!=0o600||meta.len()!=0||
    (meta.dev(),meta.ino())!=expected||unsafe{fcntl(file.as_raw_fd(),3,0)}&3!=0{return None}
 let mut snapshot=String::new();
 File::open(format!("/proc/self/fdinfo/{}",file.as_raw_fd())).ok()?.take(4097).read_to_string(&mut snapshot).ok()?;
 if snapshot.len()>4096{return None}
 let mut lines=snapshot.lines().filter(|s|s.starts_with("lock:"));
 let x=lines.next()?.split_ascii_whitespace().collect::<Vec<_>>();
 if x.len()!=9||x[2]!="FLOCK"||x[3]!="ADVISORY"||x[4]!=role||x[7..]!=["0","EOF"]||lines.next().is_some(){return None}
 let mut v=x[6].split(':');
 let major=u64::from_str_radix(v.next()?,16).ok()?;
 let minor=u64::from_str_radix(v.next()?,16).ok()?;
 let ino=decimal(v.next()?)?;
 let dev=(major&0xfff)<<8|(major&!0xfff)<<32|(minor&0xff)|(minor&!0xff)<<12;
 (v.next().is_none()&&(dev,ino)==expected).then_some(())
}
impl Grant{
 pub(super) fn take(plan:&Plan,held:&Live,args:&[String],nonce:&str)->Option<Self>{
    if args.len()!=19||nonce.len()!=64||!super::hex(nonce.as_bytes()){return None}
    let old=fid(i32::try_from(decimal(&args[0])?).ok()?)?;
    let copy=fid(i32::try_from(decimal(&args[1])?).ok()?)?;
    let peer=fid(i32::try_from(decimal(&args[2])?).ok()?)?;
    if old==copy||old==peer||copy==peer{return None}
    for x in [old,copy,peer]{if unsafe{fcntl(x,2,1)}<0{return None}}
    let (old,copy,peer)=unsafe{(File::from_raw_fd(old),File::from_raw_fd(copy),UnixStream::from_raw_fd(peer))};
    if peer.local_addr().ok()?.as_pathname().is_some()||peer.peer_addr().ok()?.as_pathname().is_some(){return None}
    let gate=Path::new(&args[3]);let side_path=gate.parent()?.to_owned();let view=Path::new(&plan.root);
    let trust=fs::canonicalize(".").ok()?;
    if !safe_path(gate.to_str()?)||gate.file_name()?.to_str()?!=GATE||fs::canonicalize(&side_path).ok()?!=side_path||
       [view,&trust].iter().any(|p|side_path.starts_with(p)||p.starts_with(&side_path)){return None}
    let n=args[4..].iter().map(|v|decimal(v)).collect::<Option<Vec<_>>>()?;
    let (side_mid,side_id,gate_id,old_id,copy_id)=(n[0],(n[1],n[2]),(n[3],n[4]),(n[5],n[6]),(n[7],n[8]));
    if old_id==copy_id||[held.db.identity,old_id,copy_id].contains(&gate_id)||
       id(&held.root)?!=(n[9],n[10])||id(&held.repo)?!=(n[11],n[12])||held.db.identity!=(n[13],n[14]){return None}
    distinct(&plan.root,plan.mid,&side_path,side_mid)?;
    let side=open(side_path.to_str()?,DIR).ok()?;directory(&side,side_mid)?;
    if id(&side)?!=side_id{return None}
    metadata(&held.root,LEASE,copy_id,0)?;
    // Keep the nonce descriptor from startup through process exit. Later
    // observations do not open a fresh data descriptor while SQLite is live.
    let nf=at(&held.auth,NONCE,0).ok()?;let nonce_id=id(&nf)?;
    if nonce_id==held.db.identity||bytes(&nf,plan.mid,65)?!=format!("{nonce}\n").as_bytes(){return None}
    let out=Self{old,copy,peer,side,side_path,side_mid,side_id,gate_id,old_id,copy_id,
      nonce:nf,nonce_id,nonce_bytes:format!("{nonce}\n").into_bytes()};
    out.live(plan,held)?;out.gate()?;Some(out)
 }
 pub fn alive(&self)->bool{
    let mut b=0u8;
    let used=unsafe{recv(self.peer.as_raw_fd(),&mut b,1,0x40|2)};
    used<0&&unsafe{*__errno_location()}==11
 }
 pub fn ready(&self,port:u16)->Option<()>{
    if !self.alive()||port<1024{return None}
    self.peer.set_write_timeout(Some(std::time::Duration::from_secs(2))).ok()?;
    let [a,b]=port.to_be_bytes();(&self.peer).write_all(&[b'R',b'V',b'R',b'1',a,b]).ok()
 }
 fn gate(&self)->Option<File>{
    if fs::canonicalize(&self.side_path).ok()?!=self.side_path{return None}
    let current=open(self.side_path.to_str()?,DIR).ok()?;
    directory(&current,self.side_mid)?;same(&current,&self.side)?;
    if id(&current)?!=self.side_id{return None}
    metadata(&current,GATE,self.gate_id,0)?;
    let gate=at(&self.side,GATE,0).ok()?;file_meta(&gate,self.side_mid,0)?;
    (id(&gate)?==self.gate_id).then_some(gate)
 }
 pub(super) fn live(&self,plan:&Plan,held:&Live)->Option<()>{
    if !self.alive(){return None}
    lock(&self.old,self.old_id,"WRITE")?;lock(&self.copy,self.copy_id,"WRITE")?;
    metadata(&held.root,LEASE,self.copy_id,0)?;
    metadata(&held.auth,NONCE,self.nonce_id,65)?;file_meta(&self.nonce,plan.mid,65)?;
    let mut raw=[0u8;65];self.nonce.read_exact_at(&mut raw,0).ok()?;
    if raw.as_slice()!=self.nonce_bytes.as_slice(){return None}
    self.gate()?;Some(())
 }
 pub(super) fn enter(&self,plan:&Plan,held:&Live)->Option<Guard>{
    self.live(plan,held)?;
    let fd=self.gate()?;if unsafe{flock(fd.as_raw_fd(),1|4)}!=0{return None}
    let guard=Guard(fd);self.still(plan,held,&guard)?;Some(guard)
 }
 pub(super) fn still(&self,plan:&Plan,held:&Live,g:&Guard)->Option<()>{
    self.live(plan,held)?;lock(&g.0,self.gate_id,"READ")?;same(&g.0,&self.gate()?)
 }
}
