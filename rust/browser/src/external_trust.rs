// SPDX-License-Identifier: MIT
//! Explicit fixed production browser trust separated from mutable catalogue.
//! Shared by native owner and pinned browser worker. No enrollment/writes.
use std::{fs::{self,File,OpenOptions},io::Read,os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::Path};
pub const TRUST:&str="/srv/rattlevcs/browser-trust";
pub const CONTROL:&str="/srv/rattlevcs/control";
#[cfg(target_arch="x86_64")]const NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")]const NOFOLLOW:i32=0o100000;
#[cfg(target_arch="x86_64")]const DIRECTORY:i32=0o200000;
#[cfg(target_arch="aarch64")]const DIRECTORY:i32=0o040000;
unsafe extern "C"{fn geteuid()->u32;fn getegid()->u32;}
fn number(s:&str)->Option<u64>{
 if s.is_empty()||s.len()>20||s.len()>1&&s.starts_with('0')||!s.bytes().all(|b|b.is_ascii_digit()){return None} s.parse().ok()
}
fn limited(path:&str,cap:usize)->Option<String>{
 let mut t=String::new();File::open(path).ok()?.take(cap as u64+1).read_to_string(&mut t).ok()?;(t.len()<=cap).then_some(t)
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct Witness{pub dev:u64,pub ino:u64,pub mid:u64}
impl Witness{
 pub fn from_file(f:&File)->Option<Self>{
  let m=f.metadata().ok()?;
  if !m.is_dir()||m.uid()!=unsafe{geteuid()}||m.gid()!=unsafe{getegid()}||m.mode()&0o7777!=0o700{return None}
  let text=limited(&format!("/proc/self/fdinfo/{}",f.as_raw_fd()),4096)?;
  let mut rows=text.lines().filter_map(|s|s.strip_prefix("mnt_id:"));
  let mid=number(rows.next()?.trim())?;
  (rows.next().is_none()&&mid>0&&m.ino()!=0).then_some(Self{dev:m.dev(),ino:m.ino(),mid})
 }
 fn parse(v:&[String])->Option<Self>{
  if v.len()!=3{return None}let d=number(&v[0])?;let i=number(&v[1])?;let m=number(&v[2])?;(i!=0&&m!=0).then_some(Self{dev:d,ino:i,mid:m})
 }
 fn args(self)->[String;3]{[self.dev.to_string(),self.ino.to_string(),self.mid.to_string()]}
}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct External{pub control:Witness,pub trust:Witness}
impl External{
 pub fn parse(v:&[String])->Option<Self>{
  if v.len()!=6{return None}let c=Witness::parse(&v[..3])?;let t=Witness::parse(&v[3..])?;distinct(c,t).then_some(Self{control:c,trust:t})
 }
 pub fn args(self)->Vec<String>{self.control.args().into_iter().chain(self.trust.args()).collect()}
}
fn distinct(a:Witness,b:Witness)->bool{(a.dev,a.ino)!=(b.dev,b.ino)&&a.mid!=b.mid}
fn fixed_dir(path:&str)->Option<File>{
 if !matches!(path,TRUST|CONTROL)||unsafe{geteuid()}==0||Path::new(path).canonicalize().ok()!=Some(Path::new(path).to_owned()){return None}
 for p in ["/","/srv","/srv/rattlevcs"]{let m=fs::symlink_metadata(p).ok()?;if !m.is_dir()||m.uid()!=0||m.mode()&0o022!=0{return None}}
 OpenOptions::new().read(true).custom_flags(DIRECTORY|NOFOLLOW|0o4000|0o2000000).open(path).ok()
}
fn path(s:&str)->bool{s=="/"||s.len()<=3072&&s.starts_with('/')&&s[1..].split('/').all(|c|!c.is_empty()&&c!="."&&c!=".."&&c.bytes().all(|b|b.is_ascii_alphanumeric()||b"._+-".contains(&b)))}
fn overlap(a:&str,b:&str)->bool{Path::new(a).starts_with(b)||Path::new(b).starts_with(a)}
fn mode(s:&str,ro:bool)->bool{s.split(',').any(|v|v==if ro{"ro"}else{"rw"})&&!s.split(',').any(|v|v==if ro{"rw"}else{"ro"})}
pub fn sealed_mounts(text:&str,e:External)->Option<()>{
 if text.len()>1<<20||!distinct(e.control,e.trust){return None}
 let mut trust=None;let mut control=None;
 for r in text.lines(){let f:Vec<_>=r.split_ascii_whitespace().collect();if f.len()<10{return None}
  if f[4]==TRUST{if number(f[0])?!=e.trust.mid||!mode(f[5],true)||!path(f[3])||trust.replace((f[2],f[3])).is_some(){return None}}
  else if Path::new(f[4]).starts_with(TRUST){return None}
  if f[4]==CONTROL{if number(f[0])?!=e.control.mid||!mode(f[5],false)||!path(f[3])||control.replace((f[2],f[3])).is_some(){return None}}
  else if Path::new(f[4]).starts_with(CONTROL){return None}
 }
 let t=trust?;let c=control?;
 if t.0==c.0&&overlap(t.1,c.1){return None}
 for r in text.lines(){let f:Vec<_>=r.split_ascii_whitespace().collect();
  // Reject writable aliases/ancestors and separately protected mounted
  // Forge roots even if their mounts are read-only.
  let protected=matches!(f[4],"/srv/rattlevcs/legacy"|"/srv/rattlevcs/active"|"/srv/rattlevcs/active-ro"|"/srv/rattlevcs/journal"|CONTROL);
  if f[2]==t.0&&(f[5].split(',').any(|v|v=="rw")||protected)&&(!path(f[3])||overlap(f[3],t.1)){return None}
 }
 Some(())
}
impl External{
 /// Owner creates this witness only from a real custody-derived control
 /// identity and a freshly checked dedicated RO trust. Browser receives no
 /// caller-selected path and independently verifies both fixed dir identities.
 pub fn observe(control:Witness)->Option<Self>{
  let trust=Witness::from_file(&fixed_dir(TRUST)?)?;let e=Self{control,trust};e.live()?;Some(e)
 }
 /// Recovery acquires both exclusive Forge leases before opening SQLite.
 /// The operator still must supply the fixed, separately sealed mounts.
 pub fn observe_recovery()->Option<Self>{Self::observe(Witness::from_file(&fixed_dir(CONTROL)?)?)}
 pub fn live(self)->Option<()>{
  let c=fixed_dir(CONTROL)?;let t=fixed_dir(TRUST)?;
  if Witness::from_file(&c)?!=self.control||Witness::from_file(&t)?!=self.trust{return None}
  sealed_mounts(&limited("/proc/self/mountinfo",1<<20)?,self)
 }
 pub fn matches_trust(self,f:&File)->Option<()>{self.live()?;(Witness::from_file(f)?==self.trust).then_some(())}
 pub fn matches_control(self,f:&File)->Option<()>{self.live()?;(Witness::from_file(f)?==self.control).then_some(())}
}
#[cfg(test)]mod tests{
 use super::*;
 fn e()->External{External{control:Witness{dev:42,ino:10,mid:100},trust:Witness{dev:42,ino:20,mid:101}}}
 fn table()->String{format!("100 1 0:42 /vol/control {CONTROL} rw - ext4 /dev/f rw\n101 1 0:42 /vol/trust {TRUST} ro - ext4 /dev/f rw\n")}
 #[test]fn exact_external_pair_and_alias_refusals(){let x=table();assert!(sealed_mounts(&x,e()).is_some());
  for y in [x.replace("/vol/trust","/vol/control"),x.replace("101 1","102 1"),x.replace(&format!("{TRUST} ro"),&format!("{TRUST} rw")),
    format!("{x}150 1 0:42 /vol /unsafe rw - ext4 /dev/f rw\n"),format!("{x}150 1 0:42 /vol/trust /unsafe rw - ext4 /dev/f rw\n"),
    format!("{x}150 1 0:44 /data {TRUST}/nested ro - ext4 /dev/f ro\n"),format!("{x}150 1 0:42 /vol/trust /srv/rattlevcs/legacy ro - ext4 /dev/f ro\n")]{
   assert!(sealed_mounts(&y,e()).is_none());}}
 #[test]fn fixed_witness_wire(){assert_eq!(External::parse(&e().args()),Some(e()));let mut x=e().args();x[3]="042".into();assert!(External::parse(&x).is_none());
  let x=["42","10","100","42","10","101"].map(String::from);assert!(External::parse(&x).is_none());}
}
