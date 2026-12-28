// SPDX-License-Identifier: MIT
//! Explicit extra operator trust for issuing the single MCP pr.merge scope.
//! The issuance marker alone grants no PR operation. A browser action also
//! requires the corresponding bit in the separate registered PR lane pinned
//! by the owner, plus a live human session with repository write access.
use std::{fs::{File,Metadata,OpenOptions},io::{self,Read},os::{fd::AsRawFd,unix::fs::{MetadataExt,OpenOptionsExt}},path::{Path,PathBuf}};
#[cfg(target_arch="x86_64")]const NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")]const NOFOLLOW:i32=0o100000;
#[cfg(target_arch="x86_64")]const DIRECTORY:i32=0o200000;
#[cfg(target_arch="aarch64")]const DIRECTORY:i32=0o40000;
const NONBLOCK:i32=0o4000;
pub const OLD_MASK:u16=503;pub const MERGE:u16=512;pub const NEW_MASK:u16=OLD_MASK|MERGE;
pub const MARK:&str=".rv-browser-pr-merge-issue-v1";const PR:&str=".rv-rust-pr-lane-v1";
unsafe extern "C"{fn geteuid()->u32;fn getegid()->u32;}
fn bad()->io::Error{io::Error::new(io::ErrorKind::PermissionDenied,"browser merge issue grant unavailable")}
fn hex(s:&[u8])->bool{s.len()==64&&s.iter().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn slug(s:&str)->bool{!s.is_empty()&&s.len()<=63&&!s.starts_with('-')&&!s.ends_with('-')&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')}
fn mount(f:&File)->io::Result<u64>{let text=std::fs::read_to_string(format!("/proc/self/fdinfo/{}",f.as_raw_fd()))?;if text.len()>4096{return Err(bad())}text.lines().find_map(|s|s.strip_prefix("mnt_id:")).and_then(|s|s.trim().parse().ok()).ok_or_else(bad)}
#[derive(Clone,Copy,Debug,Eq,PartialEq)]struct Stamp(u64,u64,u64,u32,u32,u32,u64,i64,i64,i64,i64);
fn stamp(m:&Metadata)->Stamp{Stamp(m.dev(),m.ino(),m.len(),m.mode(),m.uid(),m.gid(),m.nlink(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn dir_id(m:&Metadata)->(u64,u64){(m.dev(),m.ino())}
fn valid_dir(m:&Metadata)->bool{m.is_dir()&&m.mode()&0o7777==0o700&&m.uid()==unsafe{geteuid()}&&m.gid()==unsafe{getegid()}}
fn open_dir(p:&Path)->io::Result<File>{if !p.is_absolute()||p.canonicalize()?!=p{return Err(bad())}let f=OpenOptions::new().read(true).custom_flags(NOFOLLOW|DIRECTORY|NONBLOCK).open(p)?;if !valid_dir(&f.metadata()?) {return Err(bad())}Ok(f)}
struct Pin{root:PathBuf,dir:File,name:&'static str,mid:u64,bytes:Vec<u8>,w:Stamp,file:File}
impl Pin{
 fn read(d:&File,name:&str,mid:u64,expect:&[u8])->io::Result<(Stamp,File)>{
  let path=PathBuf::from(format!("/proc/self/fd/{}/{}",d.as_raw_fd(),name));let mut f=OpenOptions::new().read(true).custom_flags(NOFOLLOW|NONBLOCK).open(&path)?;
  let m=f.metadata()?;let dm=d.metadata()?;
  if !m.is_file()||m.mode()&0o7777!=0o600||m.nlink()!=1||m.uid()!=dm.uid()||m.gid()!=dm.gid()||mount(&f)?!=mid||m.len()!=expect.len()as u64||m.len()>512{return Err(bad())}
  let w=stamp(&m);let mut b=Vec::new();(&mut f).take(513).read_to_end(&mut b)?;
  if b!=expect||stamp(&f.metadata()?)!=w||stamp(&std::fs::symlink_metadata(&path)?)!=w{return Err(bad())}Ok((w,f))
 }
 fn new(root:&Path,name:&'static str,bytes:Vec<u8>)->io::Result<Self>{let dir=open_dir(root)?;let mid=mount(&dir)?;let (w,file)=Self::read(&dir,name,mid,&bytes)?;let p=Self{root:root.into(),dir,name,mid,bytes,w,file};if !p.live(){return Err(bad())}Ok(p)}
 fn live(&self)->bool{(||{let cur=open_dir(&self.root)?;if dir_id(&cur.metadata()?)!=dir_id(&self.dir.metadata()?)||mount(&cur)?!=self.mid||mount(&self.dir)?!=self.mid||stamp(&self.file.metadata()?)!=self.w||Self::read(&self.dir,self.name,self.mid,&self.bytes)?.0!=self.w{return Err(bad())}Ok(())})().is_ok()}
 fn fingerprint(&self)->io::Result<String>{let(a,b)=dir_id(&self.dir.metadata()?);let w=self.w;Ok(format!("{a}:{b}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}:{}",self.mid,w.0,w.1,w.2,w.3,w.4,w.5,w.6,w.7,w.8,w.9,w.10))}
}
pub struct Evidence{issue:Pin,pr:Pin,open:bool}
impl Evidence{
 pub fn open(control:&Path,pr_trust:&Path,slug_value:&str,registration:&[u8],pack_hex:&str,open:bool)->io::Result<Self>{
  if !slug(slug_value)||!hex(pack_hex.as_bytes())||!registration.strip_prefix(format!("{slug_value}:").as_bytes()).is_some_and(hex){return Err(bad())}
  let reg=std::str::from_utf8(registration).map_err(|_|bad())?;
  let issue=format!("RATTLE-RUST-BROWSER-PR-MERGE-ISSUE-V1\n{slug_value}\n{reg}\n").into_bytes();
  let pr=format!("RV-RUST-REGISTERED-PR-V1\n{slug_value}\n{reg}\n{pack_hex}\n{}\n1\n",open as u8).into_bytes();
  Ok(Self{issue:Pin::new(control,MARK,issue)?,pr:Pin::new(pr_trust,PR,pr)?,open})
 }
 pub fn live(&self)->bool{self.issue.live()&&self.pr.live()}
 // This reflects the independent PR lane's open bit in the pinned PR marker.
 pub fn permits_open(&self)->bool{self.open&&self.live()}
 // Evidence::open requires the FF bit in the registered PR grant to be 1,
 // independently of the open bit or the user's agent issuance permissions.
 pub fn permits_merge(&self)->bool{self.live()}
 pub fn matches_pr(&self,expected:&File)->bool{(||{if stamp(&expected.metadata()?)!=self.pr.w||mount(expected)?!=self.pr.mid||!self.live(){return Err(bad())}Ok(())})().is_ok()}
 pub fn fingerprint(&self)->io::Result<String>{Ok(format!("{};{}",self.issue.fingerprint()?,self.pr.fingerprint()?))}
}
/// Refuse the new bit on the old ABI, API, or multi-repo catalogue, even
/// when the selected HTTP principal can otherwise administer credentials.
pub fn masks(mcp:u16,api:u16,merge_version:bool)->bool{mcp|api!=0&&api&!OLD_MASK==0&&if merge_version{mcp&MERGE!=0&&mcp&!NEW_MASK==0}else{mcp&!OLD_MASK==0}}
#[cfg(test)]
#[path = "../../test_scratch.rs"]
mod dirs;
#[cfg(test)]mod tests{
 use super::*;use std::os::unix::fs::PermissionsExt;
 #[test]fn masks_are_versioned_mcp_only(){for(m,a,v,ok)in [(503,503,false,true),(1015,503,true,true),(1015,503,false,false),(503,512,true,false),(512,0,true,true),(512,0,false,false),(1023,0,true,false),(0,1,false,true),(0,0,false,false)]{assert_eq!(masks(m,a,v),ok);}}
 #[test]fn pins_both_operator_marks_and_withdrawals(){
  let root=dirs::scratch("merge-grant");
  let control=root.join("control");let pr=root.join("pr");for p in [&control,&pr]{std::fs::create_dir(p).unwrap();std::fs::set_permissions(p,std::fs::Permissions::from_mode(0o700)).unwrap();}
  let nonce="a".repeat(64);let pack="b".repeat(64);let reg=format!("sample:{nonce}");let marker=format!("RATTLE-RUST-BROWSER-PR-MERGE-ISSUE-V1\nsample\n{reg}\n");let pr_bytes=format!("RV-RUST-REGISTERED-PR-V1\nsample\n{reg}\n{pack}\n1\n1\n");
  let write=|p:&Path,b:&str|{std::fs::write(p,b).unwrap();std::fs::set_permissions(p,std::fs::Permissions::from_mode(0o600)).unwrap();};
  let check=||Evidence::open(&control,&pr,"sample",reg.as_bytes(),&pack,true);
  assert!(check().is_err());write(&control.join(MARK),&marker);assert!(check().is_err());write(&pr.join(PR),&pr_bytes.replace("\n1\n1\n","\n1\n0\n"));assert!(check().is_err());write(&pr.join(PR),&pr_bytes);
  let proof=check().unwrap();assert!(proof.live()&&proof.permits_open()&&proof.permits_merge());let expected=File::open(pr.join(PR)).unwrap();assert!(proof.matches_pr(&expected));assert!(!proof.matches_pr(&File::open(control.join(MARK)).unwrap()));assert!(Evidence::open(&control,&pr,"other",reg.as_bytes(),&pack,true).is_err());
  let original=proof.fingerprint().unwrap();std::fs::remove_file(pr.join(PR)).unwrap();assert!(!proof.live()&&!proof.permits_open());write(&pr.join(PR),&pr_bytes.replace("\n1\n1\n","\n0\n1\n"));
  let off=Evidence::open(&control,&pr,"sample",reg.as_bytes(),&pack,false).unwrap();assert!(off.live()&&!off.permits_open()&&off.permits_merge());write(&pr.join(PR),&pr_bytes);assert!(!proof.live());let replacement=check().unwrap();assert_ne!(replacement.fingerprint().unwrap(),original);assert!(!replacement.matches_pr(&expected));
  let fresh=check().unwrap();std::fs::remove_file(control.join(MARK)).unwrap();assert!(!fresh.live()&&!fresh.permits_merge());std::os::unix::fs::symlink(pr.join(PR),control.join(MARK)).unwrap();assert!(check().is_err());std::fs::remove_file(control.join(MARK)).unwrap();write(&control.join(MARK),&marker);std::fs::set_permissions(control.join(MARK),std::fs::Permissions::from_mode(0o644)).unwrap();assert!(check().is_err());std::fs::remove_dir_all(&root).unwrap();
 }
}
