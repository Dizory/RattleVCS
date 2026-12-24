// SPDX-License-Identifier: MIT
//! Optional cold-paired container profile. Not a grant to adopt arbitrary
//! paths. Only an explicit administrator-owned record outside *all* four
//! volumes can select this profile. Never write/initialize the volumes here.
use std::{fs::{self,File,OpenOptions},io::Read,os::fd::AsRawFd,os::unix::fs::{MetadataExt,OpenOptionsExt},path::Path};
pub const BASE:&str="/srv/rattlevcs";
pub const SOURCE:&str="/srv/rattlevcs/legacy";
pub const COPY:&str="/srv/rattlevcs/active";
pub const STATE:&str="/srv/rattlevcs/journal";
pub const CONTROL:&str="/srv/rattlevcs/control";
const CONFIG:&str="/etc/rattlevcs/paired-volumes.v1";
#[cfg(target_arch="x86_64")]const NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")]const NOFOLLOW:i32=0o100000;
extern "C"{fn geteuid()->u32;}
fn limited(f:File,max:usize)->Option<String>{let mut text=String::new();f.take(max as u64+1).read_to_string(&mut text).ok()?;(text.len()<=max).then_some(text)}
fn admin_dir(path:&Path)->Option<()>{let m=fs::symlink_metadata(path).ok()?;(m.is_dir()&&m.uid()==0&&m.mode()&0o022==0).then_some(())}
fn mounts<'a>(info:&str,paths:&[&'a str],ids:&[u64])->Option<()>{
 let mut count=vec![0;paths.len()];
 for line in info.lines(){let mut f=line.split(' ');let id=f.next()?.parse::<u64>().ok()?;let _parent=f.next()?;let _dev=f.next()?;let _root=f.next()?;let name=f.next()?;let options=f.next()?;
  for(i,p)in paths.iter().enumerate(){if name==*p{
   let has=|s|options.split(',').any(|v|v==s);
   if id!=ids[i]||has("ro")!=(i==0)||has("rw")!=(i!=0){return None}count[i]+=1
  }else if Path::new(name).starts_with(p){return None}}
 }
 count.iter().all(|n|*n==1).then_some(())
}
fn text_for(uid:u32,rows:&[(u64,u64)])->String{
 let mut out=format!("RATTLEVCS-RUST-PAIRED-VOLUMES-V1\nuid {uid}\n");
 for(k,(dev,ino))in ["legacy","active","journal","control"].iter().zip(rows.iter()){out.push_str(&format!("{k} {dev} {ino}\n"))}out
}
/// Also called on each owner/copy recheck so withdrawing the grant takes effect.
pub fn permitted(source:&Path,copy:&Path,state:&Path,control:&Path)->bool{
 if [source,copy,state,control]!=[Path::new(SOURCE),Path::new(COPY),Path::new(STATE),Path::new(CONTROL)]{return false}
 (||{
  let uid=unsafe{geteuid()};if uid==0{return None}
  for p in ["/","/srv",BASE,"/etc","/etc/rattlevcs"]{admin_dir(Path::new(p))?}
  let grant=OpenOptions::new().read(true).custom_flags(NOFOLLOW|0o4000).open(CONFIG).ok()?;let gm=grant.metadata().ok()?;
  if !gm.is_file()||gm.uid()!=0||gm.nlink()!=1||!matches!(gm.mode()&0o7777,0o444|0o440|0o400)||gm.len()>512{return None}
  let record=limited(grant,512)?;let mut nodes=vec![];let mut ids=vec![];let mut hold=vec![];
  for p in [SOURCE,COPY,STATE,CONTROL]{let fd=OpenOptions::new().read(true).custom_flags(NOFOLLOW|0o4000).open(p).ok()?;let m=fd.metadata().ok()?;
   if !m.is_dir()||m.uid()!=uid||m.mode()&0o7777!=0o700||nodes.contains(&(m.dev(),m.ino())){return None}
   let info=limited(File::open(format!("/proc/self/fdinfo/{}",fd.as_raw_fd())).ok()?,4096)?;
   let mid=info.lines().find_map(|s|s.strip_prefix("mnt_id:"))?.trim().parse::<u64>().ok()?;
   if ids.contains(&mid){return None}nodes.push((m.dev(),m.ino()));ids.push(mid);hold.push(fd)
  }
  if record!=text_for(uid,&nodes){return None}
  let info=limited(File::open("/proc/self/mountinfo").ok()?,1<<20)?;
  mounts(&info,&[SOURCE,COPY,STATE,CONTROL],&ids)
 })().is_some()
}
pub fn selected(source:&Path,copy:&Path)->bool{source==Path::new(SOURCE)||copy==Path::new(COPY)}
#[cfg(test)]mod tests{use super::*;#[test]fn disabled_elsewhere(){assert!(!permitted(Path::new("/tmp/a"),Path::new(COPY),Path::new(STATE),Path::new(CONTROL)));}
#[test]fn exact_mount_pairs(){let sample="70 1 1:1 / /o ro,nodev - x x ro\n71 1 1:1 / /c rw,nosuid - x x rw\n";assert!(mounts(sample,&["/o","/c"],&[70,71]).is_some());for bad in [sample.replace("/o ro","/o rw"),format!("{sample}{sample}"),format!("{sample}77 1 1:1 / /c/nested rw - x x rw\n")]{assert!(mounts(&bad,&["/o","/c"],&[70,71]).is_none());}assert!(mounts(sample,&["/o","/c"],&[71,70]).is_none())}}
