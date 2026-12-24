// SPDX-License-Identifier: MIT
//! Exact detached operator namespace for one Forge and one LFS pair.
//! No old trust aliases; old grant digests are a separate receipt obligation.
use crate::files::{self,bad,Id};
use std::{fs::File,io::{self,Read},path::Path};
pub(crate) const PATHS:[&str;7]=["/srv/rattlevcs/legacy","/srv/rattlevcs/active","/srv/rattlevcs/journal","/srv/rattlevcs/control","/srv/rattlevcs/lfs-original","/srv/rattlevcs/lfs-copy","/srv/rattlevcs/lfs-enrollment"];
#[derive(Clone,PartialEq,Eq)]
struct Row<'a>{id:u64,device:&'a str,backing:&'a Path,point:&'a Path,ro:bool}
fn parsed(text:&str,ids:[u64;7])->io::Result<()>{
 if text.len()>1024*1024{return Err(bad());}
 let mut all=Vec::new();let mut selected=Vec::new();
 for line in text.lines(){
  if all.len()>=4096{return Err(bad());}
  let columns=line.split_ascii_whitespace().take(6).collect::<Vec<_>>();
  if columns.len()!=6{return Err(bad());}
  let id=columns[0].parse().map_err(|_|bad())?;
  if all.iter().any(|r:&Row<'_>|r.id==id){return Err(bad());}
  let flags=columns[5].split(',').collect::<Vec<_>>();
  let ro=flags.contains(&"ro");if ro==flags.contains(&"rw"){return Err(bad());}
  let row=Row{id,device:columns[2],backing:Path::new(columns[3]),point:Path::new(columns[4]),ro};
  if row.point.starts_with("/srv/rattlevcs"){
   let i=PATHS.iter().position(|p|row.point==Path::new(p)).ok_or_else(bad)?;
   if id!=ids[i]||ro!=(i==0||i==4)||selected.iter().any(|r:&Row<'_>|r.point==row.point){return Err(bad());}
   selected.push(row.clone());
  }
  all.push(row);
 }
 if selected.len()!=7{return Err(bad());}
 // Refuse overlap with any other same-filesystem mount, including aliases
 // outside our fixed service directory. Escaped paths are not interpreted.
 for r in &selected{
  if !r.backing.is_absolute()||r.backing.to_str().ok_or_else(bad)?.contains('\\')||r.backing.components().any(|c|matches!(c,std::path::Component::ParentDir|std::path::Component::CurDir)){return Err(bad());}
  for q in &all{
   if r.id==q.id||r.device!=q.device{continue;}
   if !q.backing.is_absolute()||q.backing.to_str().ok_or_else(bad)?.contains('\\')||q.backing.starts_with(r.backing)||r.backing.starts_with(q.backing){return Err(bad());}
  }
 }
 Ok(())
}
pub(crate) fn verify()->io::Result<()>{
 let before=read_mounts()?;let mut mids=[0;7];let mut nodes=Vec::<Id>::new();let mut handles=Vec::new();
 for (i,p) in PATHS.iter().enumerate(){
  let f=files::bare_dir(Path::new(p))?;let id=files::inode(&f,true,files::mount(&f)?)?;let mid=files::mount(&f)?;
  if mids[..i].contains(&mid)||nodes.contains(&id){return Err(bad());}mids[i]=mid;nodes.push(id);handles.push(f);
 }
 parsed(&before,mids)?;
 for (i,p) in PATHS.iter().enumerate(){
  let f=files::bare_dir(Path::new(p))?;if files::inode(&f,true,mids[i])?!=nodes[i]||files::inode(&handles[i],true,mids[i])?!=nodes[i]{return Err(bad());}
 }
 if before!=read_mounts()?{return Err(bad());}
 Ok(())
}
fn read_mounts()->io::Result<String>{let mut text=String::new();File::open("/proc/self/mountinfo")?.take(1024*1024+1).read_to_string(&mut text)?;if text.len()>1024*1024{return Err(bad());}Ok(text)}
#[cfg(test)]
mod tests{
 use super::*;
 fn fixture()->String{PATHS.iter().enumerate().map(|(i,p)|format!("{} 1 0:42 /fixture/v{} {p} {} - ext4 /dev/f rw\n",i+10,i,if i==0||i==4{"ro,nodev"}else{"rw,nodev"})).collect()}
 const IDS:[u64;7]=[10,11,12,13,14,15,16];
 #[test]fn exact_namespace(){assert!(parsed(&fixture(),IDS).is_ok());}
 #[test]fn refuses_aliases_and_wrong_mount_roles(){
  let t=fixture();for bad in [
   t.replace("/fixture/v5","/fixture/v4"),t.replace("/fixture/v5","/fixture/v4/sub"),
   t.replace("lfs-original ro","lfs-original rw"),
   format!("{t}99 1 0:42 /fixture/v4 /outside rw - ext4 /dev/f rw\n"),
   format!("{t}99 1 0:99 /other /srv/rattlevcs/reader-trust ro - ext4 /dev/f ro\n"),
   format!("{t}99 1 0:99 /other /srv/rattlevcs/lfs-copy/sub rw - ext4 /dev/f rw\n"),
   t.lines().take(6).collect::<Vec<_>>().join("\n"),
  ]{assert!(parsed(&bad,IDS).is_err());}
  assert!(parsed(&t,[10,11,12,13,14,16,15]).is_err());
 }
}
