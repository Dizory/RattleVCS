// SPDX-License-Identifier: MIT
//! Exact detached operator namespace for one Forge and one LFS pair.
//! No old trust aliases; old grant digests are a separate receipt obligation.
use crate::files::{self,bad,Id};
use std::{fs::File,io::{self,Read},path::Path};
pub(crate) const PATHS:[&str;7]=["/srv/rattlevcs/legacy","/srv/rattlevcs/active","/srv/rattlevcs/journal","/srv/rattlevcs/control","/srv/rattlevcs/lfs-original","/srv/rattlevcs/lfs-copy","/srv/rattlevcs/lfs-enrollment"];
#[derive(Clone,PartialEq,Eq)]
struct Row<'a>{id:u64,device:&'a str,backing:&'a Path,point:&'a Path,ro:bool}
// An application keeps all fifteen mounts when quiescent. In particular,
// active-ro must be a read-only alias of active, and only its auth subtree
// may have the additional writable alias. Detached checks still reject both.
const APPLICATION:[(&str,bool);8]=[
 ("/srv/rattlevcs/active-ro",true),("/srv/rattlevcs/active-auth-rw",false),
 ("/srv/rattlevcs/reader-trust",true),("/srv/rattlevcs/writer-trust",true),
 ("/srv/rattlevcs/browser-trust",true),("/srv/rattlevcs/pr-trust",true),
 ("/srv/rattlevcs/edge-spool",false),("/srv/rattlevcs/shutdown",false),
];
fn application_aliases(selected:&[Row<'_>])->io::Result<()>{
 let get=|p:&str|selected.iter().find(|r|r.point==Path::new(p)).ok_or_else(bad);
 let active=get(PATHS[1])?;
 let ro=get(APPLICATION[0].0)?;
 let auth=get(APPLICATION[1].0)?;
 if active.device!=ro.device||active.device!=auth.device||active.backing!=ro.backing||
    active.backing.join("auth")!=auth.backing{return Err(bad());}
 Ok(())
}
fn active_path(p:&Path)->bool{
 [PATHS[1],APPLICATION[0].0,APPLICATION[1].0].iter().any(|s|p==Path::new(s))
}
fn parsed(text:&str,ids:[u64;7])->io::Result<()>{scope(text,ids,false)}
fn scope(text:&str,ids:[u64;7],application:bool)->io::Result<()>{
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
   if selected.iter().any(|r:&Row<'_>|r.point==row.point){return Err(bad());}
   if let Some(i)=PATHS.iter().position(|p|row.point==Path::new(p)){
    if id!=ids[i]||ro!=(i==0||i==4){return Err(bad());}
   }else if !application||!APPLICATION.iter().any(|(p,mode)|row.point==Path::new(p)&&ro==*mode){return Err(bad());}
   selected.push(row.clone());
  }
  all.push(row);
 }
 if selected.len()!=if application{15}else{7}{return Err(bad());}
 if application{application_aliases(&selected)?;}
 // Refuse overlap with any other same-filesystem mount, including aliases
 // outside our fixed service directory. Escaped paths are not interpreted.
 for r in &selected{
  if !r.backing.is_absolute()||r.backing.to_str().ok_or_else(bad)?.contains('\\')||r.backing.components().any(|c|matches!(c,std::path::Component::ParentDir|std::path::Component::CurDir)){return Err(bad());}
  for q in &all{
   if r.id==q.id||r.device!=q.device{continue;}
   if application && active_path(r.point) && active_path(q.point){continue;}
   if !q.backing.is_absolute()||q.backing.to_str().ok_or_else(bad)?.contains('\\')||q.backing.starts_with(r.backing)||r.backing.starts_with(q.backing){return Err(bad());}
  }
 }
 Ok(())
}
pub(crate) fn verify()->io::Result<()>{verify_mode(false)}
pub(crate) fn verify_application()->io::Result<()>{verify_mode(true)}
fn verify_mode(application:bool)->io::Result<()>{
 let before=read_mounts()?;let mut mids=[0;7];let mut nodes=Vec::<Id>::new();let mut handles=Vec::new();
 for (i,p) in PATHS.iter().enumerate(){
  let f=files::bare_dir(Path::new(p))?;let id=files::inode(&f,true,files::mount(&f)?)?;let mid=files::mount(&f)?;
  if mids[..i].contains(&mid)||nodes.contains(&id){return Err(bad());}mids[i]=mid;nodes.push(id);handles.push(f);
 }
 if application{scope(&before,mids,true)?;}else{parsed(&before,mids)?;}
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
 #[test]fn application_requires_precise_aliases(){
  let mut m=fixture();
  for(i,(path,ro))in APPLICATION.iter().enumerate(){
   let sub=match i{0=>"v1".into(),1=>"v1/auth".into(),_=>format!("role{i}")};
   m.push_str(&format!("{} 1 0:42 /fixture/{sub} {path} {} - ext4 /dev/f rw\n",i+50,if *ro{"ro"}else{"rw"}));
  }
  assert!(parsed(&m,IDS).is_err());
  assert!(scope(&fixture(),IDS,true).is_err());
  assert!(scope(&m,IDS,true).is_ok());
  for invalid in [m.replace("active-ro ro","active-ro rw"),m.replace("v1/auth","v2/auth"),
    m.replace("role2","v1"),m.replace("role3","role2"),m.replace("shutdown","extra"),
    format!("{m}91 1 0:42 /fixture/v1 /other rw - ext4 /dev/f rw\n")]{
   assert!(scope(&invalid,IDS,true).is_err());
  }
 }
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
