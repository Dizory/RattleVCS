// SPDX-License-Identifier: MIT
//! Anchored ordinary branch-only fixture. Rattle owns accepted branch grammar
//! and namespace collision policy; path operations still reject unsafe leaves.
use crate::{core::{self,Core},files::{self,bad,Id,Stamp},policy::Policy,Admission,Oid};
use rv_kernel::ordinary_limits::{branch_archive_ordinal, BRANCH_ARCHIVE_DIRECTORY, BRANCH_ARCHIVE_NAMESPACE, BRANCH_TRANSACTIONS};
use std::{collections::{BTreeMap,BTreeSet},fs::File,io,path::PathBuf,time::Instant};
use std::os::unix::fs::MetadataExt;

pub const MAX_REFS:usize=128;
pub const MAX_NAMESPACE:usize=1280;
pub const MAX_PACKED:usize=128*1024;
pub(crate) const CONFIG:&[u8]=b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n";

pub(crate) fn can_delete_branch(branch:&str)->bool{
 branch!="main"&&branch!="fork-incoming"&&!branch.starts_with("fork-incoming/")
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Ref{pub value:Oid,pub inode:Id,pub mtime:(i64,i64),pub loose:bool}
impl Ref{
 pub fn by(value:Oid,stamp:Stamp,loose:bool)->Self{
  Self{value,inode:stamp.0,mtime:(stamp.4,stamp.5),loose}
 }
}
pub fn candidate(f:&File,mid:u64)->io::Result<Ref>{
 let (raw,stamp)=files::content(f,41,mid)?;
 if raw.len()!=41||raw[40]!=b'\n'{return Err(bad());}
 Ok(Ref::by(core::oid(&raw[..40]).ok_or_else(bad)?,stamp,true))
}
#[derive(Clone,Default,PartialEq,Eq)]
pub struct Snapshot{
 pub refs:BTreeMap<String,Ref>,
 pub dirs:BTreeMap<String,Id>,
 pub locks:BTreeMap<String,Ref>,
 pub packed:Option<Stamp>,
 pub packed_branches:BTreeSet<String>,
 pub archives:BTreeMap<u32,Ref>,
 pub archive_dir:Option<Id>,
 pub entries:usize,
}
impl Snapshot {
 pub fn tip(&self,branch:&str)->Option<Ref>{self.refs.get(branch).copied()}
 pub(crate) fn loose_without_packed(&self,branch:&str)->Option<Ref>{
  self.tip(branch).filter(|r|r.loose&&!self.packed_branches.contains(branch))
 }
 pub fn ready(&self)->BTreeMap<String,Oid>{
  self.refs.iter().map(|(name,at)|(name.clone(),at.value)).collect()
 }
 pub(crate) fn retained_tips(&self)->impl Iterator<Item=Oid>+'_ {
  self.refs.values().chain(self.archives.values()).map(|r|r.value)
 }
 pub fn check_candidate(&self,branch:&str,policy:&Policy,until:Instant)->io::Result<()>{
  if !policy.good(branch,until)?{return Err(bad());}
  let mut names=self.refs.keys().map(String::as_str).collect::<Vec<_>>();
  if !self.refs.contains_key(branch){names.push(branch);}
  let mut dirs=self.dirs.keys().map(String::as_str).collect::<Vec<_>>();
  let initialized=dirs.len();
  for (i,_) in branch.rmatch_indices('/'){
   if !self.dirs.contains_key(&branch[..i]){dirs.push(&branch[..i]);}
  }
  // An otherwise lexical short name can have an unadvertisable prefix
  // (e.g. HEAD/child). Prove the planned namespace before any mkdir.
  if !policy.inventory(&names,&dirs,until)?{return Err(bad());}
  let new_dirs=dirs.len()-initialized;
  let new_entries=1+new_dirs+usize::from(!self.tip(branch).is_some_and(|r|r.loose));
  if self.entries.saturating_add(new_entries)>MAX_NAMESPACE{return Err(bad());}
  Ok(())
 }
}

#[cfg(test)]
mod archive_tests{
 use super::*;

 #[test]
 fn deletion_requires_a_loose_ref_without_packed_fallback(){
  let mut snap=Snapshot::default();
  let loose=Ref{value:[1;20],inode:Id(1,2),mtime:(8,0),loose:true};
  snap.refs.insert("topic".into(),loose);
  assert_eq!(snap.loose_without_packed("topic"),Some(loose));
  snap.packed_branches.insert("topic".into());
  assert_eq!(snap.loose_without_packed("topic"),None);
  snap.refs.insert("packed".into(),Ref{loose:false,..loose});
  assert_eq!(snap.loose_without_packed("packed"),None);
 }
}
pub struct Fixture<'p>{
 claim:&'p Admission,path:PathBuf,root:File,refs:File,heads:File,objects:File,pub ledger:File,guard:File,
 pub mid:u64,pub state_mid:u64,pub db:Id,
}
impl<'p> Fixture<'p>{
 pub fn open(claim:&'p Admission)->io::Result<Self>{
  claim.verify()?;
  let path=claim.repo_path().to_owned();
  let root=files::bare_dir(&path)?;let mid=files::mount(&root)?;
  let (side,state_mid)=claim.side();
  let guard=files::at(side,crate::admission::INNER,files::RD)?;
  let meta=files::owned(&guard,false,state_mid)?;
  if meta.mode()&0o7777!=0o600||meta.len()!=0{return Err(bad());}
  files::lock(&guard)?;
  let refs=files::directory(&root,"refs",mid)?;
  let heads=files::directory(&refs,"heads",mid)?;
  let objects=files::directory(&root,"objects",mid)?;
  let ledger=files::directory(side,crate::admission::RECEIPTS,state_mid)?;
  let db=claim.db_id()?;
  let r=Self{claim,path,root,refs,heads,objects,ledger,guard,mid,state_mid,db};
  r.verify()?;Ok(r)
 }
 pub fn followup_main(&self)->bool{self.claim.followup_main()}
 pub fn named_dynamic(&self)->bool{self.claim.named_dynamic()}
 pub fn dynamic_new(&self)->bool{self.claim.dynamic_new()}
 pub fn initial_main(&self)->bool{self.claim.initial_main()}
 pub fn objects(&self)->&File{&self.objects}
 pub(crate) fn no_merge_overrides(&self)->io::Result<()>{
  match files::directory(&self.root,"info",self.mid){
   Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(()),
   Ok(dir) if files::optional(&dir,"attributes")?.is_none()=>Ok(()),
   _=>Err(bad()),
  }
 }
 pub fn root_id(&self)->io::Result<Id>{files::inode(&self.root,true,self.mid)}
 pub fn verify(&self)->io::Result<()>{
  self.claim.verify()?;
  if self.claim.db_id()?!=self.db{return Err(bad());}
  let root=files::bare_dir(&self.path)?;
  let refs=files::directory(&root,"refs",self.mid)?;
  let heads=files::directory(&refs,"heads",self.mid)?;
  let objects=files::directory(&root,"objects",self.mid)?;
  let (side,mm)=self.claim.side();
  if mm!=self.state_mid{return Err(bad());}
  let ledger=files::directory(side,crate::admission::RECEIPTS,mm)?;
  let guard=files::at(side,crate::admission::INNER,files::RD)?;
  for (a,b,dir,m) in [(&root,&self.root,true,self.mid),(&refs,&self.refs,true,self.mid),(&heads,&self.heads,true,self.mid),
       (&objects,&self.objects,true,self.mid),(&ledger,&self.ledger,true,mm),(&guard,&self.guard,false,mm)]{
   if files::inode(a,dir,m)?!=files::inode(b,dir,m)?{return Err(bad());}
  }
  if files::get(&root,".rv-forge-registration",160,self.mid)?.0!=self.claim.registration()||
     files::get(&root,"HEAD",64,self.mid)?.0!=b"ref: refs/heads/main\n"||
     files::get(&root,"config",128,self.mid)?.0!=CONFIG{return Err(bad());}
  for name in files::list(&refs,3)?{
   if name=="heads"||name==BRANCH_ARCHIVE_NAMESPACE{continue;}
   if name!="tags"||!files::list(&files::directory(&refs,"tags",self.mid)?,1)?.is_empty(){return Err(bad());}
  }
  if files::optional(&root,"packed-refs.lock")?.is_some(){return Err(bad());}Ok(())
 }
 fn packed(root:&File,mid:u64,guest:&Core,until:Instant,out:&mut Snapshot)->io::Result<()>{
  let Some(file)=files::optional(root,"packed-refs")? else{return Ok(());};
  let (raw,stamp)=files::content(&file,MAX_PACKED,mid)?;
  let checked=guest.call(b"F",&raw,MAX_PACKED,until)?;
  // The unchanged Rattle F guest validates all records, ignores tags.
  // This fixture must *refuse* anything outside heads, not ignore it.
  let mut rows=0;
  for raw in raw.split_inclusive(|&b|b==b'\n'){
   let row=raw.strip_suffix(b"\n").ok_or_else(bad)?;
   if row.starts_with(b"#"){continue;}
   let branch=row.get(41..).and_then(|p|p.strip_prefix(b"refs/heads/")).ok_or_else(bad)?;
   if branch.contains(&b'/'){return Err(bad());}
   rows+=1;
   if rows>MAX_REFS{return Err(bad());}
  }
  for raw in checked.split_inclusive(|&b|b==b'\n'){
   let row=raw.strip_suffix(b"\n").ok_or_else(bad)?;
   let oid=core::oid(row.get(..40).ok_or_else(bad)?).ok_or_else(bad)?;
   if row.get(40)!=Some(&b' '){return Err(bad());}
   let name=std::str::from_utf8(&row[41..]).map_err(|_|bad())?;
   if name.contains('/')||out.refs.insert(name.to_owned(),Ref::by(oid,stamp,false)).is_some(){return Err(bad());}
   out.packed_branches.insert(name.to_owned());
  }
  if rows!=out.refs.len(){return Err(bad());}
  out.packed=Some(stamp);
  Ok(())
 }
 fn walk(mid:u64,dir:&File,prefix:&str,depth:usize,out:&mut Snapshot,until:Instant)->io::Result<()>{
  for leaf in files::list(dir,MAX_NAMESPACE.saturating_sub(out.entries))?{
   core::time(until)?;
   if out.entries>=MAX_NAMESPACE{return Err(bad());}
   out.entries+=1;
   let (base,locked)=leaf.strip_suffix(".lock").map_or((leaf.as_str(),false),|x|(x,true));
   let joined=if prefix.is_empty(){base.to_owned()}else{format!("{prefix}/{base}")};
   if joined.len()>192||base.len()>64||base.is_empty()||depth>8{return Err(bad());}
   let file=files::at(dir,&leaf,files::RD)?;
   if file.metadata()?.is_dir(){
    if locked||depth>=8||joined.len()>=191{return Err(bad());}
    out.dirs.insert(joined.clone(),files::inode(&file,true,mid)?);
    Self::walk(mid,&file,&joined,depth+1,out,until)?;
   }else if locked{
    out.locks.insert(joined,candidate(&file,mid)?);
   }else{
    if out.refs.insert(joined,candidate(&file,mid)?).is_some_and(|r|r.loose)||out.refs.len()>MAX_REFS{return Err(bad());}
   }
  }
  if out.entries>MAX_NAMESPACE{return Err(bad());}
  Ok(())
 }
 pub(crate) fn archive(&self,create:bool)->io::Result<Option<File>>{
  let directory=|parent,name|match files::directory(parent,name,self.mid){
   Ok(dir)=>Ok(Some(dir)),
   Err(e) if e.kind()==io::ErrorKind::NotFound&&create=>files::mkdir(parent,name,self.mid).map(Some),
   Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(None),
   Err(e)=>Err(e),
  };
  let Some(namespace)=directory(&self.refs,BRANCH_ARCHIVE_NAMESPACE)? else{return Ok(None)};
  if files::list(&namespace,1)?.iter().any(|n|n!=BRANCH_ARCHIVE_DIRECTORY){return Err(bad());}
  directory(&namespace,BRANCH_ARCHIVE_DIRECTORY)
 }
 pub fn snapshot(&self,guest:&Core,policy:&Policy,until:Instant)->io::Result<Snapshot>{
  self.verify()?;
  let mut snap=Snapshot::default();
  Self::packed(&self.root,self.mid,guest,until,&mut snap)?;
  Self::walk(self.mid,&self.heads,"",1,&mut snap,until)?;
  if let Some(dir)=self.archive(false)?{
   snap.archive_dir=Some(files::inode(&dir,true,self.mid)?);
   let names=files::list(&dir,BRANCH_TRANSACTIONS as usize)?;
   for name in &names{
    core::time(until)?;
    let n=branch_archive_ordinal(name).ok_or_else(bad)?;
    snap.archives.insert(n,candidate(&files::at(&dir,name,files::RD)?,self.mid)?);
   }
   if files::list(&dir,BRANCH_TRANSACTIONS as usize)?!=names{return Err(bad());}
  }
  if self.initial_main()||(self.dynamic_new()&&!self.named_dynamic()){ 
   if (self.followup_main()&&snap.refs.is_empty())||snap.packed.is_some()||!snap.dirs.is_empty()||
      snap.refs.keys().any(|n|n!="main")||snap.locks.keys().any(|n|n!="main"){return Err(bad());}
  }else if self.named_dynamic(){
   if snap.packed.is_some()||(!snap.refs.is_empty()&&!snap.refs.contains_key("main")){return Err(bad());}
   if snap.refs.is_empty()&&(!snap.dirs.is_empty()||snap.locks.keys().any(|b|b!="main")){return Err(bad());}
  }else if !snap.refs.contains_key("main"){return Err(bad());}
  let names=snap.refs.keys().map(String::as_str).collect::<Vec<_>>();
  let dirs=snap.dirs.keys().map(String::as_str).collect::<Vec<_>>();
  if !((self.initial_main()||self.dynamic_new())&&names.is_empty()&&dirs.is_empty())&&!policy.inventory(&names,&dirs,until)?{return Err(bad());}
  // Every lock is either our single witnessed in-flight ref or a refusal.
  // Absolute branch grammar for an observed lock is checked by recovery
  // comparing it with an independently validated receipt's exact name.
  if snap.locks.len()>1{return Err(bad());}
  self.verify()?;
  Ok(snap)
 }
 /// Independently parse immutable original refs using the same ordinary
 /// grammar and bounded native decoder; never borrow active inode witnesses
 /// as original identity. Admission has already verified the full source hash.
 pub(crate) fn original_snapshot(&self,guest:&Core,policy:&Policy,until:Instant)->io::Result<Snapshot>{
  self.verify()?;
  let path=self.claim.source_forge_path().join("repos").join(format!("{}.git",self.claim.slug()));
  let root=files::bare_dir(&path)?;let mid=files::mount(&root)?;
  if files::get(&root,".rv-forge-registration",160,mid)?.0!=self.claim.registration()||
     files::get(&root,"HEAD",64,mid)?.0!=b"ref: refs/heads/main\n"||
     files::get(&root,"config",128,mid)?.0!=CONFIG||
     files::optional(&root,"packed-refs.lock")?.is_some(){return Err(bad())}
  let refs=files::directory(&root,"refs",mid)?;let heads=files::directory(&refs,"heads",mid)?;
  for name in files::list(&refs,2)?{if name!="heads"&&(name!="tags"||!files::list(&files::directory(&refs,"tags",mid)?,1)?.is_empty()){return Err(bad())}}
  let mut snap=Snapshot::default();Self::packed(&root,mid,guest,until,&mut snap)?;
  Self::walk(mid,&heads,"",1,&mut snap,until)?;
  if !snap.refs.contains_key("main")||!snap.locks.is_empty(){return Err(bad())}
  let names=snap.refs.keys().map(String::as_str).collect::<Vec<_>>();
  let dirs=snap.dirs.keys().map(String::as_str).collect::<Vec<_>>();
  if !policy.inventory(&names,&dirs,until)?{return Err(bad())}
  self.verify()?;Ok(snap)
 }
 pub fn parent(&self,branch:&str,create:bool)->io::Result<(File,String)>{
  // Caller has verified canonical Rattle grammar before acquiring this path.
  let mut dir=self.heads.try_clone()?;
  let mut parts=branch.split('/').peekable();
  while let Some(component)=parts.next(){
   if parts.peek().is_none(){return Ok((dir,component.to_owned()));}
   let f=match files::directory(&dir,component,self.mid){
    Ok(fd)=>fd,
    Err(e) if e.kind()==io::ErrorKind::NotFound&&create=>files::mkdir(&dir,component,self.mid)?,
    Err(e)=>return Err(e),
   };
   dir=f;
  }
  Err(bad())
 }
 pub fn sync_parent(&self,branch:&str,parent:Id)->io::Result<()>{
  let (dir,_)=self.parent(branch,false)?;
  if files::inode(&dir,true,self.mid)?!=parent{return Err(bad());}
  dir.sync_all()
 }
}
