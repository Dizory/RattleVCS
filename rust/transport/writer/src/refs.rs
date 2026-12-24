// SPDX-License-Identifier: MIT
//! Anchored ordinary branch-only fixture. Rattle owns accepted branch grammar
//! and namespace collision policy; path operations still reject unsafe leaves.
use crate::{core::{self,Core},files::{self,bad,Id,Stamp},policy::Policy,Admission,Oid};
use std::{collections::BTreeMap,fs::File,io,path::PathBuf,time::Instant};
use std::os::unix::fs::MetadataExt;

pub const MAX_REFS:usize=128;
pub const MAX_NAMESPACE:usize=1280;
pub const MAX_PACKED:usize=128*1024;
pub(crate) const CONFIG:&[u8]=b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n";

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
#[derive(Default,PartialEq,Eq)]
pub struct Snapshot{
 pub refs:BTreeMap<String,Ref>,
 pub dirs:BTreeMap<String,Id>,
 pub locks:BTreeMap<String,Ref>,
 pub packed:Option<Stamp>,
 pub entries:usize,
}
impl Snapshot {
 pub fn tip(&self,branch:&str)->Option<Ref>{self.refs.get(branch).copied()}
 pub fn ready(&self)->BTreeMap<String,Oid>{
  self.refs.iter().map(|(name,at)|(name.clone(),at.value)).collect()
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
 pub fn objects(&self)->&File{&self.objects}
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
  for name in files::list(&refs,2)?{
   if name=="heads"{continue;}
   if name!="tags"||!files::list(&files::directory(&refs,"tags",self.mid)?,1)?.is_empty(){return Err(bad());}
  }
  if files::optional(&root,"packed-refs.lock")?.is_some(){return Err(bad());}Ok(())
 }
 fn packed(&self,guest:&Core,until:Instant,out:&mut Snapshot)->io::Result<()>{
  let Some(file)=files::optional(&self.root,"packed-refs")? else{return Ok(());};
  let (raw,stamp)=files::content(&file,MAX_PACKED,self.mid)?;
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
  }
  if rows!=out.refs.len(){return Err(bad());}
  out.packed=Some(stamp);
  Ok(())
 }
 fn walk(&self,dir:&File,prefix:&str,depth:usize,out:&mut Snapshot,until:Instant)->io::Result<()>{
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
    out.dirs.insert(joined.clone(),files::inode(&file,true,self.mid)?);
    self.walk(&file,&joined,depth+1,out,until)?;
   }else if locked{
    out.locks.insert(joined,candidate(&file,self.mid)?);
   }else{
    if out.refs.insert(joined,candidate(&file,self.mid)?).is_some_and(|r|r.loose)||out.refs.len()>MAX_REFS{return Err(bad());}
   }
  }
  if out.entries>MAX_NAMESPACE{return Err(bad());}
  Ok(())
 }
 pub fn snapshot(&self,guest:&Core,policy:&Policy,until:Instant)->io::Result<Snapshot>{
  self.verify()?;
  let mut snap=Snapshot::default();
  self.packed(guest,until,&mut snap)?;
  self.walk(&self.heads,"",1,&mut snap,until)?;
  if !snap.refs.contains_key("main"){return Err(bad());}
  let names=snap.refs.keys().map(String::as_str).collect::<Vec<_>>();
  let dirs=snap.dirs.keys().map(String::as_str).collect::<Vec<_>>();
  if !policy.inventory(&names,&dirs,until)?{return Err(bad());}
  // Every lock is either our single witnessed in-flight ref or a refusal.
  // Absolute branch grammar for an observed lock is checked by recovery
  // comparing it with an independently validated receipt's exact name.
  if snap.locks.len()>1{return Err(bad());}
  self.verify()?;
  Ok(snap)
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
