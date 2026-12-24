// SPDX-License-Identifier: MIT
//! Registered Classic Large Git. All scopes and publication CAS are supplied
//! by the enclosing owner. Never accept arbitrary peer-selected object IDs
//! outside the verified advertised graph and this one staged pack.
use crate::{files::{self,bad,Stamp},stream::{self,Kind,Staged},core::time,Oid};
use std::{collections::{BTreeMap,BTreeSet},fs::File,io,os::unix::fs::MetadataExt,time::Instant};

const MIB:usize=1024*1024;
const CLASSIC:&[u8]=b"[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n[extensions]\n\tobjectformat = sha1\n";
const EXTENDED:&[u8]=b"[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n[extensions]\n\tobjectformat = sha1\n[rattlevcs]\n\thistoryprofile = 1\n";
const TAGS:&[u8]=b"[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n[extensions]\n\tobjectformat = sha1\n[rattlevcs]\n\timmutabletags = 1\n";
const EXTENDED_TAGS:&[u8]=b"[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n[extensions]\n\tobjectformat = sha1\n[rattlevcs]\n\thistoryprofile = 1\n\timmutabletags = 1\n";

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum Profile{Classic,Extended,ClassicTags,ExtendedTags}
impl Profile{
 pub fn describe(b:&[u8])->io::Result<Self>{match b{CLASSIC=>Ok(Self::Classic),EXTENDED=>Ok(Self::Extended),TAGS=>Ok(Self::ClassicTags),EXTENDED_TAGS=>Ok(Self::ExtendedTags),_=>Err(bad())}}
 fn tags(self)->bool{matches!(self,Self::ClassicTags|Self::ExtendedTags)}
 fn extended(self)->bool{matches!(self,Self::Extended|Self::ExtendedTags)}
 fn graph_bytes(self)->usize{if self.extended(){192*MIB}else{56*MIB}}
 fn graph_count(self)->usize{if self.extended(){512}else{128}}
 fn graph_links(self)->usize{if self.extended(){8192}else{4096}}
 fn stored_count(self)->usize{if self.extended(){1024}else{384}}
 fn stored_bytes(self)->u64{if self.extended(){240*MIB as u64}else{96*MIB as u64}}
}
pub type Refs=BTreeMap<String,Oid>;
#[derive(Clone,Eq,PartialEq)]
pub struct Snapshot{pub heads:Refs,pub tags:Refs}
pub struct LargeRepo{root:File,mid:u64,objects:File,heads:File,tags:File,pub profile:Profile}

pub fn hex(b:&[u8])->String{let mut s=String::new();for &v in b{s.push(char::from(b"0123456789abcdef"[(v>>4)as usize]));s.push(char::from(b"0123456789abcdef"[(v&15)as usize]));}s}
fn good_hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
pub fn oid(b:&[u8])->io::Result<Oid>{
 let s=std::str::from_utf8(b).map_err(|_|bad())?;
 if !good_hex(s,40){return Err(bad());}
 let n=|x:u8| if x<=b'9'{x-b'0'}else{x-b'a'+10};
 let mut out=[0;20];for (p,q) in out.iter_mut().zip(b.chunks_exact(2)){*p=n(q[0])<<4|n(q[1]);}
 if out==[0;20]{return Err(bad())}Ok(out)
}
pub fn branch(s:&str)->bool{
 if s=="HEAD"||s.len()>192{return false;}
 let parts:Vec<_>=s.split('/').collect();
 parts.len()<=8&&parts.iter().all(|s|{
  let b=s.as_bytes();!b.is_empty()&&b.len()<=64&&b[0].is_ascii_alphanumeric()&&b.iter().all(|c|c.is_ascii_alphanumeric()||matches!(c,b'-'|b'_'))
 })
}

fn walk_refs(dir:&File,prefix:&str,mid:u64,depth:usize,records:&mut Refs,count:&mut usize,stop:Instant)->io::Result<()>{
 if depth>8{return Err(bad());}
 for leaf in files::list(dir,256)?{
  time(stop)?;*count+=1;if *count>256{return Err(bad());}
  let local=if prefix.is_empty(){leaf.clone()}else{format!("{prefix}/{leaf}")};
  let f=files::at(dir,&leaf,files::RD)?;
  let raw=f.metadata()?;
  if raw.is_dir(){
   if !branch(&local){return Err(bad());}
   files::owned(&f,true,mid)?;walk_refs(&f,&local,mid,depth+1,records,count,stop)?;
  }else if let Some(lock)=local.strip_suffix(".lock"){
   if !branch(lock)||files::owned(&f,false,mid)?.len()>41{return Err(bad());}
  }else{
   if !branch(&local)||records.len()>=16{return Err(bad());}
   let (v,_)=files::content(&f,41,mid)?;
   if v.len()!=41||v[40]!=b'\n'||records.insert(local,oid(&v[..40])?).is_some(){return Err(bad());}
  }
 }
 Ok(())
}

impl LargeRepo{
 pub fn registered(root:File,registration:&[u8])->io::Result<Self>{
  let mid=files::mount(&root)?;
  files::owned(&root,true,mid)?;
  if registration.is_empty()||registration.len()>128{return Err(bad());}
  let names=files::list(&root,5)?.into_iter().collect::<BTreeSet<_>>();
  if names!=["HEAD","config","objects","refs",".rv-forge-registration"].into_iter().map(str::to_owned).collect(){return Err(bad());}
  if files::get(&root,"HEAD",64,mid)?.0!=b"ref: refs/heads/main\n" || files::get(&root,".rv-forge-registration",128,mid)?.0!=registration{return Err(bad());}
  let mark=files::at(&root,".rv-forge-registration",files::RD)?;
  if files::owned(&mark,false,mid)?.mode()&0o077!=0{return Err(bad());}
  let profile=Profile::describe(&files::get(&root,"config",256,mid)?.0)?;
  let objects=files::directory(&root,"objects",mid)?;
  for n in ["info","pack"]{if !files::list(&files::directory(&objects,n,mid)?,1)?.is_empty(){return Err(bad());}}
  let refs=files::directory(&root,"refs",mid)?;
  if files::list(&refs,2)?.into_iter().collect::<BTreeSet<_>>()!=["heads","tags"].into_iter().map(str::to_owned).collect(){return Err(bad());}
  let heads=files::directory(&refs,"heads",mid)?;
  let tags=files::directory(&refs,"tags",mid)?;
  Ok(Self{root,mid,objects,heads,tags,profile})
 }
 pub fn scratch(&self)->io::Result<File>{stream::scratch(&self.root)}
 pub fn snapshot(&self,stop:Instant)->io::Result<Snapshot>{
  let mut heads=Refs::new();let mut tags=Refs::new();let mut count=0;
  walk_refs(&self.heads,"",self.mid,0,&mut heads,&mut count,stop)?;
  if self.profile.tags(){walk_refs(&self.tags,"",self.mid,0,&mut tags,&mut count,stop)?}
  else if !files::list(&self.tags,1)?.is_empty(){return Err(bad());}
  Ok(Snapshot{heads,tags})
 }
 fn objects(&self)->&File{&self.objects}
 fn lookup(&self,id:Oid)->io::Result<File>{
  let name=hex(&id);let fan=files::directory(&self.objects,&name[..2],self.mid)?;
  let f=files::at(&fan,&name[2..],files::RD)?;
  files::owned(&f,false,self.mid)?;Ok(f)
 }
 fn inventory(&self,stop:Instant)->io::Result<(usize,u64)>{
  let(mut count,mut bytes)=(0,0u64);
  for n in files::list(&self.objects,258)?{
   time(stop)?;
   if n=="info"||n=="pack"{continue}
   if !good_hex(&n,2){return Err(bad());}
   let d=files::directory(&self.objects,&n,self.mid)?;
   for leaf in files::list(&d,self.profile.stored_count())?{
    if !good_hex(&leaf,38){return Err(bad());}
    let f=files::at(&d,&leaf,files::RD)?;let m=files::owned(&f,false,self.mid)?;
    if m.len()==0||m.len()>stream::COMPRESSED as u64{return Err(bad());}
    count+=1;bytes=bytes.checked_add(m.len()).ok_or_else(bad)?;
    if count>self.profile.stored_count()||bytes>self.profile.stored_bytes(){return Err(bad());}
   }
  }
  Ok((count,bytes))
 }
 fn dir_ids(&self)->io::Result<[(u64,u64);4]>{
  let id=|f:&File|->io::Result<(u64,u64)>{let m=f.metadata()?;Ok((m.dev(),m.ino()))};
  Ok([id(&self.root)?,id(&self.objects)?,id(&self.heads)?,id(&self.tags)?])
 }
 fn same(&self,other:&Self)->io::Result<()>{
  if self.mid!=other.mid||self.profile!=other.profile{return Err(bad());}
  for (a,b) in [(&self.root,&other.root),(&self.objects,&other.objects),(&self.heads,&other.heads),(&self.tags,&other.tags)]{
   let a=a.metadata()?;let b=b.metadata()?;if (a.dev(),a.ino())!=(b.dev(),b.ino()){return Err(bad());}
  }
  Ok(())
 }
}

struct Node{file:File,kind:Kind,size:usize,parents:Vec<Oid>,edges:Vec<(Oid,Kind)>,stamp:Stamp}
type Graph=BTreeMap<Oid,Node>;

fn scan(f:File,id:Oid,kind:Kind,stop:Instant)->io::Result<Node>{
 let stamp=Stamp::of(&f.metadata()?);let mut data=Vec::<u8>::new();
 let size=stream::inspect(&f,id,kind,stop,|p|{
  if kind!=Kind::Blob{
   if data.len()+p.len()>stream::METADATA{return Err(bad());}data.extend(p)
  }Ok(())
 })?;
 let mut parents=Vec::new();let mut edges=Vec::new();
 if kind!=Kind::Blob{
  let mut w=vec![if kind==Kind::Commit{b'C'}else{b'T'}];w.extend(data);
  let p=rv_kernel::graph_links::packet(&w).ok_or_else(bad)?;
  if kind==Kind::Commit{
   if p.len()!=26+p[5] as usize*20{return Err(bad());}
   edges.push((p[6..26].try_into().map_err(|_|bad())?,Kind::Tree));
   for v in p[26..].chunks_exact(20){let parent=v.try_into().map_err(|_|bad())?;parents.push(parent);edges.push((parent,Kind::Commit));}
  }else{
   let count=u32::from_be_bytes(p[1..5].try_into().map_err(|_|bad())?) as usize;
   let mut i=5;
   for _ in 0..count{let mode=p[i];let n=p[i+1] as usize;i+=2+n;edges.push((p[i..i+20].try_into().map_err(|_|bad())?,if mode==0{Kind::Tree}else{Kind::Blob}));i+=20;}
   if i!=p.len(){return Err(bad());}
  }
 }
 if stamp!=Stamp::of(&f.metadata()?){return Err(bad());}
 Ok(Node{file:f,kind,size,parents,edges,stamp})
}

fn graph(roots:impl Iterator<Item=Oid>,profile:Profile,stop:Instant,mut pick:impl FnMut(Oid)->io::Result<File>)->io::Result<Graph>{
 let(mut known,mut active)=(Graph::new(),BTreeSet::new());let mut todo=roots.map(|id|(id,Kind::Commit,false)).collect::<Vec<_>>();
 let(mut bytes,mut links)=(0usize,0usize);
 if todo.len()>32{return Err(bad());}
 while let Some((id,kind,leave))=todo.pop(){
  time(stop)?;
  if leave{active.remove(&id);continue}
  if active.contains(&id){return Err(bad());}
  if let Some(n)=known.get(&id){if kind!=n.kind{return Err(bad());}continue}
  if known.len()>=profile.graph_count(){return Err(bad());}
  let n=scan(pick(id)?,id,kind,stop)?;
  bytes+=n.size;links+=n.edges.len();
  if bytes>profile.graph_bytes()||links>profile.graph_links(){return Err(bad());}
  active.insert(id);todo.push((id,kind,true));todo.extend(n.edges.iter().rev().map(|(id,k)|(*id,*k,false)));
  known.insert(id,n);
 }
 Ok(known)
}
fn roots(s:&Snapshot)->impl Iterator<Item=Oid>+'_ {s.heads.values().chain(s.tags.values()).copied()}
fn ff(g:&Graph,old:Oid,new:Oid,stop:Instant)->io::Result<()>{
 let mut todo=vec![new];let mut seen=BTreeSet::new();
 while let Some(id)=todo.pop(){time(stop)?;if id==old{return Ok(())}if !seen.insert(id){continue}let n=g.get(&id).ok_or_else(bad)?;if n.kind!=Kind::Commit{return Err(bad());}todo.extend(&n.parents);}
 Err(bad())
}
fn make_pack(repo:&LargeRepo,g:&Graph,stop:Instant)->io::Result<(File,usize)>{
 let mut pack=stream::Pack::new(repo.objects(),g.len(),stop)?;
 for (id,n) in g{
  if n.stamp!=Stamp::of(&n.file.metadata()?){return Err(bad());}
  pack.loose(&n.file,*id,n.kind,n.size)?;
 }pack.done()
}
impl LargeRepo{
 /// Export only named visible branch/tag refs. No arbitrary OID requests.
 pub fn export(&self,names:&[String],stop:Instant)->io::Result<(File,usize)>{
  stream::disk_budget(self.objects())?;
  let snap=self.snapshot(stop)?;
  let mut ids=Vec::new();
  for n in names{
   let id=if let Some(b)=n.strip_prefix("refs/heads/"){snap.heads.get(b)}else if let Some(t)=n.strip_prefix("refs/tags/"){snap.tags.get(t)}else{None};
   ids.push(*id.ok_or_else(bad)?);
  }
  if ids.is_empty(){return Err(bad());}
  let g=graph(ids.into_iter(),self.profile,stop,|id|self.lookup(id))?;
  let out=make_pack(self,&g,stop)?;
  if self.snapshot(stop)?!=snap{return Err(bad());}
  Ok(out)
 }
 /// Caller has authenticated exclusive repository grant and owns response /
 /// journaling. Prove import, projected closure and FF, don't move refs.
 pub fn prepare_push(&self,branch_name:&str,old:Option<Oid>,new:Oid,source:&File,offset:u64,stop:Instant)->io::Result<PreparedPush>{
  if self.profile.extended() || !branch(branch_name)||old==Some(new)||new==[0;20]{return Err(bad());}
  // Current release slice permits classic profiles only for mutation.
  let snap=self.snapshot(stop)?;
  if snap.heads.get(branch_name).copied()!=old{return Err(bad());}
  if snap.heads.len()>=16&&old.is_none(){return Err(bad());}
  stream::disk_budget(self.objects())?;
  let retained=self.inventory(stop)?;
  let before=graph(roots(&snap),self.profile,stop,|id|self.lookup(id))?;
  let staged=if source.metadata()?.len()==offset{BTreeMap::new()}else{stream::intake_with_bases(source,offset,self.objects(),Some(&stream::Delta{scratch:self.objects()}),stop,|id|{
    before.get(&id).map(|node|Ok(Staged{kind:node.kind,size:node.size,file:node.file.try_clone()?})).transpose()
   })?};
  let mut tips=snap.clone();tips.heads.insert(branch_name.to_owned(),new);
  let after=graph(roots(&tips),self.profile,stop,|id|{
   if let Some(n)=before.get(&id){return n.file.try_clone()}
   staged.get(&id).ok_or_else(bad)?.file.try_clone()
  })?;
  for (id,item) in &staged{
   let node=after.get(id).ok_or_else(bad)?;
   if node.kind!=item.kind||node.size!=item.size{return Err(bad());}
  }
  if let Some(old)=old{ff(&after,old,new,stop)?}
  let _=make_pack(self,&after,stop)?;
  let mut count=retained.0;let mut size=retained.1;
  let mut pending=BTreeMap::new();
  for (id,n) in staged{
   if before.contains_key(&id){continue;}
   match self.lookup(id){
    Ok(f)=>{if stream::inspect(&f,id,n.kind,stop,|_|Ok(()))?!=n.size{return Err(bad());}}
    Err(e) if e.kind()==io::ErrorKind::NotFound=>{count+=1;size+=n.file.metadata()?.len();pending.insert(id,n);},
    Err(e)=>return Err(e),
   }
   if count>self.profile.stored_count()||size>self.profile.stored_bytes(){return Err(bad());}
  }
  if self.snapshot(stop)?!=snap{return Err(bad());}
  let witnesses=before.into_iter().map(|(id,n)|(id,n.stamp)).collect();
  Ok(PreparedPush{repo:self.root.try_clone()?,mid:self.mid,profile:self.profile,snap,branch:branch_name.to_owned(),old,new,pending,witnesses,dirs:self.dir_ids()?})
 }
}
pub struct PreparedPush{
 repo:File,mid:u64,profile:Profile,snap:Snapshot,branch:String,old:Option<Oid>,new:Oid,
 pending:BTreeMap<Oid,Staged>,witnesses:BTreeMap<Oid,Stamp>,dirs:[(u64,u64);4],
}
impl PreparedPush{
 pub fn expected_refs(&self)->(&str,Option<Oid>,Oid){(&self.branch,self.old,self.new)}
 /// Install immutable new objects only after caller revalidates the live
 /// authorization and holds exclusive repo ownership. Caller owns the
 /// separate durable ref CAS. An orphan object can remain on error.
 pub fn install(self,repo:&LargeRepo,registration:&[u8],stop:Instant,authorize:impl FnOnce()->bool)->io::Result<()>{
  let old=LargeRepo::registered(self.repo.try_clone()?,registration)?;
  old.same(repo)?;
  if self.mid!=repo.mid||self.profile!=repo.profile||repo.dir_ids()?!=self.dirs||repo.snapshot(stop)?!=self.snap{return Err(bad());}
  for (id,stamp) in self.witnesses{if Stamp::of(&repo.lookup(id)?.metadata()?)!=stamp{return Err(bad());}}
  if !authorize(){return Err(io::ErrorKind::PermissionDenied.into());}
  let(mut count,mut bytes)=repo.inventory(stop)?;
  for (id,item) in self.pending{
   time(stop)?;count+=1;bytes+=item.file.metadata()?.len();
   if count>repo.profile.stored_count()||bytes>repo.profile.stored_bytes(){return Err(bad());}
   let name=hex(&id);
   let fan=match files::directory(repo.objects(),&name[..2],repo.mid){
    Ok(f)=>f,Err(e) if e.kind()==io::ErrorKind::NotFound=>files::mkdir(repo.objects(),&name[..2],repo.mid)?,Err(e)=>return Err(e),
   };
   if !stream::install(&item.file,&fan,&name[2..],stop)?{
    let existing=repo.lookup(id)?;
    if stream::inspect(&existing,id,item.kind,stop,|_|Ok(()))?!=item.size{return Err(bad());}
   }
  }
  Ok(())
 }
}

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum ViewSection{Tree,File,History}
#[derive(Clone,Debug)]
pub struct Entry{pub path:String,pub tree:bool,pub id:Oid}
#[derive(Clone,Debug)]
pub struct CommitSummary{pub id:Oid,pub subject:String}
#[derive(Clone,Debug)]
pub enum Preview{Text(String),Binary,Large}
#[derive(Clone,Debug)]
pub struct RepoView{
 pub tip:Option<Oid>,pub path:String,pub branches:Refs,pub tags:Refs,
 pub entries:Vec<Entry>,pub commits:Vec<CommitSummary>,
 pub preview:Option<Preview>,pub size:Option<usize>,pub truncated:bool,
}
pub struct PreparedView{
 view:RepoView, dirs:[(u64,u64);4],snap:Snapshot,witnesses:BTreeMap<Oid,Stamp>,until:Instant,
}
fn metadata(id:Oid,n:&Node,stop:Instant)->io::Result<Vec<u8>>{
 let mut data=Vec::new();
 if n.kind==Kind::Blob{return Err(bad());}
 stream::inspect(&n.file,id,n.kind,stop,|chunk|{if data.len()+chunk.len()>stream::METADATA{return Err(bad());}data.extend_from_slice(chunk);Ok(())})?;
 Ok(data)
}
fn tree_entries(id:Oid,node:&Node,stop:Instant)->io::Result<Vec<(String,Oid,bool)>>{
 if node.kind!=Kind::Tree{return Err(bad());}
 let mut req=vec![b'T'];req.extend(metadata(id,node,stop)?);
 let out=rv_kernel::graph_links::packet(&req).ok_or_else(bad)?;
 let count=u32::from_be_bytes(out[1..5].try_into().map_err(|_|bad())?) as usize;
 let mut p=5;let mut result=Vec::new();
 for _ in 0..count {
  let mode=out[p];let len=out[p+1] as usize;p+=2;
  let raw=&out[p..p+len];p+=len;
  let id=out[p..p+20].try_into().map_err(|_|bad())?;p+=20;
  // The graph is reachable even when a member has a filename that the web
  // frontend cannot display; skip such members in the bounded view.
  if let Ok(name)=std::str::from_utf8(raw){
   if !name.chars().any(|c|c.is_control()){result.push((name.to_owned(),id,mode==0));}
  }
 }
 if p!=out.len(){return Err(bad());}
 Ok(result)
}
impl LargeRepo{
 /// Prepare a typed bounded view, using only the verified selected branch
 /// graph. The original owner must keep its repository shared lock through
 /// finish and perform a fresh scope check before releasing contents.
 pub fn prepare_view(&self,name:&str,tip:Option<Oid>,section:ViewSection,path:&str,until:Instant)->io::Result<PreparedView>{
  if !branch(name)||path.len()>4094||path.split('/').count()>64{return Err(bad());}
  if section==ViewSection::File&&path.is_empty()||section==ViewSection::History&&!path.is_empty(){return Err(bad());}
  if !path.is_empty()&&path.split('/').any(|p|!rv_kernel::graph_links::name_ok(p.as_bytes())||p.chars().any(|c|c.is_control())){return Err(bad());}
  let snap=self.snapshot(until)?;
  let actual=snap.heads.get(name).copied();
  if (actual.is_none()&&(!snap.heads.is_empty()||name!="main"))||tip.is_some()&&tip!=actual{return Err(bad());}
  let mut view=RepoView{tip:actual,path:path.to_owned(),branches:snap.heads.clone(),tags:snap.tags.clone(),entries:vec![],commits:vec![],preview:None,size:None,truncated:false};
  let graph=graph(actual.into_iter(),self.profile,until,|id|self.lookup(id))?;
  if let Some(mut id)=actual{
   let node=graph.get(&id).ok_or_else(bad)?;
   if section==ViewSection::History{
    loop{
     let n=graph.get(&id).ok_or_else(bad)?;
     let body=metadata(id,n,until)?;
     let mut req=vec![b'C'];req.extend(&body);
     let p=rv_kernel::graph_links::packet(&req).ok_or_else(bad)?;
     let offset=u32::from_be_bytes(p[1..5].try_into().map_err(|_|bad())?) as usize;
     let raw=&body[offset..];let raw=&raw[..raw.iter().position(|&b|b==b'\n').unwrap_or(raw.len()).min(256)];
     let subject=String::from_utf8_lossy(raw).chars().map(|c|if c.is_control()&&c!='\t'{'�'}else{c}).collect();
     view.commits.push(CommitSummary{id,subject});
     if let Some(parent)=n.parents.first(){if view.commits.len()>=20{view.truncated=true;break}id=*parent;}
     else{break}
    }
   }else{
    id=node.edges.first().ok_or_else(bad)?.0;
    for name in path.split('/').filter(|_|!path.is_empty()){
     let node=graph.get(&id).ok_or_else(bad)?;
     id=tree_entries(id,node,until)?.into_iter().find(|r|r.0==name).ok_or_else(bad)?.1;
    }
    let n=graph.get(&id).ok_or_else(bad)?;
    if section==ViewSection::Tree{
     for (i,(name,id,tree)) in tree_entries(id,n,until)?.into_iter().enumerate(){
      if i>=2048{view.truncated=true;break}
      view.entries.push(Entry{path:if path.is_empty(){name}else{format!("{path}/{name}")},tree,id});
     }
    }else if n.kind==Kind::Blob{
     view.size=Some(n.size);
     view.preview=Some(if n.size>128*1024{Preview::Large}else{
      let mut data=Vec::new();
      stream::inspect(&n.file,id,Kind::Blob,until,|b|{data.extend_from_slice(b);Ok(())})?;
      match String::from_utf8(data){
       Ok(s) if !s.chars().any(|c|c.is_control()&&!matches!(c,'\n'|'\t'|'\r'))=>Preview::Text(s),
       _=>Preview::Binary
      }
     });
    }else{return Err(bad());}
   }
  }else if !path.is_empty(){return Err(bad());}
  if self.snapshot(until)?!=snap{return Err(bad());}
  let witnesses=graph.into_iter().map(|(id,n)|(id,n.stamp)).collect();
  Ok(PreparedView{view,dirs:self.dir_ids()?,snap,witnesses,until})
 }
}
impl PreparedView{
 pub fn finish(self,fresh:&LargeRepo,until:Instant,authorize:impl FnOnce()->bool)->io::Result<RepoView>{
  let until=until.min(self.until);time(until)?;
  if fresh.dir_ids()?!=self.dirs||fresh.snapshot(until)?!=self.snap{return Err(bad());}
  for (id,stamp) in self.witnesses{time(until)?;if Stamp::of(&fresh.lookup(id)?.metadata()?)!=stamp{return Err(bad());}}
  if !authorize(){return Err(io::ErrorKind::PermissionDenied.into());}
  time(until)?;Ok(self.view)
 }
}

mod download;
pub use download::PreparedDownload;

/// Sealed inspection of advertised heads/tags or a selected named export.
pub struct PreparedGraphRead{
 snap:Snapshot,dirs:[(u64,u64);4],witnesses:BTreeMap<Oid,Stamp>,until:Instant,
 result:Option<(File,usize)>,
}
impl LargeRepo{
 pub fn prepare_advertisement(&self,expected:&Snapshot,until:Instant)->io::Result<PreparedGraphRead>{
  let snap=self.snapshot(until)?;
  if &snap!=expected{return Err(bad());}
  let graph=graph(roots(&snap),self.profile,until,|id|self.lookup(id))?;
  self.seal_graph(snap,graph,None,until)
 }
 pub fn prepare_pinned_export(&self,expected:&Snapshot,names:&[String],until:Instant)->io::Result<PreparedGraphRead>{
  let snap=self.snapshot(until)?;
  if &snap!=expected||names.is_empty()||names.len()>32{return Err(bad());}
  let ids=names.iter().map(|name|{
   if let Some(b)=name.strip_prefix("refs/heads/"){snap.heads.get(b).copied().ok_or_else(bad)}
   else if let Some(t)=name.strip_prefix("refs/tags/"){snap.tags.get(t).copied().ok_or_else(bad)}
   else{Err(bad())}
  }).collect::<io::Result<Vec<_>>>()?;
  stream::disk_budget(self.objects())?;
  let graph=graph(ids.into_iter(),self.profile,until,|id|self.lookup(id))?;
  let result=make_pack(self,&graph,until)?;
  self.seal_graph(snap,graph,Some(result),until)
 }
 fn seal_graph(&self,snap:Snapshot,graph:Graph,result:Option<(File,usize)>,until:Instant)->io::Result<PreparedGraphRead>{
  if self.snapshot(until)?!=snap{return Err(bad());}
  let witnesses=graph.into_iter().map(|(id,node)|(id,node.stamp)).collect();
  Ok(PreparedGraphRead{snap,dirs:self.dir_ids()?,witnesses,until,result})
 }
}
impl PreparedGraphRead{
 pub fn finish(self,fresh:&LargeRepo,until:Instant,authorize:impl FnOnce()->bool)->io::Result<(Snapshot,Option<(File,usize)>)>{
  let until=self.until.min(until);time(until)?;
  if fresh.dir_ids()?!=self.dirs||fresh.snapshot(until)?!=self.snap{return Err(bad());}
  for (id,stamp) in self.witnesses{time(until)?;if Stamp::of(&fresh.lookup(id)?.metadata()?)!=stamp{return Err(bad());}}
  if !authorize(){return Err(io::ErrorKind::PermissionDenied.into());}
  time(until)?;Ok((self.snap,self.result))
 }
}

mod unicode;

// SPDX-License-Identifier: MIT
// Staged append to large/src/repo.rs, independent from published R5.
// Verified graph after immutable install, before/after sole owner ref CAS.
pub struct PreparedMainFf {
 before:Snapshot,after:Snapshot,dirs:[(u64,u64);4],inventory:(usize,u64),
 witnesses:BTreeMap<Oid,Stamp>,until:Instant,
}
impl LargeRepo{
 pub fn verify_landed_main_ff(&self,old:Oid,new:Oid,until:Instant)->io::Result<()>{
  if self.profile!=Profile::Classic||old==new||old==[0;20]||new==[0;20]{return Err(bad())}
  let snap=self.snapshot(until)?;
  if snap.heads.len()!=1||snap.heads.get("main")!=Some(&new)||!snap.tags.is_empty(){return Err(bad())}
  let inv=self.inventory(until)?;
  let nodes=graph(roots(&snap),self.profile,until,|id|self.lookup(id))?;
  ff(&nodes,old,new,until)?;
  let _=make_pack(self,&nodes,until)?;
  if self.snapshot(until)?!=snap||self.inventory(until)?!=inv{return Err(bad())}
  for (id,node) in &nodes{time(until)?;if Stamp::of(&self.lookup(*id)?.metadata()?)!=node.stamp{return Err(bad())}}
  Ok(())
 }
 pub fn prepare_installed_main_ff(&self,old:Oid,new:Oid,until:Instant)->io::Result<PreparedMainFf>{
  if self.profile!=Profile::Classic||old==new||old==[0;20]||new==[0;20]{return Err(bad())}
  let before=self.snapshot(until)?;
  if before.heads.len()!=1||before.heads.get("main")!=Some(&old)||!before.tags.is_empty(){return Err(bad())}
  let mut after=before.clone();after.heads.insert("main".into(),new);
  let inventory=self.inventory(until)?;
  let reachable=graph(roots(&after),self.profile,until,|id|self.lookup(id))?;
  ff(&reachable,old,new,until)?;
  // Verify bounded full reachable export from actual installed immutable
  // objects, not from stale private prepare_push node handles.
  let _=make_pack(self,&reachable,until)?;
  if self.snapshot(until)?!=before||self.inventory(until)?!=inventory{return Err(bad())}
  let witnesses=reachable.into_iter().map(|(id,node)|(id,node.stamp)).collect();
  Ok(PreparedMainFf{before,after,dirs:self.dir_ids()?,inventory,witnesses,until})
 }
}
impl PreparedMainFf{
 // The actual owner supplies its independently verified sole physical lock
 // witness. snapshot deliberately ignores .lock files; owner must check
 // the exact namespace, main identity and staged lock itself.
 pub fn recheck(&self,fresh:&LargeRepo,landed:bool,until:Instant)->io::Result<()>{
  let until=self.until.min(until);time(until)?;
  if fresh.profile!=Profile::Classic||fresh.dir_ids()?!=self.dirs||
    fresh.snapshot(until)?!=if landed{self.after.clone()}else{self.before.clone()}||
    fresh.inventory(until)?!=self.inventory{return Err(bad())}
  for (id,stamp) in &self.witnesses{time(until)?;if Stamp::of(&fresh.lookup(*id)?.metadata()?)!=*stamp{return Err(bad())}}
  time(until)
 }
}
