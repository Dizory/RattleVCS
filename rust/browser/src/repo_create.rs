// SPDX-License-Identifier: MIT
//! Journaled creation of an empty private repository on an admitted copy.
use super::*;
use copy_lease as fs;
use std::fs::File;
use std::sync::atomic::{AtomicU8,Ordering};
use super::repository_limits::{MAX_REPOSITORIES as MAX,repository_capacity};
use Val::{Num as N,Text as T};

const GUARD:&str=".rv-native-repo-maint-v1";
const DONE:&str=".rv-native-repo-maint-done-v1";
const STAGE:&str="repo";
const MARK:&str=".rv-forge-registration";
const CONFIG:&[u8]=b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n";
const HEAD:&[u8]=b"ref: refs/heads/main\n";
const MAX_BODY:usize=1024;
const PATH:&str="/repos/new";
const IMPORT_PATH:&str="/repos/new?import";
const PROJECTS:&str="/";
const PAGE_SIZE:usize=12;
static BREAK:AtomicU8=AtomicU8::new(0);
unsafe extern "C"{fn RAND_bytes(buf:*mut u8,len:i32)->i32;fn kill(pid:i32,signal:i32)->i32;fn getpid()->i32;}

pub fn qa_stage(n:u8)->bool{
 if n>11{return false}
 BREAK.store(n,Ordering::Relaxed);true
}
fn checkpoint(n:u8){
 if n==BREAK.load(Ordering::Relaxed){
  println!("RATTLE_CATALOGUE_CHECKPOINT {}",n);
  let _=io::stdout().flush();
  unsafe{kill(getpid(),19);}
 }
}
struct Intent{slug:String,nonce:String,live:bool}
impl Intent{
 fn new(slug:&str,live:bool)->Option<Self>{
  let mut raw=[0u8;32];if unsafe{RAND_bytes(raw.as_mut_ptr(),32)}!=1{return None}
  let mut nonce=String::new();const A:&[u8]=b"0123456789abcdef";
  for b in raw{nonce.push(A[(b>>4) as usize] as char);nonce.push(A[(b&15) as usize] as char);}
  Some(Self{slug:slug.to_string(),nonce,live})
 }
 fn mark(&self)->String{format!("{}:{}",self.slug,self.nonce)}
 fn file(&self)->String{format!("RATTLE-EMPTY-REPOSITORY-V{}\n{}\n",if self.live{2}else{1},self.mark())}
 fn parse(b:&[u8])->Option<Self>{
  let (version,s)=str::from_utf8(b).ok()?.strip_suffix('\n')?.split_once('\n')?;
  let live=match version{"RATTLE-EMPTY-REPOSITORY-V1"=>false,"RATTLE-EMPTY-REPOSITORY-V2"=>true,_=>return None};
  let (slug,n)=s.split_once(':')?;
  if !fs::slug(slug)||!fs::code(n.as_bytes()){return None}
  Some(Self{slug:slug.to_string(),nonce:n.to_string(),live})
 }
}
pub(super) fn registered(db:&Db)->Option<Vec<String>>{
 let q=db.bound(b"SELECT slug FROM main.repositories ORDER BY slug COLLATE BINARY LIMIT ?1\0",&[N((MAX+1) as i64)],true)?;
 let mut rows=Vec::new();
 loop{match unsafe{sqlite3_step(q.0)}{
  SQLITE_DONE=>break,
  SQLITE_ROW=>{
   let slug=browser_issue::text(q.0,0,63)?;
   if !fs::slug(&slug)||rows.len()>=MAX||rows.last().is_some_and(|last:&String|last>=&slug){return None}
   rows.push(slug);
  },
  _=>return None
 }}
 q.finish()?;Some(rows)
}

fn check_member(h:&fs::Handoff,slug:&str)->Option<()>{
 let b=fs::read(&h.registry,slug,220)?;
 let s=str::from_utf8(&b).ok()?.strip_suffix('\n')?;
 let rows:Vec<_>=s.split('\n').collect();
 if rows.len()!=3||rows[0]!="RATTLE-COLD-NATIVE-MEMBER-V2"{return None}
 let mark=rows[1];let (key,nonce)=mark.split_once(':')?;
 if key!=slug||!fs::code(nonce.as_bytes()){return None}
 let f=fs::dir(&h.repos,&format!("{slug}.git"))?;
 if fs::fid(&f)?!=fs::parse_id(rows[2])?||fs::read(&f,MARK,130)?!=mark.as_bytes(){return None}
 Some(())
}

// The only allowed optional difference is a single known repo from our
// currently witnessed maintenance record. Ordinary healthy opens never
// infer a new member from an on-disk name, an HTTP Host, or a SQL row alone.
pub(super) fn census(h:&fs::Handoff,rows:&[String],pending:Option<&str>,orphan:bool)->Option<()>{
 if !rows.contains(&h.anchor)||pending==Some(&h.anchor){return None}
 let mut disk=rows.iter().map(|n|format!("{n}.git")).collect::<Vec<_>>();
 if orphan{
  let slug=pending?;
  if rows.iter().any(|x|x==slug){return None}
  disk.push(format!("{slug}.git"));disk.sort();
 }
 if disk!=fs::names(&h.repos,MAX)?{return None}
 let known=fs::names(&h.registry,MAX-1)?;
 if known.iter().any(|x|!fs::slug(x)||!rows.contains(x)||x==&h.anchor){return None}
 for n in rows{
  if n==&h.anchor{fs::dir(&h.repos,&format!("{n}.git"))?;continue}
  if !known.contains(n){
   if pending!=Some(n.as_str()){return None}
  }else{check_member(h,n)?;}
 }
 Some(())
}

fn record_member(h:&fs::Handoff,intent:&Intent,expect:(u64,u64))->Option<()>{
 if intent.slug==h.anchor{return None}
 let f=fs::dir(&h.repos,&format!("{}.git",intent.slug))?;
 if fs::fid(&f)?!=expect{return None}
 tree(&f,&intent.mark(),true)?;
 let proof=format!("RATTLE-COLD-NATIVE-MEMBER-V2\n{}\n{} {}\n",intent.mark(),expect.0,expect.1);
 if let Some(_)=fs::entry(&h.registry,&intent.slug)?{
  if fs::read(&h.registry,&intent.slug,220)?!=proof.as_bytes(){return None}
 }else{fs::write(&h.registry,&intent.slug,proof.as_bytes())?;}
 fs::synced(&h.registry)?;check_member(h,&intent.slug)?;
 if intent.live{record_journal(h,intent,expect)?;}
 Some(())
}

fn journal_contents(dir:&File,binding:&[u8],complete:bool)->Option<()>{
 let entries=fs::names(dir,3)?;
 if entries.iter().any(|name|!matches!(name.as_str(),"binding"|".rv-private-writer.lock"|"receipts"))||complete&&entries.len()!=3{return None}
 if fs::entry(dir,"binding")?.is_some(){
  let current=fs::read(dir,"binding",binding.len())?;
  if complete&&current!=binding||!binding.starts_with(&current){return None}
 }
 if fs::entry(dir,".rv-private-writer.lock")?.is_some(){fs::read(dir,".rv-private-writer.lock",0)?;}
 if fs::entry(dir,"receipts")?.is_some(){fs::names(&fs::dir(dir,"receipts")?,0)?;}
 Some(())
}

// The Forge intent already proves the committed empty repository. Stage on
// the journal's own mount, then make the complete binding visible at once.
// An interrupted staging directory belongs to this exact intent only.
fn record_journal(h:&fs::Handoff,intent:&Intent,identity:(u64,u64))->Option<()>{
 let root=h.journal_root()?;
 let binding=h.member_binding(&intent.slug,&intent.mark(),identity)?;
 let binding=binding.as_bytes();
 let temporary=format!(".creating-{}",intent.slug);
 if fs::entry(&root,&intent.slug)?.is_some(){
  fs::absent(&root,&temporary)?;
  journal_contents(&fs::dir(&root,&intent.slug)?,binding,true)?;
  return fs::synced(&root)
 }
 let stage=if fs::entry(&root,&temporary)?.is_some(){fs::dir(&root,&temporary)?}else{fs::mkdir(&root,&temporary)?};
 fs::synced(&root)?;
 journal_contents(&stage,binding,false)?;
 if fs::entry(&stage,"binding")?.is_some()&&fs::read(&stage,"binding",binding.len())?!=binding{
  fs::remove(&stage,"binding",false)?;
 }
 if fs::entry(&stage,"binding")?.is_none(){fs::write(&stage,"binding",binding)?;}
 if fs::entry(&stage,".rv-private-writer.lock")?.is_none(){fs::write(&stage,".rv-private-writer.lock",b"")?;}
 let receipts=if fs::entry(&stage,"receipts")?.is_some(){fs::dir(&stage,"receipts")?}else{fs::mkdir(&stage,"receipts")?};
 fs::synced(&receipts)?;fs::synced(&stage)?;
 journal_contents(&stage,binding,true)?;
 fs::move_new(&root,&temporary,&root,&intent.slug)?;fs::synced(&root)
}

fn marker(g:&File)->Option<Option<(u64,u64)>>{
 if fs::entry(g,"ready")?.is_some(){
  let b=fs::read(g,"ready",64)?;
  Some(Some(fs::parse_id(str::from_utf8(&b).ok()?.strip_suffix('\n')?)?))
 }else{Some(None)}
}
fn owner(db:&Db,f:&volume::Fence,d:&[u8;32],csrf:&str)->Option<bool>{
 if csrf.len()!=43||!csrf.as_bytes().iter().copied().all(alnum){return Some(false)}
 let now=browser_issue::principal(db,&f.slug,d)?;
 Some(now.is_some_and(|a|a.access==3&&(unsafe{CRYPTO_memcmp(a.csrf.as_ptr(),csrf.as_ptr(),43)})==0))
}
fn current(f:&volume::Fence,d:&[u8;32])->Option<Option<browser_issue::Account>>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let a=browser_issue::principal(&db,&f.slug,d)?.filter(|a|a.access==3);
 human_auth::finish(f,db)?;Some(a)
}
pub(super) fn tree(f:&File,needle:&str,all:bool)->Option<()>{
 let plan=[".rv-forge-registration","HEAD","config","objects","refs"];
 let entries=fs::names(f,plan.len())?;
 if entries.iter().any(|x|!plan.contains(&x.as_str()))||all&&entries.len()!=plan.len(){return None}
 for (n,b) in [(MARK,needle.as_bytes()),("HEAD",HEAD),("config",CONFIG)]{
  if fs::entry(f,n)?.is_some()&&fs::read(f,n,b.len())?!=b{return None}
 }
 for (parent,left,right) in [("objects","info","pack"),("refs","heads","tags")]{
  if fs::entry(f,parent)?.is_none(){if all{return None}continue}
  let stem=fs::dir(f,parent)?;
  let rows=fs::names(&stem,2)?;
  if rows.iter().any(|x|x!=left&&x!=right)||all&&rows.len()!=2{return None}
  for leaf in rows{
   if !fs::names(&fs::dir(&stem,&leaf)?,0)?.is_empty(){return None}
  }
 }
 Some(())
}
fn dropped_tree(holder:&File,intent:&Intent,witness:Option<(u64,u64)>)->Option<()>{
 let f=fs::dir(holder,STAGE)?;
 if let Some(w)=witness{if fs::fid(&f)?!=w{return None}}
 tree(&f,&intent.mark(),false)?;
 for n in ["objects","refs"]{
  if fs::entry(&f,n)?.is_none(){continue}
  let stem=fs::dir(&f,n)?;
  for d in fs::names(&stem,2)?{fs::remove(&stem,&d,true)?}
  fs::synced(&stem)?;fs::remove(&f,n,true)?;
 }
 for n in ["config","HEAD",MARK]{
  if fs::entry(&f,n)?.is_some(){fs::remove(&f,n,false)?}
 }
 fs::synced(&f)?;fs::remove(holder,STAGE,true)?;fs::synced(holder)
}
fn make_tree(g:&File,intent:&Intent)->Option<(u64,u64)>{
 let f=fs::mkdir(g,STAGE)?;fs::synced(g)?;checkpoint(3);
 for (n,k,v) in [("objects","info","pack"),("refs","heads","tags")]{
  let dir=fs::mkdir(&f,n)?;
  for leaf in [k,v]{fs::synced(&fs::mkdir(&dir,leaf)?)?}
  fs::synced(&dir)?;
 }
 fs::write(&f,"config",CONFIG)?;fs::write(&f,"HEAD",HEAD)?;fs::write(&f,MARK,intent.mark().as_bytes())?;
 fs::synced(&f)?;fs::synced(g)?;
 tree(&f,&intent.mark(),true)?;let w=fs::fid(&f)?;
 checkpoint(4);
 Some(w)
}
fn terminal(h:&fs::Handoff,rows:&[String])->Option<()>{
 let g=fs::dir(&h.root,DONE)?;
 if fs::names(&g,2)?.iter().any(|n|!matches!(n.as_str(),"intent"|"ready")){return None}
 census(h,rows,None,false)?;
 if fs::entry(&g,"intent")?.is_some(){
  let intent=Intent::parse(&fs::read(&g,"intent",180)?)?;
  if rows.contains(&intent.slug){
   let file=fs::dir(&h.repos,&format!("{}.git",intent.slug))?;
   if marker(&g)?.is_some_and(|want|fs::fid(&file)!=Some(want)){return None}
   tree(&file,&intent.mark(),true)?;
   if intent.live{record_journal(h,&intent,fs::fid(&file)?)?;}
  }
 }else if fs::entry(&g,"ready")?.is_some(){return None}
 if fs::entry(&g,"ready")?.is_some(){fs::remove(&g,"ready",false)?;fs::synced(&g)?}
 checkpoint(10);
 if fs::entry(&g,"intent")?.is_some(){fs::remove(&g,"intent",false)?;fs::synced(&g)?}
 checkpoint(11);
 fs::remove(&h.root,DONE,true)?;fs::synced(&h.root)
}

fn finalize(h:&fs::Handoff,rows:&[String])->Option<()>{
 fs::absent(&h.root,DONE)?;
 fs::move_new(&h.root,GUARD,&h.root,DONE)?;
 fs::synced(&h.root)?;checkpoint(9);
 terminal(h,rows)
}

pub fn recover(f:&volume::Fence)->Option<()>{
 let h=f.maintenance()?;
 let db=Db::open(f,true)?;db.check_schema(f,true)?;
 let rows=registered(&db)?;
 let guarded=fs::entry(&h.root,GUARD)?.is_some();let done=fs::entry(&h.root,DONE)?.is_some();
 if guarded&&done{return None}
 if done{human_auth::finish(f,db)?;return terminal(h,&rows)}
 if !guarded{census(h,&rows,None,false)?;return human_auth::finish(f,db)}
 let g=fs::dir(&h.root,GUARD)?;let shape=fs::names(&g,3)?;
 if shape.iter().any(|x|!matches!(x.as_str(),"intent"|"ready"|STAGE)){return None}
 if fs::entry(&g,"intent")?.is_none(){
  if !shape.is_empty(){return None}
  census(h,&rows,None,false)?;human_auth::finish(f,db)?;
  fs::remove(&h.root,GUARD,true)?;return fs::synced(&h.root)
 }
 let i=Intent::parse(&fs::read(&g,"intent",180)?)?;
 if i.slug==h.anchor{return None}
 let w=marker(&g)?;
 let target=format!("{}.git",i.slug);
 let moved=fs::entry(&h.repos,&target)?.is_some();
 let staged=fs::entry(&g,STAGE)?.is_some();
 let present=rows.contains(&i.slug);
 if moved&&staged{return None}
 census(h,&rows,Some(&i.slug),moved&&!present)?;
 if present{
  if !moved||staged{return None}
  record_member(h,&i,w?)?;
  human_auth::finish(f,db)?;return finalize(h,&rows)
 }
 if moved{
  let d=fs::dir(&h.repos,&target)?;
  if !w.is_some_and(|x|fs::fid(&d)==Some(x)){return None}
  tree(&d,&i.mark(),true)?;
  fs::move_new(&h.repos,&target,&g,STAGE)?;
  fs::synced(&h.repos)?;fs::synced(&g)?;
 }
 if staged||moved{dropped_tree(&g,&i,w)?}
 census(h,&rows,None,false)?;
 human_auth::finish(f,db)?;finalize(h,&rows)
}

enum Outcome{Done,Denied,Conflict,Full,Fault}
fn publish(f:&volume::Fence,d:&[u8;32],csrf:&str,selected:&str)->Outcome{
 (||{
  let h=f.maintenance()?;
  let live=h.live_repositories();
  if fs::entry(&h.root,GUARD)?.is_some()||fs::entry(&h.root,DONE)?.is_some(){return Some(Outcome::Conflict)}
  let db=Db::open(f,true)?;db.check_schema(f,true)?;
  if !owner(&db,f,d,csrf)?{return Some(Outcome::Denied)}
  let mut rows=registered(&db)?;
  census(h,&rows,None,false)?;
  if !fs::slug(selected)||rows.iter().any(|x|x==selected){return Some(Outcome::Conflict)}
  if rows.len()>=repository_capacity(live){return Some(Outcome::Full)}
  let target=format!("{selected}.git");
  fs::absent(&h.repos,&target)?;fs::absent(&h.registry,selected)?;
  let i=Intent::new(selected,live)?;
  if i.live{
   let journals=h.journal_root()?;
   fs::absent(&journals,selected)?;
   fs::absent(&journals,&format!(".creating-{selected}"))?;
  }
  let g=fs::mkdir(&h.root,GUARD)?;fs::synced(&h.root)?;
  checkpoint(1);
  fs::write(&g,"intent",i.file().as_bytes())?;fs::synced(&g)?;
  checkpoint(2);
  let id=make_tree(&g,&i)?;
  fs::write(&g,"ready",format!("{} {}\n",id.0,id.1).as_bytes())?;fs::synced(&g)?;
  checkpoint(5);
  f.live()?;
  fs::move_new(&g,STAGE,&h.repos,&target)?;
  fs::synced(&h.repos)?;fs::synced(&g)?;
  checkpoint(6);
  let k=fs::dir(&h.repos,&target)?;
  if fs::fid(&k)?!=id{return None}
  tree(&k,&i.mark(),true)?;
  db.exec(b"INSERT INTO main.repositories(slug) VALUES (?1)\0",&[T(selected)])?;
  if db.number(b"SELECT changes()\0",&[])?!=1{return None}
  checkpoint(7);
  human_auth::check_pages(&db)?;human_auth::finish(f,db)?;
  checkpoint(8);
  record_member(h,&i,id)?;
  rows.push(i.slug.clone());rows.sort();
  finalize(h,&rows)?;Some(Outcome::Done)
 })().unwrap_or(Outcome::Fault)
}
struct Permit {
 session: [u8;32],
 nonce: human_auth::Ticket,
 expires: Instant,
 importing: bool,
}
pub struct Pending(Option<Permit>,Option<Completion>);
pub(super) enum Completion{Created(String),Uncertain}
impl Pending{
 pub fn new()->Self{Self(None,None)}
 pub(super) fn take_completion(&mut self)->Option<Completion>{self.1.take()}
 fn finish(&mut self,outcome:Outcome,live:bool,slug:&str,importing:bool,l:browser_discussion::Words)->Reply{
  match outcome{
   Outcome::Done if live=>{
    self.1=Some(Completion::Created(slug.to_owned()));
    (303,format!("/r/{slug}{}",if importing{"/import"}else{""}))
   },
   Outcome::Done=>answer(303,PROJECTS),
   Outcome::Denied=>browser_denied_lang(l),
   Outcome::Conflict=>answer(409,l.t("Имя репозитория занято или каталог изменился. Обновите страницу.","The name is taken or the catalogue changed. Reload the page.")),
   Outcome::Full=>answer(409,&format!("{} {}",l.t("Достигнут предел репозиториев в этой установке.","This installation has reached its repository limit."),repository_capacity(live))),
   Outcome::Fault=>{
    if live{self.1=Some(Completion::Uncertain);}
    answer(503,l.t("Проверьте журнал регистрации репозитория.","Inspect the repository registration journal."))
   },
  }
 }
}
fn decode(raw:&[u8])->Option<(String,String,String)>{
 let mut csrf=None;let mut nonce=None;let mut slug=None;
 for pair in raw.split(|b|*b==b'&'){
  let m=pair.iter().position(|x|*x==b'=')?;let v=&pair[m+1..];
  match &pair[..m]{
   b"csrf" if csrf.is_none()=>csrf=Some(browser_issue::unquote(v,43)?),
   b"nonce" if nonce.is_none()=>nonce=Some(browser_issue::unquote(v,43)?),
   b"slug" if slug.is_none()=>slug=Some(browser_issue::unquote(v,63)?),
   _=>return None,
  }
 }
 Some((csrf?,nonce?,slug?))
}
fn exact(a:&[u8],b:&[u8])->bool{a.len()==b.len()&&(unsafe{CRYPTO_memcmp(a.as_ptr(),b.as_ptr(),a.len())})==0}
pub fn ready(f:&volume::Fence)->Option<()>{
 let h=f.maintenance()?;
 fs::absent(&h.root,GUARD)?;fs::absent(&h.root,DONE)?;
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 census(h,&registered(&db)?,None,false)?;
 human_auth::finish(f,db)
}

struct Catalogue {
 visible: Vec<String>,
 details: Vec<workspace::repository_catalog::Card>,
 reviews: Vec<repo_facts::Pull>,
}

#[derive(Default)]
struct HomeQuery {
 text: String,
 filter: rv_ui::repository_catalog::Filter,
 topic: String,
 page:Option<usize>,
}
impl HomeQuery {
 fn from_url(path:&str)->Option<Self>{
  if path==PROJECTS{return Some(Self::default());}
  let mut params=frontend::fields(path.strip_prefix("/?")?.as_bytes())?;
  let text=params.remove("q").unwrap_or_default().trim().to_owned();
  let filter=rv_ui::repository_catalog::Filter::parse(&params.remove("filter").unwrap_or_default())?;
  let topic=params.remove("topic").unwrap_or_default();
  let page=match params.remove("page"){
   Some(raw)=>Some(usize::try_from(fs::decimal(&raw)?).ok().filter(|n|(1..=MAX.div_ceil(PAGE_SIZE)).contains(n))?),
   None=>None,
  };
  if !params.is_empty()||text.len()>256||text.chars().count()>64||text.chars().any(char::is_control)
    ||!topic.is_empty()&&!workspace::repository_catalog::topic(&topic){return None;}
  Some(Self{text,filter,topic,page})
 }
 fn narrowed(&self)->bool{
  !self.text.is_empty()||!self.topic.is_empty()||self.filter!=rv_ui::repository_catalog::Filter::All
 }
 fn matches(&self,slug:&str,details:&workspace::repository_catalog::Card,lower:&str)->bool{
  use rv_ui::repository_catalog::Filter;
  let flag=match self.filter{
   Filter::All=>true,Filter::Starred=>details.starred,Filter::Pinned=>details.pinned,
   Filter::Active=>!details.archived,Filter::Archived=>details.archived,
  };
  flag&&(self.topic.is_empty()||details.topics.contains(&self.topic))
    &&(slug.contains(lower)||details.description.to_lowercase().contains(lower))
 }
}

pub(super) fn visible(db:&Db,f:&volume::Fence,d:&[u8;32],name:&str,csrf:&str)->Option<Vec<String>>{
 let h=f.maintenance()?;
 let rows=registered(db)?;census(h,&rows,None,false)?;
 let mut mine=Vec::new();
 for slug in rows{
  if (!h.is_hot()||slug==f.slug||h.browser_peer(&slug))&&browser_issue::principal(db,&slug,d)?.is_some_and(|a|a.name==name&&a.csrf==csrf){mine.push(slug)}
 }
 Some(mine)
}

fn snapshot(f:&volume::Fence,d:&[u8;32],inbox:bool,details:bool)->Option<Option<Catalogue>>{
 let h=f.maintenance()?;
 let Some(who)=human_auth::live_session(f,d)? else{return Some(None)};
 let (db,attached)=workspace::open_acl(f,false)?;
 let mine=visible(&db,f,d,&who.0,&who.1)?;
 let cards=if details{
  mine.iter().map(|slug|workspace::repository_catalog::read(&db,attached,slug,&who.0)).collect::<Option<Vec<_>>>()?
 }else{Vec::new()};
 // The active owner serves PRs only for its primary repository. No titles
 // or counts from a hidden repository are queried, even for an old request.
 let reviews=if inbox && h.is_hot() && mine.contains(&f.slug) && h.agent_grants(&f.slug).is_some(){
  repo_facts::review_inbox(&db,f,&who.0)?
 }else{Vec::new()};
 workspace::finish_acl(f,db,attached,false)?;
 if human_auth::live_session(f,d)?.as_ref()!=Some(&who){return Some(None)}
 Some(Some(Catalogue{visible:mine,details:cards,reviews}))
}

#[allow(clippy::too_many_arguments)]
pub fn route(stream:&mut TcpStream,tail:Vec<u8>,f:&volume::Fence,p:&mut Pending,method:&str,path:&str,origin:Option<&str>,
 site:Option<&str>,mode:Option<&str>,dest:Option<&str>,ct:Option<&str>,len:Option<&str>,cookies:&[&str])->Reply{
 let importing=path==IMPORT_PATH;
 if importing&&method!="GET"{return method_denied();}
 let path=if importing{PATH}else{path};
 let (path,query)=if owned_fd::catalogue_target(path){
  let Some(query)=HomeQuery::from_url(path)else{return bad_view()};
  (PROJECTS,query)
 }else{(path,HomeQuery::default())};
 if !matches!(path,PATH|PROJECTS|"/repos"){return not_found()}
 if !matches!(method,"GET"|"POST")||(path==PROJECTS&&method!="GET")||(path=="/repos"&&method!="POST"){return method_denied()}
 let l=browser_discussion::locale(cookies);
 let Some(h)=f.maintenance()else{return unavailable()};
 let live=h.live_repositories();
 if importing&&!live{return unavailable();}
 if mode!=Some("navigate")||dest!=Some("document")||
  (if method=="POST"{origin.is_none()||site!=Some("same-origin")}else{!matches!(site,Some("same-origin")|Some("none"))}){return untrusted()}
 if ready(f).is_none(){return unavailable()}
 let d=match human_auth::cookie(cookies){Some(Some(v))=>v,Some(None) if method=="GET"&&path==PROJECTS=>return answer(303,"/login"),Some(None)=>return browser_denied_lang(l),None=>return bad_head()};
 if method=="GET"{
  if !tail.is_empty()||ct.is_some()||len.is_some_and(|s|s!="0"){return bad_head()}
  if path==PROJECTS{
   let requested=query.page.unwrap_or(1);
   let Catalogue{visible:rows,details,reviews}=match snapshot(f,&d,!query.narrowed()&&requested==1,true){
    Some(Some(a))=>a,
    // A password reset invalidates existing browser cookies. Treat the
    // plain landing page just like a fresh visit, without exposing a list.
    Some(None) if !query.narrowed()=>return answer(303,"/login"),
    Some(None)=>return browser_denied_lang(l),
    None=>return unavailable(),
   };
   let who=match frontend::actor(f,&d){Some(Some(a))=>a,Some(None)=>return answer(303,"/login"),None=>return unavailable()};
   let Some(slugs):Option<Vec<_>>=rows.iter().map(|s|rv_ui::Slug::from_catalog(s)).collect()else{return unavailable()};
   let Some(csrf)=rv_ui::Csrf::from_session(&who.2)else{return unavailable()};
   let loc=if l.ru{rv_ui::Locale::Ru}else{rv_ui::Locale::En};
   let chrome=rv_ui::Chrome{locale:loc,diff_layout:Default::default(),session:rv_ui::Session{actor:rv_ui::Account{name:&who.0,role:who.1},csrf},
       visible_repos:&slugs,query:&query.text,notice:None};
   let lower=query.text.to_lowercase();
   let matched:Vec<_>=slugs.iter().zip(&details).filter(|(slug,card)|query.matches(slug.as_str(),card,&lower))
    .map(|(&slug,card)|rv_ui::repository_catalog::Row{slug,details:Some(card.view())}).collect();
   let visible_topics=details.iter().flat_map(|card|card.topics.iter().cloned())
    .collect::<std::collections::BTreeSet<_>>().into_iter().collect::<Vec<_>>();
   let count=matched.len();
   let pages=count.div_ceil(PAGE_SIZE).max(1);
   let page=requested.min(pages);
   let start=(page-1)*PAGE_SIZE;
   let slice=&matched[start..count.min(start+PAGE_SIZE)];
   let filters=rv_ui::repository_catalog::Search{filter:query.filter,topic:&query.topic,visible_topics:&visible_topics,page,pages,count};
   let pulls:Vec<_>=reviews.iter().map(repo_pages::pull).collect();
   let inbox=if pulls.is_empty(){None}else{
    let Some(slug)=rv_ui::Slug::from_catalog(&f.slug) else{return unavailable()};
    Some((slug,pulls.as_slice()))
   };
   let Ok(body)=rv_ui::repository_catalogue(chrome,slice,!h.is_hot()||live,live,inbox,Some(filters))else{return unavailable()};
   return match (snapshot(f,&d,false,false),frontend::actor(f,&d)){
    (Some(Some(b)),Some(Some(s))) if b.visible==rows&&s==who=>(200,body),
    (Some(_),Some(_))=>browser_denied_lang(l),_=>unavailable()
   }
  }
  let a=match current(f,&d){Some(Some(x))=>x,Some(None)=>return browser_denied_lang(l),None=>return unavailable()};
  let Some(n)=human_auth::new_ticket() else{return unavailable()};
  let page=maintenance_pages::create(l,&a.csrf,n.text(),live,importing);
  p.0=Some(Permit{session:d,nonce:n,expires:Instant::now()+Duration::from_secs(180),importing});
  return match current(f,&d){Some(Some(b)) if b==a=>(200,page),Some(_)=>browser_denied_lang(l),None=>unavailable()}
 }
 if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
 let Some(n)=len.and_then(|s|fs::decimal(s)).and_then(|v|usize::try_from(v).ok()) else{return bad_head()};
 if n>MAX_BODY{return answer(413,"Form too large")}
 let Some(raw)=input_body(stream,tail,n) else{return bad_head()};
 if path=="/repos"{
  let Some(fields)=frontend::fields(&raw) else{return bad_view()};
  if fields.len()!=2{return bad_view()}
  let(Some(csrf),Some(slug))=(fields.get("csrf"),fields.get("slug")) else{return bad_view()};
  if !fs::slug(slug){return bad_view()}
  return p.finish(publish(f,&d,csrf,slug),live,slug,false,l)
 }
 let Some((csrf,nonce,slug))=decode(&raw) else{return bad_view()};
 if !fs::slug(&slug){return bad_view()}
 let Some(permit)=p.0.as_ref() else{return answer(409,"Reload form")};
 if Instant::now()>=permit.expires||!exact(&permit.session,&d)||!exact(permit.nonce.text().as_bytes(),nonce.as_bytes()){return answer(409,"Reload form")}
 let importing=permit.importing;
 p.0=None;
 if importing&&!live{return unavailable()}
 p.finish(publish(f,&d,&csrf,&slug),live,&slug,importing,l)
}
