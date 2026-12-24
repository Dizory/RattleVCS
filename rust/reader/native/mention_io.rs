// SPDX-License-Identifier: MIT
//! Read-only .29 public recipient projection for one enrolled ordinary repo.
//! No user content, bearer, issuer label, job, subscription ID or provider I/O.
use super::*;

#[derive(Copy,Clone)]
enum Family{Discussion,Issue,Pr}
#[derive(Copy,Clone)]
pub struct Request{family:Family,number:i64}
impl Request {
 pub fn new(family:u8,number:u32)->Option<Self>{
  let family=match family{1=>Family::Discussion,2=>Family::Issue,3=>Family::Pr,_=>return None};
  if number==0||number>2147483647{return None}
  Some(Self{family,number:number as i64})
 }
 pub fn permits(self,mask:i64)->bool {
  let needed=match self.family{Family::Discussion=>2,Family::Issue=>32,Family::Pr=>128};
  mask&1!=0&&mask&needed!=0
 }
 fn kind(self)->&'static str{
  match self.family{Family::Discussion=>"discussion.mention.created",Family::Issue=>"issue.mention.created",Family::Pr=>"pr.mention.created"}
 }
 fn entity(self)->Option<String>{
  match self.family{Family::Discussion=>None,Family::Issue=>Some(format!("issue:{}",self.number)),Family::Pr=>Some(format!("pr:{}",self.number))}
 }
}

fn bound_text(s:&Stmt,i:i32,value:&str)->Option<()>{
 sqlite_ok(unsafe{sqlite3_bind_text(s.0,i,value.as_ptr(),value.len() as i32,None)})
}
fn text(stmt:&Stmt,col:i32,max:usize)->Option<String>{
 unsafe{
  if sqlite3_column_type(stmt.0,col)!=3{return None}
  let n=sqlite3_column_bytes(stmt.0,col);
  if n<0||n as usize>max{return None}
  let p=sqlite3_column_text(stmt.0,col);
  if p.is_null(){return None}
  Some(str::from_utf8(std::slice::from_raw_parts(p,n as usize)).ok()?.to_string())
 }
}
fn subject(db:&Db,slug:&str,q:Request)->Option<Option<bool>>{
 let sql=match q.family{
   // A hidden topic, unlike a locked topic, must not be discoverable by this tool.
   Family::Discussion=>b"SELECT t.locked=0 FROM main.discussion_topics t JOIN main.discussion_categories c ON c.slug=t.slug AND c.number=t.category_number WHERE t.slug=?1 AND t.number=?2 AND t.hidden=0\0".as_slice(),
   Family::Issue=>b"SELECT status='open' FROM main.issues WHERE slug=?1 AND number=?2\0".as_slice(),
   Family::Pr=>b"SELECT p.status='open' AND m.state IS NULL FROM main.pull_requests p LEFT JOIN main.pull_request_merges m ON m.slug=p.slug AND m.pr_number=p.number WHERE p.slug=?1 AND p.number=?2\0".as_slice(),
 };
 let stmt=db.prepare(sql,true)?;
 bound_text(&stmt,1,slug)?;
 sqlite_ok(unsafe{sqlite3_bind_int64(stmt.0,2,q.number)})?;
 let rc=unsafe{sqlite3_step(stmt.0)};
 if rc==SQLITE_DONE{stmt.finish()?;return Some(None)}
 if rc!=SQLITE_ROW||unsafe{sqlite3_column_type(stmt.0,0)}!=SQLITE_INTEGER{return None}
 let open=match unsafe{sqlite3_column_int64(stmt.0,0)}{0=>false,1=>true,_=>return None};
 if unsafe{sqlite3_step(stmt.0)}!=SQLITE_DONE{return None}
 stmt.finish()?;Some(Some(open))
}
const CANDIDATES:&str="FROM main.forge_wake_subscriptions s JOIN main.forge_wake_filters f ON f.subscription_id=s.id AND f.kind=?2 ";
const MATCH:&str="WHERE s.slug=?1 AND s.disabled_at IS NULL AND (s.entity IS NULL OR s.entity=?3)";
const ELIGIBLE:&str="JOIN main.agent_credentials c ON c.slug=s.slug AND c.id=s.agent_id AND c.audience=s.audience JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer AND u.role='owner' AND u.session_revision=c.issuer_revision ";
fn selector(db:&Db,sql:&str,slug:&str,kind:&str,entity:Option<&str>)->Option<Stmt>{
 let stmt=db.prepare(sql.as_bytes(),true)?;
 bound_text(&stmt,1,slug)?;
 bound_text(&stmt,2,kind)?;
 if let Some(value)=entity{bound_text(&stmt,3,value)?;}
 // An unbound prepared parameter is SQLite NULL, as is the old discussion
 // selector while the future reply number is unknown.
 Some(stmt)
}
fn alias(id:&str)->Option<String>{
 if id.len()!=22||!id.bytes().all(alnum){return None}
 let mut seed=b"Forge public agent alias v1\0".to_vec();seed.extend_from_slice(id.as_bytes());
 let bytes=sha(&seed)?;
 let mut out=String::from("@agent-");
 for b in &bytes[..6]{out.push_str(&format!("{b:02x}"));}
 Some(out)
}
pub(super) type Recipient=(String,String,String);
fn list(db:&Db,slug:&str,q:Request)->Option<Vec<Recipient>>{
 let kind=q.kind();let entity=q.entity();
 let count=selector(db,&format!("SELECT count(*) {CANDIDATES}{MATCH}\0"),slug,kind,entity.as_deref())?;
 if unsafe{sqlite3_step(count.0)}!=SQLITE_ROW||unsafe{sqlite3_column_type(count.0,0)}!=SQLITE_INTEGER||
    !(0..=32).contains(&unsafe{sqlite3_column_int64(count.0,0)})||unsafe{sqlite3_step(count.0)}!=SQLITE_DONE{return None}
 count.finish()?;
 let sql=format!("SELECT s.agent_id,s.audience {CANDIDATES}{ELIGIBLE}{MATCH} AND c.issued_at<=?4 AND c.expires_at>?4 AND (c.scope_mask & 16)!=0 ORDER BY s.id LIMIT 33\0");
 let stmt=selector(db,&sql,slug,kind,entity.as_deref())?;
 let now=i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
 sqlite_ok(unsafe{sqlite3_bind_int64(stmt.0,4,now)})?;
 let mut rows=Vec::new();
 loop{
  let rc=unsafe{sqlite3_step(stmt.0)};
  if rc==SQLITE_DONE{break}
  if rc!=SQLITE_ROW||rows.len()>=32{return None}
  let id=text(&stmt,0,22)?;let audience=text(&stmt,1,9)?;
  if !matches!(audience.as_str(),"forge-api"|"forge-mcp")||rows.iter().any(|(_,first,_):&(String,String,String)|first==&id){return None}
  rows.push((alias(&id)?,id,audience));
 }
 stmt.finish()?;
 rows.sort_by(|a,b|a.0.cmp(&b.0));
 Some(rows)
}
pub fn snapshot(f:&edge::Fence,token:&str,actor:&Principal,q:Request)->Option<Option<Vec<Recipient>>>{
 let db=Db::open(f)?;
 db.check_schema()?;
 let result=match db.check(f.slug.as_bytes(),token.as_bytes())?{
  Some(current) if current==*actor&&q.permits(current.mask)=>match subject(&db,&f.slug,q)?{
   Some(true)=>Some(list(&db,&f.slug,q)?),Some(false)=>Some(Vec::new()),None=>None,
  },
  _=>None,
 };
 db.identity(f)?;
 db.control(b"COMMIT\0")?;
 db.close()?;
 f.live()?;
 Some(result)
}
