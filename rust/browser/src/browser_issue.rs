// SPDX-License-Identifier: MIT
//! Human-session browser Issue create/comment. .29 remains login authority.
use super::*;
use super::browser_discussion::Words;
const ACTOR:&[u8]=b"SELECT u.username,u.role,s.csrf,g.level FROM main.sessions s JOIN main.users u ON s.username=u.username AND s.session_revision=u.session_revision JOIN main.repositories r ON r.slug=?1 LEFT JOIN main.repo_grants g ON g.username=u.username AND g.slug=r.slug WHERE s.digest=?2 AND s.expires_at>?3 LIMIT 2\0";
const ISSUES:&[u8]=b"SELECT number,title,body,author,status FROM main.issues WHERE slug=?1 ORDER BY number DESC LIMIT 12\0";
const COMMENT:&[u8]=b"SELECT author,body FROM main.issue_comments WHERE slug=?1 AND issue_number=?2 ORDER BY number DESC LIMIT 1\0";
const COOKIE:&str="__Host-rvsession";
const OPEN:&str="<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>RattleVCS Issues</title></head><body><main>";
const END:&str="</main></body></html>";
pub const MAX_PAGE:usize=131072;

pub(crate) fn text(s:Statement,col:i32,max:usize)->Option<String>{
 unsafe{
  if sqlite3_column_type(s,col)!=3{return None}
  let n=sqlite3_column_bytes(s,col);if n<0||n as usize>max{return None}
  let p=sqlite3_column_text(s,col);if p.is_null(){return None}
  Some(str::from_utf8(std::slice::from_raw_parts(p,n as usize)).ok()?.to_string())
 }
}
fn token(s:&str)->bool{s.len()==43&&s.bytes().all(alnum)}
pub(super) fn username(s:&str)->bool{
 let b=s.as_bytes();!b.is_empty()&&b.len()<=32&&b[0].is_ascii_lowercase()&&
 b.iter().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||matches!(c,b'.'|b'_'|b'-'))
}
pub fn session_cookie(rows:&[&str])->Option<[u8;32]>{
 let mut found=None;
 for row in rows{
  for field in row.split(';'){
   let (name,value)=field.trim_matches(' ').split_once('=').unwrap_or((field.trim_matches(' '),""));
   if name.trim_matches(' ')!=COOKIE{continue}
   if name!=COOKIE||found.is_some()||!token(value){return None}found=Some(value);
  }
 }
 sha(found?.as_bytes())
}
fn now()->Option<i64>{SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs().try_into().ok()}

#[derive(PartialEq,Eq)]
pub(crate) struct Account{pub(crate) name:String,pub(crate) csrf:String,pub(crate) access:u8}
pub(crate) fn principal(db:&Db,slug:&str,session:&[u8;32])->Option<Option<Account>>{
 let s=db.prepare(ACTOR,true)?;
 let time=now()?;
 let out=unsafe{
  sqlite_ok(sqlite3_bind_text(s.0,1,slug.as_ptr(),slug.len() as i32,None))?;
  sqlite_ok(sqlite3_bind_blob(s.0,2,session.as_ptr(),32,None))?;
  sqlite_ok(sqlite3_bind_int64(s.0,3,time))?;
  let rc=sqlite3_step(s.0);
  if rc==SQLITE_DONE{None}else{
   if rc!=SQLITE_ROW{return None}
   let name=text(s.0,0,32)?;let role=text(s.0,1,6)?;let csrf=text(s.0,2,43)?;
   let grant=if sqlite3_column_type(s.0,3)==5{None}else{Some(text(s.0,3,11)?)};
   if !username(&name)||!token(&csrf)||!matches!(role.as_str(),"owner"|"writer"|"reader")||
      !matches!(grant.as_deref(),None|Some("contributor")|Some("viewer"))||sqlite3_step(s.0)!=SQLITE_DONE{return None}
   let access=match (role.as_str(),grant.as_deref()){
    ("owner",_)=>3,("writer",Some("contributor"))=>2,(_,Some(_))=>1,_=>0,
   };
   (access>0).then_some(Account{name,csrf,access})
  }
 };
 s.finish()?;Some(out)
}
pub(crate) fn authenticate_write(db:&Db,slug:&str,session:&[u8;32],csrf:&str)->Option<Option<Account>>{
 if !token(csrf){return Some(None)}
 Some(principal(db,slug,session)?.filter(|p|unsafe{CRYPTO_memcmp(p.csrf.as_ptr(),csrf.as_ptr(),43)}==0))
}
pub fn authorize_write(db:&Db,slug:&str,session:&[u8;32],csrf:&str,create:bool)->Option<Option<String>>{
 Some(authenticate_write(db,slug,session,csrf)?.filter(|p|!create||p.access>=2).map(|p|p.name))
}

fn nibble(c:u8)->Option<u8>{match c{b'0'..=b'9'=>Some(c-b'0'),b'a'..=b'f'=>Some(c-b'a'+10),b'A'..=b'F'=>Some(c-b'A'+10),_=>None}}
pub(crate) fn unquote(s:&[u8],limit:usize)->Option<String>{
 let mut n=0usize;let mut out=Vec::new();
 while n<s.len(){
  if out.len()>=limit{return None}
  let b=match s[n]{
   b'+'=>b' ',
   b'%'=>{let byte=nibble(*s.get(n+1)?)?*16+nibble(*s.get(n+2)?)?;n+=2;byte},
   c if c.is_ascii_alphanumeric()||matches!(c,b'-'|b'_'|b'.'|b'*'|b'~')=>c,
   _=>return None,
  };
  out.push(b);n+=1;
 }
 String::from_utf8(out).ok()
}
pub struct Form{pub csrf:String,pub title:String,pub content:String,pub issue:i64}
pub fn form(raw:&[u8],op:u8)->Option<Form>{
 let mut csrf=None;let mut title=None;let mut content=None;let mut issue=None;
 let mut count=0;
 for pair in raw.split(|x|*x==b'&'){
  count+=1;if count>3{return None}
  let at=pair.iter().position(|c|*c==b'=')?;
  let key=&pair[..at];let raw=&pair[at+1..];
  match key{
   b"csrf" if csrf.is_none()=>csrf=Some(unquote(raw,43)?),
   b"title" if op==0&&title.is_none()=>title=Some(unquote(raw,240)?),
   b"description" if op==0&&content.is_none()=>content=Some(unquote(raw,4096)?),
   b"body" if op==1&&content.is_none()=>content=Some(unquote(raw,2048)?),
   b"id" if op==1&&issue.is_none()=>{
    let t=unquote(raw,10)?;
    if t.is_empty()||t.starts_with('0')||!t.bytes().all(|b|b.is_ascii_digit()){return None}
    let i=t.parse::<i64>().ok()?;if i>2147483647{return None}issue=Some(i);
   },
   _=>return None,
  }
 }
 if count!=3{return None}
 Some(Form{csrf:csrf?,title:if op==0{title?}else{String::new()},content:content?,issue:if op==1{issue?}else{0}})
}

pub(crate) struct Issue{number:i64,title:String,body:String,author:String,open:bool,latest:Option<(String,String)>}
fn load(db:&Db,slug:&str)->Option<Vec<Issue>>{
 use Val::{Text as T,Num as N};
 let mut out=Vec::new();
 let query=db.bound(ISSUES,&[T(slug)],true)?;
 loop{
  let rc=unsafe{sqlite3_step(query.0)};
  if rc==SQLITE_DONE{break}
  if rc!=SQLITE_ROW||out.len()>=12||unsafe{sqlite3_column_type(query.0,0)}!=1{return None}
  let number=unsafe{sqlite3_column_int64(query.0,0)};
  if !(1..=2147483647).contains(&number){return None}
  let title=text(query.0,1,240)?;let body=text(query.0,2,4096)?;let author=text(query.0,3,64)?;
  let open=match text(query.0,4,6)?.as_str(){"open"=>true,"closed"=>false,_=>return None};
  out.push(Issue{number,title,body,author,open,latest:None});
 }
 query.finish()?;
 for entry in &mut out{
  let q=db.bound(COMMENT,&[T(slug),N(entry.number)],true)?;
  let rc=unsafe{sqlite3_step(q.0)};
  if rc==SQLITE_ROW{
   entry.latest=Some((text(q.0,0,64)?,text(q.0,1,2048)?));
   if unsafe{sqlite3_step(q.0)}!=SQLITE_DONE{return None}
  }else if rc!=SQLITE_DONE{return None}
  q.finish()?;
 }
 Some(out)
}
pub(crate) fn safe(out:&mut String,s:&str){
 for c in s.chars(){match c{
  '&'=>out.push_str("&amp;"),'<'=>out.push_str("&lt;"),'>'=>out.push_str("&gt;"),
  '"'=>out.push_str("&quot;"),'\''=>out.push_str("&#39;"),
  c if c.is_control()&&!matches!(c,'\t'|'\r'|'\n')=>out.push('�'),
  c=>out.push(c),
 }}
}
pub(crate) fn preview(out:&mut String,s:&str){
 let mut n=s.len().min(512);
 while !s.is_char_boundary(n){n-=1}
 safe(out,&s[..n]);
 if n<s.len(){out.push_str("…")}
}
pub(crate) fn hidden(out:&mut String,csrf:&str){
 out.push_str("<input type=\"hidden\" name=\"csrf\" value=\"");
 safe(out,csrf);out.push_str("\">");
}
fn render(p:&Account,slug:&str,issues:&[Issue],l:Words)->String{
 let mut out=if l.ru{OPEN.replace("lang=\"en\"","lang=\"ru\"").replace("RattleVCS Issues","Задачи RattleVCS")}else{OPEN.to_string()};
 out.push_str(l.t("<h1>Задачи: ","<h1>Issues: "));safe(&mut out,slug);out.push_str("</h1><p id=\"principal\">");
 safe(&mut out,&p.name);out.push_str("</p><p><a href=\"/native/discussions/");
 out.push_str(slug);out.push_str(l.t("\">Обсуждения</a></p>","\">Discussions</a></p>"));
 if p.access>=2{
  out.push_str("<form id=\"issue-create\" method=\"post\" action=\"/native/issues/");
  out.push_str(slug);out.push_str("/create\">");hidden(&mut out,&p.csrf);
  out.push_str(l.t("<h2>Новая задача</h2><label>Заголовок <input name=\"title\" required maxlength=\"120\"></label><label>Описание <textarea name=\"description\" maxlength=\"1000\"></textarea></label><button type=\"submit\">Создать задачу</button></form>","<h2>New issue</h2><label>Title <input name=\"title\" required maxlength=\"120\"></label><label>Description <textarea name=\"description\" maxlength=\"1000\"></textarea></label><button type=\"submit\">Create issue</button></form>"));
 }
 if issues.is_empty(){out.push_str(l.t("<p>Нет задач.</p>","<p>No issues.</p>"))}
 else{out.push_str(l.t("<h2>Последние задачи</h2><p>До 12 задач с кратким описанием и последним комментарием.</p>","<h2>Recent issues</h2><p>At most 12 issues and one recent comment each, with abbreviated previews.</p>"))}
 for issue in issues{
  let n=issue.number.to_string();out.push_str("<article id=\"issue-");out.push_str(&n);out.push_str("\"><h3>");
  safe(&mut out,&issue.title);out.push_str("</h3><p>");out.push_str(if issue.open{l.t("Открыта","Open")}else{l.t("Закрыта","Closed")});
  out.push_str(" · ");safe(&mut out,&issue.author);out.push_str("</p><pre class=\"description\">");preview(&mut out,&issue.body);out.push_str("</pre>");
  if let Some((by,body))=&issue.latest{
   out.push_str(l.t("<p>Последний комментарий: ","<p>Most recent comment by "));safe(&mut out,by);out.push_str("</p><pre class=\"comment\">");
   preview(&mut out,body);out.push_str("</pre>");
  }
  if issue.open{
   out.push_str("<form class=\"issue-comment\" method=\"post\" action=\"/native/issues/");out.push_str(slug);out.push_str("/comment\">");
   hidden(&mut out,&p.csrf);
   out.push_str("<input type=\"hidden\" name=\"id\" value=\"");out.push_str(&n);
   out.push_str(l.t("\"><label>Комментарий <textarea name=\"body\" required maxlength=\"1000\"></textarea></label><button type=\"submit\">Добавить комментарий</button></form>","\"><label>Comment <textarea name=\"body\" required maxlength=\"1000\"></textarea></label><button type=\"submit\">Add comment</button></form>"));
  }
  out.push_str("</article>");
 }
 out.push_str(END);out
}
pub(crate) fn read(f:&volume::Fence,id:&[u8;32],views:bool)->Option<Option<(Account,Vec<Issue>)>>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let result=match principal(&db,&f.slug,id)?{
  Some(p)=>Some((p,if views{load(&db,&f.slug)?}else{Vec::new()})),None=>None,
 };
 db.identity(f)?;db.control(b"COMMIT\0")?;db.close()?;f.live()?;Some(result)
}
pub fn can_submit(f:&volume::Fence,session:&[u8;32],create:bool)->Option<bool>{
 let current=read(f,session,false)?;
 Some(current.is_some_and(|(p,_)|p.access>=1&&(!create||p.access>=2)))
}
pub fn page(f:&volume::Fence,session:&[u8;32],l:Words)->Reply{
 let (account,issues)=match read(f,session,true){Some(Some(v))=>v,Some(None)=>return browser_denied_lang(l),None=>return unavailable()};
 let page=render(&account,&f.slug,&issues,l);if page.len()>MAX_PAGE{return unavailable()}
 match read(f,session,false){
  Some(Some((again,_))) if account==again=>(200,page),
  Some(Some(_))=>answer(409,"Access changed. Reload the page before trying again."),
  Some(None)=>browser_denied_lang(l),
  None=>unavailable(),
 }
}
