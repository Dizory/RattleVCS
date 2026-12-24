// SPDX-License-Identifier: MIT
//! Scoped authenticated HTML for the existing .29 Discussion catalogue.
use super::*;
use Val::{Text as T,Num as N};
const CAT:&[u8]=b"SELECT number,name,kind FROM main.discussion_categories WHERE slug=?1 ORDER BY number LIMIT 32\0";
const TOPIC:&[u8]=b"SELECT t.number,c.name,t.title,t.body,t.author,t.locked FROM main.discussion_topics t JOIN main.discussion_categories c ON c.slug=t.slug AND c.number=t.category_number WHERE t.slug=?1 AND t.hidden=0 ORDER BY t.number DESC LIMIT 8\0";
const REPLY:&[u8]=b"SELECT author,body FROM main.discussion_replies WHERE slug=?1 AND topic_number=?2 AND hidden=0 ORDER BY number DESC LIMIT 1\0";

#[derive(Copy,Clone)]
pub struct Words{pub ru:bool}
impl Words{
 pub fn t<'a>(&self,ru:&'a str,en:&'a str)->&'a str{if self.ru{ru}else{en}}
}
pub fn locale(rows:&[&str])->Words{
 // Same explicit .29 preference cookie; no browser language guess.
 let mut found=None;
 for header in rows{
  for part in header.split(';'){
   let (name,val)=part.trim_matches(' ').split_once('=').unwrap_or((part.trim_matches(' '),""));
   if name!="__Host-rvlocale"{continue}
   if found.is_some()||!matches!(val,"ru"|"en"){return Words{ru:true}}
   found=Some(val);
  }
 }
 Words{ru:found!=Some("en")}
}
pub struct Form{pub csrf:String,pub title:String,pub body:String,pub number:i64}
pub fn parse(raw:&[u8],create:bool)->Option<Form>{
 let mut csrf=None;let mut title=None;let mut body=None;let mut number=None;
 let mut count=0;
 for pair in raw.split(|b|*b==b'&'){
  count+=1;if count>4{return None}
  let i=pair.iter().position(|b|*b==b'=')?;
  let val=&pair[i+1..];match &pair[..i]{
   b"csrf" if csrf.is_none()=>csrf=Some(browser_issue::unquote(val,43)?),
   b"title" if create&&title.is_none()=>title=Some(browser_issue::unquote(val,240)?),
   b"body" if body.is_none()=>body=Some(browser_issue::unquote(val,if create{4096}else{2048})?),
   key if number.is_none()&&((create&&key==b"category")||(!create&&key==b"id"))=>{
    let n=browser_issue::unquote(val,10)?;
    if n.is_empty()||n.starts_with('0')||!n.bytes().all(|b|b.is_ascii_digit()){return None}
    let v=n.parse::<i64>().ok()?;if !(1..=2147483647).contains(&v){return None}number=Some(v);
   },
   _=>return None,
  }
 }
 if count!=(if create{4}else{3}){return None}
 Some(Form{csrf:csrf?,title:if create{title?}else{String::new()},body:body?,number:number?})
}
struct Topic{number:i64,category:String,title:String,body:String,author:String,locked:bool,last:Option<(String,String)>}
fn integer(s:Statement,col:i32)->Option<i64>{
 unsafe{(sqlite3_column_type(s,col)==1).then(||sqlite3_column_int64(s,col))}
}
fn extract(db:&Db,slug:&str)->Option<(Vec<(i64,String)>,Vec<Topic>)>{
 let mut cats=Vec::new();
 let q=db.bound(CAT,&[T(slug)],true)?;
 loop{
  let rc=unsafe{sqlite3_step(q.0)};if rc==SQLITE_DONE{break}
  if rc!=SQLITE_ROW||cats.len()>=32{return None}
  let n=integer(q.0,0)?;if !(1..=2147483647).contains(&n){return None}
  let name=browser_issue::text(q.0,1,128)?;
  let kind=browser_issue::text(q.0,2,10)?;
  if !matches!(kind.as_str(),"discussion"|"qa"){return None}
  cats.push((n,name));
 }
 q.finish()?;
 let q=db.bound(TOPIC,&[T(slug)],true)?;
 let mut topics=Vec::new();
 loop{
  let rc=unsafe{sqlite3_step(q.0)};if rc==SQLITE_DONE{break}
  if rc!=SQLITE_ROW||topics.len()>=8{return None}
  let n=integer(q.0,0)?;if !(1..=2147483647).contains(&n){return None}
  let category=browser_issue::text(q.0,1,128)?;
  let title=browser_issue::text(q.0,2,240)?;
  let body=browser_issue::text(q.0,3,4096)?;
  let author=browser_issue::text(q.0,4,64)?;
  let locked=match integer(q.0,5)?{0=>false,1=>true,_=>return None};
  topics.push(Topic{number:n,category,title,body,author,locked,last:None});
 }
 q.finish()?;
 for t in &mut topics{
  let q=db.bound(REPLY,&[T(slug),N(t.number)],true)?;let rc=unsafe{sqlite3_step(q.0)};
  if rc==SQLITE_ROW{
   t.last=Some((browser_issue::text(q.0,0,64)?,browser_issue::text(q.0,1,2048)?));
   if unsafe{sqlite3_step(q.0)}!=SQLITE_DONE{return None}
  }else if rc!=SQLITE_DONE{return None}
  q.finish()?;
 }
 Some((cats,topics))
}
fn list(f:&volume::Fence,id:&[u8;32])->Option<Option<(browser_issue::Account,Vec<(i64,String)>,Vec<Topic>)>>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let out=match browser_issue::principal(&db,&f.slug,id)?{
  Some(p)=>{let (cats,topics)=extract(&db,&f.slug)?;Some((p,cats,topics))},None=>None,
 };
 db.identity(f)?;db.control(b"COMMIT\0")?;db.close()?;f.live()?;Some(out)
}
pub fn page(f:&volume::Fence,session:&[u8;32],l:Words)->Reply{
 use browser_issue::{safe,hidden,preview};
 let (p,cats,topics)=match list(f,session){Some(Some(v))=>v,Some(None)=>return browser_denied_lang(l),None=>return unavailable()};
 let slug=f.slug.as_str();
 let mut out=format!("<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{}</title></head><body><main><h1>{}</h1><p id=\"principal\">",
  l.t("ru","en"),l.t("Обсуждения","Discussions"),l.t("Обсуждения","Discussions"));
 safe(&mut out,&p.name);out.push_str("</p><p><a href=\"/native/issues/");out.push_str(slug);out.push_str("\">");
 out.push_str(l.t("Задачи","Issues"));out.push_str("</a></p>");
 if p.access>=2&&!cats.is_empty(){
  out.push_str("<form id=\"topic-create\" method=\"post\" action=\"/native/discussions/");out.push_str(slug);
  out.push_str("/create\">");hidden(&mut out,&p.csrf);out.push_str("<h2>");out.push_str(l.t("Новая тема","New topic"));
  out.push_str("</h2><label>");out.push_str(l.t("Категория","Category"));out.push_str(" <select name=\"category\">");
  for (number,name) in cats{
   out.push_str("<option value=\"");out.push_str(&number.to_string());out.push_str("\">");safe(&mut out,&name);out.push_str("</option>");
  }
  out.push_str("</select></label><label>");out.push_str(l.t("Заголовок","Title"));
  out.push_str(" <input name=\"title\" required maxlength=\"120\"></label><label>");out.push_str(l.t("Текст","Body"));
  out.push_str(" <textarea name=\"body\" required maxlength=\"1000\"></textarea></label><button type=\"submit\">");
  out.push_str(l.t("Создать тему","Create topic"));out.push_str("</button></form>");
 }
 if topics.is_empty(){out.push_str("<p>");out.push_str(l.t("Нет тем.","No topics."));out.push_str("</p>")}
 for topic in topics{
  let n=topic.number.to_string();out.push_str("<article id=\"topic-");out.push_str(&n);out.push_str("\"><h2>");
  safe(&mut out,&topic.title);out.push_str("</h2><p>");safe(&mut out,&topic.category);out.push_str(" · ");
  safe(&mut out,&topic.author);out.push_str("</p><pre class=\"description\">");preview(&mut out,&topic.body);out.push_str("</pre>");
  if let Some((by,text))=topic.last{
   out.push_str("<p>");out.push_str(l.t("Последний ответ: ","Latest reply: "));safe(&mut out,&by);
   out.push_str("</p><pre class=\"reply\">");preview(&mut out,&text);out.push_str("</pre>");
  }
  if !topic.locked{
   out.push_str("<form class=\"topic-reply\" method=\"post\" action=\"/native/discussions/");out.push_str(slug);
   out.push_str("/reply\">");hidden(&mut out,&p.csrf);out.push_str("<input type=\"hidden\" name=\"id\" value=\"");
   out.push_str(&n);out.push_str("\"><label>");out.push_str(l.t("Ответ","Reply"));
   out.push_str(" <textarea name=\"body\" required maxlength=\"1000\"></textarea></label><button type=\"submit\">");
   out.push_str(l.t("Ответить","Reply"));out.push_str("</button></form>");
  }else{out.push_str("<p>");out.push_str(l.t("Тема закрыта для ответов.","Replies are locked."));out.push_str("</p>");}
  out.push_str("</article>");
 }
 out.push_str("</main></body></html>");
 if out.len()>browser_issue::MAX_PAGE{return unavailable()}
 match browser_issue::read(f,session,false){
  Some(Some((again,_))) if p==again=>(200,out),
  Some(Some(_))=>answer(409,l.t("Права изменились. Обновите страницу.","Access changed. Reload the page.")),
  Some(None)=>browser_denied_lang(l),
  None=>unavailable(),
 }
}
