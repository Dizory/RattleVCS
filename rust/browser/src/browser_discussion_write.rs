// SPDX-License-Identifier: MIT
//! The two sealed Discussion domain transactions under human session ACLs.
use super::*;
use human_discussion_events::RootEvent;
const MAX_ID:i64=2147483647;
const TOPIC_LIMIT:i64=512;
const ALL_TOPICS:i64=4096;
const REPLY_LIMIT:i64=256;
const ALL_REPLIES:i64=16384;
const MAX_DEPTH:i64=6;
enum Plan{Create{category:i64,title:String,body:String},Reply{topic:i64,parent:Option<i64>,body:String}}
enum Result{Invalid,Denied,Queue,Unavailable}
fn id(n:i64)->bool{(1..=MAX_ID).contains(&n)}
fn separator(c:char)->bool {
    matches!(c as u32,0x20|0xa0|0x1680|0x2000..=0x200a|0x2028|0x2029|0x202f|0x205f|0x3000)
}
fn field(t:&str,ml:bool,bytes_cap:usize)->Option<String>{
    if t.len()>bytes_cap||t.chars().count()>if ml{1000}else{120}||
       t.chars().all(|c|separator(c)||matches!(c,'\t'|'\r'|'\n')){return None}
    for c in t.chars(){
        if !printable::ok(c)&&!separator(c)&&!(ml&&matches!(c,'\t'|'\r'|'\n')){return None}
    }
    if ml{Some(t.replace("\r\n","\n").replace('\r',"\n"))}
    else{Some(t.trim_matches(separator).to_string())}
}
pub fn apply(f:&volume::Fence,session:&[u8;32],create:bool,form:browser_discussion::Form)->Option<String>{
 use Val::{Text as T,Num as N,Null};
 let planned=if create{
  Plan::Create{category:form.number,title:match field(&form.title,false,240){Some(x)=>x,None=>return Some("400".into())},
    body:match field(&form.body,true,4096){Some(x)=>x,None=>return Some("400".into())}}
 }else{
  Plan::Reply{topic:form.number,parent:None,body:match field(&form.body,true,2048){Some(x)=>x,None=>return Some("400".into())}}
 };
 fn do_it(f:&volume::Fence,session:&[u8;32],csrf:&str,create:bool,plan:Plan)->core::result::Result<i64,Result>{
  use Val::{Text as T,Num as N,Null};
  let slug=f.slug.as_str();
  let db=Db::open(f,true).ok_or(Result::Unavailable)?;
  db.check_schema(f,true).ok_or(Result::Unavailable)?;
  let actor=browser_issue::authorize_write(&db,slug,session,csrf,create).ok_or(Result::Unavailable)?.ok_or(Result::Denied)?;
  let now=SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d|i64::try_from(d.as_secs()).ok()).ok_or(Result::Unavailable)?;
        let (event,topic_number)=match plan{
            Plan::Create{category,title,body}=>{
                let exists=db.number(b"SELECT count(*) FROM main.discussion_categories WHERE slug=?1 AND number=?2\0",&[T(slug),N(category)]).ok_or(Result::Unavailable)?;
                if exists!=1{return Err(Result::Denied)}
                let count=db.number(b"SELECT count(*) FROM main.discussion_topics WHERE slug=?1\0",&[T(slug)]).ok_or(Result::Unavailable)?;
                let total=db.number(b"SELECT count(*) FROM main.discussion_topics\0",&[]).ok_or(Result::Unavailable)?;
                if count>=TOPIC_LIMIT||total>=ALL_TOPICS{return Err(Result::Invalid)}
                let n=db.number(b"SELECT coalesce(max(number),0) FROM main.discussion_topics WHERE slug=?1\0",&[T(slug)])
                    .and_then(|n|n.checked_add(1)).ok_or(Result::Invalid)?;
                if !id(n){return Err(Result::Invalid)}
                db.exec(b"INSERT INTO main.discussion_topics (slug,number,category_number,title,body,author,created_at,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?7)\0",
                    &[T(slug),N(n),N(category),T(&title),T(&body),T(&actor),N(now)]).ok_or(Result::Unavailable)?;
                (RootEvent::Topic{topic:n,category},n)
            }
            Plan::Reply{topic,parent,body}=>{
                let flags=db.number(b"SELECT coalesce((SELECT locked|hidden FROM main.discussion_topics WHERE slug=?1 AND number=?2),-1)\0",
                                    &[T(slug),N(topic)]).ok_or(Result::Unavailable)?;
                if flags<0{return Err(Result::Denied)}
                if flags!=0{return Err(Result::Invalid)}
                let mut depth=0;
                if let Some(n)=parent {
                    let observed=db.number(b"SELECT coalesce((SELECT CASE WHEN hidden=0 THEN depth ELSE -1 END FROM main.discussion_replies WHERE slug=?1 AND topic_number=?2 AND number=?3),-2)\0",
                                          &[T(slug),N(topic),N(n)]).ok_or(Result::Unavailable)?;
                    if observed== -2{return Err(Result::Denied)}
                    if observed<0||observed>=MAX_DEPTH{return Err(Result::Invalid)}
                    depth=observed+1;
                }
                let count=db.number(b"SELECT count(*) FROM main.discussion_replies WHERE slug=?1 AND topic_number=?2\0",
                                    &[T(slug),N(topic)]).ok_or(Result::Unavailable)?;
                let total=db.number(b"SELECT count(*) FROM main.discussion_replies\0",&[]).ok_or(Result::Unavailable)?;
                if count>=REPLY_LIMIT||total>=ALL_REPLIES{return Err(Result::Invalid)}
                let n=db.number(b"SELECT coalesce(max(number),0) FROM main.discussion_replies WHERE slug=?1 AND topic_number=?2\0",
                               &[T(slug),N(topic)]).and_then(|n|n.checked_add(1)).ok_or(Result::Invalid)?;
                if !id(n){return Err(Result::Invalid)}
                let parent_arg=match parent{Some(n)=>N(n),None=>Null};
                db.exec(b"INSERT INTO main.discussion_replies (slug,topic_number,number,parent_number,depth,body,author,created_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)\0",
                        &[T(slug),N(topic),N(n),parent_arg,N(depth),T(&body),T(&actor),N(now)]).ok_or(Result::Unavailable)?;
                db.exec(b"UPDATE main.discussion_topics SET updated_at=max(updated_at,?3) WHERE slug=?1 AND number=?2\0",
                        &[T(slug),N(topic),N(now)]).ok_or(Result::Unavailable)?;
                (RootEvent::Reply{topic,reply:n,parent},topic)
            }
        };
  if !human_discussion_events::publish(&db,slug,&actor,now,event).ok_or(Result::Unavailable)?{return Err(Result::Queue)}
  let pages=db.scalar(b"PRAGMA main.page_count\0",None).flatten().ok_or(Result::Unavailable)?;
  let size=db.scalar(b"PRAGMA main.page_size\0",None).flatten().ok_or(Result::Unavailable)?;
  if pages<=0||size<512||pages.checked_mul(size).ok_or(Result::Unavailable)?>64*1024*1024{return Err(Result::Unavailable)}
  db.identity(f).ok_or(Result::Unavailable)?;
  db.control(b"COMMIT\0").ok_or(Result::Unavailable)?;
  db.close().ok_or(Result::Unavailable)?;f.live().ok_or(Result::Unavailable)?;
  Ok(topic_number)
 }
 match do_it(f,session,&form.csrf,create,planned){
  Ok(n)=>Some(format!("200 {}",n)),
  Err(Result::Denied)=>Some("403".into()),Err(Result::Invalid)=>Some("400".into()),
  Err(Result::Queue)=>Some("409".into()),Err(Result::Unavailable)=>None,
 }
}
