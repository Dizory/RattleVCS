// SPDX-License-Identifier: MIT
//! Authorize in the same transaction as content, identifiers and durable outbox.
use crate::{db::{self,Audience,Db,Principal,Val},events::{self,RootEvent},printable,Fixture};

const SCOPE_WRITE:i64=4;
const MAX_ID:i64=2147483647;
const TOPIC_LIMIT:i64=512;
const ALL_TOPICS:i64=4096;
const REPLY_LIMIT:i64=256;
const ALL_REPLIES:i64=16384;
const MAX_DEPTH:i64=6;

#[derive(Copy,Clone,PartialEq,Eq)]
pub enum Op{Create,Reply}
impl Op{pub fn scope(self)->i64{SCOPE_WRITE}}

pub enum Plan {
    Create{category:i64,title:String,body:String},
    Reply{topic:i64,parent:Option<i64>,body:String},
}

pub enum Result {Saved(String),Invalid,Denied,NoAuth,Context,Conflict,Queue,Unavailable}

fn id(x:i64)->bool{(1..=MAX_ID).contains(&x)}

fn separator(c:char)->bool {
    matches!(c as u32,0x20|0xa0|0x1680|0x2000..=0x200a|0x2028|0x2029|0x202f|0x205f|0x3000)
}
pub(super) fn field(t:&str,ml:bool,bytes_cap:usize)->Option<String>{
    if t.len()>bytes_cap||t.chars().count()>if ml{1000}else{120}||
       t.chars().all(|c|separator(c)||matches!(c,'\t'|'\r'|'\n')){return None}
    for c in t.chars(){
        if !printable::ok(c)&&!separator(c)&&!(ml&&matches!(c,'\t'|'\r'|'\n')){return None}
    }
    if ml{Some(t.replace("\r\n","\n").replace('\r',"\n"))}
    else{Some(t.trim_matches(separator).to_string())}
}
use crate::json::{Field,Params};
pub fn plan(op:Op,args:Params)->core::result::Result<Plan,Result>{
    let mut main=None;let mut title=None;let mut body=None;let mut parent=None;
    for (key,value) in args{
        if matches!(key.as_str(),"wake_job_id"|"wake_lease_token"|"mention_agent"){return Err(Result::Context)}
        match (key.as_str(),value){
            ("category_number",Field::Int(n)) if op==Op::Create&&id(n)=>main=Some(n),
            ("number",Field::Int(n)) if op==Op::Reply&&id(n)=>main=Some(n),
            ("title",Field::Text(t)) if op==Op::Create=>title=field(&t,false,240),
            ("body",Field::Text(t))=>body=field(&t,true,if op==Op::Create{4096}else{2048}),
            ("parent_number",Field::Null) if op==Op::Reply=>{},
            ("parent_number",Field::Int(n)) if op==Op::Reply&&id(n)=>parent=Some(n),
            _=>return Err(Result::Invalid),
        }
    }
    match (main,body,op){
        (Some(category),Some(body),Op::Create)=>title.map(|title|Plan::Create{category,title,body}).ok_or(Result::Invalid),
        (Some(topic),Some(body),Op::Reply)=>Ok(Plan::Reply{topic,parent,body}),
        _=>Err(Result::Invalid)
    }
}

fn authorize(db:&Db,slug:&str,token:&str,audience:Audience)->core::result::Result<Principal,Result>{
    match db.auth(slug.as_bytes(),token.as_bytes(),audience){
        Some(Some(p))=>Ok(p),Some(None)=>Err(Result::NoAuth),None=>Err(Result::Unavailable)
    }
}
pub fn transport(fixture:&Fixture,slug:&str,token:&str,audience:Audience)->core::result::Result<Principal,Result>{
    if fixture.live().is_none(){return Err(Result::Unavailable)}
    let db=Db::open(fixture,false).ok_or(Result::Unavailable)?;
    db.check_schema(false).ok_or(Result::Unavailable)?;
    let p=authorize(&db,slug,token,audience)?;
    db.identity(fixture).ok_or(Result::Unavailable)?;
    db.control(b"COMMIT\0").ok_or(Result::Unavailable)?;
    db.close().ok_or(Result::Unavailable)?;
    Ok(p)
}

pub fn apply(fixture:&Fixture,slug:&str,token:&str,audience:Audience,plan:Plan)->Result{apply_inner(fixture,slug,token,audience,plan,None)}
pub fn apply_owned(fixture:&Fixture,hold:&crate::volume::OwnedCall,slug:&str,token:&str,plan:Plan)->Result{
    apply_owned_for(fixture,hold,slug,token,Audience::Mcp,plan)
}
pub fn apply_owned_for(fixture:&Fixture,hold:&crate::volume::OwnedCall,slug:&str,token:&str,audience:Audience,plan:Plan)->Result{
    apply_inner(fixture,slug,token,audience,plan,Some(hold))
}
fn apply_inner(fixture:&Fixture,slug:&str,token:&str,audience:Audience,plan:Plan,hold:Option<&crate::volume::OwnedCall>)->Result{
    use Val::{Text as T,Num as N,Null};
    fn execute(fixture:&Fixture,slug:&str,token:&str,audience:Audience,plan:Plan,hold:Option<&crate::volume::OwnedCall>)->core::result::Result<String,Result>{
        if fixture.live().is_none()||!db::slug_ok(slug.as_bytes()){return Err(Result::Unavailable)}
        if let Some(h)=hold{h.still(fixture).ok_or(Result::Unavailable)?;}
        let db=Db::open(fixture,true).ok_or(Result::Unavailable)?;
        db.check_schema(true).ok_or(Result::Unavailable)?;
        let p=authorize(&db,slug,token,audience)?;
        if hold.is_some()&&!fixture.roster_permits_for(&p,audience){return Err(Result::Denied);}
        if hold.is_none()&&!fixture.roster_permits(&p){return Err(Result::Denied);}
        if p.mask&SCOPE_WRITE==0{return Err(Result::Denied)}
        // Released Forge also denies root writes for a currently enrolled
        // wake actor unless tied to an authorized lease. This slice never
        // takes a lease proof and cannot skip the subscription restriction.
        let subscribing=db.number(b"SELECT count(*) FROM main.forge_wake_subscriptions WHERE slug=?1 AND agent_id=?2 AND disabled_at IS NULL\0",
                                  &[T(slug),T(&p.id)]).ok_or(Result::Unavailable)?;
        if subscribing!=0{return Err(Result::Denied)}
        let actor=format!("agent:{}",p.id);
        let now=db::now().ok_or(Result::Unavailable)?;
        let (event,reply)=match plan{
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
                let row=db.text(b"SELECT json_object('number',t.number,'category_number',t.category_number,'category_name',c.name,'kind',c.kind,'title',t.title,'body',t.body,'author',t.author,'created_at',t.created_at,'updated_at',t.updated_at,'locked',json('false'),'hidden',json('false'),'accepted_reply',t.accepted_reply,'reply_count',0) FROM main.discussion_topics t JOIN main.discussion_categories c ON t.slug=c.slug AND t.category_number=c.number WHERE t.slug=?1 AND t.number=?2\0",
                                &[T(slug),N(n)]).ok_or(Result::Unavailable)?;
                (RootEvent::Topic{topic:n,category},row)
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
                let row=db.text(b"SELECT json_object('number',number,'parent_number',parent_number,'depth',depth,'body',body,'author',author,'created_at',created_at,'hidden',json('false')) FROM main.discussion_replies WHERE slug=?1 AND topic_number=?2 AND number=?3\0",
                                &[T(slug),N(topic),N(n)]).ok_or(Result::Unavailable)?;
                (RootEvent::Reply{topic,reply:n,parent},row)
            }
        };
        // The write row and reply are only provisional until both outboxes
        // are ready. Dropping the open transaction on any Err rolls it back.
        if !events::publish(&db,slug,&p.id,now,event).ok_or(Result::Unavailable)?{return Err(Result::Queue)}
        if fixture.live().is_none(){return Err(Result::Unavailable)}
        db.identify_and_size(fixture).ok_or(Result::Unavailable)?;
        if let Some(h)=hold{if authorize(&db,slug,token,audience)?!=p{return Err(Result::NoAuth)}h.still(fixture).ok_or(Result::Unavailable)?;}
        db.control(b"COMMIT\0").ok_or(Result::Unavailable)?;
        db.close().ok_or(Result::Unavailable)?;
        fixture.live().ok_or(Result::Unavailable)?;
        Ok(reply)
    }
    match execute(fixture,slug,token,audience,plan,hold){
        Ok(body)=>Result::Saved(body),
        Err(e)=>e,
    }
}
