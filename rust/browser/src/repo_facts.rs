// SPDX-License-Identifier: MIT
//! Real schema6 reads. The caller supplies live enrolled Fence and cookie
//! digest, keeps the ownership gate across rendering, and verifies identity.
use super::*;
use rv_ui::{issue,discussion,pr,collab_view::Number};
use Val::{Text as T,Num as N};
mod list_search;
mod pull_reviews;
mod search_documents;
pub(super) use search_documents::documents;
pub(super) use pull_reviews::inbox as review_inbox;
pub use list_search::{ListSearch, Query as ListQuery};

pub const PAGE:usize=20;
const MAX_ISSUES: usize = 512;
const MAX_TOPICS: usize = 512;
const MAX_PULLS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Page {
    Issues(Option<Number>, Option<Number>, ListQuery),
    Discussions(Option<Number>, Option<Number>, Option<Number>, ListQuery),
    Audit(Option<Number>),
    Pulls(Option<Number>, Option<Number>, ListQuery),
    // Both views index the bounded reply history under one publication gate.
    PullFiles(Number),
    PullOverview(Number, Option<Number>),
}

pub fn parse(input: &str) -> Option<(&str, Page)> {
    let (path, query) = input.split_once('?').unwrap_or((input, ""));
    let (slug, route) = path.strip_prefix("/r/")?.split_once('/')?;
    rv_ui::Slug::from_catalog(slug)?;
    if route.ends_with('/') || query.contains("&&") {
        return None;
    }
    let (base, tail) = route.split_once('/').unwrap_or((route, ""));
    let list = tail.is_empty();
    let audit = base == "discussions" && tail == "audit";
    let id = if list || audit { None } else { Some(parse_number(tail)?) };
    let (mut before, mut after, mut category, mut q, mut sort) = (None, None, None, None, None);
    let (mut label, mut assignee) = (None, None);
    for field in query.split('&').filter(|x| !x.is_empty()) {
        let (key, value) = field.split_once('=')?;
        match key {
            "before" if (list || audit) && before.is_none() => before = Some(parse_number(value)?),
            "after" if id.is_some() && after.is_none() => after = Some(parse_number(value)?),
            "category" if list && base == "discussions" && category.is_none() => {
                category = Some(parse_number(value)?);
            }
            "q" if list && q.is_none() => {
                q = Some(browser_issue::unquote(value.as_bytes(), list_search::QUERY_BYTES)?);
            }
            "sort" if list && sort.is_none() => {
                sort = Some(browser_issue::unquote(value.as_bytes(), "comments".len())?);
            }
            "label" if list && base == "issues" && label.is_none() => {
                label = Some(if matches!(value, "" | "0") { None } else { Some(parse_number(value)?) });
            }
            "assignee" if list && base == "issues" && assignee.is_none() => {
                let name = browser_issue::unquote(value.as_bytes(), 32)?;
                if !matches!(name.as_str(), "" | "@me" | "@none") && !browser_issue::username(&name) {
                    return None;
                }
                assignee = Some(name);
            }
            _ => return None,
        }
    }
    let mut query = ListQuery::new(q.unwrap_or_default(), sort.as_deref().unwrap_or(""))?;
    query.projects.label = label.flatten();
    query.projects.assignee = assignee.unwrap_or_default();
    let cursor = if list { before } else { after };
    let page = match base {
        "issues" => Page::Issues(id, cursor, query),
        "discussions" if audit => Page::Audit(before),
        "discussions" => Page::Discussions(id, cursor, category, query),
        "pulls" => Page::Pulls(id, cursor, query),
        _ => return None,
    };
    Some((slug, page))
}
fn parse_number(s:&str)->Option<Number>{
 if s.starts_with('0')||s.is_empty()||s.len()>10||!s.bytes().all(|b|b.is_ascii_digit()){return None}
 number(s.parse().ok()?)
}
fn number(n:i64)->Option<Number>{if !(1..=2147483647).contains(&n){return None}Number::new(n.try_into().ok()?)}
fn int(s:Statement,c:i32)->Option<i64>{unsafe{(sqlite3_column_type(s,c)==1).then(||sqlite3_column_int64(s,c))}}
fn num(s:Statement,c:i32)->Option<Number>{number(int(s,c)?)}
fn maybe_num(s:Statement,c:i32)->Option<Option<Number>>{if unsafe{sqlite3_column_type(s,c)}==5{Some(None)}else{Some(Some(num(s,c)?))}}
fn text(s:Statement,c:i32,cap:usize)->Option<String>{browser_issue::text(s,c,cap)}
fn opt_text(s:Statement,c:i32,cap:usize)->Option<Option<String>>{if unsafe{sqlite3_column_type(s,c)}==5{Some(None)}else{Some(Some(text(s,c,cap)?))}}
fn flag(s:Statement,c:i32)->Option<bool>{match int(s,c)?{0=>Some(false),1=>Some(true),_=>None}}
fn count(s:Statement,c:i32)->Option<u32>{int(s,c)?.try_into().ok()}
fn rows<R>(db:&Db,sql:&[u8],args:&[Val],cap:usize,row:impl Fn(Statement)->Option<R>)->Option<Vec<R>>{
 let q=db.bound(sql,args,true)?;let mut out=Vec::new();
 loop{match unsafe{sqlite3_step(q.0)}{SQLITE_DONE=>break,SQLITE_ROW if out.len()<cap=>out.push(row(q.0)?),_=>return None}}
 q.finish()?;Some(out)
}
pub(super) fn take<R>(rows:&mut Vec<R>,id:impl Fn(&R)->Number)->Option<Number>{
 if rows.len()>PAGE{rows.truncate(PAGE);rows.last().map(id)}else{None}
}
#[derive(PartialEq,Eq)]pub struct Actor{pub name:String,pub role:rv_ui::Role,pub csrf:String,pub access:u8,pub visible:Vec<String>}
#[derive(Clone)]pub struct Issue{pub id:Number,pub title:String,pub body:String,pub author:String,pub state:issue::State,pub created:i64,pub count:u32,pub closed:Option<(String,i64)>}
pub struct Comment{pub id:Number,pub author:String,pub body:String,pub created:i64}
pub struct Category{pub id:Number,pub name:String,pub kind:discussion::Kind}
pub struct Topic{pub id:Number,pub category:String,pub kind:discussion::Kind,pub title:String,pub body:String,pub author:String,pub created:i64,pub locked:bool,pub hidden:bool,pub accepted:Option<Number>,pub count:u32}
pub struct DiscussionReply{pub id:Number,pub parent:Option<Number>,pub depth:u8,pub body:String,pub author:String,pub created:i64,pub hidden:bool}
pub struct Audit{pub id:Number,pub topic:Number,pub reply:Option<Number>,pub action:discussion::AuditAction,pub actor:String,pub reason:String,pub created:i64}
pub struct Pull{pub id:Number,pub title:String,pub body:String,pub author:String,pub source:String,pub target:String,pub src:String,pub dst:String,pub merged:Option<String>,pub merged_by:Option<String>,pub state:pr::State,pub draft:bool,pub created:i64,pub publication:pr::Publication,pub count:u32,pub reviews:Option<pr::ReviewFacts>,pub candidates:Vec<String>}
pub enum Data{IssueList(Vec<Issue>,Option<Number>,(u32,u32),ListSearch,Option<rv_ui::issue_projects::Listing>),IssueDetail(Issue,Vec<Comment>,Option<Number>),DiscussionList(Vec<Category>,Vec<Topic>,Option<Number>,Option<Number>,ListSearch),DiscussionDetail(Topic,Vec<DiscussionReply>,Option<Number>),Audit(Vec<Audit>,Option<Number>),PullList(Vec<Pull>,Option<Number>,ListSearch),PullDetail(Pull,Vec<Comment>,Option<Number>)}
pub(super) fn actor(db:&Db,f:&volume::Fence,slug:&str,d:&[u8;32])->Option<Option<Actor>>{
 let h=f.maintenance()?;
 let catalog=repo_create::registered(db)?;repo_create::census(h,&catalog,None,false)?;
 if !catalog.iter().any(|n|n==slug)||(h.is_hot()&&slug!=f.slug&&!h.browser_peer(slug)){return Some(None)}
 let Some(p)=browser_issue::principal(db,slug,d)? else{return Some(None)};
 let q=db.bound(b"SELECT role FROM main.users WHERE username=?1 LIMIT 2\0",&[T(&p.name)],true)?;
 if unsafe{sqlite3_step(q.0)}!=SQLITE_ROW{return None}
 let role=match text(q.0,0,6)?.as_str(){"owner"=>rv_ui::Role::Owner,"writer"=>rv_ui::Role::Writer,"reader"=>rv_ui::Role::Reader,_=>return None};
 if unsafe{sqlite3_step(q.0)}!=SQLITE_DONE{return None}q.finish()?;
 let mut visible=vec![];
 for slug in catalog{if (!h.is_hot()||slug==f.slug||h.browser_peer(&slug))&&browser_issue::principal(db,&slug,d)?.is_some_and(|a|a.name==p.name&&a.csrf==p.csrf){visible.push(slug)}}
 Some(Some(Actor{name:p.name,role,csrf:p.csrf,access:p.access,visible}))
}
fn get_issue(s:Statement)->Option<Issue>{
 let state=match text(s,4,6)?.as_str(){"open"=>issue::State::Open,"closed"=>issue::State::Closed,_=>return None};
 let closed=match state{issue::State::Open=>{if opt_text(s,6,64)?.is_some()||unsafe{sqlite3_column_type(s,7)}!=5{return None}None},issue::State::Closed=>Some((text(s,6,64)?,int(s,7)?))};
 Some(Issue{id:num(s,0)?,title:text(s,1,240)?,body:text(s,2,4096)?,author:text(s,3,64)?,state,created:int(s,5)?,closed,count:count(s,8)?})
}
const ISSUE:&str="SELECT i.number,i.title,i.body,i.author,i.status,i.created_at,i.closed_by,i.closed_at,(SELECT count(*) FROM main.issue_comments c WHERE c.slug=i.slug AND c.issue_number=i.number) FROM main.issues i";
fn get_comment(s:Statement)->Option<Comment>{Some(Comment{id:num(s,0)?,author:text(s,1,64)?,body:text(s,2,2048)?,created:int(s,3)?})}
fn kind(s:Statement,c:i32)->Option<discussion::Kind>{match text(s,c,10)?.as_str(){"qa"=>Some(discussion::Kind::Qa),"discussion"=>Some(discussion::Kind::Discussion),_=>None}}
fn get_topic(s:Statement)->Option<Topic>{
 let hidden=flag(s,8)?;
 let clean=|c,cap|if hidden{if unsafe{sqlite3_column_type(s,c)}==5{Some(String::new())}else{None}}else{text(s,c,cap)};
 Some(Topic{id:num(s,0)?,category:text(s,1,240)?,kind:kind(s,2)?,title:clean(3,240)?,body:clean(4,4096)?,author:clean(5,64)?,created:int(s,6)?,locked:flag(s,7)?,hidden,accepted:maybe_num(s,9)?,count:count(s,10)?})
}
const TOPIC:&str="SELECT t.number,c.name,c.kind,CASE WHEN t.hidden=0 THEN t.title END,CASE WHEN t.hidden=0 THEN t.body END,CASE WHEN t.hidden=0 THEN t.author END,t.created_at,t.locked,t.hidden,t.accepted_reply,CASE WHEN t.hidden=0 THEN (SELECT count(*) FROM main.discussion_replies r WHERE r.slug=t.slug AND r.topic_number=t.number) ELSE 0 END FROM main.discussion_topics t JOIN main.discussion_categories c ON c.slug=t.slug AND c.number=t.category_number";
fn get_reply(s:Statement)->Option<DiscussionReply>{
 let hidden=flag(s,6)?;
 let clean=|c,cap|if hidden{if unsafe{sqlite3_column_type(s,c)}==5{Some(String::new())}else{None}}else{text(s,c,cap)};
 Some(DiscussionReply{id:num(s,0)?,parent:maybe_num(s,1)?,depth:int(s,2)?.try_into().ok().filter(|v|*v<=6)?,body:clean(3,2048)?,author:clean(4,64)?,created:int(s,5)?,hidden})
}
const PULL:&str="SELECT p.number,p.title,p.body,p.author,p.source,p.target,p.source_oid,p.target_oid,p.merged_oid,p.status,p.created_at,m.state,(SELECT count(*) FROM main.pull_request_comments c WHERE c.slug=p.slug AND c.pr_number=p.number),p.merged_by FROM main.pull_requests p LEFT JOIN main.pull_request_merges m ON p.slug=m.slug AND p.number=m.pr_number";
fn get_pull(s:Statement)->Option<Pull>{
 let src=text(s,6,40)?;let dst=text(s,7,40)?;let merged=opt_text(s,8,40)?;
 rv_ui::code::Oid::from_git(&src)?;rv_ui::code::Oid::from_git(&dst)?;
 if let Some(v)=&merged{rv_ui::code::Oid::from_git(v)?;}
 Some(Pull{id:num(s,0)?,title:text(s,1,240)?,body:text(s,2,4096)?,author:text(s,3,64)?,source:text(s,4,192)?,target:text(s,5,192)?,src,dst,merged,merged_by:opt_text(s,13,64)?,
 state:match text(s,9,6)?.as_str(){"open"=>pr::State::Open,"closed"=>pr::State::Closed,"merged"=>pr::State::Merged,_=>return None},draft:false,created:int(s,10)?,
 publication:match opt_text(s,11,7)?.as_deref(){None=>pr::Publication::None,Some("pending")=>pr::Publication::Pending,Some("blocked")=>pr::Publication::Blocked,_=>return None},count:count(s,12)?,reviews:None,candidates:Vec::new()})
}
fn before(n:Option<Number>)->i64{n.map_or(2147483648,|v|i64::from(v.get()))}
fn after(n:Option<Number>)->i64{n.map_or(0,|v|i64::from(v.get()))}
#[cfg(test)]
fn query(db:&Db,slug:&str,p:Page,a:&Actor)->Option<Option<Data>>{
 scoped_query(db,slug,p,a,None,false,false)
}
fn scoped_query(db:&Db,slug:&str,p:Page,a:&Actor,f:Option<&volume::Fence>,hot:bool,attached:bool)->Option<Option<Data>>{
 let data=match p{
 Page::Issues(None,c,query)=>{
 let mut rows=rows(db,format!("{ISSUE} WHERE i.slug=?1 LIMIT {}\0",MAX_ISSUES+1).as_bytes(),&[T(slug)],MAX_ISSUES,get_issue)?;
 let listing=if hot {
  let list=workspace::issue_project_listing(db,slug,attached,query.projects.clone())?;
  if query.projects.active(){
   rows.retain(|row|{
    let meta=list.rows.get(&row.id);
    let user=meta.map_or("",|v| v.assignee.as_str());
    let assigned=match query.projects.assignee.as_str(){
     ""=>true,"@me"=>user==a.name,"@none"=>user.is_empty(),needle=>user==needle,
    };
    assigned && query.projects.label.is_none_or(|tag|meta.is_some_and(|v|v.labels.contains(&tag)))
   });
  }
  Some(list)
 }else{
  if query.projects.active(){rows.clear();}
  None
 };
 let (items,next,search)=list_search::select(rows,query,c,&a.name,false,list_search::CommentRows{db,slug})?;
 let counts=(*search.counts.get("open")?,*search.counts.get("closed")?);
 Data::IssueList(items,next,counts,search,listing)
 },
 Page::Issues(Some(id),c,_)=>{
 let n=N(i64::from(id.get()));let mut v=rows(db,format!("{ISSUE} WHERE i.slug=?1 AND i.number=?2 LIMIT 2\0").as_bytes(),&[T(slug),n],1,get_issue)?;
 let Some(issue)=v.pop()else{return Some(None)};
 let mut replies=rows(db,b"SELECT number,author,body,created_at FROM main.issue_comments WHERE slug=?1 AND issue_number=?2 AND number>?3 ORDER BY number LIMIT 21\0",&[T(slug),N(i64::from(id.get())),N(after(c))],21,get_comment)?;
 let next=take(&mut replies,|x|x.id);Data::IssueDetail(issue,replies,next)
 },
 Page::Discussions(None,c,cat,query)=>{
 let cats=rows(db,b"SELECT number,name,kind FROM main.discussion_categories WHERE slug=?1 ORDER BY number LIMIT 25\0",&[T(slug)],24,|s|Some(Category{id:num(s,0)?,name:text(s,1,240)?,kind:kind(s,2)?}))?;
 if cat.is_some_and(|n|!cats.iter().any(|c|c.id==n)){return Some(None)}
 let rows=rows(db,format!("{TOPIC} WHERE t.slug=?1 AND (?2=0 OR t.category_number=?2) LIMIT {}\0",MAX_TOPICS+1).as_bytes(),&[T(slug),N(after(cat))],MAX_TOPICS,get_topic)?;
 let (topics,next,search)=list_search::select(rows,query,c,&a.name,cat.is_some(),list_search::CommentRows{db,slug})?;
 Data::DiscussionList(cats,topics,next,cat,search)
 },
 Page::Discussions(Some(id),c,None,_)=>{
 let mut v=rows(db,format!("{TOPIC} WHERE t.slug=?1 AND t.number=?2 LIMIT 2\0").as_bytes(),&[T(slug),N(i64::from(id.get()))],1,get_topic)?;
 let Some(topic)=v.pop()else{return Some(None)};
 let mut replies=if topic.hidden{vec![]}else{rows(db,b"SELECT number,parent_number,depth,CASE WHEN hidden=0 THEN body END,CASE WHEN hidden=0 THEN author END,created_at,hidden FROM main.discussion_replies WHERE slug=?1 AND topic_number=?2 AND number>?3 ORDER BY number LIMIT 21\0",&[T(slug),N(i64::from(id.get())),N(after(c))],21,get_reply)?};
 let next=take(&mut replies,|x|x.id);Data::DiscussionDetail(topic,replies,next)
 },
 Page::Audit(c)=>{
 if a.access!=3||a.role!=rv_ui::Role::Owner{return Some(None)}
 let mut v=rows(db,b"SELECT number,topic_number,reply_number,action,actor,reason,created_at FROM main.discussion_moderation WHERE slug=?1 AND number<?2 ORDER BY number DESC LIMIT 21\0",&[T(slug),N(before(c))],21,|s|Some(Audit{id:num(s,0)?,topic:num(s,1)?,reply:maybe_num(s,2)?,action:match text(s,3,12)?.as_str(){"locked"=>discussion::AuditAction::Locked,"unlocked"=>discussion::AuditAction::Unlocked,"topic-hidden"=>discussion::AuditAction::TopicHidden,"reply-hidden"=>discussion::AuditAction::ReplyHidden,_=>return None},actor:text(s,4,64)?,reason:text(s,5,240)?,created:int(s,6)?}))?;
 let next=take(&mut v,|x|x.id);Data::Audit(v,next)
 },
 Page::Pulls(None,c,query)=>{
 let mut rows=rows(db,format!("{PULL} WHERE p.slug=?1 LIMIT {}\0",MAX_PULLS+1).as_bytes(),&[T(slug)],MAX_PULLS,get_pull)?;
 let drafts=workspace::draft_numbers(db,slug,attached)?;
 for row in &mut rows{row.draft=drafts.contains(&row.id.get());}
 pull_reviews::attach(db,slug,&mut rows,f)?;
 let (items,next,search)=list_search::select(rows,query,c,&a.name,false,list_search::CommentRows{db,slug})?;
 Data::PullList(items,next,search)
 },
 Page::Pulls(Some(id),..)|Page::PullFiles(id)|Page::PullOverview(id,_)=>{
 let Some(mut pull)=pull_row(db,slug,i64::from(id.get()))?else{return Some(None)};
 pull.draft=workspace::draft_numbers(db,slug,attached)?.contains(&id.get());
 if matches!(p,Page::PullOverview(..)) && pull.state==pr::State::Open &&
     pull.publication==pr::Publication::None && pull.count<128 && a.access>=2 {
    pull.candidates=reviewers(db,slug,&a.name,&pull.author)?;
 }
 // Keep older, over-limit conversations paginated without guessing their state.
 let (all_replies,c)=match p{
    Page::Pulls(_,c,_) => (false,c),
    Page::PullOverview(_,c) if pull.count>128 => (false,c),
    _ => (true,None)
 };
 let limit=if all_replies{128}else{PAGE+1};
 let mut replies=pull_comments(db,slug,i64::from(id.get()),c,limit)?;
 let next=if all_replies{None}else{take(&mut replies,|x|x.id)};Data::PullDetail(pull,replies,next)
 },
 _=>return None};Some(Some(data))
}
pub(super) fn reviewers(db:&Db,slug:&str,actor:&str,author:&str)->Option<Vec<String>>{
 pull_reviews::candidates(db,slug,actor,author)
}
pub(super) fn pull_comments(db:&Db,slug:&str,n:i64,c:Option<Number>,limit:usize)->Option<Vec<Comment>>{
 rows(db,b"SELECT number,author,body,created_at FROM main.pull_request_comments WHERE slug=?1 AND pr_number=?2 AND number>?3 ORDER BY number LIMIT ?4\0",&[T(slug),N(n),N(after(c)),N(limit as i64)],limit,get_comment)
}
pub(super) fn pull_row(db:&Db,slug:&str,n:i64)->Option<Option<Pull>>{
 let mut v=rows(db,format!("{PULL} WHERE p.slug=?1 AND p.number=?2 LIMIT 2\0").as_bytes(),&[T(slug),N(n)],1,get_pull)?;
 Some(v.pop())
}
pub(super) fn read(f:&volume::Fence,slug:&str,p:Page,d:&[u8;32])->Option<Option<(Actor,Data)>>{
 let hot=f.maintenance().is_some_and(|h|h.is_hot());
 let uses_workspace=hot&&matches!(&p,Page::Issues(None,..)|Page::Pulls(..)|Page::PullFiles(..)|Page::PullOverview(..));
 let (db,attached)=if uses_workspace{workspace::open_acl(f,false)?}else{
  let db=Db::open(f,false)?;db.check_schema(f,false)?;(db,false)
 };
 let out=match actor(&db,f,slug,d)?{Some(a)=>scoped_query(&db,slug,p,&a,Some(f),hot,attached)?.map(|v|(a,v)),None=>None};
 workspace::finish_acl(f,db,attached,false)?;Some(out)
}
pub(super) fn authorized(f:&volume::Fence,slug:&str,d:&[u8;32],expected:&Actor)->Option<bool>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let current=actor(&db,f,slug,d)?;human_auth::finish(f,db)?;
 Some(current.as_ref()==Some(expected))
}

#[cfg(test)]mod tests{
use super::*;
#[test]fn route_validation(){
 for p in ["/r/a/issues","/r/a/issues/12?after=10","/r/a/discussions?category=9&before=11","/r/a/discussions/audit","/r/a/pulls/2147483647"]{assert!(parse(p).is_some(),"{p}")}
 for p in ["/r/a/issues/","/r/a/issues/0","/r/a/issues/01","/r/a/issues?after=1","/r/a/issues/7?before=2","/r/a/pulls?category=1","/r/a/discussions/1?category=1","/r/a/discussions/audit?after=1","/r/a/issues?before=1&before=2","/r/a/issues?before=1&&after=2","/r/a/discussions/2147483648"]{assert!(parse(p).is_none(),"{p}")}
}
#[test]
fn list_routes_decode_a_bounded_query() {
    for path in [
        "/r/a/issues?q=&sort=",
        "/r/a/issues?q=%23%32+author%3A%40me&sort=comments&before=8",
        "/r/a/pulls?q=head%3AFeature%2FPart&sort=fewest",
        "/r/a/discussions?q=%D0%92%D0%9E%D0%9F%D0%A0%D0%9E%D0%A1&sort=oldest&category=3",
    ] {
        assert!(parse(path).is_some(), "{path}");
    }
    for path in [
        "/r/a/issues/1?q=", "/r/a/pulls/1?sort=newest", "/r/a/discussions/audit?q=anything",
        "/r/a/issues?sort=recent", "/r/a/discussions?q=a&q=b",
        "/r/a/issues?sort=oldest&sort=newest", "/r/a/pulls?q=%",
        "/r/a/pulls?q=%c0%80", "/r/a/pulls?q=word%0Aword", "/r/a/issues?q=%00",
    ] {
        assert!(parse(path).is_none(), "{path}");
    }
    assert!(parse(&format!("/r/a/issues?q={}", "x".repeat(513))).is_none());
    assert!(parse(&format!("/r/a/issues?q={}", ["x"; 25].join("+"))).is_none());
}

#[test]
fn list_search_uses_repo_scoped_counts_and_legacy_sql_rows() {
    let mut raw = ptr::null_mut();
    let name = b":memory:\0";
    assert_eq!(
        unsafe { sqlite3_open_v2(name.as_ptr().cast(), &mut raw, 2 | 4, ptr::null()) },
        SQLITE_OK
    );
    let db = Db(raw, Box::new(Instant::now() + Duration::from_secs(3)));
    for sql in [
        b"CREATE TABLE main.issues(slug,number,title,body,author,status,created_at,closed_by,closed_at)\0".as_slice(),
        b"CREATE TABLE main.issue_comments(slug,issue_number)\0",
        b"CREATE TABLE main.discussion_categories(slug,number,name,kind)\0",
        b"CREATE TABLE main.discussion_topics(slug,number,category_number,title,body,author,created_at,locked,hidden,accepted_reply)\0",
        b"CREATE TABLE main.discussion_replies(slug,topic_number)\0",
        b"CREATE TABLE main.pull_requests(slug,number,title,body,author,source,target,source_oid,target_oid,merged_oid,status,created_at,merged_by)\0",
        b"CREATE TABLE main.pull_request_merges(slug,pr_number,state)\0",
        b"CREATE TABLE main.pull_request_comments(slug,pr_number,number,author,body,created_at)\0",
        b"INSERT INTO main.issues VALUES('a',1,'CAM open','catalog','alice','open',7,NULL,NULL),('a',2,'CAM closed','catalog','alice','closed',6,'alice',8),('b',2,'CAM closed','private second repo','alice','closed',5,'alice',8)\0",
        b"INSERT INTO main.issue_comments VALUES('a',1),('a',1),('b',1),('b',2)\0",
        b"INSERT INTO main.discussion_categories VALUES('a',1,'Questions','qa'),('a',2,'General','discussion')\0",
        b"INSERT INTO main.discussion_topics VALUES('a',1,1,'Pin','visible first','alice',7,1,0,1),('a',2,1,'Private title','private description','hiddenactor',8,1,1,2),('a',3,2,'Topic','General description','alice',9,0,0,NULL)\0",
        b"INSERT INTO main.discussion_replies VALUES('a',1),('b',1)\0",
        b"INSERT INTO main.pull_request_comments VALUES('a',1,1,'alice','note',1),('a',1,2,'bob','other',2),('a',2,1,'bob','private',1),('b',2,1,'alice','b only',1),('b',2,2,'bob','b only',2)\0",
    ] {
        db.control(sql).unwrap();
    }
    for (number, state) in [(1, "open"), (2, "closed"), (3, "merged")] {
        db.exec(
            b"INSERT INTO main.pull_requests VALUES('a',?1,'CAM PR','description','alice','Feature/Part','main',?2,?3,NULL,?4,5,NULL)\0",
            &[N(number), T(&"a".repeat(40)), T(&"b".repeat(40)), T(state)],
        ).unwrap();
    }
    let actor = Actor { name: "alice".into(), role: rv_ui::Role::Reader, csrf: "A".repeat(43), access: 1, visible: vec!["a".into()] };
    let choose = |path| {
        let (slug, page) = parse(path).unwrap();
        query(&db, slug, page, &actor).unwrap().unwrap()
    };

    let Data::IssueList(items, None, counts, search, _) = choose("/r/a/issues?q=CAM+author%3A%40me+is%3Aopen&sort=comments") else { panic!("issues") };
    assert_eq!(items.iter().map(|row| (row.id.get(), row.count)).collect::<Vec<_>>(), [(1, 2)]);
    assert_eq!(counts, (1, 1));
    assert_eq!(search.counts["all"], 2);

    let Data::PullList(items, None, search) = choose("/r/a/pulls?q=head%3AFeature%2FPart&sort=comments") else { panic!("pulls") };
    assert_eq!(items.iter().map(|row| (row.id.get(), row.count)).collect::<Vec<_>>(), [(1, 2), (2, 1), (3, 0)]);
    assert_eq!(search.counts["closed"], 1);
    assert_eq!(search.counts["merged"], 1);
    let pin=pr::ReviewPin::new(0,"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
    let review=pr::review_body(pin,pr::ReviewKind::Approve,"Reviewed drawing").unwrap();
    db.exec(b"UPDATE main.pull_request_comments SET body=?1 WHERE slug='b' AND number=2\0",&[T(&review)]).unwrap();
    let Data::PullList(items, None, _) = choose("/r/a/pulls?q=review%3Anone") else { panic!("no reviews") };
    assert_eq!(items.len(),3);
    db.exec(b"UPDATE main.pull_request_comments SET body=?1 WHERE slug='a' AND pr_number=1 AND number=2\0",&[T(&review)]).unwrap();
    let Data::PullList(items, None, _) = choose("/r/a/pulls?q=reviewed-by%3Abob") else { panic!("history") };
    assert_eq!(items.len(),1);
    assert_eq!(items[0].id.get(),1);
    // Without an owner journal this can show authors, but not a live verdict.
    let Data::PullList(items, None, _) = choose("/r/a/pulls?q=review%3Aapproved") else { panic!("no current proof") };
    assert!(items.is_empty());

    let Data::DiscussionList(_, items, None, None, search) = choose("/r/a/discussions") else { panic!("discussions") };
    assert_eq!(search.counts["all"], 3);
    assert_eq!(search.counts["locked"], 1);
    let hidden = items.iter().find(|row| row.hidden).unwrap();
    assert!(hidden.title.is_empty() && hidden.body.is_empty() && hidden.author.is_empty());
    let Data::DiscussionList(_, items, None, Some(category), search) = choose("/r/a/discussions?category=1&q=&sort=fewest") else { panic!("category") };
    assert_eq!(category.get(), 1);
    assert_eq!(items.iter().map(|row| (row.id.get(), row.count)).collect::<Vec<_>>(), [(1, 1)]);
    assert_eq!(search.counts["all"], 1);
}

#[test]fn actual_old029_fixture(){
 let Ok(path)=std::env::var("RV_REPO_FACTS_QA_DB")else{return};
 // Test-only isolated legacy fixture. The production path requires Fence,
 // registered repo census and current session authorization instead.
 let path=std::ffi::CString::new(path).unwrap();let mut raw=ptr::null_mut();
 assert_eq!(unsafe{sqlite3_open_v2(path.as_ptr().cast(),&mut raw,1|OPEN_NOFOLLOW,ptr::null())},SQLITE_OK);
 let db=Db(raw,Box::new(Instant::now()+Duration::from_secs(3)));
 let actor=Actor{name:"owner".into(),role:rv_ui::Role::Owner,csrf:"A".repeat(43),access:3,visible:vec!["sample".into()]};
 let facts=query(&db,"sample",Page::Issues(None,None,ListQuery::default()),&actor).unwrap().unwrap();
 let Data::IssueList(items,None,counts,..)=&facts else{panic!("list")};
 assert_eq!(counts,&(1,0));assert_eq!(items.len(),1);assert_eq!(items[0].title,"Rust <test>");
 let id=items[0].id;
 let details=query(&db,"sample",Page::Issues(Some(id),None,ListQuery::default()),&actor).unwrap().unwrap();
 let Data::IssueDetail(row,replies,None)=&details else{panic!("detail")};
 assert_eq!(&row.body,"safe issue");assert_eq!(&replies[0].body,"test comment");
 assert!(repo_pages::render(&actor,"sample",rv_ui::Locale::En,&details,repo_pages::Features::default()).unwrap().contains("test comment"));
 let facts=query(&db,"sample",Page::Discussions(None,None,None,ListQuery::default()),&actor).unwrap().unwrap();
 let Data::DiscussionList(cats,topics,None,None,_)=facts else{panic!("discussion list")};
 assert_eq!(cats.len(),1);assert_eq!(topics.len(),2);
 let t=topics.iter().find(|t|t.hidden).unwrap();assert!(t.title.is_empty()&&t.body.is_empty()&&t.author.is_empty());
 let facts=query(&db,"sample",Page::Discussions(Some(t.id),None,None,ListQuery::default()),&actor).unwrap().unwrap();
 let Data::DiscussionDetail(_,rows,None)=facts else{panic!("hidden detail")};assert!(rows.is_empty());
 let t=topics.iter().find(|t|!t.hidden).unwrap();
 let facts=query(&db,"sample",Page::Discussions(Some(t.id),None,None,ListQuery::default()),&actor).unwrap().unwrap();
 let Data::DiscussionDetail(_,rows,None)=&facts else{panic!("visible detail")};
 assert_eq!(rows.len(),2);assert!(rows[1].hidden&&rows[1].body.is_empty()&&rows[1].author.is_empty());
 let html=repo_pages::render(&actor,"sample",rv_ui::Locale::Ru,&facts,repo_pages::Features{discussions:true,..Default::default()}).unwrap();
 assert!(!html.contains("private hidden payload"));assert!(html.contains("visible answer"));
 let viewer=Actor{name:"reader".into(),role:rv_ui::Role::Reader,csrf:"B".repeat(43),access:1,visible:vec!["sample".into()]};
 assert!(query(&db,"sample",Page::Audit(None),&viewer).unwrap().is_none());
 let audit=query(&db,"sample",Page::Audit(None),&actor).unwrap().unwrap();
 let Data::Audit(rows,None)=audit else{panic!("audit")};assert_eq!(rows.len(),2);
 db.close().unwrap();
}
}

/// Narrow decoder for exact, bounded reports emitted by rv_git::prepare_read.
/// No user strings are interpreted as SQL or trusted markup.
mod git_wire{
 use super::*;
 struct Read<'a>{s:&'a[u8],i:usize}
 impl<'a> Read<'a>{
  fn new(s:&'a str)->Option<Self>{(s.len()<=1024*1024).then_some(Self{s:s.as_bytes(),i:0})}
  fn eat(&mut self,v:&[u8])->bool{if self.s[self.i..].starts_with(v){self.i+=v.len();true}else{false}}
  fn exact(&mut self,v:&[u8])->Option<()>{self.eat(v).then_some(())}
  fn end(&self)->Option<()>{(self.i==self.s.len()).then_some(())}
  fn text(&mut self,cap:usize)->Option<String>{
   self.exact(b"\"")?;let mut data=Vec::new();
   loop{
    let b=*self.s.get(self.i)?;self.i+=1;
    if b==b'"'{return String::from_utf8(data).ok()}
    if data.len()>=cap{return None}
    if b==b'\\'{
     let e=*self.s.get(self.i)?;self.i+=1;
     let value=match e{
      b'"'|b'\\'=>e,b'n'=>b'\n',b'r'=>b'\r',b't'=>b'\t',
      b'u'=>{self.exact(b"00")?;let h=|v|match v{b'0'..=b'9'=>Some(v-b'0'),b'a'..=b'f'=>Some(v-b'a'+10),_=>None};
       let v=h(*self.s.get(self.i)?)?*16+h(*self.s.get(self.i+1)?)?;self.i+=2;if v>=32{return None}v},
      _=>return None
     };data.push(value)
    }else if b<32{return None}else{data.push(b)}
   }
  }
  fn flag(&mut self)->Option<bool>{if self.eat(b"true"){Some(true)}else if self.eat(b"false"){Some(false)}else{None}}
  fn oid(&mut self)->Option<Option<String>>{if self.eat(b"null"){Some(None)}else{let v=self.text(40)?;rv_ui::code::Oid::from_git(&v)?;Some(Some(v))}}
 }
 pub(super) fn branches(s:&str)->Option<Vec<(String,String)>>{
  let mut r=Read::new(s)?;r.exact(b"{\"branches\":{")?;let mut out=vec![];
  if !r.eat(b"}"){
   loop{if out.len()>=128{return None}let name=r.text(192)?;r.exact(b":")?;let oid=r.oid()??;
    if name.is_empty()||out.last().is_some_and(|(v,_):&(String,String)|v>=&name){return None}out.push((name,oid));
    if r.eat(b"}"){break}r.exact(b",")?;
   }
  }
  r.exact(b",\"default\":\"main\"}")?;r.end()?;Some(out)
 }
 pub(super) fn tree(s:&str,want:&str,tip:Option<&str>)->Option<(Vec<CodeEntry>,bool)>{
  let mut r=Read::new(s)?;r.exact(b"{\"path\":")?;if r.text(4094)?!=want{return None}r.exact(b",\"entries\":[")?;let mut out=vec![];
  if !r.eat(b"]"){
   loop{if out.len()>=2048{return None}r.exact(b"{\"name\":")?;let name=r.text(4094)?;
    if name.is_empty()||name.contains('/')||matches!(name.as_str(),"."|".."){return None}
    r.exact(b",\"kind\":")?;let dir=match r.text(4)?.as_str(){"tree"=>true,"blob"=>false,_=>return None};
    r.exact(b",\"path\":")?;let path=r.text(4094)?;
    let expect=if want.is_empty(){name.clone()}else{format!("{want}/{name}")};
    if path!=expect||out.iter().any(|e:&CodeEntry|e.name==name){return None}r.exact(b"}")?;
    out.push(CodeEntry{name,path,dir});if r.eat(b"]"){break}r.exact(b",")?;
   }
  }
  r.exact(b",\"entries_omitted\":")?;let truncated=r.flag()?;r.exact(b",\"tip\":")?;if r.oid()?.as_deref()!=tip{return None}r.exact(b"}")?;r.end()?;Some((out,truncated))
 }
 pub(super) fn history(s:&str,tip:Option<&str>)->Option<Vec<CodeCommit>>{
  let mut r=Read::new(s)?;r.exact(b"{\"tip\":")?;if r.oid()?.as_deref()!=tip{return None};r.exact(b",\"bounded_first_parent\":true,\"commits\":[")?;let mut out=vec![];
  if !r.eat(b"]"){loop{
   if out.len()>=20{return None}r.exact(b"{\"oid\":")?;let oid=r.oid()??;r.exact(b",\"subject\":")?;let subject=r.text(1024)?;r.exact(b"}")?;
   if out.iter().any(|c:&CodeCommit|c.oid==oid){return None}out.push(CodeCommit{oid,subject});if r.eat(b"]"){break}r.exact(b",")?;
  }}
  r.exact(b"}")?;r.end()?;
  if out.first().map(|x|x.oid.as_str())!=tip{return None}Some(out)
 }
 pub(super) fn file(s:&str,want:&str,tip:&str)->Option<CodeNode>{
  let mut r=Read::new(s)?;r.exact(b"{\"path\":")?;if r.text(4094)?!=want{return None}
  r.exact(b",\"text\":")?;let text=if r.eat(b"null"){None}else{Some(r.text(128*1024)?)};
  r.exact(b",\"binary\":")?;let bin=r.flag()?;r.exact(b",\"preview_limited\":")?;let limited=r.flag()?;
  r.exact(b",\"tip\":")?;if r.oid()?.as_deref()!=Some(tip){return None}r.exact(b"}")?;r.end()?;
  match(text,bin,limited){(Some(text),false,false)=>Some(CodeNode::Text(text)),(None,true,false)=>Some(CodeNode::Binary),(None,false,true)=>Some(CodeNode::Limited),_=>None}
 }
}
pub struct CodeEntry{pub name:String,pub path:String,pub dir:bool}
pub struct CodeCommit{pub oid:String,pub subject:String}
pub enum CodeNode{Tree(Vec<CodeEntry>,bool),Text(String),Binary,Limited}
pub struct CodeFacts{pub branch:String,pub branches:Vec<(String,String)>,pub path:String,pub tip:Option<String>,pub history:Vec<CodeCommit>,pub node:CodeNode,pub readme:Option<(String,CodeNode)>}
pub(super) struct Target {pub branch:String,pub path:String,pub expected_tip:Option<String>}
impl Target {
 pub fn moved(&self,branches:&[(String,String)])->bool{
  self.expected_tip.as_ref().is_some_and(|expected| !branches.iter().any(|(b,id)|b==&self.branch&&id==expected))
 }
}
pub fn parse_code(input:&str)->Option<(&str,Target)>{
 let (p,q)=input.split_once('?').unwrap_or((input,""));
 let slug=p.strip_prefix("/r/")?;rv_ui::Slug::from_catalog(slug)?;
 Some((slug,parse_target(q)?))
}
pub(super) fn parse_target(q:&str)->Option<Target>{
 let mut branch=None;let mut path=None;let mut expected_tip=None;
 if !q.is_empty(){for a in q.split('&'){
 let (k,v)=a.split_once('=')?;
 match k{
  "branch" if branch.is_none()=>branch=Some(browser_issue::unquote(v.as_bytes(),192)?),
  "path" if path.is_none()=>path=Some(browser_issue::unquote(v.as_bytes(),4094)?),
  "expected_tip" if expected_tip.is_none()&&rv_git::hex_id(v.as_bytes())=>expected_tip=Some(v.to_owned()),
  _=>return None
 }
 }}
 if expected_tip.is_some() && branch.as_ref().is_none_or(|b|b.is_empty()){return None}
 let branch=branch.filter(|s|!s.is_empty()).unwrap_or("main".into());let path=path.unwrap_or_default();
 if !valid_path(&path)||!rv_git::valid_branch(branch.as_bytes()){return None}
 Some(Target{branch,path,expected_tip})
}
pub(super) fn valid_path(path:&str)->bool{
 path.len()<=4094 && !path.chars().any(char::is_control) && path.split('/').count()<=64 &&
 (path.is_empty() || path.split('/').all(|p| !p.is_empty() && !matches!(p,"."|"..")))
}
pub(super) fn decode_branches(json:&str)->Option<Vec<(String,String)>>{
 git_wire::branches(json)
}
pub(super) fn editor_text(repo:&git_session::Repository<'_>,branch:&str,tip:&str,path:&str)->Option<String>{
 use rv_git::json::Field::Text;
 let request=vec![("branch".into(),Text(branch.into())),("section".into(),Text("file".into())),
  ("path".into(),Text(path.into())),("expected_tip".into(),Text(tip.into()))];
 match git_wire::file(&repo.browse(&request)?,path,tip)?{
  CodeNode::Text(text) if rv_git::editable_text(&text)=>Some(text.replace("\r\n","\n")),
  _=>None,
 }
}
pub(super) fn open_pull(f:&volume::Fence,slug:&str,source:&str,target:&str)->Option<Option<Number>>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let n=db.number(b"SELECT coalesce(max(number),0) FROM main.pull_requests WHERE slug=?1 AND source=?2 AND target=?3 AND status='open'\0",
   &[T(slug),T(source),T(target)])?;
 human_auth::finish(f,db)?;
 if n==0{Some(None)}else{number(n).map(Some)}
}
pub(super) fn code_actor(f:&volume::Fence,slug:&str,d:&[u8;32])->Option<Option<Actor>>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let a=actor(&db,f,slug,d)?;human_auth::finish(f,db)?;Some(a)
}
pub(super) fn code_facts(repo:&git_session::Repository<'_>,target:Target,branches:Vec<(String,String)>)->Option<CodeFacts>{
 use rv_git::json::Field;
 if target.moved(&branches){return None}
 let Target{branch,path,..}=target;
 let tip=branches.iter().find(|(b,_)|b==&branch).map(|(_,o)|o.clone());
 if tip.is_none()&&(branch!="main"||!path.is_empty()){return None}
 let request=|section:&str,selected:&str|->Option<String>{
  let mut args=vec![("branch".into(),Field::Text(branch.clone())),("section".into(),Field::Text(section.to_owned()))];
  if !selected.is_empty(){args.push(("path".into(),Field::Text(selected.to_owned())))}
  if let Some(t)=&tip{args.push(("expected_tip".into(),Field::Text(t.clone())))}
  repo.browse(&args)
 };
 let history=git_wire::history(&request("history","")?,tip.as_deref())?;
 let node=if path.is_empty(){let (list,omitted)=git_wire::tree(&request("tree","")?,"",tip.as_deref())?;CodeNode::Tree(list,omitted)}else{
  let parent=path.rsplit_once('/').map_or("",|(v,_)|v);
  let (siblings,_)=git_wire::tree(&request("tree",parent)?,parent,tip.as_deref())?;
  let entry=siblings.iter().find(|e|e.path==path)?;
  if entry.dir{
   let (list,omitted)=git_wire::tree(&request("tree",&path)?,&path,tip.as_deref())?;CodeNode::Tree(list,omitted)
  }else{git_wire::file(&request("file",&path)?,&path,tip.as_deref()?)?}
 };
 let readme=if path.is_empty(){if let CodeNode::Tree(v,_)=&node{
  let picked=["readme.md","readme.markdown","readme.mdown","readme.txt","readme"].iter().find_map(|want|v.iter().find(|e|!e.dir&&e.name.eq_ignore_ascii_case(want)));
  if let Some(e)=picked{Some((e.path.clone(),git_wire::file(&request("file",&e.path)?,&e.path,tip.as_deref()?)?))}else{None}
 }else{None}}else{None};
 Some(CodeFacts{branch,branches,path,tip,history,node,readme})
}
#[cfg(test)]mod git_code_tests{
 use super::*;
 #[test]fn decoder_rejects_malformed(){
  let oid="1".repeat(40);
  let branches=format!(r#"{{"branches":{{"main":"{oid}"}},"default":"main"}}"#);
  assert_eq!(git_wire::branches(&branches).unwrap(),vec![("main".into(),oid.clone())]);
  assert!(git_wire::branches(&(branches.clone()+"x")).is_none());
  assert!(git_wire::branches(&format!(r#"{{"branches":{{"main":"{oid}","main":"{oid}"}},"default":"main"}}"#)).is_none());
  let tree=format!(r#"{{"path":"","entries":[{{"name":"x","kind":"blob","path":"outside"}}],"entries_omitted":false,"tip":"{oid}"}}"#);
  assert!(git_wire::tree(&tree,"",Some(&oid)).is_none());
  let f=format!(r#"{{"path":"x","text":"x","binary":true,"preview_limited":false,"tip":"{oid}"}}"#);
  assert!(git_wire::file(&f,"x",&oid).is_none());
  assert!(parse_code("/r/sample?branch=feature%2Fwork&path=src%2F%D0%B4%D0%B5%D1%82%D0%B0%D0%BB%D1%8C.rs").is_some());
  for bad in ["/r/a?path=..%2Fsecret","/r/a?path=%2Fa","/r/a?path=a&&branch=main","/r/a?branch=main&branch=dev","/r/a?unsupported=1"]{assert!(parse_code(bad).is_none())}
 }
 #[test]fn native_unborn_repository(){
  let Ok(root)=std::env::var("RV_UI_UNBORN_QA_ROOT")else{return};
  use rv_git::{ReadOp,json::Field};use std::fs::File;
  let registration=std::fs::read(std::path::Path::new(&root).join(".rv-forge-registration")).unwrap();
  let until=Instant::now()+Duration::from_secs(8);
  let hold=|op,args:&rv_git::json::Params|{
   let p=rv_git::prepare_read(File::open(&root).unwrap(),&registration,op,args,until).unwrap();
   p.finish(File::open(&root).unwrap(),&registration,until,||true).unwrap()
  };
  assert!(git_wire::branches(&hold(ReadOp::Branches,&vec![])).unwrap().is_empty());
  let args=vec![("branch".into(),Field::Text("main".into())),("section".into(),Field::Text("history".into()))];
  let h=git_wire::history(&hold(ReadOp::Browse,&args),None).unwrap();assert!(h.is_empty());
  let args=vec![("branch".into(),Field::Text("main".into())),("section".into(),Field::Text("tree".into()))];
  let (rows,omitted)=git_wire::tree(&hold(ReadOp::Browse,&args),"",None).unwrap();assert!(rows.is_empty()&&!omitted);
  let actor=Actor{name:"owner".into(),role:rv_ui::Role::Owner,csrf:"A".repeat(43),access:3,visible:vec!["new-repo".into()]};
  let view=CodeFacts{branch:"main".into(),branches:vec![],path:"".into(),tip:None,history:h,node:CodeNode::Tree(rows,omitted),readme:None};
  let html=repo_pages::render_code(&actor,"new-repo",rv_ui::Locale::En,&view,"https://repo.example.invalid",repo_pages::CodeFeatures::default()).unwrap();
  assert!(html.contains("https://repo.example.invalid/git/new-repo.git")&&html.contains("git-import-help")&&!html.contains(r#"action="/branches""#));
 }
 #[test]fn native_git_fixture_code(){
  let Ok(root)=std::env::var("RV_UI_CODE_QA_ROOT")else{return};
  use rv_git::{ReadOp,json::Field};use std::fs::File;
  let registration=std::fs::read(std::path::Path::new(&root).join(".rv-forge-registration")).unwrap();
  let until=Instant::now()+Duration::from_secs(8);
  let read=|op,args:&rv_git::json::Params|{
   let p=rv_git::prepare_read(File::open(&root).unwrap(),&registration,op,args,until).unwrap();
   p.finish(File::open(&root).unwrap(),&registration,until,||true).unwrap()
  };
  let branches=git_wire::branches(&read(ReadOp::Branches,&vec![])).unwrap();
  assert_eq!(branches.len(),2);
  let tip=branches.iter().find(|(b,_)|b=="main").unwrap().1.clone();
  let req=|section:&str,path:&str|read(ReadOp::Browse,&vec![("branch".into(),Field::Text("main".into())),("section".into(),Field::Text(section.into())),("path".into(),Field::Text(path.into())),("expected_tip".into(),Field::Text(tip.clone()))]);
  let history=git_wire::history(&req("history",""),Some(&tip)).unwrap();
  assert_eq!(&history[0].subject,"test commit");
  let (tree,false)=git_wire::tree(&req("tree",""),"",Some(&tip)).unwrap()else{panic!("tree omitted")};
  assert!(tree.iter().any(|e|e.dir&&e.name=="src"));
  let target="src/деталь.rs";let (rows,false)=git_wire::tree(&req("tree","src"),"src",Some(&tip)).unwrap()else{panic!("subtree omitted")};
  assert!(rows.iter().any(|e|!e.dir&&e.path==target));
  let f=git_wire::file(&req("file",target),target,&tip).unwrap();
  let CodeNode::Text(content)=&f else{panic!("file not text")};assert_eq!(content,"проверка <script>\n");
  assert!(git_wire::file(&req("file",target),target,&"0".repeat(40)).is_none());
  let who=Actor{name:"owner".into(),role:rv_ui::Role::Owner,csrf:"A".repeat(43),access:3,visible:vec!["sample".into()]};
  let view=CodeFacts{branch:"main".into(),branches,path:target.into(),tip:Some(tip),history,node:f,readme:None};
  let page=repo_pages::render_code(&who,"sample",rv_ui::Locale::Ru,&view,"https://repo.example.invalid",repo_pages::CodeFeatures::default()).unwrap();
  assert!(page.contains("деталь.rs")&&page.contains("проверка &lt;script&gt;")&&!page.contains("<script>"));
  assert!(!page.contains(r#"action="/branches""#)&&!page.contains("archive.zip"));
 }
}
