// SPDX-License-Identifier: MIT
use crate::*;
use crate::{approved_issue::*,collab_view::*};
#[derive(Clone,Copy,PartialEq,Eq)]pub enum State{Open,Closed}
#[derive(Clone,Copy)]pub struct Issue<'a>{pub number:Number,pub title:&'a str,pub author:&'a str,pub created:i64,pub status:State,pub comment_count:u32,pub body:&'a str}
#[derive(Clone,Copy)]pub struct Comment<'a>{pub number:Number,pub author:&'a str,pub created:i64,pub body:&'a str,pub mentioned:Option<&'a str>}
#[derive(Clone,Copy,Default)]pub struct Actions{pub create:bool,pub close:bool,pub reopen:bool,pub comment:bool,pub canonical:bool,pub projects:bool}
#[derive(Clone,Copy)]pub struct List<'a>{pub repo:RepoChrome<'a>,pub permission:code::Permission,pub issues:&'a[Issue<'a>],pub search:list_search::Search<'a>,pub before:Option<Number>,pub actions:Actions}
#[derive(Clone,Copy)]pub struct Detail<'a>{pub repo:RepoChrome<'a>,pub permission:code::Permission,pub issue:Issue<'a>,pub body:&'a str,pub closed:Option<(&'a str,i64)>,pub comments:&'a[Comment<'a>],pub after:Option<Number>,pub mentions:&'a[Mention<'a>],pub actions:Actions,pub edits:EditVersions<'a>}
fn status(s:State)->(&'static str,&'static str){match s{State::Open=>("open","issue.state.open"),State::Closed=>("closed","issue.state.closed")}}
fn chip(l:Locale,s:State,detail:bool)->String{let (k,key)=status(s);fill(TSTATE_0,&[k,if detail{r#" id="issue-state""#}else{""},&l.tr(key)])}
fn pager(l:Locale,r:Slug<'_>,id:Option<Number>,n:Option<Number>)->String{
 n.map_or_else(String::new,|n|{
  let sub=if id.is_some(){format!("?after={n}#issue-comments-title")}else{format!("?before={n}")};
  fill(TPAGER_0,&[&l.tr(if id.is_some(){"issue.pager.comments"}else{"issue.pager.issues"}),&escape(&(route_link(r,RepoTab::Issues,id)+&sub)),&l.tr(if id.is_some(){"issue.pager.newer_comments"}else{"issue.pager.older_issues"}),&icon("chevron")])
 })
}
fn limit(l:Locale,ch:&str,bytes:&str)->String{tr2(l,"issue.form.limit",("{chars}",ch),("{bytes}",bytes))}
fn projects(l:Locale,r:Slug<'_>,issue:Option<Number>,enabled:bool)->String{
 if !enabled{return String::new()}
 let query=issue.map_or_else(String::new,|id|format!("?issue={id}"));
 format!(r#"<a class="button button-neutral" href="{}/projects{query}">{}</a>"#,r.url(),l.tr(if issue.is_some(){"issue.projects.detail"}else{"issue.projects.list"}))
}
pub fn list(c:Chrome<'_>,s:List<'_>)->Result<String,Denial>{
 list_with_projects(c,s,None)
}
pub fn list_with_projects(c:Chrome<'_>,s:List<'_>,project_list:Option<&issue_projects::Listing>)->Result<String,Denial>{
 let l=c.locale;let r=s.repo.slug;if !c.visible_repos.contains(&r){return Err(Denial::UnknownRepository)}
 let base=route_link(r,RepoTab::Issues,None);
 let rows=s.issues.iter().map(|p|{
  let title=if p.title.is_empty(){l.text("issue.list.untitled")}else{p.title};
  let author=if p.author.is_empty(){String::new()}else{fill(TISSUE_LIST_0,&[&escape(p.author)])};
  let t=timestamp(p.created);let when=if t.is_empty(){t}else{fill(TISSUE_LIST_1,&[&t])};
  let n=p.comment_count.to_string();let cnt=if p.comment_count>0{fill(TISSUE_LIST_2,&[&l.named("issue.list.comment_count","{count}",&n),&icon("comment"),&n])}else{String::new()};
  fill(TISSUE_LIST_3,&[status(p.status).0,&route_link(r,RepoTab::Issues,Some(p.number)),&icon(if p.status==State::Closed{"done"}else{"issue"}),&escape(title),&p.number.to_string(),&author,&when,&(cnt+&list_search::tasks(l,p.body)),&chip(l,p.status,false),&icon("chevron"),
    &(project_list.map_or_else(String::new,|m|m.badges(l,&base,s.search.q,s.search.sort,p.number))
      +&s.search.hit(l,list_search::Section::Issues,&route_link(r,RepoTab::Issues,Some(p.number)),p.number.get()))])
 }).collect::<String>();
 let listing=s.search.render(l,list_search::Results{
  section:list_search::Section::Issues,base:&base,category:None,projects:project_list,
  next:s.before.map(|v|u64::from(v.get())),extra:"",rows:&rows,
  empty:&empty(l,"issue","issue.list.empty","issue.list.empty_hint"),
 });
 let create=if s.actions.create&&write(c,s.permission){fill(TCREATE_0,&["",&icon("plus"),&l.tr("issue.create.heading"),&icon("down"),&post_path(r,RepoTab::Issues,"create",s.actions.canonical),&csrf(c.session.csrf),r.0,
 &l.tr("issue.create.title"),"120",&limit(l,"120","240"),&l.tr("issue.create.description"),"1000",&limit(l,"1000","4096"),&l.tr("issue.create.submit")])}else{String::new()};
 let actions=create+&projects(l,r,None,s.actions.projects);
 let body=code::header(l,r,"issues",l.text("repo.issues"),"","",&actions,"")+&listing;
 Ok(document(l,l.text("repo.issues"),&shell(c,Active::Repos,Some(RepoChrome{active:RepoTab::Issues,..s.repo}),&body)))
}
pub fn detail(c:Chrome<'_>,s:Detail<'_>)->Result<String,Denial>{
 detail_with_projects(c,s,"")
}
/// `projects` is markup from the native, session-scoped project renderer.
pub fn detail_with_projects(c:Chrome<'_>,s:Detail<'_>,projects:&str)->Result<String,Denial>{
 let l=c.locale;let r=s.repo.slug;if !c.visible_repos.contains(&r){return Err(Denial::UnknownRepository)}
 let p=s.issue;let id=p.number.to_string();let title=if p.title.is_empty(){l.text("repo.issue")}else{p.title};
 let base=route_link(r,RepoTab::Issues,Some(p.number));
 let rows=s.comments.iter().map(|q|{
  let (attrs,link)=list_search::Section::Issues.comment_link(l,&base,q.number);
  let editing=edit(c,r,Edit{route:&post_path(r,RepoTab::Issues,"edit-comment",true),id:p.number,reply:Some(q.number),version:s.edits.reply(q.number),title:None,body:q.body,issue:true});
  fill(TCOMMENTS_0,&[&attrs,&link,&account::author(if q.author.is_empty(){l.text("issue.author.unknown")}else{q.author}),
   &timestamp(q.created),&badge(l,q.mentioned),&comment_markdown::render(q.body,r,"issues",l),&editing])
 }).collect::<String>();
 let previous=list_search::Section::Issues.earlier(l,&base,s.comments.first().map(|v|v.number));
 let listing=if rows.is_empty(){empty(l,"comment","issue.comments.empty","issue.comments.empty_hint")}else{format!(r#"{previous}<ol class="comment-list">{rows}</ol>"#)};
 let form=if s.actions.comment&&p.status==State::Open{fill(TCOMMENTS_1,&[&post_path(r,RepoTab::Issues,"comment",s.actions.canonical),&csrf(c.session.csrf),r.0,&id,&l.tr("issue.comments.label"),"1000",&limit(l,"1000","2048"),&mentions(l,"agent-mention",s.mentions),&l.tr("issue.comments.submit")])}else{String::new()};
 let comments=fill(TCOMMENTS_2,&[&l.tr("issue.comments.heading"),&listing,&pager(l,r,Some(p.number),s.after),&form]);
 let action=if write(c,s.permission)&&match p.status{State::Open=>s.actions.close,State::Closed=>s.actions.reopen}{
 let op=if p.status==State::Open{"close"}else{"reopen"};
 fill(TACTION_0,&[op,&post_path(r,RepoTab::Issues,op,s.actions.canonical),&csrf(c.session.csrf),r.0,&id,&l.tr(&format!("issue.action.{op}"))])}else{String::new()};
 let metadata=fill(TISSUE_DETAIL_0,&[&account::author(if p.author.is_empty(){l.text("issue.author.unknown")}else{p.author}),&timestamp(p.created)]);
 let copy=if s.body.is_empty(){fill(TISSUE_DETAIL_2,&[&l.tr("issue.detail.no_description")])}else{fill(TISSUE_DETAIL_1,&[&comment_markdown::render(s.body,r,"issues",l)])};
 let editing=edit(c,r,Edit{route:&post_path(r,RepoTab::Issues,"edit",true),id:p.number,reply:None,version:s.edits.root,title:Some(p.title),body:s.body,issue:true});
 let done=if p.status==State::Closed{s.closed.map_or_else(String::new,|(name,t)|fill(TISSUE_DETAIL_3,&[&l.named("issue.detail.closed_by","{author}",name),&timestamp(t)]))}else{String::new()};
 let body=code::header(l,r,"issues",title,"",&breadcrumb(l,r,RepoTab::Issues,p.number),&chip(l,p.status,true),"")
 +&anchored(l,&[("issue-description-title","issue.create.description"),("issue-comments-title","issue.comments.heading")])
 +&fill(TISSUE_DETAIL_4,&[&l.tr("issue.create.description"),&metadata,&(copy+&editing),&done,&(action+&self::projects(l,r,Some(p.number),s.actions.projects&&projects.is_empty()))])+projects+&comments+"</div>";
 Ok(document(l,title,&shell_at(c,Active::Repos,Some(RepoChrome{active:RepoTab::Issues,detail:true,..s.repo}),&body,Some(&route_link(r,RepoTab::Issues,Some(p.number))))))
}
