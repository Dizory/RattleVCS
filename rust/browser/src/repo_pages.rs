// SPDX-License-Identifier: MIT
//! Canonical scoped views. The binary's router still owns method, Host,
//! Origin, Sec-Fetch and framing checks. Actions are default-off until their
//! actual canonical POST route is wired; no mock mutation path.
use super::*;
use repo_facts as facts;
use rv_ui::{self as ui,code,issue,discussion,pr,reactions};

#[derive(Clone,Copy,Default)]
pub struct Features{
 pub issue_actions:issue::Actions,
 pub discussion_actions:discussion::Actions,
 pub collaboration:bool,
 pub issue_projects:bool,
 pub pr_actions:pr::Actions,
 pub merge_conflict:bool,
 pub update_conflict:bool,
 pub large:bool,
 pub large_pr:bool,
 pub discussions:bool,
 pub search:bool,
 pub peer_read:bool,
}
impl Features{
 pub fn archived(&mut self){
  self.discussion_actions.audit|=self.collaboration;
  self.collaboration=false;
  self.issue_projects=false;
  self.pr_actions=pr::Actions::default();
 }
}
fn permission(v:u8)->Option<code::Permission>{match v{1=>Some(code::Permission::Viewer),2=>Some(code::Permission::Contributor),3=>Some(code::Permission::Owner),_=>None}}
fn issue(v:&facts::Issue)->issue::Issue<'_>{issue::Issue{number:v.id,title:&v.title,author:&v.author,created:v.created,status:v.state,comment_count:v.count,body:&v.body}}
fn topic(v:&facts::Topic)->discussion::Topic<'_>{discussion::Topic{number:v.id,category:&v.category,kind:v.kind,title:&v.title,author:&v.author,created:v.created,locked:v.locked,hidden:v.hidden,accepted:v.accepted,count:v.count,body:&v.body}}
pub(super) fn pull_comment(x:&facts::Comment)->pr::Comment<'_>{pr::Comment{number:x.id,author:&x.author,created:x.created,body:&x.body}}
pub(super) fn pull(v:&facts::Pull)->pr::Pull<'_>{pr::Pull{id:u64::from(v.id.get()).try_into().expect("nonzero"),author:&v.author,created:v.created,title:&v.title,source:&v.source,target:&v.target,state:v.state,draft:v.draft,body:&v.body,comment_count:v.count,reviews:v.reviews.as_ref()}}
fn list_search(v:&facts::ListSearch)->ui::list_search::Search<'_>{
 ui::list_search::Search{
  q:&v.q,sort:&v.sort,state:&v.state,counts:&v.counts,state_q:&v.state_q,mine_q:v.mine_q.as_deref(),
  mine:v.mine,review_q:&v.review_q,has_previous:v.has_previous,prev_before:v.prev_before,comment_hits:&v.comment_hits,comment_marks:&v.comment_marks,
 }
}
pub(super) fn render(a:&facts::Actor,slug:&str,loc:ui::Locale,data:&facts::Data,features:Features)->Option<String>{
 render_with_review(a,slug,loc,data,features,pr::Compare::default(),None)
}
#[derive(Default)]
struct Metadata<'a>{projects:&'a str,reactions:Option<&'a [reactions::Tally]>}
pub(super) fn render_with_review(a:&facts::Actor,slug:&str,loc:ui::Locale,data:&facts::Data,features:Features,comparison:pr::Compare<'_>,reactions:Option<&[reactions::Tally]>)->Option<String>{
 render_scoped(a,slug,loc,data,features,comparison,Metadata{reactions,..Default::default()})
}
fn render_scoped(a:&facts::Actor,slug:&str,loc:ui::Locale,data:&facts::Data,features:Features,comparison:pr::Compare<'_>,metadata:Metadata<'_>)->Option<String>{
 use facts::Data::*;
 let permitted=permission(a.access)?;
 let visible:Vec<_>=a.visible.iter().map(|s|ui::Slug::from_catalog(s)).collect::<Option<_>>()?;
 let csrf=ui::Csrf::from_session(&a.csrf)?;
 let slug=ui::Slug::from_catalog(slug)?;
 let c=ui::Chrome{locale:loc,diff_layout:Default::default(),session:ui::Session{actor:ui::Account{name:&a.name,role:a.role},csrf},visible_repos:&visible,query:"",notice:None};
 let r=ui::RepoChrome{slug,active:ui::RepoTab::Code,features:ui::RepoFeatures{search:features.search,compare:!features.peer_read&&!features.large,discussions:features.discussions,large:features.large,large_pr:features.large_pr,large_tags:false,admin:!features.peer_read&&a.access==3&&a.role==ui::Role::Owner},detail:false,branch:None};
 let issue_actions=if features.collaboration{
  issue::Actions{create:true,close:true,reopen:true,comment:true,canonical:true,projects:features.issue_projects}
 }else{features.issue_actions};
 let discussion_actions=if features.collaboration{
  discussion::Actions{category:true,create:true,reply:true,nested_reply:true,answer:true,lock:true,hide_topic:true,hide_reply:true,audit:true,canonical:true}
 }else{features.discussion_actions};
 let can_edit=|author:&str|features.collaboration&&(a.access==3||author==a.name);
 use repo_collaboration::edit_version;
 use ui::collab_view::EditVersions;
 match data{
 IssueList(rows,before,_,search,project_list)=>{
 let v:Vec<_>=rows.iter().map(issue).collect();
 issue::list_with_projects(c,issue::List{repo:r,permission:permitted,issues:&v,search:list_search(search),before:*before,actions:issue_actions},project_list.as_ref()).ok()
 },
 IssueDetail(row,comments,after)=>{
 let v:Vec<_>=comments.iter().map(|x|issue::Comment{number:x.id,author:&x.author,body:&x.body,created:x.created,mentioned:None}).collect();
 let root=if can_edit(&row.author){Some(edit_version(&row.title,&row.body)?)}else{None};
 let replies=comments.iter().filter(|x|can_edit(&x.author)).map(|x|Some((x.id,edit_version("",&x.body)?))).collect::<Option<Vec<_>>>()?;
 let edits=EditVersions{root:root.as_deref(),replies:&replies};
 let votes=metadata.reactions.map_or_else(String::new,|t|reactions::render(c,slug,reactions::Kind::Issue,row.id.get(),t,features.collaboration));
 issue::detail_with_metadata(c,issue::Detail{repo:r,permission:permitted,issue:issue(row),body:&row.body,closed:row.closed.as_ref().map(|(n,t)|(n.as_str(),*t)),comments:&v,after:*after,mentions:&[],actions:issue_actions,edits},metadata.projects,&votes).ok()
 },
 DiscussionList(cats,topics,before,selected,search) if features.discussions=>{
 let cats:Vec<_>=cats.iter().map(|x|discussion::Category{number:x.id,name:&x.name,kind:x.kind}).collect();
 let topics:Vec<_>=topics.iter().map(topic).collect();
 discussion::list(c,discussion::List{repo:r,permission:permitted,categories:&cats,topics:&topics,selected:*selected,search:list_search(search),before:*before,actions:discussion_actions}).ok()
 },
 DiscussionDetail(t,replies,after) if features.discussions=>{
 let rows:Vec<_>=replies.iter().map(|x|discussion::Reply{number:x.id,parent:x.parent,depth:x.depth,author:&x.author,body:&x.body,created:x.created,hidden:x.hidden,mentioned:None}).collect();
 let unlocked=!t.hidden&&(!t.locked||a.access==3);
 let root=if unlocked&&can_edit(&t.author){Some(edit_version(&t.title,&t.body)?)}else{None};
 let replies=replies.iter().filter(|x|unlocked&&!x.hidden&&can_edit(&x.author)).map(|x|Some((x.id,edit_version("",&x.body)?))).collect::<Option<Vec<_>>>()?;
 let edits=EditVersions{root:root.as_deref(),replies:&replies};
 discussion::detail(c,discussion::Detail{repo:r,permission:permitted,topic:topic(t),body:&t.body,replies:&rows,after:*after,mentions:&[],actions:discussion_actions,edits}).ok()
 },
 Audit(rows,before) if features.discussions&&discussion_actions.audit=>{
 let v:Vec<_>=rows.iter().map(|x|discussion::Audit{topic:x.topic,reply:x.reply,action:x.action,actor:&x.actor,created:x.created,reason:&x.reason}).collect();
 discussion::audit(c,r,permitted,&v,*before).ok()
 },
 PullList(rows,before,search)=>{
 let v:Vec<_>=rows.iter().map(pull).collect();let convert=before.map(|n|u64::from(n.get()).try_into().expect("nonzero"));
 let actions=pr::Actions{create:false,..features.pr_actions}; // branch enumeration not available from SQL
 pr::list(c,pr::PullList{repo:r,permission:permitted,branches:&[],pulls:&v,search:list_search(search),before:convert,truncated:convert.is_some(),actions}).ok()
 },
 PullDetail(row,comments,after)=>{
 let v:Vec<_>=comments.iter().map(pull_comment).collect();
 let src=code::Oid::from_git(&row.src)?;let dst=code::Oid::from_git(&row.dst)?;
 let merged=match &row.merged{Some(s)=>Some(code::Oid::from_git(s)?),None=>None};
 let merge=features.pr_actions.merge&&!row.draft&&!features.large&&!features.peer_read&&!features.merge_conflict;
 let actions=pr::Actions{merge,..features.pr_actions};
 let comparison=pr::Compare{merge_conflict:features.merge_conflict,update_conflict:features.update_conflict,reviewers:&row.candidates,..comparison};
 let votes=metadata.reactions.map_or_else(String::new,|t|reactions::render(c,slug,reactions::Kind::Pull,row.id.get(),t,features.collaboration));
 pr::review_with_reactions(c,pr::PullDetail{repo:r,permission:permitted,pull:pull(row),source_oid:Some(src),target_oid:Some(dst),merged_oid:merged,merged_by:row.merged_by.as_deref(),description:&row.body,
 publication:row.publication,comparison,comments:&v,comments_truncated:false,after:after.map(|id|u64::from(id.get()).try_into().expect("nonzero")),actions},&votes).ok()
 },_=>None}
}

pub fn page(f:&volume::Fence,path:&str,cookies:&[&str],mut features:Features)->Reply{
 let (path,revision,after)=match owned_fd::review_path(path){
  Some((base,n,after)) if !features.peer_read&&!features.large=>(base,Some(n),after),
  Some(_)=>return not_found(),None=>(path,None,None),
 };
 let Some((slug,mut selection))=facts::parse(path)else{return not_found()};
 if let (Some(n),facts::Page::Pulls(Some(_),cursor,_))=(after,&mut selection){
  *cursor=std::num::NonZeroU32::new(n);
 }
 if matches!(selection,facts::Page::Discussions(..)|facts::Page::Audit(..))&&!features.discussions{return not_found()}
 let l=browser_discussion::locale(cookies);
 let loc=if l.ru{ui::Locale::Ru}else{ui::Locale::En};
 let d=match human_auth::cookie(cookies){Some(Some(v))=>v,Some(None)=>return not_found(),None=>return bad_head()};
 if !features.peer_read&&!features.large&&slug==f.slug&&matches!(selection,facts::Page::Pulls(Some(_),..)){
  return repo_pull_review::page(f,slug,&d,selection,loc,features,revision)
 }
 if revision.is_some(){return not_found()}
 // This only runs with the existing approved enclosure. In hot profiles
 // hold the owner's real gate until after final authorization.
 let Some(h)=f.maintenance()else{return unavailable()};
 let Some(_gate)=h.hot_gate()else{return unavailable()};
 let (actor,data)=match facts::read(f,slug,selection,&d){Some(Some(v))=>v,Some(None)=>return not_found(),None=>return unavailable()};
 let Some(archive)=workspace::repository_archive::read(f,slug)else{return unavailable()};
 if archive.archived{features.archived();}
 let page=match &data{
  facts::Data::IssueDetail(row,..) if h.is_hot()&&!features.large=>{
   let Some(panel)=workspace::issue_project_panel(f,slug,&d,&actor,l,row,features.issue_projects)else{return unavailable()};
   let Some(votes)=workspace::reaction_tallies(f,slug,&d,&actor,reactions::Kind::Issue,row.id.get())else{return unavailable()};
   render_scoped(&actor,slug,loc,&data,features,pr::Compare::default(),Metadata{projects:&panel,reactions:Some(&votes)})
  },
  facts::Data::PullDetail(row,..) if h.is_hot()&&!features.large=>{
   let Some(votes)=workspace::reaction_tallies(f,slug,&d,&actor,reactions::Kind::Pull,row.id.get())else{return unavailable()};
   render_with_review(&actor,slug,loc,&data,features,pr::Compare::default(),Some(&votes))
  },
  _=>render(&actor,slug,loc,&data,features),
 };
 let Some(page)=page else{return not_found()};
 if page.len()>512*1024{return unavailable()}
 match facts::authorized(f,slug,&d,&actor){Some(true)=>(200,page),Some(false)=>not_found(),None=>unavailable()}
}

/// Feature flags belong to the owning router only.
#[derive(Clone,Copy,Default)]
pub struct CodeFeatures<'a>{pub lfs:bool,pub branch_create:bool,pub branch_delete:bool,pub archive:bool,pub archived:bool,pub discussions:bool,pub search:bool,pub peer_read:bool,pub fork_create:bool,pub fork_parent:Option<&'a str>,pub fork_review:bool,pub file_edit:bool,pub catalogue:Option<&'a workspace::repository_catalog::Card>}
pub(super) fn render_code(a:&facts::Actor,slug:&str,loc:ui::Locale,f:&facts::CodeFacts,origin:&str,flags:CodeFeatures<'_>)->Option<String>{
 let permission=if flags.archived {code::Permission::Viewer}else{permission(a.access)?};
 let visible:Vec<_>=a.visible.iter().map(|s|ui::Slug::from_catalog(s)).collect::<Option<_>>()?;
 let csrf=ui::Csrf::from_session(&a.csrf)?;
 let slug=ui::Slug::from_catalog(slug)?;
 let c=ui::Chrome{locale:loc,diff_layout:Default::default(),session:ui::Session{actor:ui::Account{name:&a.name,role:a.role},csrf},visible_repos:&visible,query:"",notice:None};
 let r=ui::RepoChrome{slug,active:ui::RepoTab::Code,features:ui::RepoFeatures{search:flags.search,compare:!flags.peer_read,discussions:flags.discussions,admin:!flags.peer_read&&a.access==3&&a.role==ui::Role::Owner,..Default::default()},detail:false,branch:Some(&f.branch)};
 let branches:Vec<_>=f.branches.iter().map(|(b,_)|b.as_str()).collect();
 let committed:Vec<_>=f.history.iter().map(|v|Some(code::Commit{oid:code::Oid::from_git(&v.oid)?,subject:&v.subject})).collect::<Option<_>>()?;
 let tip=match &f.tip{Some(o)=>Some(code::Oid::from_git(o)?),None=>None};
 let entries=match &f.node{facts::CodeNode::Tree(v,_)=>v.iter().map(|e|code::Entry{name:&e.name,path:&e.path,directory:e.dir}).collect(),_=>vec![]};
 let node=match &f.node{facts::CodeNode::Tree(_,omitted)=>code::Node::Tree{entries:&entries,omitted:*omitted},facts::CodeNode::Text(s)=>code::Node::Text(s),facts::CodeNode::Binary=>code::Node::Binary,facts::CodeNode::Limited=>code::Node::Limited};
 let readme=if f.path.is_empty()&&f.tip.is_some(){match &f.readme{
 Some((path,node))=>code::ReadmeStatus::Existing(code::Readme{path,preview:match node{facts::CodeNode::Text(s)=>code::Node::Text(s),facts::CodeNode::Binary=>code::Node::Binary,facts::CodeNode::Limited=>code::Node::Limited,_=>return None}}),
 None=>code::ReadmeStatus::Missing,
 }}else{code::ReadmeStatus::Hidden};
 let editor=if flags.file_edit&&a.access>=2&&!flags.archived{match &f.node{
  facts::CodeNode::Tree(..)=>code::EditorLinks::Create,
  facts::CodeNode::Text(text) if rv_git::editable_text(text)&&rv_git::valid_edit_path(&f.path)=>code::EditorLinks::File,
  _=>code::EditorLinks::None,
 }}else{code::EditorLinks::None};
 code::render_with_ssh(c,code::Code{repo:r,permission,branch:&f.branch,branches:&branches,path:&f.path,node,commits:&committed,tip,readme,tags:None,
 actions:code::Actions{named_branches:flags.branch_create,delete_branch:flags.branch_delete,lfs:flags.lfs,archive:flags.archive,commit_details:!flags.peer_read},canonical_origin:Some(origin)},
 code::ForkLinks{create:flags.fork_create&&a.access==3&&tip.is_some(),parent:flags.fork_parent.and_then(ui::Slug::from_catalog),
  sync:a.access>=2&&!flags.archived,review:flags.fork_review},editor,flags.archived,flags.catalogue.map(|c|c.view()),crate::workspace::ssh_account::port()).ok()
}
pub(super) const MAX_CODE_PAGE:usize=1024*1024;
pub fn code_page(f:&volume::Fence,path:&str,cookies:&[&str],flags:CodeFeatures<'_>)->Reply{
 let Some((slug,target))=facts::parse_code(path)else{return bad_view()};
 let l=browser_discussion::locale(cookies);
 let loc=if l.ru{ui::Locale::Ru}else{ui::Locale::En};
 let d=match human_auth::cookie(cookies){Some(Some(v))=>v,Some(None)=>return not_found(),None=>return bad_head()};
 let repo=match git_session::Repository::open(f,slug,&d,Duration::from_secs(4)){
  Ok(repo)=>repo,Err(rv_git::ReadError::Denied)=>return not_found(),Err(_)=>return unavailable(),
 };
 let Ok(branches)=repo.branches()else{return unavailable()};
 if target.moved(&branches){return answer(409,l.t("Ветка изменилась. Откройте поиск заново.","The branch moved. Reopen search."))}
 let Some(view)=facts::code_facts(&repo,target,branches)else{return unavailable()};
 let catalogue=if view.path.is_empty()&&f.maintenance().is_some_and(|h|h.active_member(slug)){
  let Some(value)=workspace::repository_catalog::load(f,slug,&repo.actor.name)else{return unavailable()};
  Some(value)
 }else{None};
 let archived=if let Some(value)=&catalogue{value.archived}else{
  let Some(archive)=workspace::repository_archive::read(f,slug)else{return unavailable()};
  archive.archived
 };
 let fork_parent=f.maintenance().and_then(|h|h.fork_parent(slug,&repo.actor.visible));
 let fork_review=repo.actor.access>=2&&fork_parent.is_some_and(|parent|
  f.maintenance().is_some_and(|h|h.anchor==parent&&h.pr_open())&&maintenance_pages::access(f,parent,cookies).flatten().is_some_and(|access|access>=2));
 let Some(body)=render_code(&repo.actor,slug,loc,&view,&f.origin,CodeFeatures{fork_parent,fork_review,archived,catalogue:catalogue.as_ref(),..flags})else{return unavailable()};
 if body.len()>MAX_CODE_PAGE{return unavailable()}
 match repo.authorized(){Some(true)=>(200,body),Some(false)=>not_found(),None=>unavailable()}
}

/// Checked fallback only for cold, independently registered, pristine
/// unborn repositories created via the existing factory. Never used for a
/// branch/path query, Large Git, unreadable config or a failed ref read.
pub(super) fn known_cold_empty(f:&volume::Fence,slug:&str,cookies:&[&str])->bool{
 (||{
   let h=f.maintenance()?;if h.is_hot(){return None}
   let d=human_auth::cookie(cookies)??;
   let a=facts::code_actor(f,slug,&d)??;
   let dir=copy_lease::dir(&h.repos,&format!("{slug}.git"))?;
   let reg=copy_lease::read(&dir,".rv-forge-registration",128)?;
   let raw=std::str::from_utf8(&reg).ok()?;
   if !reg.strip_prefix(format!("{slug}:").as_bytes()).is_some_and(copy_lease::code){return None}
   repo_create::tree(&dir,raw,true)?;
   facts::authorized(f,slug,&d,&a)?.then_some(())
 })().is_some()
}
