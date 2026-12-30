// SPDX-License-Identifier: MIT
use crate::*;
use crate::{approved_discussion::*,collab_view::*};
#[derive(Clone,Copy,PartialEq,Eq)]pub enum Kind{Discussion,Qa}
#[derive(Clone,Copy)]pub struct Category<'a>{pub number:Number,pub name:&'a str,pub kind:Kind}
#[derive(Clone,Copy)]pub struct Topic<'a>{pub number:Number,pub category:&'a str,pub kind:Kind,pub title:&'a str,pub author:&'a str,pub created:i64,pub locked:bool,pub hidden:bool,pub accepted:Option<Number>,pub count:u32,pub body:&'a str}
#[derive(Clone,Copy)]pub struct Reply<'a>{pub number:Number,pub parent:Option<Number>,pub depth:u8,pub author:&'a str,pub body:&'a str,pub created:i64,pub hidden:bool,pub mentioned:Option<&'a str>}
#[derive(Clone,Copy,Default)]pub struct Actions{pub category:bool,pub create:bool,pub reply:bool,pub nested_reply:bool,pub answer:bool,pub lock:bool,pub hide_topic:bool,pub hide_reply:bool,pub audit:bool,pub canonical:bool}
#[derive(Clone,Copy)]pub struct List<'a>{pub repo:RepoChrome<'a>,pub permission:code::Permission,pub categories:&'a[Category<'a>],pub topics:&'a[Topic<'a>],pub selected:Option<Number>,pub search:list_search::Search<'a>,pub before:Option<Number>,pub actions:Actions}
#[derive(Clone,Copy)]pub struct Detail<'a>{pub repo:RepoChrome<'a>,pub permission:code::Permission,pub topic:Topic<'a>,pub body:&'a str,pub replies:&'a[Reply<'a>],pub after:Option<Number>,pub mentions:&'a[Mention<'a>],pub actions:Actions,pub edits:EditVersions<'a>}
#[derive(Clone,Copy)]pub enum AuditAction{Locked,Unlocked,TopicHidden,ReplyHidden}
#[derive(Clone,Copy)]pub struct Audit<'a>{pub topic:Number,pub reply:Option<Number>,pub action:AuditAction,pub actor:&'a str,pub created:i64,pub reason:&'a str}
fn path_r(r:Slug<'_>,id:Option<Number>)->String{route_link(r,RepoTab::Discussions,id)}
fn form_route(slug:Slug<'_>,op:&str,actions:Actions)->String{post_path(slug,RepoTab::Discussions,op,actions.canonical)}
fn topic_title<'a>(l:Locale,t:Topic<'a>)->&'a str{if t.hidden{l.text("discussion.hidden.title")}else{t.title}}
fn kind(l:Locale,k:Kind)->String{l.tr(if k==Kind::Qa{"discussion.kind.qa"}else{"repo.discussions"})}
fn chip(s:&str)->String{fill(TCHIP_0,&[s])}
fn state(l:Locale,t:Topic<'_>)->String{
 if t.hidden{return chip(&l.tr("discussion.state.hidden"))}
 let a=if t.locked{chip(&l.tr("discussion.state.locked"))}else{String::new()};
 a+&if t.accepted.is_some(){chip(&l.tr("discussion.state.answered"))}else{String::new()}
}
fn reply_url(r:Slug<'_>,id:Number,n:Number)->String{
 let base=path_r(r,Some(id));let query=if n.get()>20{format!("?after={}",n.get()-1)}else{String::new()};
 format!("{base}{query}#discussion-reply-{n}")
}
fn pager(l:Locale,base:&str,n:Option<Number>,after:bool,cat:Option<Number>)->String{
 n.map_or_else(String::new,|n|{
  let prefix=cat.map_or_else(String::new,|v|format!("category={v}&"));
  let url=if after{format!("{base}?after={n}#discussion-replies-title")}else{format!("{base}?{prefix}before={n}")};
  fill(TPAGER_0,&[&l.tr("discussion.pager.label"),&escape(&url),&l.tr(if after{"discussion.pager.next_replies"}else{"discussion.pager.earlier"}),&icon("chevron")])
 })
}
fn lim(l:Locale,chars:&str,bytes:&str)->String{tr2(l,"discussion.field.limit",("{characters}",chars),("{bytes}",bytes))}
pub fn list(c:Chrome<'_>,s:List<'_>)->Result<String,Denial>{
 let l=c.locale;let r=s.repo.slug;if !c.visible_repos.contains(&r){return Err(Denial::UnknownRepository)}
 let base=path_r(r,None);
 let filters=std::iter::once((None,l.text("discussion.category.all"))).chain(s.categories.iter().map(|cat|(Some(cat.number),cat.name))).map(|(n,name)|{
 let url=s.search.category_link(&base,n);
 fill(TCATEGORY_FILTER_0,&[&url,if n==s.selected{r#" aria-current="page""#}else{""},&escape(name)])
 }).collect::<String>();
 let filters=fill(TCATEGORY_FILTER_1,&[&l.tr("discussion.category.label")])+&filters+"</nav>";
 let create=if s.actions.create&&write(c,s.permission)&&!s.categories.is_empty(){
 let options=s.categories.iter().map(|cat|fill(TNEW_TOPIC_0,&[&cat.number.to_string(),if Some(cat.number)==s.selected{" selected"}else{""},&escape(cat.name),&kind(l,cat.kind)])).collect::<String>();
 fill(TNEW_TOPIC_1,&[&icon("plus"),&l.tr("discussion.topic.new"),&icon("down"),&form_route(r,"create",s.actions),&fields(c,r,&[]),&l.tr("discussion.category.field"),&options,&l.tr("discussion.topic.title"),&lim(l,"120","240"),&l.tr("discussion.topic.body"),&lim(l,"1000","4096"),&l.tr("discussion.topic.create")])
 }else{String::new()};
 let category=if s.actions.category&&admin(c,s.permission){fill(TNEW_CATEGORY_0,&[if s.categories.is_empty(){" open"}else{""},&icon("plus"),&l.tr("discussion.category.new"),&icon("down"),&form_route(r,"category",s.actions),&fields(c,r,&[]),&l.tr("discussion.category.name"),&l.tr("discussion.category.type"),&l.tr("repo.discussions"),&l.tr("discussion.kind.qa"),&l.tr("discussion.category.add")])}else{String::new()};
 let rows=s.topics.iter().map(|t|{
 let who=if t.hidden||t.author.is_empty(){String::new()}else{fill(TLIST_0,&[&escape(t.author)])};
 let count=if t.hidden{String::new()}else{fill(TLIST_1,&[&l.named("discussion.reply.count","{count}",&t.count.to_string()),&icon("comment"),&t.count.to_string()])};
 fill(TLIST_2,&[&path_r(r,Some(t.number)),&t.number.to_string(),&escape(topic_title(l,*t)),&escape(t.category),&who,&timestamp(t.created),&(count+&if t.hidden{String::new()}else{list_search::tasks(l,t.body)}),&state(l,*t),&icon("chevron"),
  &if t.hidden{String::new()}else{s.search.hit(l,list_search::Section::Discussions,&path_r(r,Some(t.number)),t.number.get())}])
 }).collect::<String>();
 let audit=if s.actions.audit&&admin(c,s.permission){fill(TLIST_3,&[&(base.clone()+"/audit"),&l.tr("discussion.audit.title")])}else{String::new()};
 let toolbar=format!(r#"<div class="wb-discussion-toolbar">{filters}{audit}</div>"#);
 let listing=s.search.render(l,list_search::Results{projects:None,
  section:list_search::Section::Discussions,base:&base,category:s.selected,
  next:s.before.map(|v|u64::from(v.get())),extra:&toolbar,rows:&rows,
  empty:&empty(l,"comment","discussion.empty.topics",if s.categories.is_empty(){"discussion.empty.need_category"}else{"discussion.empty.category"}),
 });
 let body=code::header(l,r,"discussions",l.text("repo.discussions"),"","",&create,"")+&listing+&category;
 Ok(document(l,l.text("repo.discussions"),&shell(c,Active::Repos,Some(RepoChrome{active:RepoTab::Discussions,..s.repo}),&body)))
}
fn can_answer(c:Chrome<'_>,s:Detail<'_>)->bool{!s.topic.hidden&&!s.topic.locked&&s.topic.kind==Kind::Qa&&s.actions.answer&&(admin(c,s.permission)||c.session.actor.name==s.topic.author)}
fn moderation(c:Chrome<'_>,s:Detail<'_>,op:&str,key:&str,reply:Option<Number>)->String{
 if !admin(c,s.permission)||s.topic.hidden{return String::new()}
 let id=s.topic.number.to_string();let fields=if let Some(n)=reply{fields(c,s.repo.slug,&[("id",&id),("reply",&n.to_string())])}else{fields(c,s.repo.slug,&[("id",&id)])};
 let l=c.locale;let label=l.tr(key);fill(TMODERATION_0,&[&label,&form_route(s.repo.slug,op,s.actions),&fields,&l.tr("discussion.audit.reason"),&label])
}
fn answer(c:Chrome<'_>,s:Detail<'_>,reply:Option<Number>)->String{
 if !can_answer(c,s){return String::new()}
 fill(TANSWER_0,&[&form_route(s.repo.slug,"answer",s.actions),&fields(c,s.repo.slug,&[("id",&s.topic.number.to_string()),("reply",&reply.map_or_else(String::new,|n|n.to_string()))]),&c.locale.tr(if reply.is_some(){"discussion.answer.accept"}else{"discussion.answer.clear"})])
}
fn reply_form(c:Chrome<'_>,s:Detail<'_>,parent:Option<Number>)->String{
 let l=c.locale;let id=s.topic.number.to_string();let (form,controls)=if let Some(n)=parent{(format!("discussion-reply-to-{n}"),fields(c,s.repo.slug,&[("id",&id),("parent",&n.to_string())]))}else{("discussion-reply".into(),fields(c,s.repo.slug,&[("id",&id)]))};
 fill(TREPLY_FORM_0,&[&form,&form_route(s.repo.slug,"reply",s.actions),&controls,&l.tr("discussion.reply.body"),&lim(l,"1000","2048"),&mentions(l,&form,s.mentions),&l.tr("discussion.reply.post")])
}
fn reply_row(c:Chrome<'_>,s:Detail<'_>,r:Reply<'_>)->String{
 let l=c.locale;let number=r.number.to_string();let parent=r.parent.map_or_else(String::new,|n|fill(TREPLY_ROW_0,&[&escape(&reply_url(s.repo.slug,s.topic.number,n)),&l.named("discussion.reply.parent","{number}",&n.to_string())]));
 let accepted=!r.hidden&&s.topic.accepted==Some(r.number);
 let who=if !r.hidden&&!r.author.is_empty(){fill(TREPLY_ROW_2,&[&account::author(r.author)])}else{String::new()};
 let metadata=fill(TREPLY_ROW_1,&[&escape(&reply_url(s.repo.slug,s.topic.number,r.number)),&l.named("discussion.reply.id","{number}",&number),&number])+&who+&timestamp(r.created)+&parent+&if accepted{chip(&l.tr("discussion.answer.marker"))}else{String::new()}+&if r.hidden{String::new()}else{badge(l,r.mentioned)}+"</div>";
 let content=if r.hidden{fill(TREPLY_ROW_3,&[&l.tr("discussion.reply.hidden")])}else{
 let nested=if !s.topic.locked&&s.actions.reply&&s.actions.nested_reply&&r.depth<6{fill(TREPLY_ROW_4,&[&l.named("discussion.reply.nested","{number}",&number),&reply_form(c,s,Some(r.number))])}else{String::new()};
 let editing=edit(c,s.repo.slug,Edit{route:&form_route(s.repo.slug,"edit-reply",s.actions),id:s.topic.number,reply:Some(r.number),version:s.edits.reply(r.number),title:None,body:r.body,issue:false});
 let choose=if accepted{editing}else{answer(c,s,Some(r.number))+&editing};
 let hide=if s.actions.hide_reply{moderation(c,s,"hide-reply","discussion.reply.hide",Some(r.number))}else{String::new()};
 let actions=if nested.is_empty()&&choose.is_empty()&&hide.is_empty(){String::new()}else{fill(TREPLY_ROW_5,&[&nested,&choose,&hide])};
 fill(TREPLY_ROW_6,&[&comment_markdown::render(r.body,s.repo.slug,"discussions",l),&actions])};
 fill(TREPLY_ROW_7,&[&number,&r.depth.min(3).to_string(),if accepted{" discussion-accepted"}else{""},&metadata,&content])
}
pub fn detail(c:Chrome<'_>,s:Detail<'_>)->Result<String,Denial>{
 let l=c.locale;let r=s.repo.slug;if !c.visible_repos.contains(&r){return Err(Denial::UnknownRepository)}
 let t=s.topic;let title=topic_title(l,t);let base=path_r(r,Some(t.number));
 let head=code::header(l,r,"discussions",title,"",&breadcrumb(l,r,RepoTab::Discussions,t.number),&fill(TDETAIL_0,&[&state(l,t)]),"");
 let body=if t.hidden{head+&fill(TDETAIL_1,&[&l.tr("discussion.topic.hidden")])}else{
 let lock=if s.actions.lock{moderation(c,s,if t.locked{"unlock"}else{"lock"},if t.locked{"discussion.topic.unlock"}else{"discussion.topic.lock"},None)}else{String::new()};
 let hide=if s.actions.hide_topic{moderation(c,s,"hide-topic","discussion.topic.hide",None)}else{String::new()};
 let accepted=t.accepted.map_or_else(String::new,|n|fill(TDETAIL_2,&[&escape(&reply_url(r,t.number,n)),&l.named("discussion.answer.link","{number}",&n.to_string())])+&answer(c,s,None));
 let ops=if lock.is_empty()&&hide.is_empty()&&accepted.is_empty(){String::new()}else{fill(TDETAIL_3,&[&accepted,&lock,&hide])};
 let editing=edit(c,r,Edit{route:&form_route(r,"edit",s.actions),id:t.number,reply:None,version:s.edits.root,title:Some(t.title),body:s.body,issue:false});
 let rows=s.replies.iter().map(|r|reply_row(c,s,*r)).collect::<String>();
 let previous=list_search::Section::Discussions.earlier(l,&base,s.replies.first().map(|v|v.number));
 let listing=if rows.is_empty(){empty(l,"comment","discussion.empty.replies","discussion.empty.reply_hint")}else{format!(r#"{previous}<ol class="comment-list">{rows}</ol>"#)};
 let form=if !t.locked&&s.actions.reply{reply_form(c,s,None)}else{String::new()};
 head+&fill(TDETAIL_4,&[&l.tr("discussion.topic.heading"),&chip(&kind(l,t.kind)),&escape(t.category),&account::author(t.author),&timestamp(t.created),&comment_markdown::render(s.body,r,"discussions",l),&(ops+&editing),&l.tr("discussion.reply.heading"),&t.count.to_string(),&listing,&pager(l,&base,s.after,true,None),&form])};
 Ok(document(l,title,&shell_at(c,Active::Repos,Some(RepoChrome{active:RepoTab::Discussions,detail:true,..s.repo}),&body,Some(&base))))
}
pub fn audit(c:Chrome<'_>,r:RepoChrome<'_>,p:code::Permission,entries:&[Audit<'_>],before:Option<Number>)->Result<String,Denial>{
 if !admin(c,p){return Err(Denial::NotOwner)}
 let l=c.locale;let slug=r.slug;if !c.visible_repos.contains(&slug){return Err(Denial::UnknownRepository)}
 let base=path_r(slug,None);
 let rows=entries.iter().map(|x|{
 let link=x.reply.map_or_else(||path_r(slug,Some(x.topic)),|n|reply_url(slug,x.topic,n));
 let copy=match x.action{AuditAction::Locked=>"discussion.audit.locked",AuditAction::Unlocked=>"discussion.audit.unlocked",AuditAction::TopicHidden=>"discussion.hidden.title",AuditAction::ReplyHidden=>"discussion.audit.reply_hidden"};
 let reason=if x.reason.is_empty(){String::new()}else{fill(TAUDIT_0,&[&escape(x.reason)])};
 fill(TAUDIT_1,&[&escape(&link),&l.named("discussion.audit.topic","{number}",&x.topic.to_string()),&l.tr(copy),&escape(x.actor),&timestamp(x.created),&reason])
 }).collect::<String>();
 let listing=if rows.is_empty(){empty(l,"comment","discussion.empty.audit","discussion.empty.audit_hint")}else{format!(r#"<ol class="comment-list">{rows}</ol>"#)};
 let back=fill(TAUDIT_2,&[&base,&l.tr("discussion.audit.back")]);let title=l.text("discussion.audit.title");let audit_path=base+"/audit";
 let body=code::header(l,slug,"discussions",title,"","",&back,"")+&fill(TAUDIT_3,&[&l.tr("discussion.audit.label"),&listing,&pager(l,&audit_path,before,false,None)]);
 Ok(document(l,title,&shell_at(c,Active::Repos,Some(RepoChrome{active:RepoTab::Discussions,detail:false,..r}),&body,Some(&audit_path))))
}
