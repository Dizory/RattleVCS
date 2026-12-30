// SPDX-License-Identifier: MIT
use crate::*;
pub type Number=std::num::NonZeroU32;
#[derive(Clone,Copy)] pub enum Audience{Api,Mcp}
#[derive(Clone,Copy)] pub struct Mention<'a>{pub id:&'a str,pub alias:&'a str,pub audience:Audience}
pub(super) fn mentions(l:Locale,key:&str,v:&[Mention<'_>])->String{
 let options=v.iter().map(|r|format!(r#"<option value="{}">{} · {}</option>"#,escape(r.id),escape(r.alias),match r.audience{Audience::Api=>"Forge API",Audience::Mcp=>"Forge MCP"})).collect::<String>();
 if options.is_empty(){return options}
 let id=escape(&format!("{key}-help"));
 format!(r#"<div class="pr-wide"><label>{}<select name="mention_agent" aria-describedby="{id}"><option value="">{}</option>{options}</select></label><small id="{id}">{}</small></div>"#,l.tr("issue.mention.picker"),l.tr("issue.mention.none"),l.tr("issue.mention.help"))
}
pub(super) fn badge(l:Locale,name:Option<&str>)->String{name.filter(|s|!s.is_empty()).map_or_else(String::new,|name|format!(r#"<span class="state-chip">{}</span>"#,l.named("issue.mention.badge","{agent}",name)))}
pub(super) fn tr2(l:Locale,key:&str,a:(&str,&str),b:(&str,&str))->String{escape(&l.text(key).replace(a.0,a.1).replace(b.0,b.1))}
pub(super) fn timestamp(t:i64)->String{stamp(t).map_or_else(String::new,|(iso,label)|format!(r#"<time datetime="{iso}">{label} UTC</time>"#))}
pub(super) fn route_link(slug:Slug<'_>,tab:RepoTab,id:Option<Number>)->String{
 let base=slug.url()+tab.fields().2;
 id.map_or_else(||base.clone(),|n|format!("{base}/{n}"))
}
pub(super) fn breadcrumb(l:Locale,slug:Slug<'_>,tab:RepoTab,id:Number)->String{
 use crate::approved_code::*;
 let items=[fill(REPO_BREADCRUMB_0,&[&l.tr("nav.repos")]),fill(REPO_BREADCRUMB_2,&[&slug.url(),slug.0]),
  fill(REPO_BREADCRUMB_4,&[&route_link(slug,tab,None),&l.tr(tab.fields().0)]),fill(REPO_BREADCRUMB_5,&[&id.to_string()])];
 let row=format!("<li>{}</li>",items[0])+&items[1..].iter().map(|x|fill(REPO_BREADCRUMB_6,&[&icon("chevron"),x])).collect::<String>();
 fill(REPO_BREADCRUMB_7,&[&format!(r#" lang="{}""#,l.code()),&l.tr("repo.breadcrumb"),&row])
}
pub(super) fn write(c:Chrome<'_>,p:code::Permission)->bool{c.session.actor.role!=Role::Reader&&p.write()}
pub(super) fn admin(c:Chrome<'_>,p:code::Permission)->bool{c.session.actor.role==Role::Owner&&p==code::Permission::Owner}
pub(super) fn anchored(l:Locale,links:&[(&str,&str)])->String{
 let x=links.iter().map(|(a,k)|format!(r##"<a href="#{a}">{}</a>"##,l.tr(k))).collect::<String>();
 format!(r#"<nav class="wb-anchor-nav" aria-label="{}">{x}</nav>"#,l.tr("wb.detail.sections"))
}
pub(super) fn fields(c:Chrome<'_>,slug:Slug<'_>,rows:&[(&'static str,&str)])->String{
 csrf(c.session.csrf)+&hidden("slug",slug.0)+&rows.iter().map(|(k,v)|hidden(k,v)).collect::<String>()
}

pub(super) fn post_path(slug: Slug<'_>, tab: RepoTab, op: &str, canonical: bool) -> String {
 let section = tab.fields().2;
 if canonical { format!("{}{section}/{op}", slug.url()) } else { format!("{section}/{op}") }
}

#[derive(Clone, Copy, Default)]
pub struct EditVersions<'a> {
 pub root: Option<&'a str>,
 pub replies: &'a [(Number, String)],
}

impl EditVersions<'_> {
 pub(super) fn reply(&self, n: Number) -> Option<&str> {
  self.replies.iter().find(|(id, _)| *id == n).map(|(_, version)| version.as_str())
 }
}

pub(super) struct Edit<'a> {
 pub route: &'a str,
 pub id: Number,
 pub reply: Option<Number>,
 pub version: Option<&'a str>,
 pub title: Option<&'a str>,
 pub body: &'a str,
 pub issue: bool,
}

pub(super) fn edit(c: Chrome<'_>, slug: Slug<'_>, e: Edit<'_>) -> String {
 let Some(version) = e.version else { return String::new() };
 let l = c.locale;
 let mut controls = fields(c, slug, &[("id", &e.id.to_string()), ("version", version)]);
 if let Some(reply) = e.reply {
  controls.push_str(&hidden("reply", &reply.to_string()));
 }
 let title = e.title.map_or_else(String::new, |title| format!(
  r#"<label>{}<input name="title" value="{}" required maxlength="120"></label>"#,
  l.tr("issue.create.title"), escape(title)
 ));
 let (key, name, required) = match (e.issue, e.reply) {
  (true, None) => ("issue.create.description", "description", ""),
  (true, Some(_)) => ("issue.comments.label", "body", " required"),
  (false, None) => ("discussion.topic.body", "body", " required"),
  (false, Some(_)) => ("discussion.reply.body", "body", " required"),
 };
 let heading = match (e.issue, e.reply) {
  (true, None) => "issue.edit.heading",
  (true, Some(_)) => "issue.edit.comment",
  (false, None) => "discussion.edit.topic",
  (false, Some(_)) => "discussion.edit.reply",
 };
 format!(
  r#"<details class="discussion-action"><summary class="button button-neutral">{}</summary><form class="pr-comment-form" method="post" action="{}">{controls}{title}<label>{}<textarea name="{name}" rows="4" maxlength="1000"{required}>
{}</textarea></label><button class="button button-primary" type="submit">{}</button></form></details>"#,
  l.tr(heading), e.route, l.tr(key), escape(e.body), l.tr("collab.edit.save")
 )
}
