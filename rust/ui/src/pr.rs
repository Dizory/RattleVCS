// SPDX-License-Identifier: MIT
//! Final2 PR presentation over an already authorized repository snapshot.
//! Merge readiness is a view, not authority to change a reference.
use crate::*;
use crate::{approved_code::*, approved_pr::*, code::{self,Commit,Oid,Permission}};
mod line;
mod decisions;
mod reviews;
pub(crate) use reviews::inbox;
pub use reviews::{ReviewFailure,review_recovery};
pub use decisions::{REVIEW_PREFIX,ReviewFacts,ReviewKind,ReviewNote,ReviewPin,ReviewRequest,ReviewStatus,ReviewSummary,review_body,review_note,review_request};
mod merge;
pub mod resolve;
pub use line::{Line,ReviewLines,ThreadAction,ThreadOverview,ThreadState,reserved_reply,thread_event,thread_state};
pub(crate) use line::{Annotations,counts as thread_counts};
mod range;
mod tabs;
pub use tabs::{Reviewed,ReviewTab,revisions,versioned_revisions};

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum State{Open,Closed,Merged}
impl State {
 fn keys(self)->(&'static str,&'static str){match self{Self::Open=>("open","pull.status_open"),Self::Closed=>("closed","pull.status_closed"),Self::Merged=>("merged","pull.status_merged")}}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Default)]
pub enum Publication{#[default] None,Pending,Blocked}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Default)]
pub enum Merge{
    /// Ancestry only. The scoped confirmation also needs the live owner lane.
    FastForward,
    Ready, ThreeWay, Conflicted, Ambiguous, Unrelated, Unsupported, Stale, Diverged,
    AlreadyMerged, Closed, Merged, #[default] Unavailable, Pending, Blocked,
}
impl Merge{
 fn css_copy(self)->(&'static str,&'static str,&'static str){
   use Merge::*;
   match self{
    FastForward=>("compare.ff","pull.ff_detail","ready"),
    Ready=>("pull.ready","pull.ff_detail","ready"),ThreeWay=>("pull.three_way","pull.three_way_detail","ready"),
    Conflicted=>("pull.conflicted","pull.conflict_instructions","blocked"),
    Ambiguous=>("pull.ambiguous","pull.ambiguous_detail","blocked"),Unrelated=>("pull.unrelated","pull.unrelated_detail","blocked"),
    Unsupported=>("pull.unsupported","pull.unsupported_detail","blocked"),Stale=>("pull.stale","pull.stale_detail","blocked"),
    Diverged=>("pull.diverged","pull.diverged_detail","blocked"),AlreadyMerged=>("pull.already_merged","pull.already_merged_detail","ready"),
    Closed=>("pull.closed","pull.closed_detail","closed"),Merged=>("pull.merged","pull.merged_detail","ready"),
    Unavailable=>("pull.unavailable","pull.cannot_verify","closed"),Pending=>("pull.pending","pull.pending_detail","blocked"),
    Blocked=>("pull.blocked","pull.blocked_detail","blocked"),
   }
 }
 fn ready(self)->bool{matches!(self,Self::Ready|Self::ThreeWay)}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ConflictReason{Overlap,Binary,Mode,AddAdd,ModifyDelete,FileDirectory,TooLarge,UnsafePath,Attributes,Rename,Ambiguous}
impl ConflictReason{
 fn key(self)->&'static str{match self{
    Self::Overlap=>"pull.conflict_overlap",Self::Binary=>"pull.conflict_binary",Self::Mode=>"pull.conflict_modes",
    Self::AddAdd=>"pull.conflict_added_twice",Self::ModifyDelete=>"pull.conflict_modify_delete",Self::FileDirectory=>"pull.conflict_file_directory",
    Self::Ambiguous=>"pull.conflict_alignment",
    Self::TooLarge=>"pull.conflict_large",Self::UnsafePath=>"pull.conflict_unsafe_path",Self::Attributes=>"pull.conflict_attributes",Self::Rename=>"pull.conflict_rename",
 }}
}
#[derive(Clone,Copy)] pub struct Conflict<'a>{pub path:&'a str,pub reason:Option<ConflictReason>,pub comparison_file:Option<usize>}
#[derive(Clone,Copy,Debug,PartialEq,Eq)] pub enum ChangeState{Added,Modified,Deleted}
impl ChangeState{
 fn keys(self)->(&'static str,&'static str){match self{Self::Added=>("pull.added","added"),Self::Modified=>("pull.modified","modified"),Self::Deleted=>("pull.deleted","deleted")}}
}
#[derive(Clone,Copy)] pub enum Diff<'a>{Text(&'a str),ModeOnly,Binary,TooLarge,NotPreviewed,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq)] pub enum ExecChange{Added,Removed}
#[derive(Clone,Copy)] pub struct Change<'a>{pub path:&'a str,pub state:ChangeState,pub diff:Diff<'a>,pub executable:Option<ExecChange>}
#[derive(Clone,Copy)] pub struct Comment<'a>{pub number:collab_view::Number,pub author:&'a str,pub created:i64,pub body:&'a str}
#[derive(Clone,Copy)]
pub struct Pull<'a>{
    pub id:std::num::NonZeroU64,pub author:&'a str,pub created:i64,pub title:&'a str,
    pub source:&'a str,pub target:&'a str,pub state:State,pub draft:bool,
    pub body:&'a str,pub comment_count:u32,
    pub reviews:Option<&'a ReviewFacts>,
}
#[derive(Clone,Copy,Default)]
pub struct Actions{pub create:bool,pub merge:bool,pub close:bool,pub comment:bool}
#[derive(Clone,Copy)]
pub struct PullList<'a>{
    pub repo:RepoChrome<'a>,pub permission:Permission,pub branches:&'a [&'a str],pub pulls:&'a [Pull<'a>],
    pub before:Option<std::num::NonZeroU64>,pub truncated:bool,pub actions:Actions,
    pub search:list_search::Search<'a>,
}
#[derive(Clone,Copy,Default)]
pub struct Compare<'a>{
    pub gate:Option<&'a MergeGate>,
    pub versions:Versions<'a>,
    pub threads:Option<&'a ThreadOverview>,
    pub reviews:Option<&'a ReviewSummary>,
    pub reviewers:&'a [String],
    pub status:Merge,pub current_source:Option<Oid<'a>>,pub current_target:Option<Oid<'a>>,
    pub merge_conflict:bool,
    pub update_conflict:bool,
    pub merge_tree:Option<Oid<'a>>,
    pub source_tree:Option<Oid<'a>>,
    /// The owner's durable source update for this exact review, never a later push.
    pub resolution:Option<Oid<'a>>,
    pub can_resolve:bool,
    pub limitation:Option<Conflict<'a>>,
    pub result_tip:Option<Oid<'a>>,
    pub merge_base:Option<Oid<'a>>,pub conflicts:&'a [Conflict<'a>],pub conflict_count:Option<u32>,
    pub conflict_reason:Option<ConflictReason>,pub conflicts_truncated:bool,
    pub ahead:Option<u32>,pub behind:Option<u32>,pub commits:&'a [Commit<'a>],pub commits_truncated:bool,
    pub changes:Option<&'a [Change<'a>]>,pub changes_truncated:bool,pub patches_truncated:bool,
}
pub struct MergeGate {
    pub approvals:i64,
    pub approved:bool,
    pub required:Option<String>,
    pub run:Option<i64>,
    pub passed:bool,
}
impl MergeGate {
    pub fn ready(&self)->bool { self.approved && self.passed }
    fn banner(&self,locale:Locale,slug:Slug<'_>)->String {
        let t=|ru:&'static str,en:&'static str| workspace::bilingual(locale,ru,en);
        let repo=slug.url();
        let mut html=format!(r#"<div class="pr-policy"><a href="{repo}/rules">{}</a>"#,
            t("Ветка защищена","Protected branch"));
        if self.approvals>0 {
            let _=write!(html,"<span>{} · {} {}</span>",
                if self.approved{t("Одобрено","Approved")}else{t("Требуется ревью","Review required")},
                t("Минимум одобрений","Minimum approvals"),self.approvals);
        }
        if let Some(name)=&self.required {
            let url=self.run.map_or_else(||format!("{repo}/actions"),|id|format!("{repo}/actions?run={id}"));
            let status=if self.passed{t("Пройдено","Passed")}else if self.run.is_some(){t("Не пройдено","Failed")}else{t("Ожидает запуска","Waiting for a run")};
            let _=write!(html,r#"<a href="{url}">{} · {status}</a>"#,escape(name));
        }
        html.push_str("</div>");
        html
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateKind {
    Push,
    Resolution,
    BranchUpdate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Update<'a> {
    pub tip: Oid<'a>,
    pub source: bool,
    pub kind: UpdateKind,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Versions<'a> {
    pub selected: Option<u32>,
    pub updates: &'a [Update<'a>],
    /// Latest formal review by this viewer, including 0 for the opening pair.
    /// Only populated from a complete, verified discussion snapshot.
    pub last_review: Option<u32>,
}

impl<'a> Versions<'a> {
    fn latest(&self) -> u32 {
        self.updates.len().min(32) as u32
    }

    fn active(&self) -> Option<Update<'a>> {
        self.updates.get(self.selected?.checked_sub(1)? as usize).copied()
    }
}

fn review_url(base: &str, revision: Option<u32>) -> String {
    revision.map_or_else(|| base.to_owned(), |id| format!("{base}/revisions/{id}"))
}

fn revision_field(revision: Option<u32>) -> String {
    revision.map_or_else(String::new, |id| hidden("revision", &id.to_string()))
}
#[derive(Clone,Copy)]
pub struct PullDetail<'a>{
    pub repo:RepoChrome<'a>,pub permission:Permission,pub pull:Pull<'a>,
    pub source_oid:Option<Oid<'a>>,pub target_oid:Option<Oid<'a>>,pub merged_oid:Option<Oid<'a>>,pub merged_by:Option<&'a str>,pub description:&'a str,
    pub publication:Publication,pub comparison:Compare<'a>,pub comments:&'a [Comment<'a>],pub comments_truncated:bool,
    pub after:Option<std::num::NonZeroU64>,pub actions:Actions,
}

fn enabled(repo:RepoChrome<'_>)->bool{!repo.features.large||repo.features.large_pr}
fn writable(c:Chrome<'_>,p:Permission)->bool{c.session.actor.role!=Role::Reader&&p.write()}
fn base(r:Slug<'_>)->String{r.url()+"/pulls"}
fn link(r:Slug<'_>,id:std::num::NonZeroU64)->String{format!("{}/{id}",base(r))}
fn time(n:i64)->String{stamp(n).map_or_else(String::new,|(iso,label)|format!(r#"<time datetime="{iso}">{label} UTC</time>"#))}
fn state(l:Locale,p:Pull<'_>,detail:bool)->String{
    let (style,label)=if p.draft && p.state==State::Open {
        ("draft",crate::workspace::bilingual(l,"Черновик","Draft"))
    }else{
        let (style,key)=p.state.keys();
        (style,l.text(key))
    };
    fill(PULL_STATE_0,&[style,if detail{r#" id="pull-state""#}else{""},&escape(label)])
}
fn pager(l:Locale,url:&str,cursor:Option<std::num::NonZeroU64>,comment:bool)->String{
    cursor.map_or_else(String::new,|id|{
        let route=if comment{format!("{url}?after={id}#pull-comments-title")}else{format!("{url}?before={id}")};
        fill(PULL_PAGER_0,&[&l.tr(if comment{"pull.comment_pagination"}else{"pull.pagination"}),&escape(&route),
          &l.tr(if comment{"pull.next_comments"}else{"pull.older_pulls"}),&icon("chevron")])
    })
}
fn large_policy(l:Locale,r:RepoChrome<'_>)->String{
    if r.features.large&&enabled(r){fill(LARGE_PR_POLICY_0,&[&l.tr("pull.large_policy"),&l.tr("pull.large_policy_cont")])}else{String::new()}
}
fn create(c:Chrome<'_>,s:PullList<'_>)->String{
    if !enabled(s.repo)||!writable(c,s.permission)||!s.actions.create{return String::new()}
    let l=c.locale;
    let mut branches=Vec::new();
    for &branch in s.branches{if !branches.contains(&branch){branches.push(branch)}}
    if branches.len()<2{return fill(PULL_CREATE_0,&[&l.tr("pull.new"),&l.tr("pull.two_branches")])}
    let target=if branches.contains(&"main"){"main"}else{branches[0]};
    let src=branches.iter().find(|x|**x!=target).expect("two distinct");
    let options=|pick:&str|branches.iter().map(|name|{let v=escape(name);fill(PULL_CREATE_1,&[&v,if *name==pick{" selected"}else{""},&v])}).collect::<String>();
    fill(PULL_CREATE_2,&["",&icon("plus"),&l.tr("pull.new"),&icon("down"),&csrf(c.session.csrf),s.repo.slug.0,&l.tr("code.source_branch"),&options(src),
        &l.tr("pull.target_branch"),&options(target),&l.tr("pull.title"),"120",&l.tr("pull.title_limit"),&l.tr("pull.description"),"1000",&l.tr("pull.body_limit"),&l.tr("pull.open")])
}
fn current_url(slug: Slug<'_>, p: Pull<'_>, compare: bool) -> String {
    let revision = p.reviews.and_then(|facts| facts.version)
        .filter(|&n| p.state == State::Open && compare && (1..=32).contains(&n));
    review_url(&link(slug, p.id), revision)
}
pub fn list(c:Chrome<'_>,s:PullList<'_>)->Result<String,Denial>{
    let repo=s.repo;let slug=repo.slug;let l=c.locale;
    if !c.visible_repos.contains(&slug){return Err(Denial::UnknownRepository)}
    let mut rows=String::new();
    for p in s.pulls{
        let who=if p.author.is_empty(){String::new()}else{fill(PULL_LIST_0,&[&escape(p.author)])};
        let when=time(p.created);
        let when=if when.is_empty(){when}else{fill(PULL_LIST_1,&[&when])};
        let line=fill(BRANCHES_LINE_0,&[&escape(p.source),&icon("arrow"),&l.tr("pull.direction"),&escape(p.target)]);
        let n=p.comment_count.to_string();
        let comments=if p.comment_count>0{format!(r#"<span class="record-meta" aria-label="{}">{}{n}</span>"#,
            l.named("issue.list.comment_count","{count}",&n),icon("comment"))}else{String::new()};
        let meta=when+&comments+&list_search::tasks(l,p.body)+&reviews::list_status(c,*p);
        let url=current_url(slug,*p,repo.features.compare&&!repo.features.large);
        rows.push_str(&fill(PULL_LIST_2,&[p.state.keys().0,&url,&icon(if p.state==State::Merged{"merged"}else{"pull"}),
            &escape(p.title),&p.id.to_string(),&line,&who,&meta,&state(l,*p,false),&icon("chevron"),
            &u32::try_from(p.id.get()).ok().map_or_else(String::new,|id|s.search.hit(l,list_search::Section::Pulls,&link(slug,p.id),id))]));
    }
    let note=if s.truncated&&s.before.is_none(){fill(PULL_LIST_3,&[&l.tr("pull.pulls_truncated")])}else{String::new()};
    let create=create(c,s);let form=create.starts_with("<details");
    let mut toolbar=if repo.features.compare&&!repo.features.large{compare::link(l,slug,None)}else{String::new()};
    if form{toolbar.push_str(&create)}
    let label=l.text("pull.list_title");
    let h=code::header(l,slug,"pulls",label,"","",&toolbar,&large_policy(l,repo));
    let listing=s.search.render(l,list_search::Results{projects:None,
        section:list_search::Section::Pulls,base:&base(slug),category:None,
        next:s.before.map(|v|v.get()),extra:&note,rows:&rows,empty:&empty(l,"pull","pull.none","pull.list_empty"),
    });
    let body=h+&listing+if form{""}else{&create};
    Ok(document(l,l.text("repo.pulls"),&shell(c,Active::Repos,Some(RepoChrome{active:RepoTab::Pulls,..repo}),&body)))
}
fn outline(l:Locale)->String{
    let links=[("pr-overview-title","pull.overview"),("pull-comparison-title","pull.compare"),("pull-comments-title","pull.comments")].
        iter().map(|(id,key)|fill(PAGE_LINKS_0,&[id,&l.tr(key)])).collect::<String>();
    fill(PAGE_LINKS_1,&[&l.tr("wb.detail.sections"),&links])
}
fn trail(l:Locale,slug:Slug<'_>,id:std::num::NonZeroU64)->String{
    let items=[fill(REPO_BREADCRUMB_0,&[&l.tr("nav.repos")]),fill(REPO_BREADCRUMB_2,&[&slug.url(),slug.0]),
        fill(REPO_BREADCRUMB_4,&[&base(slug),&l.tr("repo.pulls")]),fill(REPO_BREADCRUMB_5,&[&id.to_string()])];
    let row=format!("<li>{}</li>",items[0])+&items[1..].iter().map(|x|fill(REPO_BREADCRUMB_6,&[&icon("chevron"),x])).collect::<String>();
    fill(REPO_BREADCRUMB_7,&[&format!(r#" lang="{}""#,l.code()),&l.tr("repo.breadcrumb"),&row])
}
fn git_ref(l:Locale,source:bool,branch:&str,oid:Option<Oid<'_>>,current:Option<Oid<'_>>,versioned:bool)->String{
    let key=if source{"source"}else{"target"};
    let before=oid.map_or_else(||fill(PULL_REF_1,&[&l.tr("pull.not_set")]),|x|fill(PULL_REF_0,&[key,x.as_str()]));
    let active=current.filter(|x|Some(*x)!=oid).map_or_else(String::new,|x|fill(PULL_REF_2,&[&l.tr("pull.current_tip"),x.as_str()]));
    let hashes=if let Some(previous)=oid.filter(|_|versioned){
        let latest=current.filter(|new|*new!=previous).map_or_else(String::new,|new|{
            format!(r#"<span aria-hidden="true">→</span><span class="sr-only">{}</span><code>{}</code>"#,
                l.tr("pull.current_tip"),new.short(8))
        });
        format!(r#"<details class="pr-ref-hashes"><summary title="{}"><code>{}</code>{latest}{}</summary><div>{before}{active}</div></details>"#,
            l.tr("pull.revision_hashes"),previous.short(8),icon("down"))
    }else{before+&active};
    fill(PULL_REF_3,&[&l.tr(if source{"code.source_branch"}else{"pull.target_branch"}),key,&escape(branch),&hashes,""])
}
fn diff_lines(v:&str)->String{
    let mut in_hunk=false;
    v.trim_end_matches('\n').split('\n').map(|line|{
        let kind=if line.starts_with("@@"){in_hunk=true;"hunk"}else if in_hunk{
            match line.as_bytes().first(){Some(b'+')=>"addition",Some(b'-')=>"deletion",Some(b' ')=>"context",_=>"metadata"}
        }else{"metadata"};
        fill(DIFF_LINES_0,&[kind,&escape(line)])
    }).collect::<Vec<_>>().join("\n")
}
fn changes(l:Locale,c:Compare<'_>,large:bool)->String{
    if c.changes.is_none()&&!c.changes_truncated{return String::new()}
    let mut rows=String::new();
    for ch in c.changes.unwrap_or(&[]){
        let (key,style)=ch.state.keys();let path=escape(ch.path);
        let summary=fill(PULL_CHANGES_0,&[&path,style,&l.tr(key)]);
        let mode=if large{ch.executable.map_or_else(String::new,|e|l.tr(if e==ExecChange::Added{"pull.mode_exec"}else{"pull.mode_no_exec"}))}
            else{String::new()};
        let row=if let Diff::Text(text)=ch.diff{if !text.is_empty(){
            let line=if mode.is_empty(){String::new()}else{fill(PULL_CHANGES_1,&[&mode])};
            Some(fill(PULL_CHANGES_2,&[&summary,&icon("down"),&line,&l.tr("pull.diff_label"),&path,&diff_lines(text)]))
        }else{None}}else{None};
        let row=row.unwrap_or_else(||{
            let key=match ch.diff{
                Diff::ModeOnly if !mode.is_empty()=>"pull.contents_unchanged",Diff::ModeOnly if large=>"pull.mode_contents_same",
                Diff::ModeOnly=>"pull.mode_text_same",Diff::Binary=>"pull.binary_diff",Diff::TooLarge=>"pull.diff_too_large",
                Diff::NotPreviewed if large=>"pull.diff_uncomputed",Diff::NotPreviewed=>"pull.diff_not_shown",_=>"",
            };
            let note=[mode,l.tr(key)].into_iter().filter(|x|!x.is_empty()).collect::<Vec<_>>().join(" ");
            let line=if note.is_empty(){note}else{fill(PULL_CHANGES_3,&[&note])};
            fill(PULL_CHANGES_4,&[&summary,&line])
        });
        rows.push_str(&fill(PULL_CHANGES_5,&[&row]));
    }
    if rows.is_empty()&&!c.changes_truncated{return fill(PULL_CHANGES_6,&[&l.tr("pull.no_file_changes")])}
    let listing=if rows.is_empty(){rows}else{fill(PULL_CHANGES_7,&[&l.tr("pull.changed_files")])+&rows+"</ul>"};
    let note=if c.changes_truncated{fill(PULL_CHANGES_8,&[&l.tr("pull.files_truncated")])}else{String::new()};
    listing+&note
}
fn metrics(l:Locale,c:Compare<'_>)->String{
    let counts=[("pull.ahead",c.ahead),("pull.behind",c.behind)].into_iter().filter_map(|(k,n)|
        n.map(|n|fill(PULL_METRICS_0,&[&l.tr(k),&n.to_string()]))).collect::<String>();
    if counts.is_empty(){counts}else{fill(PULL_METRICS_1,&[&l.tr("pull.counts")])+&counts+"</dl>"}
}
fn evidence(l:Locale,c:Compare<'_>,tips:Option<&str>)->String{
    let base=c.merge_base.map_or_else(String::new,|o|fill(MERGE_EVIDENCE_0,&[&l.tr("pull.merge_base"),o.as_str()]));
    let mut rows=String::new();let mut n=0usize;
    for x in c.conflicts.iter().take(32).filter(|x|!x.path.is_empty()){
        let path=match (tips,x.comparison_file) {
            (Some(base),Some(index)) if index<256=>{
                let url=commit::file_link(base,index);
                format!(r#"<a href="{url}" title="{}">{}</a>"#,l.tr("pull.conflict_compare"),escape(x.path))
            }
            _=>escape(x.path),
        };
        rows.push_str(&fill(MERGE_EVIDENCE_1,&[&path,&l.tr(x.reason.map_or("pull.conflict_generic",ConflictReason::key))]));n+=1
    }
    let count=c.conflict_count.map(|u|u as usize).filter(|u|*u>=c.conflicts.len());
    let displayed=count.unwrap_or(c.conflicts.len());let truncated=c.conflicts_truncated||displayed>n;
    let general=c.conflict_reason.filter(|_|n==0).map_or_else(String::new,|x|fill(MERGE_EVIDENCE_2,&[&l.tr(x.key())]));
    if base.is_empty()&&rows.is_empty()&&general.is_empty()&&!truncated{return String::new()}
    let list=if rows.is_empty(){rows}else{fill(MERGE_EVIDENCE_3,&[&l.tr("pull.conflict_paths"),&rows])};
    let note=if truncated{fill(MERGE_EVIDENCE_4,&[&l.tr("pull.conflict_truncated")])}else{String::new()};
    let count=if c.conflicts_truncated&&count.is_none(){
        if n>0{fill(MERGE_EVIDENCE_5,&[&l.tr("pull.conflict_shown_count"),&n.to_string()])}else{String::new()}
    }else if displayed>0{fill(MERGE_EVIDENCE_6,&[&l.tr("pull.conflict_count"),&displayed.to_string()])}else{String::new()};
    fill(MERGE_EVIDENCE_7,&[&base,&general,&count,&list,&note])
}
fn confirm_fast_forward(c:Chrome<'_>,s:PullDetail<'_>,src:Oid<'_>,dst:Oid<'_>)->String{
    let l=c.locale;
    let slug=s.repo.slug;
    let url=base(slug);
    let fields=csrf(c.session.csrf)+&hidden("slug",slug.0)+&hidden("id",&s.pull.id.to_string())
        +&hidden("expected_source",src.as_str())+&hidden("expected_target",dst.as_str())
        +&revision_field(s.comparison.versions.selected);
    let source=format!(r#"<code class="compare-name">{}</code>"#,escape(s.pull.source));
    let keep=l.tr("pull.ff_keep").replace("{source}",&source);
    format!(r#"<details class="pr-fast-forward" name="pr-confirmation">
        <summary class="btn btn-primary"><span>{} {}</span><span>{} {}</span></summary>
        <form id="pull-merge" action="{url}/merge" method="post">{fields}
          <div id="pr-move"><p>{} <code class="compare-name">{}</code> <span><code title="{}">{}</code> → <code title="{}">{}</code></span></p>
            <p>{keep}</p></div>
          <button type="submit" class="btn btn-primary" aria-describedby="pr-move">{}</button>
        </form></details>"#,icon("pull"),l.tr("pull.merge"),icon("close"),l.tr("pull.merge_cancel"),
        l.tr("pull.target_branch"),escape(s.pull.target),dst.as_str(),&dst.as_str()[..8],src.as_str(),&src.as_str()[..8],
        l.tr("pull.ff_confirm"))
}
fn comparison(c:Chrome<'_>,s:PullDetail<'_>,native:Option<bool>)->String{
    let native_merge=native.unwrap_or(false);
    let l=c.locale;let x=s.comparison;let large=s.repo.features.large;let on=enabled(s.repo);let p=s.pull;
    let mut m=match (p.state,s.publication){
        (State::Closed,_)=>Merge::Closed,(State::Merged,_)=>Merge::Merged,
        (_,Publication::Pending)=>Merge::Pending,(_,Publication::Blocked)=>Merge::Blocked,_=>x.status,
    };
    if large&&matches!(m,Merge::ThreeWay|Merge::Conflicted|Merge::Ambiguous|Merge::Unrelated){m=Merge::Diverged}
    if !on&&(m.ready()||m==Merge::FastForward){m=Merge::Unavailable}
    // Fail closed on absent current tips; never manufacture a "reviewed" OID.
    let still_reviewed=s.source_oid.is_some()&&s.target_oid.is_some()&&s.source_oid==x.current_source&&s.target_oid==x.current_target;
    let resolved=x.resolution.filter(|&o|native.is_some()&&!large&&s.repo.features.compare&&
        m==Merge::FastForward&&Some(o)==x.current_source&&s.source_oid.is_some()&&
        (s.source_oid!=Some(o)||x.versions.selected.is_some())&&
        s.target_oid.is_some()&&s.target_oid==x.current_target&&Some(o)!=s.target_oid&&
        x.merge_base==s.target_oid&&x.behind==Some(0)&&x.ahead.is_some_and(|n|n>0));
    if (m.ready()||m==Merge::FastForward)&&!still_reviewed&&resolved.is_none(){m=Merge::Stale}
    let (mut title,mut copy,variant)=m.css_copy();
    if large{copy=match m{Merge::Ready=>"pull.ff_large",Merge::Diverged=>"pull.large_diverged",Merge::Stale=>"pull.stale_large",
        Merge::Merged if s.merged_oid.is_some()&&s.merged_oid==s.source_oid=>"pull.ff_large_finished",_=>copy}}
    else if m==Merge::FastForward && still_reviewed && x.versions.active().is_some_and(|v|
        v.kind==UpdateKind::BranchUpdate && v.source && Some(v.tip)==s.source_oid
    ){title="pull.branch_updated";copy="pull.branch_updated_detail"}
    else if resolved.is_some(){title="resolve.ready";copy="resolve.ready_detail"}
    else if m==Merge::Merged&&s.merged_oid.is_some()&&s.merged_oid==x.resolution{copy="resolve.finished"}
    else if m==Merge::Merged&&s.merged_oid.is_some()&&s.source_oid.is_some()&&s.merged_oid!=s.source_oid{copy="pull.three_way_finished"}
    let open=on&&p.state==State::Open&&writable(c,s.permission);
    let update=x.versions.latest()>0&&x.versions.selected.is_none()&&m==Merge::Stale
        &&native.is_some()&&s.repo.features.compare&&!large;
    if update{copy="pull.revision_stale"}
    else if m==Merge::Stale&&open&&s.repo.features.compare&&!large&&native_merge&&x.versions.latest()==0{copy="pull.stale_reopen"}
    let id=p.id.to_string();let slug=s.repo.slug.0;let token=csrf(c.session.csrf);
    let editable=native_merge&&!large&&open&&s.repo.features.compare&&s.publication==Publication::None&&
        matches!(m,Merge::Conflicted|Merge::Unsupported)&&still_reviewed&&!x.merge_conflict&&
        x.can_resolve&&x.merge_base.is_some()&&x.ahead.is_some_and(|n|n>0)&&x.behind.is_some_and(|n|n>0);
    if editable{title="pull.conflicted";copy="resolve.editable"}
    else if m==Merge::Conflicted&&native_merge&&open&&still_reviewed{copy="resolve.local_only"}
    let mut merge=match (resolved.or(s.source_oid),s.target_oid) {
        _ if x.gate.is_some_and(|g|!g.ready())=>String::new(),
        (Some(src),Some(dst)) if native_merge && !large && open && s.repo.features.compare &&
            s.publication==Publication::None && !x.merge_conflict && m==Merge::FastForward && (still_reviewed || resolved.is_some()) &&
            src!=dst && p.source!=p.target && x.merge_base==Some(dst) && x.behind==Some(0) && x.ahead.is_some_and(|n|n>0) =>
            confirm_fast_forward(c,s,src,dst),
        (Some(src),Some(dst)) if native_merge && !large && open && s.repo.features.compare &&
            s.publication==Publication::None && m==Merge::ThreeWay && still_reviewed =>
            merge::confirmation(c,s,src,dst),
        (Some(src),Some(dst)) if open&&s.publication==Publication::None&&m.ready()&&still_reviewed&&s.actions.merge =>
            fill(PULL_COMPARE_0,&[&token,slug,&id,src.as_str(),dst.as_str(),&icon("pull"),&l.tr(if m==Merge::ThreeWay{"pull.merge_commit"}else{"pull.merge"})]),
        _=>String::new(),
    };
    if native_merge && !large && open && s.repo.features.compare && s.publication==Publication::None
        && still_reviewed && x.gate.is_none_or(|policy|policy.ready())
        && matches!(m,Merge::FastForward|Merge::ThreeWay) {
        if let (Some(src),Some(dst))=(s.source_oid,s.target_oid) {
            merge.push_str(&merge::squash_confirmation(c,s,src,dst,m));
        }
    }
    let close=if open&&s.publication!=Publication::Pending&&s.actions.close{fill(PULL_COMPARE_1,&[&token,slug,&id,&l.tr("pull.close")])}else{String::new()};
    let actions=if merge.is_empty()&&close.is_empty(){String::new()}else{fill(PULL_COMPARE_2,&[&merge,&close])};
    let mut review=String::new();
    if update {
        let url=review_url(&link(s.repo.slug,p.id),Some(x.versions.latest()));
        let _=write!(review,r#"<a class="btn btn-primary compare-open" href="{url}">{} {}</a>"#,
            icon("compare"),l.tr("pull.revision_review"));
    }else if s.repo.features.compare&&!large{
        if m==Merge::Closed && native.is_some(){
            let url=link(s.repo.slug,p.id)+"/files";
            let _=write!(review,r#"<a class="btn compare-open" href="{url}">{} {}</a>"#,icon("file"),l.tr("pull.changed_files"));
        }else if m==Merge::Merged{
            let url=code::repo_url(s.repo.slug,p.target,"");
            let _=write!(review,r#"<a class="btn compare-open" href="{}">{} {}</a>"#,escape(&url),icon("branch"),l.tr("pull.open_target"));
        }else if x.versions.selected.is_some() {
            let url=review_url(&link(s.repo.slug,p.id),x.versions.selected);
            let _=write!(review,r#"<a class="btn compare-open" href="{url}/files">{} {}</a>"#,
                icon("file"),l.tr("pull.changed_files"));
        }else if let (Some(base),Some(head))=(s.target_oid,resolved.or(s.source_oid)){
            let link=|base,head|compare::pinned(s.repo.slug,compare::Branch{name:p.target,tip:base},
                compare::Branch{name:p.source,tip:head},compare::Mode::Changes);
            let (url,label)=if m==Merge::Stale{
                match (x.current_target,x.current_source){
                    (Some(dst),Some(src))=>(link(dst,src),"compare.review"),
                    _=>(s.repo.slug.url()+"/compare","compare.link"),
                }
            }else{(link(base,head),"compare.open")};
            let _=write!(review,r#"<a class="btn compare-open" href="{}">{} {}</a>"#,escape(&url),icon("compare"),l.tr(label));
        }
    }
    let note=if x.commits_truncated{fill(PULL_COMPARE_3,&[&l.tr("pull.commits_truncated")])}else{String::new()};
    let commit_view=if x.commits.is_empty(){String::new()}else{code::commits(l,x.commits)};
    let commit_panel=if commit_view.is_empty()&&note.is_empty(){String::new()}else{fill(PULL_COMPARE_4,&[&l.tr("pull.source_commits"),&note,&commit_view])};
    let files=changes(l,x,large);
    let summary=if files.is_empty(){String::new()}else{
        let details=x.changes.unwrap_or(&[]).iter().any(|r|matches!(r.diff,Diff::Text(t) if !t.is_empty()));
        let no_merge=if m==Merge::ThreeWay||(large&&m==Merge::Diverged){fill(PULL_COMPARE_5,&[&l.tr("pull.compare_not_merge")])}else{String::new()};
        fill(PULL_COMPARE_6,&[&l.tr("pull.compare_files"),&l.tr("pull.diff_direction"),
            &l.tr(if details{"pull.diff_open_details"}else{"pull.diff_summary_only"}),&no_merge])
    };
    let patch=if x.patches_truncated{fill(PULL_COMPARE_7,&[&l.tr("pull.diff_truncated")])}else{String::new()};
    let tips=match (s.target_oid,s.source_oid){
        (Some(base),Some(head)) if native.is_some() && m==Merge::Conflicted && still_reviewed && s.repo.features.compare=>
            Some(escape(&compare::pinned(s.repo.slug,compare::Branch{name:p.target,tip:base},
                compare::Branch{name:p.source,tip:head},compare::Mode::Tips))),
        _=>None,
    };
    let mut evidence=if large{String::new()}else{evidence(l,x,tips.as_deref())};
    if m==Merge::Unsupported && !large {
        if let Some(detail)=x.limitation {
            let reason=match detail.reason {
                Some(ConflictReason::Rename)=>"pull.merge_rename_check",
                Some(reason)=>reason.key(),
                None=>"compare.merge_limited",
            };
            let _=write!(evidence,r#"<p class="pr-limitation"><code dir="auto">{}</code> · {}</p>"#,escape(detail.path),l.tr(reason));
        }
    }
    if let Some(result)=resolved {
        let href=commit::url(s.repo.slug,p.source,result,result);
        let _=write!(evidence,r#"<p class="pr-resolution"><a href="{}">{} <code>{}</code></a></p>"#,
            escape(&href),l.tr("resolve.view_commit"),result.short(10));
    }
    if editable {
        let url=review_url(&link(s.repo.slug,p.id),x.versions.selected);
        let _=write!(evidence,r#"<a class="btn btn-primary pr-open-resolver" href="{url}/conflicts">{} {}</a>"#,
            icon("file"),l.tr("resolve.open"));
    }
    if native_merge && !large && open && matches!(m,Merge::Conflicted|Merge::Unsupported) && still_reviewed && !x.merge_conflict {
        evidence.push_str(&merge::instructions(l,s));
    }
    if let Some(policy)=x.gate{evidence.push_str(&policy.banner(l,s.repo.slug));}
    fill(PULL_COMPARE_8,&[&l.tr("pull.compare"),&review,variant,&l.tr(title),&l.tr(copy),&evidence,&metrics(l,x),&summary,&files,&patch,&actions,&commit_panel])
}
fn comments(c:Chrome<'_>,s:PullDetail<'_>,activity:&str)->String{
    let l=c.locale;let p=s.pull;
    let base=link(s.repo.slug,p.id);
    let rows=s.comments.iter().map(|r|{
        let (attrs,permalink)=list_search::Section::Pulls.comment_link(l,&base,r.number);
        let body=if let Some(note)=review_note(r.body) {
            reviews::event(l,s.repo,&base,note,s.comparison.versions)
        } else if let Some(request)=review_request(r.body) {
            reviews::request_event(l,request,r.author)
        } else {
            line::comment(l,s.repo,&base,r.body,s.comparison.versions.latest()>0,
                s.comparison.threads.is_some_and(|t|t.reopened(r.number.get())))
        };
        fill(PULL_COMMENTS_0,&[&attrs,&permalink,
            &account::author(if r.author.is_empty(){l.text("pull.no_author")}else{r.author}),&time(r.created),"",&body])
    }).collect::<String>();
    let overview=s.comparison.threads.map_or_else(String::new,|t|t.render(l,&base));
    let discussion=if p.state==State::Open {review_url(&base,s.comparison.versions.selected)} else {base};
    let previous=list_search::Section::Pulls.earlier(l,&discussion,s.comments.first().map(|v|v.number));
    let list=if !rows.is_empty(){format!(r#"{previous}<ol class="comment-list">{rows}</ol>"#)}
        else if activity.is_empty(){empty(l,"comment","pull.comments_empty","pull.comments_empty_hint")}else{String::new()};
    let pager=pager(l,&discussion,s.after,true);
    let clipped=if s.comments_truncated&&pager.is_empty(){fill(PULL_COMMENTS_1,&[&l.tr("pull.comments_truncated")])}else{String::new()};
    let form=if enabled(s.repo)&&p.state==State::Open&&s.publication==Publication::None&&s.actions.comment{
        fill(PULL_COMMENTS_2,&[&csrf(c.session.csrf),s.repo.slug.0,&p.id.to_string(),&l.tr("pull.comment"),"1000",
            &l.tr("pull.comment_limit"),"",&l.tr("pull.add_comment")])
    }else{String::new()};
    fill(PULL_COMMENTS_3,&[&l.tr("pull.comments"),&(overview+&clipped),&list,&pager,&(form+activity)])
}
pub fn detail(c:Chrome<'_>,s:PullDetail<'_>)->Result<String,Denial>{
    detail_at(c,s,"","",None)
}

/// The native repository only accepts scoped actions. An ancestry
/// preview never enables any of the legacy global mutations.
pub fn review(c:Chrome<'_>,s:PullDetail<'_>)->Result<String,Denial>{
    review_with_reactions(c,s,"")
}
pub fn review_with_reactions(c:Chrome<'_>,mut s:PullDetail<'_>,reactions:&str)->Result<String,Denial>{
    let activity=review_actions(c,s);
    let reviews=draft_actions(c,s)+&reviews::overview(c,s)+reactions;
    let merge=s.actions.merge;
    s.actions=Actions::default();
    detail_at(c,s,&activity,&reviews,Some(merge))
}
fn draft_actions(c:Chrome<'_>,s:PullDetail<'_>)->String{
    if !s.pull.draft || s.pull.state!=State::Open{return String::new()}
    let l=c.locale;
    let description=crate::workspace::bilingual(l,"Перед слиянием отметьте черновик как готовый к ревью.",
        "Mark this draft ready for review before merging.");
    let mut html=format!(r#"<div class="pr-draft"><p>{description}</p>"#);
    if s.actions.comment && s.publication==Publication::None && writable(c,s.permission)
        && (c.session.actor.name==s.pull.author || c.session.actor.role==Role::Owner) {
        let _=write!(html,r#"<form id="pull-ready" action="{}/pull-ready" method="post">{}{}{}
            <button type="submit" class="btn">{}</button></form>"#,
            s.repo.slug.url(),csrf(c.session.csrf),hidden("action","ready"),
            hidden("number",&s.pull.id.to_string()),crate::workspace::bilingual(l,"Готов к ревью","Ready for review"));
    }
    html+"</div>"
}

fn review_actions(c:Chrome<'_>,s:PullDetail<'_>)->String{
    if s.repo.features.large || !s.repo.features.compare || s.pull.state!=State::Open ||
        s.publication==Publication::Pending { return String::new() }
    let can_close=s.actions.close && writable(c,s.permission);
    let comment=s.actions.comment && s.publication==Publication::None;
    if !comment && !can_close {return String::new()}
    let slug=s.repo.slug;
    let fields=csrf(c.session.csrf)+&hidden("slug",slug.0)+&hidden("id",&s.pull.id.to_string());
    let url=base(slug);
    let l=c.locale;
    let mut html=String::from(r#"<div class="pr-response">"#);
    let can_post=comment && s.pull.comment_count<128;
    if can_post {
        let back=s.comparison.versions.selected.map_or_else(String::new,|n|hidden("return_revision",&n.to_string()));
        let _=write!(html,r#"<form id="pull-comment" action="{url}/comment" method="post">{fields}{back}{}
            <label for="pr-response-text">{}</label>
            <textarea name="body" id="pr-response-text" rows="4" maxlength="1000" required aria-describedby="pr-comment-limit"></textarea>
            <small id="pr-comment-limit">{}</small></form>"#,
            hidden("seen",&s.pull.comment_count.to_string()),l.tr("pull.comment"),l.tr("pull.comment_limit"));
    }else if comment{
        let _=write!(html,r#"<p class="panel-note">{}</p>"#,l.tr("pull.comments_full"));
    }
    if can_close || can_post {
        html.push_str(r#"<div class="pr-response-actions">"#);
        // After typing, Tab must lead to the comment action, never to close.
        if can_post {
            let _=write!(html,r#"<button class="btn btn-primary" type="submit" form="pull-comment">{}</button>"#,l.tr("pull.add_comment"));
        }
        if can_close {
            let _=write!(html,r#"<form id="pull-close" action="{url}/close" method="post">{fields}
                <button class="btn" type="submit">{}</button></form>"#,l.tr("pull.close"));
        }
        html.push_str("</div>");
    }
    html+"</div>"
}

fn heading(l:Locale,repo:RepoChrome<'_>,p:Pull<'_>)->String{
    let slug=repo.slug;
    let who=if p.author.is_empty(){String::new()}else{fill(PULL_DETAIL_0,&[&l.tr("pull.author"),&account::author(p.author)])};
    let byline=fill(PULL_DETAIL_3,&[&p.id.to_string(),&who,&time(p.created)])+&large_policy(l,repo);
    let title=if p.title.is_empty(){l.text("pull.single")}else{p.title};
    code::header(l,slug,"pulls",title,"",&trail(l,slug,p.id),&state(l,p,true),&byline)
}

fn detail_at(c:Chrome<'_>,s:PullDetail<'_>,activity:&str,reviews:&str,native_merge:Option<bool>)->Result<String,Denial>{
    let p=s.pull;let slug=s.repo.slug;let l=c.locale;
    if !c.visible_repos.contains(&slug){return Err(Denial::UnknownRepository)}
    let h=heading(l,s.repo,p);
    let url=link(slug,p.id);
    let versions=s.comparison.versions;
    let nav=if native_merge.is_some() && s.repo.features.compare && !s.repo.features.large {
        tabs::navigation(l,&url,p,None,versions)
    }else{outline(l)};
    let versioned=versions.latest()>0;
    let refs=git_ref(l,true,p.source,s.source_oid,s.comparison.current_source,versioned)
        +&git_ref(l,false,p.target,s.target_oid,s.comparison.current_target,versioned);
    let mut merged=s.merged_oid.map_or_else(String::new,|o|{
        let value=if let (Some(_), State::Merged, Some(tip))=(native_merge,p.state,s.comparison.result_tip) {
            let url=commit::url(slug,p.target,tip,o);
            format!(r#"<a href="{}">{}</a>"#,escape(&url),o.as_str())
        }else{o.as_str().to_string()};
        fill(PULL_DETAIL_2,&[&l.tr("pull.resulting_commit"),&value])
    });
    if let (State::Merged,Some(actor))=(p.state,s.merged_by){
        let _=write!(merged,r#"<p class="pr-merged-by">{} <bdi>{}</bdi></p>"#,l.tr("pull.merged_by"),escape(actor));
    }
    let notice=if s.comparison.merge_conflict{
        let text=if s.comparison.update_conflict{"pull.branch_update_stale"}
            else if p.state==State::Merged{"pull.merge_already_done"}else{"pull.merge_changed"};
        let latest=(p.state==State::Open && versions.latest()>0).then_some(versions.latest());
        format!(r#"<div class="pr-merge-alert" role="alert">{} <a href="{}">{}</a></div>"#,
            l.tr(text),review_url(&link(slug,p.id),latest),l.tr("pull.open"))
    }else{String::new()};
    let description=if s.description.is_empty(){String::new()}else{fill(PULL_DETAIL_1,&[&comment_markdown::pull_description(s.description,slug,l)])};
    let body=h+&notice+&nav+reviews+&fill(PULL_DETAIL_4,&[&l.tr("pull.overview"),&refs,&merged,&description,&comparison(c,s,native_merge),&comments(c,s,activity)]);
    let t=if p.title.is_empty(){l.text("repo.pull")}else{p.title};
    let mut return_to=if p.state==State::Open {review_url(&url,versions.selected)} else {url};
    if p.state==State::Open && versions.selected.is_some() {
        if let Some(first)=s.comments.first().map(|v|v.number.get()).filter(|&n|n>1){
            let _=write!(return_to,"?after={}",first-1);
        }
    }
    Ok(document(l,t,&shell_at(c,Active::Repos,Some(RepoChrome{active:RepoTab::Pulls,detail:true,..s.repo}),&body,Some(&return_to))))
}
