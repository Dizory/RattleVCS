// SPDX-License-Identifier: MIT
//! Ordinary Git Code page. Repository content is data, never trusted markup.
use crate::*;
use crate::approved_code::*;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Permission { Viewer, Contributor, Owner }
impl Permission { pub(super) fn write(self)->bool{matches!(self,Self::Contributor|Self::Owner)} }

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Oid<'a>(&'a str);
impl<'a> Oid<'a> {
    pub fn from_git(s:&'a str)->Option<Self> {
        (s.len()==40&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))&&s.bytes().any(|b|b!=b'0')).then_some(Self(s))
    }
    pub const fn as_str(self)->&'a str{self.0}
    pub(super) fn short(self,n:usize)->&'a str{&self.0[..n.min(40)]}
}
#[derive(Clone, Copy)] pub struct Commit<'a> { pub oid:Oid<'a>,pub subject:&'a str }
#[derive(Clone, Copy)] pub struct Entry<'a> { pub name:&'a str,pub path:&'a str,pub directory:bool }
#[derive(Clone, Copy)] pub struct Tag<'a> { pub name:&'a str,pub oid:Oid<'a> }
#[derive(Clone, Copy)]
pub enum Node<'a> {
    Tree{entries:&'a [Entry<'a>],omitted:bool},
    Text(&'a str), Binary, Limited, Unavailable,
}
#[derive(Clone, Copy)]
pub struct Readme<'a> { pub path:&'a str,pub preview:Node<'a> }
#[derive(Clone, Copy)]
pub enum ReadmeStatus<'a> { Hidden, Missing, Existing(Readme<'a>) }
#[derive(Clone, Copy, Default)]
pub struct Actions { pub named_branches:bool,pub delete_branch:bool,pub lfs:bool,pub archive:bool,pub commit_details:bool }
#[derive(Clone, Copy)]
pub struct Code<'a> {
    pub repo:RepoChrome<'a>,
    pub permission:Permission,
    pub branch:&'a str,
    pub branches:&'a [&'a str],
    pub path:&'a str,
    pub node:Node<'a>,
    pub commits:&'a [Commit<'a>],
    /// Present only when the server has a pinned coherent tip.
    pub tip:Option<Oid<'a>>,
    pub readme:ReadmeStatus<'a>,
    pub tags:Option<&'a [Tag<'a>]>,
    pub actions:Actions,
    /// Trusted configuration (not caller-controlled Host). Invalid names,
    /// unexpected path or embedded credentials fall back to a relative URL.
    pub canonical_origin:Option<&'a str>,
}

pub(super) fn repo_url(repo:Slug<'_>,branch:&str,path:&str)->String{
    let mut url=repo.url();
    let mut sep='?';
    for (key,val) in [("branch",branch),("path",path)] {
        if val.is_empty(){continue}
        url.push(sep);sep='&';url.push_str(key);url.push('=');url.push_str(&form_pct(val));
    }
    url
}
pub(super) fn validate_origin(origin:&str)->bool{
    let Some(authority)=origin.strip_prefix("https://").filter(|s|s.len()<=255)else{return false};
    let (host,tail)=if let Some(ip)=authority.strip_prefix('['){
        let Some((ip,tail))=ip.split_once(']')else{return false};
        if ip.parse::<std::net::Ipv6Addr>().is_err(){return false}
        ("",tail)
    }else{
        let at=authority.find(':').unwrap_or(authority.len());
        let(host,tail)=authority.split_at(at);
        if host.is_empty()||!host.split('.').all(|label|!label.is_empty()&&label.len()<=63&&
            label.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)&&label.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)&&
            label.bytes().all(|b|b.is_ascii_alphanumeric()||b==b'-')){return false}
        (host,tail)
    };
    (authority.starts_with('[')||!host.is_empty())&&(tail.is_empty()||tail.strip_prefix(':').is_some_and(|s|
        !s.is_empty()&&s.len()<=5&&s.bytes().all(|b|b.is_ascii_digit())&&s.parse::<u16>().is_ok_and(|n|n>0)))
}
fn clone_url(s:Code<'_>)->String{
    let path=format!("/git/{}.git",s.repo.slug.0);
    s.canonical_origin.filter(|o|validate_origin(o)).map_or_else(||path.clone(),|o|format!("{o}{path}"))
}

fn ssh_clone(s:Code<'_>,l:Locale,port:Option<u16>)->Option<String>{
    let port=port.filter(|p|*p>0&&!s.repo.features.large)?;
    let authority=s.canonical_origin.filter(|o|validate_origin(o))?.strip_prefix("https://")?;
    let separator=if authority.starts_with('['){authority.find(']')?+1}else{authority.find(':').unwrap_or(authority.len())};
    let url=escape(&format!("ssh://git@{host}:{port}/{slug}.git",host=&authority[..separator],slug=s.repo.slug.0));
    let label=l.tr("code.git_ssh_address");let keys=l.tr("code.git_ssh_keys");
    Some(format!(r#"<div class="gh-https">SSH</div>
        <label class="wb-clone-field"><span class="sr-only">{label}</span>
        <input type="text" readonly value="{url}" spellcheck="false" autocapitalize="none"></label>
        <p><a href="/account/ssh-keys">{keys}</a></p>"#))
}
pub(super) fn commits(l:Locale, records:&[Commit<'_>])->String {
    timeline(l, records, None)
}
fn timeline(l:Locale, records:&[Commit<'_>], pin:Option<(Slug<'_>, &str, Oid<'_>)>)->String {
    if records.is_empty(){return empty(l,"commit","code.no_commits","code.history_after_push")}
    let mut out=String::from(r#"<ol class="timeline">"#);
    for c in records {
        let subject=if c.subject.is_empty(){l.text("code.no_commit_subject")}else{c.subject};
        if let Some((slug, branch, tip)) = pin {
            let href = escape(&commit::url(slug,branch,tip,c.oid));
            let _=write!(out,r#"<li><span class="timeline-node">{}</span><a class="review-link" href="{href}"><span class="commit-subject">{}</span><code title="{}">{}</code></a></li>"#,icon("commit"),escape(subject),c.oid.0,c.oid.short(12));
        } else {
            out.push_str(&fill(COMMITS_0,&[&icon("commit"),&escape(subject),c.oid.0,c.oid.short(12)]));
        }
    }out.push_str("</ol>");out
}
fn crumbs(l:Locale,s:Code<'_>)->String{
    if s.path.is_empty(){return String::new()}
    let mut items=fill(PART_BREADCRUMBS_2,&[&fill(PART_BREADCRUMBS_1,&[&escape(&repo_url(s.repo.slug,s.branch,"")),&l.tr("code.root")])]);
    let mut full=String::new();
    let iter=s.path.split('/').enumerate();
    for (i,p) in iter {
        if i>0{full.push('/')}
        full.push_str(p);
        let x=if full==s.path{fill(PART_BREADCRUMBS_3,&[&escape(p)])}
            else{fill(PART_BREADCRUMBS_4,&[&escape(&repo_url(s.repo.slug,s.branch,&full)),&escape(p)])};
        items.push_str(&fill(PART_BREADCRUMBS_5,&[&icon("chevron"),&x]));
    }
    format!("{}{items}</ol></nav>",fill(PART_BREADCRUMBS_6,&[&l.tr("code.repo_path")]))
}
fn branch_picker(l:Locale,s:Code<'_>)->String{
    if s.branches.is_empty(){return String::new()}
    let mut rows=String::new();
    for b in s.branches{
        let marker=if *b==s.branch{r#" aria-current="location""#}else{""};
        rows.push_str(&fill(BRANCH_PICKER_0,&[&escape(&repo_url(s.repo.slug,b,"")),marker,&icon("branch"),&escape(b)]));
    }
    fill(BRANCH_PICKER_1,&[&l.named("code.switch_branch","{branch}",s.branch),&icon("branch"),&escape(s.branch),&icon("down"),&l.tr("code.choose_branch"),&rows])
}
fn new_branch(c:Chrome<'_>,s:Code<'_>)->String{
    if !s.actions.named_branches||!s.permission.write()||s.branches.is_empty(){return String::new()}
    let l=c.locale;
    let selected=if s.branches.contains(&s.branch){s.branch}else{s.branches[0]};
    let options=s.branches.iter().map(|b|{
        let v=escape(b);fill(NEW_BRANCH_0,&[&v,if *b==selected{" selected"}else{""},&v])
    }).collect::<String>();
    fill(NEW_BRANCH_1,&[&icon("plus"),&l.tr("code.new_branch"),&icon("down"),&l.tr("code.branch_name_help"),&csrf(c.session.csrf),s.repo.slug.0,
        &l.tr("code.branch_name"),&l.tr("code.source_branch"),&options,&l.tr("code.create_branch")])
}
fn delete_branch(c:Chrome<'_>,s:Code<'_>)->String{
    let Some(tip)=s.tip else{return String::new()};
    if !s.actions.delete_branch||!s.permission.write()||s.branch=="main"||!s.branches.contains(&s.branch)
        ||s.branch=="fork-incoming"||s.branch.starts_with("fork-incoming/"){return String::new()}
    let l=c.locale;
    let label=workspace::bilingual(l,"Удалить ветку","Delete branch");
    let confirm=workspace::bilingual(l,"Удалить ветку {branch} из списка веток?", "Remove {branch} from the branch list?");
    let confirm=confirm.replace("{branch}",&format!("<code>{}</code>",escape(s.branch)));
    let fields=csrf(c.session.csrf)+&hidden("branch",s.branch)+&hidden("expected",tip.as_str());
    format!(r#"<details class="repo-disclosure branch-create"><summary><span>{label}</span>{}</summary>
      <div class="branch-details"><p>{confirm}</p>
        <form class="branch-create-form" method="post" action="{}/branches/delete">{fields}
          <button type="submit" class="button">{label}</button>
        </form></div></details>"#,icon("down"),s.repo.slug.url())
}
fn tree(l:Locale,s:Code<'_>,entries:&[Entry<'_>])->String{
    if entries.is_empty(){return empty(l,"folder","code.no_files","code.empty_dir")}
    let mut rows=String::new();
    for entry in entries.iter().filter(|e|e.directory).chain(entries.iter().filter(|e|!e.directory)){
        let ext=entry.name.rfind('.').map(|i|&entry.name[i..]).filter(|x| (2..=13).contains(&x.len())&&x.as_bytes()[1..].iter().
            all(|b|b.is_ascii_alphanumeric()||matches!(*b,b'-'|b'_')));
        let (kind,i,typ)=if entry.directory {
            ("gh-directory","folder",l.tr("code.type_directory"))
        }else{
            ("gh-file","file",ext.map_or_else(||l.tr("code.type_file"),|v|fill(TREE_0,&[&escape(v)])))
        };
        rows.push_str(&fill(TREE_1,&[&escape(&repo_url(s.repo.slug,s.branch,entry.path)),kind,&icon(i),&escape(entry.name),&typ]));
    }
    fill(TREE_3,&[&fill(TREE_2,&[&l.tr("code.name_column"),&l.tr("code.type_column")]),&rows])
}
fn lfs_help(l:Locale,s:Code<'_>)->String{
    if !s.actions.lfs{return String::new()}
    let track=if s.permission.write(){fill(LFS_CODE_HELP_0,&[&l.tr("code.lfs_track_example"),&l.tr("code.lfs_stage_file"),&l.tr("code.lfs_commit_push")])}else{String::new()};
    fill(LFS_CODE_HELP_1,&[&icon("archive"),&icon("down"),&l.tr("code.lfs_description"),&l.tr("code.lfs_install_help"),&l.tr("code.lfs_pull_help"),&track])
}
pub(super) fn pointer(text:&str)->Option<(&str,&str)>{
    if text.len()>=1024{return None}
    let mut parts=text.split_terminator('\n');
    if !text.ends_with('\n')||parts.next()? != "version https://git-lfs.github.com/spec/v1"{return None}
    let oid=parts.next()?.strip_prefix("oid sha256:")?;
    let size=parts.next()?.strip_prefix("size ")?;
    if parts.next().is_some()||oid.len()!=64||oid.bytes().any(|x|!x.is_ascii_digit()&&!matches!(x,b'a'..=b'f'))||
        size.is_empty()||size.starts_with('0')||size.len()>19||!size.bytes().all(|x|x.is_ascii_digit())||size.parse::<i64>().is_err(){return None}
    Some((oid,size))
}
fn preview(l:Locale,text:&str,show_lfs:bool)->String{
    let Some((oid,size))=show_lfs.then(||pointer(text)).flatten()else{return source::numbered(l,text)};
    let source=format!("{}{}</code></pre>",fill(SOURCE_PREVIEW_0,&[&l.tr("code.file_content")]),escape(text));
    let bytes=source::grouped_bytes(size);
    fill(SOURCE_PREVIEW_1,&[&icon("archive"),&l.tr("code.lfs_pointer"),&l.tr("code.lfs_size"),&bytes,&l.tr("code.bytes_suffix"),
        &l.tr("code.lfs_hash"),oid,&l.tr("code.lfs_download_explanation"),&l.tr("code.lfs_unverified"),&l.tr("code.lfs_raw"),&source])
}
fn readme(l:Locale,s:Code<'_>)->String{
    let r=match s.readme{
        ReadmeStatus::Hidden=>return String::new(),
        ReadmeStatus::Missing=>return fill(README_0,&[&l.tr("code.readme_missing")]),
        ReadmeStatus::Existing(r)=>r,
    };
    let name=r.path.rsplit('/').next().unwrap_or("README");
    let content=match r.preview{
        Node::Text(text) if s.actions.lfs&&pointer(text).is_some()=>preview(l,text,true),
        Node::Text(text) if text.trim().is_empty()=>fill(README_TEXT_0,&[&l.tr("code.readme_empty")]),
        Node::Text(text)=>{
            let lower=name.to_ascii_lowercase();
            let markdown=[".md",".markdown",".mdown"].iter().any(|x|lower.ends_with(x));
            let preview=markdown.then(||crate::readme::render(text)).flatten().filter(|html|!html.is_empty());
            if let Some(html)=preview{fill(README_TEXT_1,&[&l.tr("code.readme_content"),&html])}
            else {
                let mut end=text.len().min(crate::readme::MAX_SOURCE_BYTES);
                while !text.is_char_boundary(end){end-=1}
                let note=if end<text.len(){fill(README_TEXT_2,&[&l.tr("code.readme_source_partial")])}
                    else if markdown{fill(README_TEXT_3,&[&l.tr("code.readme_raw")])}else{String::new()};
                note+&fill(README_TEXT_4,&[&l.tr("code.readme_source"),&escape(&text[..end])])
            }
        }
        other=>fill(README_1,&[&l.tr(match other{Node::Binary=>"code.readme_binary",Node::Limited=>"code.readme_oversized",_=>"code.readme_preview_unavailable"})]),
    };
    fill(README_2,&[&icon("readme"),&escape(name),&escape(&repo_url(s.repo.slug,s.branch,r.path)),&icon("file"),&l.tr("code.open_file"),&content])
}
fn tags(l:Locale,s:Code<'_>)->String{
    let Some(rows)=s.tags else{return String::new()};
    let tip=if s.permission.write()&&!s.branches.is_empty(){fill(TAG_PANEL_2,&[&icon("info"),&l.tr("code.tag_help"),&icon("down"),
        &l.tr("code.tag_help_text"),&l.tr("code.tag_immutable")])}else{String::new()};
    let listing=if rows.is_empty(){fill(TAG_PANEL_1,&[&l.tr("code.no_tags")])}else{
        list("tag-list",&rows.iter().map(|r|fill(TAG_PANEL_0,&[&icon("tag"),&escape(r.name),r.oid.0,r.oid.short(12)])).collect::<String>())
    };
    fill(TAG_PANEL_3,&[&l.tr("code.tags"),&rows.len().to_string(),&listing,&tip])
}
fn empty_import(l:Locale,s:Code<'_>,clone:&str)->String{
    if !s.permission.write(){return String::new()}
    let push="git push rattle HEAD:refs/heads/main";
    let (intro,cmds)=if !clone.starts_with("https://"){(l.tr("code.import_without_host"),push.into())}
        else {let arg=if clone.contains('['){format!("'{clone}'")}else{clone.into()};(l.tr("code.import_intro"),format!("git remote add rattle {arg}\n{push}"))};
    fill(EMPTY_REPO_IMPORT_2,&[&l.tr("code.import_branch"),&intro,&escape(&cmds),&l.tr("code.import_effect"),&l.tr("code.import_in_forge"),
        &l.tr("code.import_if_taken"),&l.tr("code.import_choose_other"),&l.tr("code.import_more")])
}
fn archive(l:Locale,s:Code<'_>)->String{
    if !s.actions.archive||s.branch.is_empty(){return String::new()}
    let Some(commit)=s.commits.first()else{return String::new()};
    let url=format!("{}/archive.zip?branch={}&oid={}",s.repo.slug.url(),form_pct(s.branch),commit.oid.0);
    fill(SOURCE_ARCHIVE_HELP_0,&[&escape(&url),&icon("archive"),&l.tr("code.zip_download"),&l.tr("code.zip_at_commit"),
        commit.oid.short(12),&l.tr("code.zip_no_history"),&l.tr("code.zip_lfs")])
}
pub(super) fn header(l:Locale,slug:Slug<'_>,tab:&str,title:&str,subtitle:&str,trail:&str,extra:&str,after:&str)->String{
    let lede=if subtitle.is_empty(){String::new()}else{fill(REPO_HEADER_1,&[&escape(subtitle)])};
    let heading=if tab=="code"&&title==slug.0{
        fill(REPO_HEADER_2,&[&icon("repo"),slug.0,&fill(REPO_HEADER_0,&[&l.tr("repo.private")])])+extra+&lede
    }else{fill(REPO_HEADER_3,&[&escape(title),extra,&lede])};
    fill(REPO_HEADER_4,&[tab,trail,&heading,after])
}
pub fn render(c:Chrome<'_>,s:Code<'_>)->Result<String,Denial>{
    render_with_controls(c,s,ForkLinks::default(),EditorLinks::None,false)
}
#[derive(Clone,Copy,Default)]
pub struct ForkLinks<'a>{pub create:bool,pub parent:Option<Slug<'a>>,pub sync:bool,pub review:bool}
#[derive(Clone,Copy)]
pub enum EditorLinks{None,Create,File}
pub fn render_with_controls(c:Chrome<'_>,s:Code<'_>,fork:ForkLinks<'_>,editor:EditorLinks,archived:bool)->Result<String,Denial>{
    render_with_details(c,s,fork,editor,archived,None)
}
pub fn render_with_details(c:Chrome<'_>,s:Code<'_>,fork:ForkLinks<'_>,editor:EditorLinks,archived:bool,
    details:Option<repository_catalog::Card<'_>>)->Result<String,Denial>{
    render_with_ssh(c,s,fork,editor,archived,details,None)
}
pub fn render_with_ssh(c:Chrome<'_>,s:Code<'_>,fork:ForkLinks<'_>,editor:EditorLinks,archived:bool,
    details:Option<repository_catalog::Card<'_>>,ssh_port:Option<u16>)->Result<String,Denial>{
    if !c.visible_repos.contains(&s.repo.slug){return Err(Denial::UnknownRepository)}
    let l=c.locale;let slug=s.repo.slug;let clone=clone_url(s);
    let prefix=if clone.starts_with('/'){fill(REPO_0,&[&l.tr("code.git_address_prefix")])}else{String::new()};
    let lfs_clone=if s.actions.lfs{fill(REPO_1,&[&l.tr("code.lfs_before_command"),&l.tr("code.lfs_before_clone")])}else{String::new()};
    let panel=tags(l,s);
    let tag_link=if !panel.is_empty()&&!s.branches.is_empty(){fill(REPO_2,&[&icon("tag"),&l.tr("code.tags")])}else{String::new()};
    let extra=new_branch(c,s)+&delete_branch(c,s)+&lfs_help(l,s);
    let extra=if extra.is_empty(){extra}else{fill(REPO_4,&[&extra])};
    let cloned=escape(&clone);
    let menu=fill(REPO_3,&[&icon("code"),&l.tr("repo.code"),&icon("down"),&icon("terminal"),&l.tr("code.clone_action"),&l.tr("wb.https"),
        &l.tr("code.git_address"),&cloned,&cloned,&prefix,&l.tr("code.git_login_before_token"),&l.tr("code.git_token"),&l.tr("code.git_token_scope"),
        &ssh_clone(s,l,ssh_port).unwrap_or_default(),&lfs_clone,&archive(l,s),&extra]);
    let search=if s.repo.features.search {
        let mut href=slug.url()+"/search";if !s.branch.is_empty(){href.push_str(&format!("?branch={}",form_pct(s.branch)))}
        fill(CODE_SEARCH_LINK_0,&[&escape(&href),&icon("search"),&l.tr("code.find_code")])
    }else{String::new()};
    let compare=if s.repo.features.compare && !s.repo.features.large && s.tip.is_some(){
        compare::link(l,slug,Some(s.branch))
    }else{String::new()};
    let fork_link=if fork.create&&c.session.actor.role==Role::Owner{
        format!("<a href=\"{0}/fork\">{1}</a><a href=\"{0}/template\">{2}</a>",
            slug.url(),l.tr("code.fork"),l.tr("code.template"))
    }else{String::new()};
    let fork_origin=fork.parent.filter(|p|c.visible_repos.contains(p)).map_or_else(String::new,|p|{
        let link=|enabled,op,key|if enabled{
            format!(" <a class=\"btn button-neutral\" href=\"{}/fork/{op}\">{}</a>",slug.url(),l.tr(key))
        }else{String::new()};
        format!("<p class=\"muted\">{} <a href=\"{}\">{}</a>{}{}</p>",l.tr("code.fork_origin"),p.url(),p.0,
            link(fork.sync,"sync","code.fork_sync"),link(fork.review,"review","code.fork_review"))
    });
    let file_action=|mode,key,path|{
        let mut href=format!("{}/edit?mode={mode}&branch={}",slug.url(),form_pct(s.branch));
        if path{href.push_str(&format!("&path={}",form_pct(s.path)));}
        format!("<a href=\"{}\">{}</a>",escape(&href),l.tr(key))
    };
    let edit=match editor{
        EditorLinks::Create=>file_action("add","code.editor_create",false),
        EditorLinks::File=>file_action("edit","code.editor_edit",true)+&file_action("delete","code.editor_delete",true),
        EditorLinks::None=>String::new(),
    };
    let changes=if edit.is_empty()&&fork_link.is_empty(){String::new()}else{
        let label=workspace::bilingual(l,"Действия","More actions");
        format!(r#"<details class="gh-code-extra" name="repo-code"><summary class="btn button-neutral" aria-label="{label}">{}<span>{label}</span>{}</summary><div class="gh-code-extra-panel">{edit}{fork_link}</div></details>"#,icon("plus"),icon("down"))
    };
    let toolbar=fill(REPO_5,&[&l.tr("code.tools"),&branch_picker(l,s),&tag_link,&(compare+&search+&changes),&menu]);
    let mut heading=header(l,slug,"code",slug.0,"","",&fork_origin,&toolbar);
    if archived{let _=write!(heading,"<p class=\"ws-warning\" role=\"status\">{}</p>",l.tr("code.archived"));}
    if let Some(card)=details.filter(|_|s.path.is_empty()){
        heading.push_str(&repository_catalog::about(c,slug,card,s.repo.features.admin));
    }
    let body=if s.branches.is_empty()&&s.commits.is_empty()&&s.path.is_empty(){
        heading+&fill(REPO_6,&[&l.tr("code.files"),&empty(l,"branch","code.no_branches","code.files_after_push"),&empty_import(l,s,&clone),&panel])
    }else{
        let (content,file)=match s.node{
            Node::Tree{entries,omitted}=>{
                let mut html=if omitted{fill(REPO_7,&[&l.tr("code.paths_omitted")])}else{String::new()};
                if !entries.is_empty()||!omitted{html.push_str(&tree(l,s,entries))}
                (html,false)
            }
            Node::Text(text) if text.len()<=128*1024=>(preview(l,text,s.actions.lfs),true),
            Node::Text(_)=>(empty(l,"file","code.file_oversized","code.open_file_locally"),true),
            Node::Binary=>(empty(l,"file","code.binary","code.file_format_unavailable"),true),
            Node::Limited=>(empty(l,"file","code.file_oversized","code.open_file_locally"),true),
            Node::Unavailable=>(empty(l,"file","code.file_not_shown","code.no_preview_file"),true),
        };
        let readme=if s.path.is_empty()&&!file{readme(l,s)}else{String::new()};
        let title=l.tr(if file{"code.file"}else{"code.files"});
        let history=if !s.branches.is_empty()&&!s.commits.is_empty(){fill(REPO_8,&[&icon("commit"),&l.tr("wb.branch_history")])}else{String::new()};
        let context=if file {
            let at=s.path.rsplit('/').next().unwrap_or("");
            let n=if at.is_empty(){title}else{escape(at)};
            let summary=match s.node{
                Node::Text(text) if text.len()<=128*1024=>source::stats(l,text),
                _=>l.tr("wb.preview"),
            };
            let file_history=s.tip.filter(|_|s.actions.commit_details).and_then(|tip|{
                let href=file_history::url(slug,s.branch,tip,s.path,None)?;
                let link=format!(r#"<a class="gh-history-link file-history-link" href="{}">{}<span>{}</span></a>"#,escape(&href),icon("commit"),l.tr("history.file"));
                if let Node::Text(text)=s.node {
                    if let Some(action)=file_history::blame_action(l,&href,tip,text){
                        return Some(format!(r#"<span class="file-actions">{action}{link}</span>"#));
                    }
                }
                Some(link)
            });
            fill(REPO_9,&[&n,&summary,file_history.as_deref().unwrap_or(&history)])
        }else if let Some(tip)=s.tip.or_else(||s.commits.first().map(|c|c.oid)){
            let subject=s.commits.first().filter(|c|c.oid==tip&&!c.subject.is_empty()).map_or_else(||l.tr("code.current_commit"),|c|escape(c.subject));
            fill(REPO_10,&[&icon("commit"),&title,&subject,tip.0,tip.short(8),&history])
        }else{fill(REPO_11,&[&title])};
        let mut resources=String::new();
        if !readme.is_empty()&&matches!(s.readme,ReadmeStatus::Existing(_)){resources.push_str(&fill(REPO_15,&[&fill(REPO_12,&[&icon("readme")])]))}
        if s.path.is_empty(){if let Node::Tree{entries,..}=s.node{
            if let Some(e)=entries.iter().find(|r|!r.directory&&matches!(r.name,"LICENSE"|"LICENSE.txt"|"LICENSE.md"|"COPYING")){
                resources.push_str(&fill(REPO_15,&[&fill(REPO_13,&[&escape(&repo_url(slug,s.branch,e.path)),&icon("file"),&escape(e.name)])]));
            }
        }}
        if s.path.is_empty()&&s.actions.archive&&!s.repo.features.large&&s.repo.features.discussions{
            for (op,key,ru,en) in [("releases","tag","Релизы","Releases"),("packages","archive","Пакеты","Packages"),
                ("actions","approved","Проверки","Actions"),("pages","readme","Сайт","Pages")]{
                let _=write!(resources,r#"<li><a href="{}/{op}">{}{}</a></li>"#,slug.url(),icon(key),workspace::bilingual(l,ru,en));
            }
        }
        let about=if resources.is_empty(){String::new()}else{fill(REPO_14,&[&l.tr("wb.resources")])+&resources+"</ul></aside>"};
        let pin=s.tip.filter(|_|s.actions.commit_details).map(|id|(slug,s.branch,id));
        let branch_history=fill(REPO_16,&[&l.tr("wb.branch_history"),&l.tr("code.recent_first_parent"),&timeline(l,s.commits,pin)]);
        heading+&fill(REPO_17,&[if about.is_empty(){""}else{" with-resources"},&crumbs(l,s),&context,&content,&readme,&branch_history,&panel,&about])
    };
    Ok(document(l,slug.0,&shell(c,Active::Repos,Some(RepoChrome{active:RepoTab::Code,branch:Some(s.branch),..s.repo}),&body)))
}
