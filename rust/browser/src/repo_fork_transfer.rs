// SPDX-License-Identifier: MIT
//! Select and confirm both branch tips before copying across a private fork.
use super::*;
use browser_fork::{Action,Transfer};
use std::os::unix::net::UnixDatagram;

type Branches=Vec<(String,String)>;
struct View{parent:String,csrf:String,actor:String,fork_heads:Branches,parent_heads:Branches}

fn load(f:&volume::Fence,slug:&str,session:&[u8;32],action:Action,l:browser_discussion::Words)->Result<View,Reply>{
    let Some(h)=f.maintenance().filter(|h|h.active_member(slug))else{return Err(not_found())};
    let denied=||browser_denied_lang(l);
    let open_error=|e|match e{rv_git::ReadError::Denied=>denied(),_=>unavailable()};
    let fork=git_session::Repository::open(f,slug,session,Duration::from_secs(4)).map_err(open_error)?;
    if fork.actor.access<2{return Err(denied())}
    let parent=h.fork_parent(slug,&fork.actor.visible).ok_or_else(denied)?.to_owned();
    let mut fork_heads=fork.branches().map_err(open_error)?;
    if action==Action::Sync{fork_heads.retain(|(name,_)|name=="main");}
    let (actor,csrf)=(fork.actor.name.clone(),fork.actor.csrf.clone());
    drop(fork);
    let upstream=git_session::Repository::open(f,&parent,session,Duration::from_secs(4)).map_err(open_error)?;
    if (action==Action::Review&&(!h.pr_open()||parent!=h.anchor||upstream.actor.access<2))
        ||upstream.actor.name!=actor||upstream.actor.csrf!=csrf{return Err(denied())}
    let parent_heads=upstream.branches().map_err(open_error)?;
    if upstream.authorized()!=Some(true){return Err(denied())}
    drop(upstream);
    Ok(View{parent,csrf,actor,fork_heads,parent_heads})
}

fn split_pin(raw:&str)->Option<(&str,&str)>{
    let (name,oid)=raw.split_once('@')?;
    (rv_git::valid_branch(name.as_bytes())&&rv_git::hex_id(oid.as_bytes())).then_some((name,oid))
}

fn choices(body:&mut String,label:&str,name:&str,values:&Branches){
    body.push_str(&format!("<label>{label} <select name=\"{name}\" required>"));
    for (branch,oid) in values{
        body.push_str("<option value=\"");browser_issue::safe(body,branch);
        body.push_str(&format!("@{oid}\"{}>",if branch=="main"{" selected"}else{""}));
        browser_issue::safe(body,branch);
        body.push_str(&format!(" · {}</option>",&oid[..12]));
    }
    body.push_str("</select></label>");
}

pub(super) fn page(f:&volume::Fence,slug:&str,action:Action,cookies:&[&str])->Reply{
    let l=browser_discussion::locale(cookies);
    let session=match human_auth::cookie(cookies){Some(Some(v))=>v,Some(None)=>return browser_denied_lang(l),None=>return bad_head()};
    let view=match load(f,slug,&session,action,l){Ok(v)=>v,Err(reply)=>return reply};
    let (title,action_path,message)=match action{
        Action::Sync=>(l.t("Синхронизация форка","Sync fork"),"sync",l.t(
            "Ветка main форка получит новые коммиты при возможности быстрого продвижения.",
            "The fork’s main will advance to the selected upstream commit when their history allows a fast-forward.")),
        Action::Review=>(l.t("Запрос на слияние в источник","Pull request to upstream"),"review",l.t(
            "Коммиты форка будут опубликованы в принимающей ветке исходного репозитория и доступны всем, кто может его читать. Затем откроется форма запроса на слияние. Принимающая ветка сохраняется, даже если вы закроете форму.",
            "Fork commits will be copied into a receiving branch readable by everyone with access to the upstream repository. The pull request form opens next. The receiving branch stays available if you leave the form.")),
    };
    let mut body=maintenance_pages::start(l,title);
    body.push_str(&format!("<header class=\"page-heading\"><h1>{title}</h1><p><a href=\"/r/{slug}\">{slug}</a> · <a href=\"/r/{}\">{}</a></p></header><p>{message}</p>",view.parent,view.parent));
    if view.fork_heads.is_empty()||view.parent_heads.is_empty(){
        body.push_str(l.t("<p>Для переноса нужны ветки в обоих репозиториях.</p>","<p>Both repositories need a published branch for this operation.</p>"));
    }else{
        body.push_str(&format!("<form id=\"fork-transfer\" method=\"post\" action=\"/r/{slug}/fork/{action_path}\">"));
        browser_issue::hidden(&mut body,&view.csrf);
        choices(&mut body,l.t("Ветка форка","Fork branch"),"fork_tip",&view.fork_heads);
        choices(&mut body,l.t("Ветка источника","Upstream branch"),"parent_tip",&view.parent_heads);
        let label=match action{Action::Sync=>l.t("Синхронизировать main","Sync main"),
            Action::Review=>l.t("Опубликовать ветку и перейти к запросу","Publish branch and open PR form")};
        body.push_str(&format!("<button class=\"btn btn-primary\">{label}</button></form>"));
    }
    maintenance_pages::end(&mut body);
    (200,body)
}

pub(super) fn post(socket:&UnixDatagram,f:&volume::Fence,slug:&str,action:Action,raw:&[u8],cookies:&[&str])->Reply{
    use browser_branch::Outcome;
    let l=browser_discussion::locale(cookies);
    let Some(h)=f.maintenance().filter(|h|h.active_member(slug))else{return not_found()};
    let session=match human_auth::cookie(cookies){Some(Some(v))=>v,Some(None)=>return browser_denied_lang(l),None=>return bad_head()};
    let Some(fields)=frontend::fields(raw).filter(|v|v.len()==3)else{return bad_view()};
    let (Some((fork_branch,fork_pin)),Some((parent_branch,parent_pin)),Some(csrf))=(
        fields.get("fork_tip").and_then(|v|split_pin(v)),fields.get("parent_tip").and_then(|v|split_pin(v)),fields.get("csrf"),
    )else{return bad_view()};
    let view=match load(f,slug,&session,action,l){Ok(v)=>v,Err(reply)=>return reply};
    if csrf.len()!=43||unsafe{CRYPTO_memcmp(csrf.as_ptr(),view.csrf.as_ptr(),43)}!=0{return browser_denied_lang(l)}
    let conflict=||answer(409,l.t("Проверьте коммиты выбранных веток. Синхронизация требует быстрого продвижения main.",
                                  "Check the selected branch tips. Synchronization requires a fast-forward of main."));
    if !view.fork_heads.iter().any(|(branch,oid)|branch==fork_branch&&oid==fork_pin)
        ||!view.parent_heads.iter().any(|(branch,oid)|branch==parent_branch&&oid==parent_pin)||fork_pin==parent_pin{
        return conflict()
    }
    let request=Transfer{action,session:browser_pr::Session{digest:&session,username:&view.actor,csrf},
        fork:slug,parent:&view.parent,fork_branch,parent_branch,fork_pin,parent_pin};
    let Some(wire)=request.encode()else{return bad_view()};
    let Some(witness)=h.member_witness(slug)else{return unavailable()};
    match repo_pull_open::exchange_reply(socket,&wire,||h.owner_alive(),Outcome::decode){
        Some(Outcome::Created) if action==Action::Sync=>(303,format!("/r/{slug}")),
        Some(Outcome::Created)=>{
            let base=parent_branch.replace('/',"%2F");
            let head=request.review_branch(&witness).replace('/',"%2F");
            (303,format!("/r/{}/compare?base={base}&head={head}&expected_base={parent_pin}&expected_head={fork_pin}&new=1",view.parent))
        },
        Some(Outcome::Conflict)=>conflict(),
        Some(Outcome::Denied)=>browser_denied_lang(l),
        _=>unavailable(),
    }
}
