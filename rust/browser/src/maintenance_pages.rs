// SPDX-License-Identifier: MIT
//! Canonical routes while the exclusive native catalogue-maintenance lease is held.
use super::*;
use copy_lease as fs;

pub(super) fn start(l:browser_discussion::Words,title:&str)->String{
 format!("<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{} · RattleVCS Forge</title><link rel=\"stylesheet\" href=\"/assets/forge.css\"></head><body><a class=\"skip\" href=\"#content\">{}</a><div class=\"forge-workbench gh-app\"><header class=\"forge-appbar gh-appbar\"><div class=\"gh-appbar-inner\"><a class=\"brand\" href=\"/\">RattleVCS <strong>Forge</strong></a></div></header><main id=\"content\" class=\"content forge-main gh-repo-content\" tabindex=\"-1\">",if l.ru{"ru"}else{"en"},title,l.t("Перейти к содержимому","Skip to content"))
}
fn cold(l:browser_discussion::Words)->&'static str{
 l.t("Git станет доступен после штатного перезапуска в режиме обслуживания Git.",
     "Git becomes available after a controlled restart into the Git service.")
}
pub(super) fn end(o:&mut String){o.push_str("</main></div></body></html>");}
pub(super) fn projects(l:browser_discussion::Words,rows:&[String],own:bool)->String{
 let t=l.t("Репозитории","Repositories");
 let mut o=start(l,t);o.push_str(&format!("<header class=\"page-heading\"><h1>{}</h1></header>",t));
 if own{o.push_str(l.t("<a class=\"btn btn-primary\" href=\"/repos/new\">Создать закрытый репозиторий</a>",
                      "<a class=\"btn btn-primary\" href=\"/repos/new\">New private repository</a>"));}
 o.push_str("<ul id=\"projects\" class=\"panel Box\">");
 for slug in rows{o.push_str(&format!("<li class=\"Box-row\"><a href=\"/r/{}\">{}</a></li>",slug,slug));}
 o.push_str("</ul>");
 if rows.is_empty(){o.push_str(l.t("<p>У вас пока нет доступных репозиториев.</p>","<p>No repositories are available to you.</p>"));}
 end(&mut o);o
}
pub(super) fn create(l:browser_discussion::Words,csrf:&str,nonce:&str,live:bool,importing:bool)->String{
 let t=if importing{l.t("Импорт репозитория","Import repository")}else{l.t("Новый закрытый репозиторий","New private repository")};
 let mut o=start(l,t);
 let intro=if importing{
  l.t("Создайте пустой закрытый репозиторий. Затем отправьте историю своей ветки из локальной копии с помощью Git.",
      "Create an empty private repository, then use Git in your local checkout to push your branch and its history.")
 }else if live{l.t("Используйте строчные латинские буквы, цифры и дефисы.","Use lowercase letters, digits and hyphens.")}else{cold(l)};
 o.push_str(&format!("<header class=\"page-heading\"><h1>{t}</h1><p>{intro}</p></header>"));
 if live{
  let (path,label)=if importing{("/repos/new",l.t("Создать пустой репозиторий","Create an empty repository"))}
   else{("/repos/new?import",l.t("Импортировать существующий репозиторий","Import an existing repository"))};
  o.push_str(&format!("<p><a href=\"{path}\">{label}</a></p>"));
 }
 o.push_str("<form class=\"panel account-fields repo-import-form\" id=\"repo-create\" method=\"post\" action=\"/repos/new\">");
 browser_issue::hidden(&mut o,csrf);
 let name=l.t("Имя репозитория","Repository name");
 let submit=if importing{l.t("Создать и перейти к импорту","Create and continue to import")}
  else{l.t("Создать закрытый репозиторий","Create private repository")};
 o.push_str(&format!("<input type=\"hidden\" name=\"nonce\" value=\"{nonce}\"><label for=\"repo-slug\">{name}<input id=\"repo-slug\" type=\"text\" name=\"slug\" minlength=\"1\" maxlength=\"63\" pattern=\"[a-z0-9](?:(?:[a-z0-9]|-){{0,61}}[a-z0-9])?\" autocomplete=\"off\" autocapitalize=\"none\" spellcheck=\"false\" required></label><button type=\"submit\" class=\"btn btn-primary\">{submit}</button></form>"));
 end(&mut o);o
}

// Repository attestation is the same physical catalogue + private factory
// receipt, even for setting/token links. This is not a slug-only SQL check.
pub(super) fn known(f:&volume::Fence,slug:&str)->Option<bool>{
 let h=f.maintenance()?;
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let rows=repo_create::registered(&db)?;
 repo_create::census(h,&rows,None,false)?;
 let b=rows.iter().any(|s|s==slug);human_auth::finish(f,db)?;Some(b)
}
pub(super) fn access(f:&volume::Fence,slug:&str,cookies:&[&str])->Option<Option<u8>>{
 let Some(d)=human_auth::cookie(cookies)? else{return Some(None)};
 if !known(f,slug)?{return Some(None);}
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let actor=browser_issue::principal(&db,slug,&d)?;
 human_auth::finish(f,db)?;
 Some(actor.map(|a|a.access))
}
#[derive(PartialEq,Eq)]
struct View{actor:browser_issue::Account,unborn:bool}
fn view(f:&volume::Fence,slug:&str,d:&[u8;32])->Option<Option<View>>{
 if !known(f,slug)?{return Some(None);}
 let h=f.maintenance()?;
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let actor=browser_issue::principal(&db,slug,d)?;
 let found=if let Some(actor)=actor{
  let dir=fs::dir(&h.repos,&format!("{}.git",slug))?;
  let mark=fs::read(&dir,".rv-forge-registration",130)?;
  let mark=str::from_utf8(&mark).ok()?;
  let unborn=slug!=h.anchor&&repo_create::tree(&dir,mark,true).is_some();
  Some(View{actor,unborn})
 }else{None};
 human_auth::finish(f,db)?;
 if !known(f,slug)?{return None;}
 Some(found)
}
pub(super) fn code(f:&volume::Fence,slug:&str,cookies:&[&str])->Reply{
 let l=browser_discussion::locale(cookies);
 let d=match human_auth::cookie(cookies){Some(Some(d))=>d,Some(None)=>return browser_denied_lang(l),None=>return bad_head()};
 let snap=match view(f,slug,&d){Some(Some(v))=>v,Some(None)=>return not_found(),None=>return unavailable()};
 let mut o=start(l,slug);
 o.push_str(&format!("<header class=\"page-heading repo-page-heading code\"><div class=\"gh-repo-identity\"><h1 translate=\"no\">{}</h1><span class=\"private-mark Label\">{}</span></div><nav class=\"repo-subnav gh-repo-subnav\" aria-label=\"{}\"><a aria-current=\"page\" href=\"/r/{}\">{}</a>",slug,l.t("Закрытый","Private"),l.t("Разделы репозитория","Repository sections"),slug,l.t("Код","Code")));
 if snap.actor.access==3{o.push_str(&format!("<a href=\"/r/{}/settings\">{}</a><a href=\"/r/{}/tokens\">{}</a>",slug,l.t("Настройки","Settings"),slug,l.t("Токены Git","Git tokens")));}
 o.push_str("</nav></header>");
 if snap.unborn{
  o.push_str(&format!("<section id=\"code-unborn\" class=\"panel Box\"><header class=\"panel-header\"><h2>{}</h2></header><div class=\"panel-copy\"><p>{}</p><p>{}</p>",l.t("Первый коммит ещё не отправлен","No commits yet"),cold(l),l.t("Используйте HTTPS-адрес и отдельный токен Git.","Use the HTTPS URL and a separate Git token.")));
  o.push_str(&format!("<p><code>https://{}/git/{}.git</code></p></div></section>",f.host,slug));
 }else{
  o.push_str(&format!("<section id=\"code-cold\"><p>{}</p></section>",l.t("Файлы и история доступны в режиме обслуживания Git. Здесь они не загружаются.","Files and history are available in the Git service. They are not loaded in maintenance mode.")));
 }
 end(&mut o);
 match view(f,slug,&d){Some(Some(v)) if v==snap=>(200,o),Some(_)=>not_found(),None=>unavailable()}
}
