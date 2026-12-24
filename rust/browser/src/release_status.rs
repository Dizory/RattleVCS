// SPDX-License-Identifier: MIT
#[path="../../release-check/status.rs"]mod status;
pub fn card(ru:bool)->String{
 let t=|r:&'static str,e:&'static str|if ru{r}else{e};
 let mut s=format!("<section class=\"panel\" id=\"server-release-check\"><h2>{}</h2><p>{}</p>",t("Обновления сервера","Server updates"),t("Ежедневная проверка стабильных релизов. Автоустановки нет.","Daily stable release check. No automatic installation."));
 let installed=option_env!("RV_RELEASE_VERSION").filter(|v|status::version(v).is_some());
 if let Some(v)=installed {s.push_str(&format!("<p>{}: <code>{v}</code></p>",t("Установлено","Installed")));}
 else {s.push_str(t("<p>Версия сборки не задана.</p>","<p>Build version not configured.</p>"));}
 if let Some(r)=status::read().filter(|x|Some(x.installed.as_str())==installed&&status::now().is_some_and(|n|x.checked<=n&&n-x.checked<=172800)){
  s.push_str(&format!("<p>{}: {}</p>",t("Последняя проверка","Last check"),status::utc(r.checked).unwrap()));
  if let Some(tag)=r.latest.as_ref(){
   let url=status::release_url(tag).unwrap();
   s.push_str(&format!("<p>{}: <a href=\"{url}\" rel=\"noreferrer\">{tag}</a> — {}</p>",t("Последний стабильный релиз","Latest stable release"),if r.update(){t("Доступна новая версия","Update available")}else{t("Новой версии нет","No newer version")}));
  }else{s.push_str(t("<p>Проверка недоступна.</p>","<p>Check unavailable.</p>"));}
 }else{s.push_str(t("<p>Нет свежего подтверждённого результата.</p>","<p>No recent verified result.</p>"));}
 s.push_str("</section>");s
}
