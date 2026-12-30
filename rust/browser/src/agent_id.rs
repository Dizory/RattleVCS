// SPDX-License-Identifier: MIT
//! Owner-managed service catalogue on the attested paired/COPY-born roster.
use super::*;
use Val::{Blob as B,Num as N,Text as T};
use human_auth::Ticket;
const SQLITE_BLOB_KIND:i32=4;
unsafe extern "C"{fn sqlite3_column_blob(stmt:Statement,col:i32)->*const std::ffi::c_void;}

const MAX_REPO:i64=32;
const MAX_TOTAL:i64=4096;
const MAX_FORM:usize=4096;
const MAX_RECEIPTS:usize=64;
const AGE:Duration=Duration::from_secs(180);
// Order and bits are the exact Forge .29 reference. Merge is a separate
// versioned operator opt-in, not permission inherited from old masks.
const SCOPES:[(&str,&str,u16);10]=[
 ("scope_repo_read","repo.read",1),("scope_discussion_read","discussion.read",2),
 ("scope_discussion_write","discussion.write",4),("scope_discussion_moderate","discussion.moderate",8),
 ("scope_wake_consume","wake.consume",16),("scope_issue_read","issue.read",32),
 ("scope_issue_write","issue.write",64),("scope_pr_read","pr.read",128),
 ("scope_pr_write","pr.write",256),("scope_pr_merge","pr.merge",512),
];
const ROWS:&[u8]=b"SELECT c.id,c.audience,c.scope_mask,c.expires_at,c.generation,c.label,c.issuer,c.created_at,c.issued_at,c.issued_at<=?1 AND c.expires_at>?1 AND u.role='owner' AND c.issuer_revision=u.session_revision FROM main.agent_credentials c JOIN main.users u ON u.username=c.issuer WHERE c.slug=?2 ORDER BY c.created_at,c.id LIMIT 33\0";
const REVISE:&[u8]=b"SELECT session_revision FROM main.users WHERE username=?1 AND role='owner'\0";
const REVOKE:&[u8]=b"DELETE FROM main.agent_credentials WHERE slug=?1 AND id=?2\0";
const CREATE:&[u8]=b"INSERT INTO main.agent_credentials(id,slug,audience,digest,scope_mask,label,issuer,issuer_revision,generation,created_at,issued_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,0,?9,?9,?10)\0";
const STILL:&[u8]=b"SELECT count(*) FROM main.agent_credentials c JOIN main.users u ON u.username=c.issuer AND u.role='owner' AND u.session_revision=c.issuer_revision WHERE c.slug=?1 AND c.id=?2 AND c.digest=?3 AND c.issuer=?4 AND c.audience=?5 AND c.scope_mask=?6 AND c.generation=?8 AND c.issued_at<=?7 AND c.expires_at>?7\0";

#[derive(Clone,Copy,PartialEq,Eq)]
enum Audience{Api,Mcp}
impl Audience{
 fn parse(s:&str)->Option<Self>{match s{"forge-api"=>Some(Self::Api),"forge-mcp"=>Some(Self::Mcp),_=>None}}
 fn label(self)->&'static str{match self{Self::Api=>"forge-api",Self::Mcp=>"forge-mcp"}}
 fn prefix(self)->&'static str{match self{Self::Api=>"rva_api_",Self::Mcp=>"rva_mcp_"}}
}
fn ct(a:&[u8],b:&[u8])->bool{a.len()==b.len()&&(unsafe{CRYPTO_memcmp(a.as_ptr(),b.as_ptr(),a.len())})==0}
fn tok(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(alnum)}
fn label(s:&str)->bool{
 let n=s.chars().count();
 n>=1&&n<=80&&s.len()<=160&&!s.chars().all(char::is_whitespace)&&s.chars().all(pat_label::allowed)&&
  !s.as_bytes().windows(43).any(|x|x.iter().copied().all(alnum))
}
fn owner(db:&Db,slug:&str,d:&[u8;32])->Option<Option<browser_issue::Account>>{
 Some(browser_issue::principal(db,slug,d)?.filter(|a|a.access==3))
}
struct Permit{slug:String,session:[u8;32],action:u8,merge:bool,nonce:Ticket,expiry:Instant}
pub struct Permits(std::collections::VecDeque<Permit>);
impl Permits{
 pub fn new()->Self{Self(std::collections::VecDeque::new())}
 fn mint(&mut self,slug:&str,d:&[u8;32],action:u8,merge:bool)->Option<String>{
  let now=Instant::now();self.0.retain(|p|p.expiry>now);
  while self.0.len()>=MAX_RECEIPTS{self.0.pop_front();}
  let nonce=human_auth::new_ticket()?;
  let form=nonce.text().to_string();
  self.0.push_back(Permit{slug:slug.to_owned(),session:*d,action,merge,nonce,expiry:now+AGE});Some(form)
 }
 fn consume(&mut self,slug:&str,d:&[u8;32],raw:&str,action:u8,merge:bool)->bool{
  let now=Instant::now();self.0.retain(|p|p.expiry>now);
  let i=self.0.iter().position(|p|p.slug==slug&&p.action==action&&(!merge||p.merge)&&ct(&p.session,d)&&ct(p.nonce.text().as_bytes(),raw.as_bytes()));
  i.and_then(|n|self.0.remove(n)).is_some()
 }
}

#[derive(PartialEq,Eq)]
struct Row{id:String,aud:Audience,mask:u16,label:String,issuer:String,expiry:i64,generation:i64,active:bool}
#[derive(PartialEq,Eq)]
struct View{owner:browser_issue::Account,rows:Vec<Row>}
fn list(f:&volume::Fence,slug:&str,d:&[u8;32])->Option<Option<View>>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let Some(owner)=owner(&db,slug,d)? else{human_auth::finish(f,db)?;return Some(None)};
 let now=human_auth::now()?;
 let s=db.bound(ROWS,&[N(now),T(slug)],true)?;
 let mut rows=Vec::new();
 loop{
  let rc=unsafe{sqlite3_step(s.0)};
  if rc==SQLITE_DONE{break}
  if rc!=SQLITE_ROW||rows.len()>=MAX_REPO as usize{return None}
  let id=browser_issue::text(s.0,0,22)?;let aud=Audience::parse(&browser_issue::text(s.0,1,9)?)?;
  let mask=integer(s.0,2)?;let expiry=integer(s.0,3)?;let generation=integer(s.0,4)?;
  let lbl=browser_issue::text(s.0,5,160)?;let issuer=browser_issue::text(s.0,6,32)?;
  let created=integer(s.0,7)?;let issued=integer(s.0,8)?;let live=integer(s.0,9)?;
  if !tok(&id,22)||!label(&lbl)||!(1..=1023).contains(&mask)||!(0..=2147483647).contains(&generation)||
    created<=0||issued<created||expiry<=issued||expiry>issued.checked_add(7_776_000)?||!matches!(live,0|1){return None}
  rows.push(Row{id,aud,mask:mask as u16,label:lbl,issuer,expiry,generation,active:live==1});
 }
 s.finish()?;human_auth::finish(f,db)?;Some(Some(View{owner,rows}))
}
fn integer(s:Statement,i:i32)->Option<i64>{
 (unsafe{sqlite3_column_type(s,i)}==SQLITE_INTEGER).then(||unsafe{sqlite3_column_int64(s,i)})
}
const ROTATE_PICK:&[u8]=b"SELECT audience,scope_mask,generation,digest FROM main.agent_credentials WHERE slug=?1 AND id=?2 AND ((audience='forge-mcp' AND (scope_mask & ?4)=scope_mask) OR (audience='forge-api' AND (scope_mask & ?5)=scope_mask)) AND scope_mask IN (1,2,4,16,32,64,128,256) AND issued_at<=?3 AND expires_at>?3\0";
const ROTATE:&[u8]=b"UPDATE main.agent_credentials SET digest=?3,issuer=?4,issuer_revision=?5,generation=generation+1,issued_at=?6,expires_at=?7 WHERE slug=?1 AND id=?2 AND generation=?8 AND audience=?10 AND scope_mask=?9\0";
enum Form{Create{csrf:String,nonce:String,aud:Audience,mask:u16,days:i64,label:String,poll_events:bool},Revoke{csrf:String,nonce:String,id:String},Rotate{csrf:String,nonce:String,id:String,days:i64}}
type Grants=(u16,u16);
fn scopes(allow:Grants,aud:Audience)->u16{match aud{Audience::Mcp=>allow.0,Audience::Api=>allow.1}}
fn decode(raw:&[u8],op:u8,allowed:Grants)->Option<Form>{
 let issue=op==1;
 let mut csrf=None;let mut nonce=None;let mut id=None;let mut aud=None;let mut days=None;let mut name=None;let mut mask=0u16;let mut confirm=false;let mut poll_events=false;
 for pair in raw.split(|x|*x==b'&'){
  let at=pair.iter().position(|x|*x==b'=')?;let k=&pair[..at];let v=&pair[at+1..];
  match k{
   b"csrf" if csrf.is_none()=>csrf=Some(browser_issue::unquote(v,43)?),
   b"nonce" if nonce.is_none()=>nonce=Some(browser_issue::unquote(v,43)?),
   b"credential_id" if !issue&&id.is_none()=>id=Some(browser_issue::unquote(v,22)?),
   b"audience" if issue&&aud.is_none()=>aud=Some(Audience::parse(&browser_issue::unquote(v,9)?)?),
   b"days" if (issue||op==3)&&days.is_none()=>days=Some(browser_issue::unquote(v,2)?),
   b"label" if issue&&name.is_none()=>name=Some(browser_issue::unquote(v,160)?),
   b"confirm_pr_merge" if issue&&!confirm&&v==b"1"=>confirm=true,
   b"confirm_event_polling" if issue&&!poll_events&&v==b"1"=>poll_events=true,
   _ if issue=>{
    let bit=SCOPES.iter().find(|(key,_,_)|key.as_bytes()==k)?.2;
    if v!=b"1"||bit&(allowed.0|allowed.1)!=bit||mask!=0{return None}
    mask|=bit;
   },
   _=>return None,
  }
 }
 let csrf=csrf?;let nonce=nonce?;
 if !tok(&csrf,43)||!tok(&nonce,43){return None}
 if !issue{
  let id=id?;if !tok(&id,22){return None}
  if op==2{return Some(Form::Revoke{csrf,nonce,id});}
  let days=term(days?)?;
  return Some(Form::Rotate{csrf,nonce,id,days});
 }
 let days=term(days?)?;let label_text=name?;
 let aud=aud?;
 if mask==0||!mask.is_power_of_two()||mask&scopes(allowed,aud)!=mask||!label(&label_text){return None;}
 let merge=mask==merge_issue_grant::MERGE;if merge!=confirm||merge&&aud!=Audience::Mcp{return None;}
 if poll_events&&(aud!=Audience::Api||mask!=events_api::SCOPE){return None}
 Some(Form::Create{csrf,nonce,aud,mask,days,label:label_text,poll_events})
}

fn term(s:String)->Option<i64>{
 if s.len()>2||s.starts_with('0')||!s.bytes().all(|v|v.is_ascii_digit()){return None;}
 let n=s.parse::<i64>().ok()?;(1..=90).contains(&n).then_some(n)
}
struct Reveal{key:Ticket,aud:Audience}
enum Applied{Created(Reveal),Revoked,Denied,Conflict,Storage}
#[allow(clippy::too_many_arguments)]
fn current_issue(f:&volume::Fence,slug:&str,d:&[u8;32],csrf:&str,id:&str,expected:&[u8;32],issuer:&str,aud:Audience,mask:u16,generation:i64)->Option<bool>{
 let db=Db::open(f,false)?;db.check_schema(f,false)?;
 let current=owner(&db,slug,d)?.is_some_and(|u|u.name==issuer&&ct(u.csrf.as_bytes(),csrf.as_bytes()));
 let valid=current&&db.number(STILL,&[T(slug),T(id),B(expected),T(issuer),T(aud.label()),N(mask as i64),N(human_auth::now()?),N(generation)])?==1;
 human_auth::finish(f,db)?;Some(valid)
}
fn mutate(f:&volume::Fence,slug:&str,d:&[u8;32],p:&mut Permits,form:Form,allowed:Grants)->Applied{
 (||{
  let _gate=f.maintenance()?.hot_gate()?;
  let event_feed=matches!(&form,Form::Create{poll_events:true,..});
  let (csrf,nonce,action)=match &form{Form::Create{csrf,nonce,..}=>(csrf,nonce,0),Form::Revoke{csrf,nonce,..}=>(csrf,nonce,1),Form::Rotate{csrf,nonce,..}=>(csrf,nonce,2)};
  let archived=action!=1&&workspace::repository_archive::read(f,slug)?.archived;
  if event_feed{
   // Opening the workspace may create a file. Verify authority before that
   // side effect, and verify it again in the transaction that creates the key.
   let db=Db::open(f,false)?;db.check_schema(f,false)?;
   let valid=owner(&db,slug,d)?.is_some_and(|a|ct(a.csrf.as_bytes(),csrf.as_bytes()));
   human_auth::finish(f,db)?;
   if !valid||archived||f.maintenance()?.agent_grants(slug)?.1&events_api::SCOPE==0{return Some(Applied::Denied)}
  }
  let db=if event_feed{workspace::open_events(f,true)?}else{let db=Db::open(f,true)?;db.check_schema(f,true)?;db};
  let Some(who)=owner(&db,slug,d)?.filter(|a|ct(a.csrf.as_bytes(),csrf.as_bytes())) else{return Some(Applied::Denied)};
  if archived{return Some(Applied::Denied)}
  let merge=matches!(&form,Form::Create{aud:Audience::Mcp,mask:merge_issue_grant::MERGE,..});
  // Recheck the attested current catalogue and both pinned operator marks
  // under the SAME publish gate and SQLite writer reservation as issuance.
  if merge{
   let h=f.maintenance()?;let rows=repo_create::registered(&db)?;repo_create::census(h,&rows,None,false)?;
   if !rows.iter().any(|s|s==slug)||h.agent_grants(slug).is_none_or(|(m,_)|m&merge_issue_grant::MERGE==0){return Some(Applied::Denied)}
  }
  if !p.consume(slug,d,nonce,action,merge){return Some(Applied::Conflict)}
  match form{
   Form::Rotate{csrf,id,days,..}=>{
    let now=human_auth::now()?;let val=[T(slug),T(&id),N(now),N(i64::from(allowed.0)),N(i64::from(allowed.1))];
    let q=db.bound(ROTATE_PICK,&val,true)?;
    if unsafe{sqlite3_step(q.0)}!=SQLITE_ROW{return Some(Applied::Conflict);}
    let mask=u16::try_from(integer(q.0,1)?).ok()?;
    let aud=Audience::parse(&browser_issue::text(q.0,0,9)?)?;
    if !mask.is_power_of_two()||mask&scopes(allowed,aud)!=mask{return None;}
    let generation=integer(q.0,2)?;
    if !(0..2147483647).contains(&generation){return Some(Applied::Conflict);}
    if unsafe{sqlite3_column_type(q.0,3)}!=SQLITE_BLOB_KIND||unsafe{sqlite3_column_bytes(q.0,3)}!=32{return None;}
    let raw=unsafe{sqlite3_column_blob(q.0,3)};if raw.is_null(){return None;}
    let mut previous=[0u8;32];previous.copy_from_slice(unsafe{std::slice::from_raw_parts(raw.cast::<u8>(),32)});
    if unsafe{sqlite3_step(q.0)}!=SQLITE_DONE{return None;}
    q.finish()?;
    let key=human_auth::new_ticket()?;
    let expected=human_auth::service_digest(aud.label(),aud.prefix(),&key)?;
    if ct(&expected,&previous){return None;}
    let rev=db.number(REVISE,&[T(&who.name)])?;if rev<0{return None;}
    let expiry=now.checked_add(days.checked_mul(86400)?)?;
    db.exec(ROTATE,&[T(slug),T(&id),B(&expected),T(&who.name),N(rev),N(now),N(expiry),N(generation),N(i64::from(mask)),T(aud.label())])?;
    if db.number(b"SELECT changes()\0",&[])?!=1{return None;}
    human_auth::check_pages(&db)?;human_auth::finish(f,db)?;
    if !current_issue(f,slug,d,&csrf,&id,&expected,&who.name,aud,mask,generation+1)?{return Some(Applied::Denied);}
    Some(Applied::Created(Reveal{key,aud}))
   },
   Form::Revoke{id,..}=>{
    db.exec(REVOKE,&[T(slug),T(&id)])?;
    human_auth::finish(f,db)?;Some(Applied::Revoked)
   },
   Form::Create{csrf,aud,mask,days,label,poll_events,..}=>{
    let per=db.number(b"SELECT count(*) FROM main.agent_credentials WHERE slug=?1\0",&[T(slug)])?;
    let all=db.number(b"SELECT count(*) FROM main.agent_credentials\0",&[])?;
    if per>=MAX_REPO||all>=MAX_TOTAL{return Some(Applied::Conflict)}
    let rev=db.number(REVISE,&[T(&who.name)])?;if rev<0{return None}
    let now=human_auth::now()?;if now<=0{return None}
    let id=human_auth::pat_id()?;let key=human_auth::new_ticket()?;
    let expected=human_auth::service_digest(aud.label(),aud.prefix(),&key)?;
    db.exec(CREATE,&[T(&id),T(slug),T(aud.label()),B(&expected),N(mask as i64),T(&label),T(&who.name),N(rev),N(now),N(now.checked_add(days.checked_mul(86400)?)?)])?;
    if poll_events{events_api::consent(&db,slug,&id,now)?;}
    if merge&&f.maintenance()?.agent_grants(slug)?.0&merge_issue_grant::MERGE==0{return Some(Applied::Denied)}
    workspace::finish_acl(f,db,event_feed,true)?;
    if merge&&f.maintenance()?.agent_grants(slug)?.0&merge_issue_grant::MERGE==0{return Some(Applied::Denied)}
    if !current_issue(f,slug,d,&csrf,&id,&expected,&who.name,aud,mask,0)?{return Some(Applied::Denied)}
    Some(Applied::Created(Reveal{key,aud}))
   },
  }
 })().unwrap_or(Applied::Storage)
}

fn start(l:browser_discussion::Words,title:&str)->String{
 format!("<!doctype html><html lang=\"{}\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title><main><h1>{}</h1>",
    if l.ru{"ru"}else{"en"},title,title)
}
fn nonce_html(out:&mut String,raw:&str){
 out.push_str("<input type=\"hidden\" name=\"nonce\" value=\"");out.push_str(raw);out.push_str("\">");
}
fn view(l:browser_discussion::Words,b:&str,v:&View,create:&str,revoke:&str,rotate:&str,allowed:Grants)->String{
 let mut s=start(l,l.t("Ключи сервисов репозитория","Repository service credentials"));
 s.push_str(l.t("<p>Укажите аудиторию и только нужные scopes. Секреты не хранятся в списке.</p>",
                "<p>Choose the audience and only the needed scopes. Secret values are never listed.</p>"));
 s.push_str(&format!("<form id=\"service-issue\" method=\"post\" action=\"{}/create\">",b));
 browser_issue::hidden(&mut s,&v.owner.csrf);nonce_html(&mut s,create);
 s.push_str(l.t("<label>Название ","<label>Label "));
 s.push_str("<input name=\"label\" maxlength=\"80\" required></label>");
 if allowed.1==0{s.push_str("<input type=\"hidden\" name=\"audience\" value=\"forge-mcp\"><p>Forge MCP</p>");}
 else{
  s.push_str(l.t("<label>Аудитория ","<label>Audience "));
  s.push_str("<select name=\"audience\" required><option value=\"\"></option>");
  if allowed.0!=0{s.push_str("<option value=\"forge-mcp\">Forge MCP</option>");}
  s.push_str("<option value=\"forge-api\">Forge API</option></select></label>");
 }
 s.push_str(l.t("<label>Срок (дней) ","<label>Lifetime (days) "));
 s.push_str("<input name=\"days\" type=\"number\" min=\"1\" max=\"90\" value=\"2\" required></label><fieldset>");
 for (key,scope,bit) in SCOPES{
  if bit&(allowed.0|allowed.1)!=bit{continue}
  s.push_str(&format!("<label><input type=\"checkbox\" name=\"{}\" value=\"1\"><code>{}</code></label>",key,scope));
 }
 s.push_str("</fieldset>");
 if allowed.1&events_api::SCOPE!=0{
  s.push_str(l.t(
   "<label><input type=\"checkbox\" name=\"confirm_event_polling\" value=\"1\"> Разрешить чтение новых событий через REST этому ключу Forge API с правом wake.consume</label>",
   "<label><input type=\"checkbox\" name=\"confirm_event_polling\" value=\"1\"> Allow REST polling of new events for this Forge API credential with wake.consume</label>"));
 }
 if allowed.0&merge_issue_grant::MERGE!=0{
  s.push_str(l.t("<p role=\"alert\"><strong>Опасное разрешение:</strong> pr.merge позволяет агенту сливать PR в этом репозитории. Только Forge MCP, отдельно от других scopes.</p><label><input type=\"checkbox\" name=\"confirm_pr_merge\" value=\"1\"> Я явно разрешаю слияние PR этим ключом</label>","<p role=\"alert\"><strong>Sensitive permission:</strong> pr.merge lets this agent merge PRs in this repository. Forge MCP only, separate from other scopes.</p><label><input type=\"checkbox\" name=\"confirm_pr_merge\" value=\"1\"> I explicitly allow this credential to merge PRs</label>"));
 }
 s.push_str(l.t("<button>Выдать ключ</button></form>","<button>Issue credential</button></form>"));
 s.push_str("<ul id=\"service-list\">");
 for row in &v.rows{
  s.push_str("<li><strong>");browser_issue::safe(&mut s,&row.label);s.push_str("</strong><p>");
  s.push_str(l.t("ID …","ID …"));s.push_str(&row.id[18..]);
  s.push_str(if row.active{l.t(" · действует · "," · active · ")}else{l.t(" · недействителен · "," · inactive · ")});
  s.push_str(row.aud.label());s.push_str(l.t(" · истекает (Unix) "," · expires (Unix) "));
  s.push_str(&row.expiry.to_string());s.push_str(" · generation ");s.push_str(&row.generation.to_string());s.push_str("</p><p>");
  for (_,scope,bit) in SCOPES{if row.mask&bit!=0{s.push_str(scope);s.push(' ');}}
  s.push_str("</p></li>");
 }
 s.push_str("</ul>");
 if !v.rows.is_empty(){
  s.push_str(&format!("<form id=\"service-revoke\" method=\"post\" action=\"{}/revoke\">",b));
  browser_issue::hidden(&mut s,&v.owner.csrf);nonce_html(&mut s,revoke);
  s.push_str(l.t("<label>Ключ <select name=\"credential_id\" required>","<label>Credential <select name=\"credential_id\" required>"));
  s.push_str("<option value=\"\"></option>");
  for row in &v.rows{
   s.push_str("<option value=\"");s.push_str(&row.id);s.push_str("\">");
   browser_issue::safe(&mut s,&row.label);s.push_str(" · …");s.push_str(&row.id[18..]);s.push_str("</option>");
  }
  s.push_str(l.t("</select></label><button>Отозвать</button></form>","</select></label><button>Revoke</button></form>"));
 }
 let rotatable=|r:&Row|r.active&&r.mask.is_power_of_two()&&r.mask&merge_issue_grant::OLD_MASK==r.mask&&r.mask&scopes(allowed,r.aud)==r.mask;
 if v.rows.iter().any(rotatable){
  s.push_str(&format!("<form id=\"service-rotate\" method=\"post\" action=\"{}/rotate\">",b));
  browser_issue::hidden(&mut s,&v.owner.csrf);nonce_html(&mut s,rotate);
  s.push_str(l.t("<label>Ключ <select name=\"credential_id\" required>","<label>Credential <select name=\"credential_id\" required>"));
  s.push_str("<option value=\"\"></option>");
  for row in v.rows.iter().filter(|r|rotatable(r)){
   s.push_str("<option value=\"");s.push_str(&row.id);s.push_str("\">");
   browser_issue::safe(&mut s,&row.label);s.push_str(" · …");s.push_str(&row.id[18..]);s.push_str("</option>");
  }
  s.push_str(l.t("</select></label><label>Срок (дней) ","</select></label><label>Lifetime (days) "));
  s.push_str("<input name=\"days\" type=\"number\" min=\"1\" max=\"90\" value=\"2\" required></label>");
  s.push_str(l.t("<button>Заменить ключ</button></form>","<button>Rotate credential</button></form>"));
 }
 s.push_str("</main></html>");s
}
fn secret_doc(l:browser_discussion::Words,b:&str,v:Reveal)->pat::Receipt{
 let mut intro=start(l,l.t("Ключ выдан","Credential issued"));
 intro.push_str(l.t("<p>Сохраните сейчас: ключ показывается один раз.</p>","<p>Save now. It is shown once.</p>"));
 intro.push_str("<p><code id=\"pat-secret\" class=\"service-token\">");
 let text=l.t("Вернуться к списку","Return to credentials");
 let outro=format!("</code></p><p><a href=\"{}\">{}</a></p><script>{}</script></main></html>",b,text,pat::CLEAR_JS);
 pat::Receipt{intro,prefix:v.aud.prefix(),secret:v.key,outro}
}
#[allow(clippy::too_many_arguments)]
pub fn route(stream:&mut TcpStream,initial:Vec<u8>,f:&volume::Fence,pending:&mut Permits,receipt:&mut Option<pat::Receipt>,method:&str,path:&str,
 origin:Option<&str>,site:Option<&str>,mode:Option<&str>,dest:Option<&str>,ct:Option<&str>,len:Option<&str>,cookies:&[&str])->Reply{
 let Some(rest)=path.strip_prefix("/native/agents/")else{return not_found()};
 let (slug,which)=rest.split_once('/').unwrap_or((rest,""));
 if path.ends_with('/')||!copy_lease::slug(slug){return not_found();}
 let Some(allowed)=f.maintenance().and_then(|h|h.agent_grants(slug))else{return not_found();};
 let b=format!("/native/agents/{}",slug);
 let op=match which{""=>0,"create"=>1,"revoke"=>2,"rotate"=>3,_=>return not_found()};
 if (op==0&&method!="GET")||(op!=0&&method!="POST"){return method_denied()}
 let l=browser_discussion::locale(cookies);
 if mode!=Some("navigate")||dest!=Some("document")||
   (if op==0{!matches!(site,Some("none")|Some("same-origin"))}else{origin.is_none()||site!=Some("same-origin")}){return untrusted()}
 if repo_create::ready(f).is_none(){return unavailable()}
 let d=match human_auth::cookie(cookies){Some(Some(d))=>d,Some(None)=>return browser_denied_lang(l),None=>return bad_head()};
 match maintenance_pages::known(f,slug){Some(true)=>{},Some(false)=>return browser_denied_lang(l),None=>return unavailable()}
 if op==0{
  if !initial.is_empty()||ct.is_some()||len.is_some_and(|n|n!="0"){return bad_head()}
  let saved=match list(f,slug,&d){Some(Some(x))=>x,Some(None)=>return browser_denied_lang(l),None=>return unavailable()};
  let Some(create)=pending.mint(slug,&d,0,allowed.0&merge_issue_grant::MERGE!=0) else{return unavailable()};
  let Some(revoke)=pending.mint(slug,&d,1,false) else{return unavailable()};
  let Some(rotate)=pending.mint(slug,&d,2,false) else{return unavailable()};
  let html=view(l,&b,&saved,&create,&revoke,&rotate,allowed);
  return match list(f,slug,&d){Some(Some(fresh)) if saved==fresh=>(200,html),Some(Some(_))=>answer(409,l.t("Обновите форму.","Reload this form.")),
     Some(None)=>browser_denied_lang(l),None=>unavailable()}
 }
 if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
 let Some(n)=len.and_then(|s|if !s.is_empty()&&s.len()<=5&&s.bytes().all(|x|x.is_ascii_digit()){s.parse::<usize>().ok()}else{None}) else{return bad_head()};
 if n>MAX_FORM{return answer(413,l.t("Форма слишком большая.","Form too large."))}
 let Some(raw)=input_body(stream,initial,n) else{return bad_head()};
 let Some(form)=decode(&raw,op,allowed) else{return bad_view()};
 match mutate(f,slug,&d,pending,form,allowed){
  Applied::Created(v)=>{*receipt=Some(secret_doc(l,&b,v));answer(201,"")},
  Applied::Revoked=>(303,b),
  Applied::Denied=>browser_denied_lang(l),
  Applied::Conflict=>answer(409,l.t("Проверьте список и обновите форму.","Check the list and reload the form.")),
  Applied::Storage=>answer(503,l.t("Проверьте список перед повтором.","Check the list before retrying.")),
 }
}

#[cfg(test)]mod merge_issue_tests{
 use super::*;
 fn create(scope:&str,aud:&str,confirm:&str)->Vec<u8>{format!("csrf={}&nonce={}&audience={}&days=2&label=synthetic{}{}","A".repeat(43),"B".repeat(43),aud,scope,confirm).into_bytes()}
 #[test]fn exact_merge_form_no_hidden_or_mixed_scope(){
  let old=(503,503);let new=(1015,503);let cb="&scope_pr_merge=1";let confirm="&confirm_pr_merge=1";
  assert!(decode(&create(cb,"forge-mcp",confirm),1,old).is_none());
  assert!(decode(&create(cb,"forge-mcp",""),1,new).is_none());
  assert!(matches!(decode(&create(cb,"forge-mcp",confirm),1,new),Some(Form::Create{aud:Audience::Mcp,mask:512,..})));
  for (scope,audience,extra,grants) in [(cb,"forge-api",confirm,new),(cb,"forge-api",confirm,(1015,1015)),(cb,"forge-mcp","&confirm_pr_merge=0",new),(cb,"forge-mcp","&confirm_pr_merge=1&confirm_pr_merge=1",new),("&scope_pr_merge=1&scope_repo_read=1","forge-mcp",confirm,new),("&scope_repo_read=1","forge-mcp",confirm,new),("&scope_pr_merge=1&scope_pr_merge=1","forge-mcp",confirm,new)]{assert!(decode(&create(scope,audience,extra),1,grants).is_none())}
  assert!(matches!(decode(&create("&scope_repo_read=1","forge-mcp",""),1,old),Some(Form::Create{mask:1,..})));
  assert!(matches!(decode(&create("&scope_pr_write=1","forge-api",""),1,old),Some(Form::Create{mask:256,..})));
 }
 #[test]fn event_polling_requires_an_explicit_api_wake_grant(){
  let scope="&scope_wake_consume=1";
  let poll="&confirm_event_polling=1";
  assert!(matches!(decode(&create(scope,"forge-api",poll),1,(503,503)),Some(Form::Create{poll_events:true,..})));
  assert!(matches!(decode(&create(scope,"forge-api",""),1,(503,503)),Some(Form::Create{poll_events:false,..})));
  for (scope,audience,field,grants) in [
   (scope,"forge-mcp",poll,(503,503)),("&scope_repo_read=1","forge-api",poll,(503,503)),
   (scope,"forge-api",poll,(503,0)),(scope,"forge-api","&confirm_event_polling=1&confirm_event_polling=1",(503,503)),
  ]{assert!(decode(&create(scope,audience,field),1,grants).is_none())}
 }
 #[test]fn merge_nonce_requires_visible_form_and_current_scope(){
  let d=[7;32];let d2=[8;32];let mut p=Permits::new();let legacy=p.mint("sample",&d,0,false).unwrap();assert!(!p.consume("sample",&d,&legacy,0,true));assert!(p.consume("sample",&d,&legacy,0,false));
  let explicit=p.mint("sample",&d,0,true).unwrap();assert!(!p.consume("other",&d,&explicit,0,true));assert!(!p.consume("sample",&d2,&explicit,0,true));assert!(!p.consume("sample",&d,&explicit,1,true));assert!(p.consume("sample",&d,&explicit,0,true));assert!(!p.consume("sample",&d,&explicit,0,true));
 }
 #[test]fn form_warns_only_opted_in_and_existing_merge_never_rotates(){
  let v=View{owner:browser_issue::Account{name:"owner".into(),csrf:"A".repeat(43),access:3},rows:vec![Row{id:"Z".repeat(22),aud:Audience::Mcp,mask:512,label:"Synthetic sensitive key".into(),issuer:"owner".into(),expiry:2,generation:0,active:true}]};
  for ru in [true,false]{let l=browser_discussion::Words{ru};let base="/native/agents/sample";
   let old=view(l,base,&v,"B","C","D",(503,503));assert!(!old.contains("name=\"scope_pr_merge\""));assert!(!old.contains("name=\"confirm_pr_merge\""));assert!(!old.contains("id=\"service-rotate\""));assert!(old.contains("id=\"service-revoke\""));
   let new=view(l,base,&v,"B","C","D",(1015,503));assert!(new.contains("type=\"checkbox\" name=\"scope_pr_merge\" value=\"1\""));assert!(new.contains("role=\"alert\""));assert!(new.contains("type=\"checkbox\" name=\"confirm_pr_merge\" value=\"1\""));assert!(!new.contains("id=\"service-rotate\""));assert!(new.contains("id=\"service-revoke\""));
  }
 }
}
