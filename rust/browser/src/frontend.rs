// SPDX-License-Identifier: MIT
//! Final2 browser view bridge. Links and identity are resolved by the server.
use super::*;
use std::collections::BTreeMap;
pub fn fields(b:&[u8])->Option<BTreeMap<String,String>>{
    if b.len()>8192{return None}
    let mut m=BTreeMap::new();
    for x in b.split(|n|*n==b'&'){
        let i=x.iter().position(|v|*v==b'=')?;
        let key=str::from_utf8(&x[..i]).ok()?;
        if key.is_empty()||key.len()>16||!key.bytes().all(|c|c.is_ascii_lowercase()||c==b'_')||m.len()>=4{return None}
        let val=browser_issue::unquote(&x[i+1..],1024)?;
        if m.insert(key.to_owned(),val).is_some(){return None}
    }
    Some(m)
}
pub fn target(src:&str)->&str{
    let p=src.split('?').next().unwrap_or("/");
    if p.len()>256{return "/"}
    if matches!(p,"/"|"/login"|"/settings"|"/tokens"){return p}
    let Some(rest)=p.strip_prefix("/r/")else{return "/"};
    let (repo,sub)=rest.split_once('/').unwrap_or((rest,""));
    if !slug_ok(repo.as_bytes()){return "/"}
    match sub{
        "" if !p.ends_with('/')=>p,
        "compare" if repo_compare::return_target(src)=>src,
        _ if owned_fd::conflict_number(sub).is_some() && p==src=>p,
        _ if owned_fd::review_path(src).is_some()=>src,
        _ if owned_fd::pull_review(sub)&&repo_pull_revisions::return_target(src)=>src,
        "large"=>p.strip_suffix("/large").unwrap_or("/"),
        "search"|"large-tags"|"settings"|"settings/agents"|"settings/wake"|"webhooks"|"pulls"|"issues"|"discussions"|"discussions/audit"=>p,
        _=>{
          let Some((noun,num))=sub.split_once('/') else{return "/"};
          if matches!(noun,"pulls"|"issues"|"discussions")&&!num.is_empty()&&num.len()<=16&&!num.starts_with('0')&&num.bytes().all(|x|x.is_ascii_digit()){p}else{"/"}
        }
    }
}
pub fn actor(f:&volume::Fence,d:&[u8;32])->Option<Option<(String,rv_ui::Role,String)>>{
    let db=Db::open(f,false)?;db.check_schema(f,false)?;
    let q=b"SELECT u.username,u.role,s.csrf FROM main.sessions s JOIN main.users u ON s.username=u.username AND s.session_revision=u.session_revision WHERE s.digest=?1 AND s.expires_at>?2 LIMIT 2\0";
    let st=db.bound(q,&[Val::Blob(d),Val::Num(human_auth::now()?)],true)?;
    let r=match unsafe{sqlite3_step(st.0)}{
        SQLITE_DONE=>None,SQLITE_ROW=>{
            let n=browser_issue::text(st.0,0,32)?;
            let r=match browser_issue::text(st.0,1,6)?.as_str(){"owner"=>rv_ui::Role::Owner,"writer"=>rv_ui::Role::Writer,"reader"=>rv_ui::Role::Reader,_=>return None};
            let csrf=browser_issue::text(st.0,2,43)?;
            rv_ui::Csrf::from_session(&csrf)?;
            if unsafe{sqlite3_step(st.0)}!=SQLITE_DONE{return None}
            Some((n,r,csrf))
        },_=>return None,
    };
    st.finish()?;human_auth::finish(f,db)?;Some(r)
}
#[allow(clippy::too_many_arguments)]
pub fn change_locale(stream:&mut TcpStream,initial:Vec<u8>,f:&volume::Fence,header:&mut Option<human_auth::Header>,method:&str,
 origin:Option<&str>,site:Option<&str>,mode:Option<&str>,dest:Option<&str>,ct:Option<&str>,len:Option<&str>,cookies:&[&str])->Reply{
    if method!="POST"||origin.is_none()||site!=Some("same-origin")||mode!=Some("navigate")||dest!=Some("document"){return untrusted()}
    if ct!=Some("application/x-www-form-urlencoded"){return bad_head()}
    let Some(n)=len.and_then(|v|copy_lease::decimal(v)).and_then(|n|usize::try_from(n).ok())else{return bad_head()};
    if n>8192{return answer(413,"Form too large")}
    let Some(m)=input_body(stream,initial,n).and_then(|b|fields(&b))else{return bad_head()};
    let(Some(v),Some(p))=(m.get("locale").and_then(|s|rv_ui::Locale::from_code(s)),m.get("return_to"))else{return bad_head()};
    let d=match human_auth::cookie(cookies){Some(v)=>v,None=>return bad_head()};
    let a=match d{Some(d)=>match actor(f,&d){Some(v)=>v,None=>return unavailable()},None=>None};
    if let Some((_,_,csrf))=a{
        let Some(given)=m.get("csrf")else{return denied()};
        if m.len()!=3||csrf.len()!=given.len()||unsafe{CRYPTO_memcmp(csrf.as_ptr(),given.as_ptr(),csrf.len())}!=0{return denied()}
    }else if m.len()!=2{return bad_head()}
    *header=Some(human_auth::Header::Locale(v));
    answer(303,target(p))
}
#[cfg(test)]mod tests{
use super::*;
#[test]fn locale_routes(){for(p,expected)in [("/", "/"),("/r/alpha/large?rev=abcd","/r/alpha"),("/r/a/discussions/3","/r/a/discussions/3"),("/r/a/pulls/0","/"),("//other.example","/"),("/foo","/"),("/r/private/settings/wake","/r/private/settings/wake")]{assert_eq!(target(p),expected)}}
#[test]fn forms(){assert_eq!(fields(b"locale=en&return_to=%2Flogin").unwrap()["return_to"],"/login");assert!(fields(b"locale=en&locale=ru").is_none());}
}

pub struct Asset{pub kind:&'static str,pub bytes:&'static [u8],pub head:bool}
pub fn asset(path:&str)->Option<(&'static str,&'static [u8])>{
 Some(match path{
 rv_ui::CSS_PATH=>("text/css; charset=utf-8",rv_ui::CSS),
 rv_ui::FAVICON_PATH|"/favicon.ico"=>("image/svg+xml",rv_ui::favicon()),
 "/assets/forge-instrument-sans-regular.woff2"=>("font/woff2",include_bytes!("../assets/forge-instrument-sans-regular.woff2")),
 "/assets/forge-instrument-sans-bold.woff2"=>("font/woff2",include_bytes!("../assets/forge-instrument-sans-bold.woff2")),
 "/assets/forge-instrument-mono.woff2"=>("font/woff2",include_bytes!("../assets/forge-instrument-mono.woff2")),
 _=>return None,
 })
}
#[test]
fn standalone_forge_mark() {
    let (kind, body) = asset(rv_ui::FAVICON_PATH).unwrap();
    assert_eq!(asset("/favicon.ico"), Some((kind, body)));
    assert_eq!(kind, "image/svg+xml");
    let svg = std::str::from_utf8(body).unwrap();
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\" "));
    assert!(svg.ends_with("</svg>") && !svg.contains("var(") && !svg.contains("currentColor"));
    assert!(asset("/favicon.ico?extra=1").is_none());
    for method in ["GET", "HEAD"] {
        assert!(super::owned_fd::lane("/favicon.ico", method).is_some());
        assert!(super::owned_fd::lane(rv_ui::FAVICON_PATH, method).is_some());
    }
}
pub fn send_asset(stream:&mut TcpStream,a:Asset){
 let (Some(deadline),Ok(()))=(Instant::now().checked_add(Duration::from_secs(2)),stream.set_write_timeout(Some(Duration::from_secs(2))))else{return};
 let header=format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nCross-Origin-Resource-Policy: same-origin\r\nReferrer-Policy: same-origin\r\nConnection: close\r\n\r\n",a.kind,a.bytes.len());
 for bytes in [header.as_bytes(),if a.head{&[]}else{a.bytes}]{
  let mut at=0;while at<bytes.len(){
   let Some(remaining)=deadline.checked_duration_since(Instant::now())else{return};if remaining.is_zero()||stream.set_write_timeout(Some(remaining)).is_err(){return}
   match stream.write(&bytes[at..]){Ok(0)=>return,Ok(n)=>at+=n,Err(e)if e.kind()==std::io::ErrorKind::Interrupted=>{},_=>return}
  }
 }
}
