// SPDX-License-Identifier: MIT
//! Final2 browser view bridge. Links and identity are resolved by the server.
use super::*;
use rv_ui::commit::{Layout, MAX_PREFERENCE_FORM as MAX_FORM, MAX_RETURN_TO};
use std::collections::BTreeMap;

pub fn fields(b: &[u8]) -> Option<BTreeMap<String, String>> {
    preference_fields(b, 1024)
}

fn preference_fields(b: &[u8], return_limit: usize) -> Option<BTreeMap<String, String>> {
    if b.len() > MAX_FORM {
        return None;
    }
    let mut m = BTreeMap::new();
    for x in b.split(|n| *n == b'&') {
        let i = x.iter().position(|v| *v == b'=')?;
        let key = str::from_utf8(&x[..i]).ok()?;
        if key.is_empty()
            || key.len() > 16
            || !key.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
            || m.len() >= 4
        {
            return None;
        }
        let limit = if key == "return_to" {
            return_limit
        } else {
            1024
        };
        let val = browser_issue::unquote(&x[i + 1..], limit)?;
        if m.insert(key.to_owned(), val).is_some() {
            return None;
        }
    }
    Some(m)
}

pub(super) fn diff_layout(cookies: &[&str]) -> Layout {
    let mut found = None;
    for part in cookies.iter().flat_map(|row| row.split(';')) {
        let part = part.trim_matches(' ');
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        if name != "__Host-rvdiff" {
            continue;
        }
        if found.is_some() {
            return Layout::Unified;
        }
        found = Some(match value {
            "split" => Layout::Split,
            "unified" => Layout::Unified,
            _ => return Layout::Unified,
        });
    }
    found.unwrap_or(Layout::Unified)
}

fn repository_target(src: &str) -> Option<(&str, Option<&str>)> {
    if src.len() > MAX_RETURN_TO
        || !src.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'/' | b'-' | b'_' | b'.' | b'~' | b'+' | b'?' | b'=' | b'%' | b'&'
                )
        })
    {
        return None;
    }
    let (path, query) = src
        .split_once('?')
        .map_or((src, None), |(p, q)| (p, Some(q)));
    let (slug, op) = path.strip_prefix("/r/")?.split_once('/')?;
    slug_ok(slug.as_bytes()).then_some((op, query))
}

fn diff_anchor(src: &str) -> Option<&str> {
    let (op, query) = repository_target(src)?;
    match op {
        "compare" if repo_compare::diff_return(query) => Some("patch"),
        "history" if repo_commit::diff_return(None, query?) => Some("comparison-title"),
        _ if op.starts_with("commit/") => {
            repo_commit::diff_return(op.strip_prefix("commit/"), query?).then_some("patch")
        }
        _ if owned_fd::pull_review(op) => repo_pull_revisions::diff_anchor(src),
        _ => None,
    }
}

pub(super) fn valid_diff_location(location: &str) -> bool {
    location
        .split_once('#')
        .is_some_and(|(path, anchor)| diff_anchor(path) == Some(anchor))
}

pub(super) fn valid_viewed_location(location: &str) -> bool {
    valid_diff_location(location)
        && location
            .split_once('#')
            .is_some_and(|(path, _)| repo_pull_revisions::viewed_index(path).is_some())
}
pub fn target(src:&str)->&str{
    if owned_fd::account_route(src,"GET"){return src}
    if owned_fd::catalogue_target(src){return src}
    if src.strip_prefix("/r/").and_then(|path|path.strip_suffix("/import")).is_some_and(copy_lease::slug){return src}
    if src=="/login?reset"||owned_fd::settings_page(src).is_some(){return src}
    if let Some((op, Some(query))) = repository_target(src) {
        if (op == "history" || op.starts_with("commit/"))
            && repo_commit::return_target(op.strip_prefix("commit/"), query)
        {
            return src;
        }
    }
    let p=src.split('?').next().unwrap_or("/");
    if p.len()>256{return "/"}
    if matches!(p,"/"|"/login"|"/search"|"/settings"|"/tokens"){return p}
    let Some(rest)=p.strip_prefix("/r/")else{return "/"};
    let (repo,sub)=rest.split_once('/').unwrap_or((rest,""));
    if !slug_ok(repo.as_bytes()){return "/"}
    match sub{
        "" if !p.ends_with('/')=>p,
        s if owned_fd::workspace_section(s)=>p,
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
    let result=session(&db,d)?;
    human_auth::finish(f,db)?;
    Some(result)
}
pub(super) fn session(db:&Db,d:&[u8;32])->Option<Option<(String,rv_ui::Role,String)>>{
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
    st.finish()?;Some(r)
}
#[allow(clippy::too_many_arguments)]
pub fn change_preference(
    stream: &mut TcpStream,
    initial: Vec<u8>,
    f: &volume::Fence,
    header: &mut Option<human_auth::Header>,
    path: &str,
    method: &str,
    origin: Option<&str>,
    site: Option<&str>,
    mode: Option<&str>,
    dest: Option<&str>,
    ct: Option<&str>,
    len: Option<&str>,
    cookies: &[&str],
) -> Reply {
    if method != "POST"
        || origin != Some(f.origin.as_str())
        || site != Some("same-origin")
        || mode != Some("navigate")
        || dest != Some("document")
    {
        return untrusted();
    }
    if ct != Some("application/x-www-form-urlencoded") {
        return bad_head();
    }
    let Some(n) = len
        .and_then(|v| copy_lease::decimal(v))
        .and_then(|n| usize::try_from(n).ok())
    else {
        return bad_head();
    };
    if n > MAX_FORM {
        return answer(413, "Form too large");
    }
    let Some(m) = input_body(stream, initial, n).and_then(|b| preference_fields(&b, MAX_RETURN_TO))
    else {
        return bad_head();
    };
    let Some(p) = m.get("return_to") else {
        return bad_head();
    };
    let d = match human_auth::cookie(cookies) {
        Some(v) => v,
        None => return bad_head(),
    };
    let a = match d {
        Some(d) => match actor(f, &d) {
            Some(v) => v,
            None => return unavailable(),
        },
        None => None,
    };
    if let Some((_, _, csrf)) = &a {
        let Some(given) = m.get("csrf") else {
            return denied();
        };
        if m.len() != 3
            || csrf.len() != given.len()
            || unsafe { CRYPTO_memcmp(csrf.as_ptr(), given.as_ptr(), csrf.len()) } != 0
        {
            return denied();
        }
    } else if path != "/locale" {
        return denied();
    } else if m.len() != 2 {
        return bad_head();
    }
    let (preference, location) = if path == "/diff-view" {
        let layout = match m.get("view").map(String::as_str) {
            Some("unified") => Layout::Unified,
            Some("split") => Layout::Split,
            _ => return bad_head(),
        };
        let Some(anchor) = diff_anchor(p) else {
            return bad_head();
        };
        (
            human_auth::Header::DiffLayout(layout),
            format!("{p}#{anchor}"),
        )
    } else if path == "/reviewed-file" {
        let checked = match m.get("viewed").map(String::as_str) {
            Some("1") => true,
            Some("0") => false,
            _ => return bad_head(),
        };
        let Some((actor, _, _)) = a else {
            return denied();
        };
        let Some(anchor) = diff_anchor(p) else {
            return bad_head();
        };
        let Some(index) = repo_pull_revisions::viewed_index(p) else {
            return bad_head();
        };
        let Some(marks) = viewed::update(cookies, &actor, p, index, checked) else {
            return unavailable();
        };
        (human_auth::Header::Viewed(marks), format!("{p}#{anchor}"))
    } else {
        let location = target(p);
        if p.len() > 1024 && location != p {
            return bad_head();
        }
        let Some(locale) = m.get("locale").and_then(|s| rv_ui::Locale::from_code(s)) else {
            return bad_head();
        };
        (human_auth::Header::Locale(locale), location.to_owned())
    };
    *header = Some(preference);
    (303, location)
}
#[cfg(test)]mod tests{
use super::*;
#[test]fn locale_routes(){for(p,expected)in [("/", "/"),("/r/alpha/large?rev=abcd","/r/alpha"),("/r/a/discussions/3","/r/a/discussions/3"),("/r/a/pulls/0","/"),("//other.example","/"),("/foo","/"),("/r/private/settings/wake","/r/private/settings/wake")]{assert_eq!(target(p),expected)}}
#[test]fn forms(){assert_eq!(fields(b"locale=en&return_to=%2Flogin").unwrap()["return_to"],"/login");assert!(fields(b"locale=en&locale=ru").is_none());}

#[test]
fn layout_returns_only_to_supported_diffs() {
    let oid = "1".repeat(40);
    let compare = format!("/r/demo/compare?base=main&head=feature%2Fa&expected_base={oid}&expected_head={oid}&mode=changes");
    let commit = format!("/r/demo/commit/{oid}?branch=feat%2Fwork&expected_tip={oid}&file=256");
    let history = format!("/r/demo/history?branch=main&path=src%2Ffile+name.~&expected_tip={oid}&rev={oid}&base={oid}");
    for (url, anchor) in [
        (format!("{compare}&file=2"), "patch"),
        (format!("{compare}&new=1&file=2"), "patch"),
        (commit.clone(), "patch"),
        (history.clone(), "comparison-title"),
        (
            "/r/demo/pulls/42/files?file=1&line=R100000".into(),
            "R100000",
        ),
        (
            "/r/demo/pulls/42/revisions/32/files?file=256&line=L1".into(),
            "L1",
        ),
        (
            "/r/demo/pulls/42/revisions/1/updates?file=2".into(),
            "patch",
        ),
    ] {
        assert_eq!(diff_anchor(&url), Some(anchor), "{url}");
        assert!(valid_diff_location(&format!("{url}#{anchor}")));
        assert!(!valid_diff_location(&format!("{url}#other")));
    }
    assert_eq!(target(&commit), commit);
    assert_eq!(target(&history), history);
    for url in [
        "//wrong.example/r/demo/pulls/42/files".into(),
        "/r/demo/pulls/42/commits".into(),
        "/r/demo/pulls/42/updates".into(),
        "/r/demo/pulls/42/files?file=01".into(),
        "/r/demo/pulls/42/revisions/33/files".into(),
        "/r/demo/pulls/42/revisions/1/updates?file=1&line=R1".into(),
        "/r/demo/pulls/42/files?file=1&line=R0".into(),
        "/r/demo/compare?base=main&head=work".into(),
        format!("{compare}&file=2&file=3"),
        format!("{compare}&redirect=https%3A%2F%2Fwrong.example"),
        format!("{commit}#patch"),
        format!("{commit}\r\nX-Injected: yes"),
        commit.replace("file=256", "file=257"),
        history.replace("&base=", "&blame="),
        history.replace("src%2Ffile+name.~", "file%0D%0A"),
        history.replace("src%2Ffile+name.~", "file%xy"),
        history.replace("src%2Ffile+name.~", "file%2F..%2Fname"),
    ] {
        assert_eq!(diff_anchor(&url), None, "{url:?}");
    }
}

#[test]
fn layout_returns_and_forms_use_separate_byte_limits() {
    let oid = "1".repeat(40);
    let prefix =
        format!("/r/demo/history?branch=main&expected_tip={oid}&rev={oid}&base={oid}&path=");
    let url = prefix.clone() + &"x".repeat(MAX_RETURN_TO - prefix.len());
    assert_eq!(diff_anchor(&url), Some("comparison-title"));
    assert_eq!(target(&url), url);
    assert_eq!(diff_anchor(&(url + "x")), None);
    let raw = format!(
        "csrf=abc&view=split&return_to={}",
        "x".repeat(MAX_RETURN_TO)
    );
    assert!(preference_fields(raw.as_bytes(), MAX_RETURN_TO).is_some());
    assert!(preference_fields(&vec![b'x'; 8193], MAX_RETURN_TO).is_none());
    assert!(preference_fields((raw + "x").as_bytes(), MAX_RETURN_TO).is_none());
    assert!(preference_fields(b"view=split&view=unified", MAX_RETURN_TO).is_none());
}

#[test]
fn layout_cookie_defaults_to_unified_on_ambiguity() {
    assert!(matches!(diff_layout(&[]), Layout::Unified));
    assert!(matches!(
        diff_layout(&["other=split; __Host-rvdiff=split"]),
        Layout::Split
    ));
    let session = format!("__Host-rvsession={}", "A".repeat(43));
    let digest = human_auth::cookie(&[&session]).unwrap().unwrap();
    let cookies = [
        session.as_str(),
        "__Host-rvlocale=en",
        "__Host-rvdiff=split",
    ];
    assert_eq!(human_auth::cookie(&cookies), Some(Some(digest)));
    assert!(!browser_discussion::locale(&cookies).ru);
    assert!(matches!(diff_layout(&cookies), Layout::Split));
    for cookies in [
        &["__Host-rvdiff=unified"][..],
        &["__Host-rvdiff=bad"],
        &["__Host-rvdiff=split; __Host-rvdiff=split"],
        &["__Host-rvdiff=split", "__Host-rvdiff"],
    ] {
        assert!(matches!(diff_layout(cookies), Layout::Unified));
    }
    assert_eq!(
        owned_fd::lane("/diff-view", "POST"),
        Some((owned_fd::Lane::Gate, None))
    );
    assert_eq!(owned_fd::lane("/diff-view", "GET"), None);
    assert_eq!(owned_fd::lane("/diff-view?extra=1", "POST"), None);
}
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
