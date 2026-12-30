// SPDX-License-Identifier: MIT
//! Private, one-request-at-a-time owner→browser descriptor channel. No second
//! TCP listener, no HTTP parser/auth translation, and no retry after transfer.
use std::{io,mem::{size_of,align_of},net::TcpStream,os::{fd::{AsRawFd,FromRawFd,OwnedFd},unix::net::UnixDatagram}};
use std::ffi::c_void;
#[repr(C)]struct IoVec{base:*mut c_void,len:usize}
#[repr(C)]struct Msg{ name:*mut c_void,namelen:u32,iov:*mut IoVec,niov:usize,control:*mut c_void,clen:usize,flags:i32 }
#[repr(C)]struct Cmsg{len:usize,level:i32,kind:i32}
const SOL_SOCKET:i32=1;const SCM_RIGHTS:i32=1;
const MSG_NOSIGNAL:i32=0x4000;const MSG_CMSG_CLOEXEC:i32=0x40000000;const MSG_TRUNC:i32=0x20;const MSG_CTRUNC:i32=0x8;
const SIZE:usize=size_of::<Cmsg>()+size_of::<i32>();
const SPACE:usize=(SIZE+align_of::<Cmsg>()-1)&!(align_of::<Cmsg>()-1);
#[repr(C,align(8))]struct Control([u8;SPACE]);
unsafe extern "C"{fn sendmsg(fd:i32,msg:*const Msg,flags:i32)->isize;fn recvmsg(fd:i32,msg:*mut Msg,flags:i32)->isize;}
fn invalid()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid owner browser descriptor")}
fn message(iov:&mut IoVec,c:&mut Control)->Msg{Msg{name:std::ptr::null_mut(),namelen:0,iov,niov:1,control:c.0.as_mut_ptr().cast(),clen:SPACE,flags:0}}
pub fn send_stream(channel:&UnixDatagram,stream:&TcpStream)->io::Result<()>{
 let mut b=b'Q';let mut iov=IoVec{base:(&mut b as *mut u8).cast(),len:1};let mut c=Control([0;SPACE]);
 unsafe{c.0.as_mut_ptr().cast::<Cmsg>().write(Cmsg{len:SIZE,level:SOL_SOCKET,kind:SCM_RIGHTS});c.0.as_mut_ptr().add(size_of::<Cmsg>()).cast::<i32>().write(stream.as_raw_fd());}
 let m=message(&mut iov,&mut c);
 if unsafe{sendmsg(channel.as_raw_fd(),&m,MSG_NOSIGNAL)}==1{Ok(())}else{Err(io::Error::last_os_error())}
}
pub fn recv_stream(channel:&UnixDatagram)->io::Result<TcpStream>{
 let mut b=0u8;let mut iov=IoVec{base:(&mut b as *mut u8).cast(),len:1};let mut c=Control([0;SPACE]);let mut m=message(&mut iov,&mut c);
 let n=unsafe{recvmsg(channel.as_raw_fd(),&mut m,MSG_CMSG_CLOEXEC)};
 if n<0{return Err(io::Error::last_os_error())}
 // The private sender sends exactly one fd. Close any received rights even
 // on a malformed datagram; kernel closes rights beyond the buffer.
 let mut fds=Vec::new();
 if m.clen>=size_of::<Cmsg>(){
  let h=unsafe{&*c.0.as_ptr().cast::<Cmsg>()};
  if h.level==SOL_SOCKET&&h.kind==SCM_RIGHTS&&h.len>=size_of::<Cmsg>()&&h.len<=m.clen&&h.len<=SPACE{
   let data=h.len-size_of::<Cmsg>();
   for off in (0..data-data%size_of::<i32>()).step_by(size_of::<i32>()){
    let fd=unsafe{c.0.as_ptr().add(size_of::<Cmsg>()+off).cast::<i32>().read()};
    if fd>=0{fds.push(unsafe{OwnedFd::from_raw_fd(fd)});}
   }
  }
 }
 if n!=1||b!=b'Q'||m.flags&(MSG_TRUNC|MSG_CTRUNC)!=0||m.clen!=SPACE||fds.len()!=1{return Err(invalid())}
 let stream=TcpStream::from(fds.pop().unwrap());
 if !stream.peer_addr()?.ip().is_loopback()||!stream.local_addr()?.ip().is_loopback(){return Err(invalid())}
 stream.set_nonblocking(false)?;Ok(stream)
}
/// Non-authoritative, exact route-family selector for the owner's mux and
/// browser's hot gate. Unsupported families never inherit Git/MCP trust.
#[derive(Copy,Clone,Debug,Eq,PartialEq)]pub enum Lane{Gate,Nested,Stopped}
pub fn pull_review(op:&str)->bool{
 op.rsplit_once('/').is_some_and(|(path,part)|{
  (matches!(part,"commits"|"files"|"incoming")&&pull_snapshot(path).is_some())||
  (part=="updates"&&review_card(path).is_some())||review_span(op).is_some()
 })
}
fn bounded_number(raw:&str,max:u32)->Option<u32>{
 if raw.is_empty()||raw.len()>10||raw.starts_with('0')||!raw.bytes().all(|b|b.is_ascii_digit()){return None}
 raw.parse::<u32>().ok().filter(|n|(1..=max).contains(n))
}
pub fn revision_number(raw:&str)->Option<u32>{bounded_number(raw,32)}
pub(super) fn pull_snapshot(op:&str)->Option<(u32,Option<u32>)>{
 let raw=op.strip_prefix("pulls/")?;
 let (pull,revision)=match raw.split_once("/revisions/"){
  Some((pull,index))=>(pull,Some(revision_number(index)?)),
  None=>(raw,None),
 };
 Some((bounded_number(pull,i32::MAX as u32)?,revision))
}
pub fn review_card(op:&str)->Option<(u32,u32)>{
 let (pull,revision)=pull_snapshot(op)?;
 Some((pull,revision?))
}
/// A read-only interval of the same PR. Both ordinals name recorded versions,
/// never a caller-provided Git ref. The opening pair has no revision number.
pub fn review_span(op: &str) -> Option<(u32, bool)> {
    let (parent, suffix) = op.rsplit_once("/since/")?;
    let (_, end) = review_card(parent)?;
    let (from, side) = suffix.split_once('/')?;
    let start = if from == "original" { 0 } else { revision_number(from)? };
    let source = match side {
        "source" => true,
        "target" => false,
        _ => return None,
    };
    (start < end).then_some((start, source))
}
/// A versioned conversation accepts only its own canonical comment cursor.
pub fn review_path(path:&str)->Option<(&str,u32,Option<u32>)>{
 let (bare,after)=match path.split_once('?'){
  None=>(path,None),
  Some((bare,q))=>(bare,Some(bounded_number(q.strip_prefix("after=")?,i32::MAX as u32)?)),
 };
 let (name,op)=bare.strip_prefix("/r/")?.split_once('/')?;
 if !slug(name){return None}
 let (_,revision)=review_card(op)?;
 Some((bare.rsplit_once("/revisions/")?.0,revision,after))
}
pub fn conflict_number(op:&str)->Option<(u32,Option<u32>)>{
 pull_snapshot(op.strip_suffix("/conflicts")?)
}
pub fn slug(s:&str)->bool{!s.is_empty()&&s.len()<=63&&!s.starts_with('-')&&!s.ends_with('-')&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')}
pub fn repository_creation(path:&str,post:bool)->bool{post&&matches!(path,"/repos"|"/repos/new")}
pub fn editor_source(path:&str)->Option<&str>{
 let name=path.strip_prefix("/r/")?.strip_suffix("/edit")?;
 slug(name).then_some(name)
}
pub fn branch_delete(path:&str)->Option<&str>{
 let name=path.strip_prefix("/r/")?.strip_suffix("/branches/delete")?;
 slug(name).then_some(name)
}
pub fn repository_copy(path:&str)->Option<(&str,bool)>{
 let (name,op)=path.strip_prefix("/r/")?.split_once('/')?;
 if !slug(name){return None}
 Some((name,match op{"fork"=>false,"template"=>true,_=>return None}))
}
pub fn fork_transfer(path:&str)->Option<(&str,bool)>{
 let (name,operation)=path.strip_prefix("/r/")?.split_once("/fork/")?;
 if !slug(name){return None}
 Some((name,match operation{"sync"=>false,"review"=>true,_=>return None}))
}
/// Both owner settings views use a bounded, one-based page number. Only
/// the read routes may carry this query. The write endpoints remain exact.
pub fn settings_page(path: &str) -> Option<usize> {
    let (base, page) = match path.split_once('?') {
        None => (path, 1),
        Some((base, q)) => {
            let digits = q.strip_prefix("page=")?;
            if digits.is_empty()
                || digits.len() > 2
                || digits.starts_with('0')
                || !digits.bytes().all(|c| c.is_ascii_digit())
            {
                return None;
            }
            let n = digits.parse().ok()?;
            // At most 512 accounts, displayed 20 at a time.
            if !(1..=26).contains(&n) {
                return None;
            }
            (base, n)
        }
    };
    if base != "/settings" {
        let name = base.strip_prefix("/r/")?.strip_suffix("/settings")?;
        if !slug(name) {
            return None;
        }
    }
    Some(page)
}

pub fn workspace_section(op:&str)->bool{
 matches!(op,"projects"|"notifications"|"insights"|"releases"|"packages"|"archive.zip"|"actions"|"rules"|"organizations"|"pages"|"security"|"webhooks"|"environments"|"extensions"|"dependencies"|"reactions"|"pull-ready"|"lfs-locks")
}
pub fn account_route(path:&str,method:&str)->bool{
 match method{
  "GET"=>matches!(path,"/account"|"/account?changed=profile"|"/account/security"|"/account/security?changed=password"|"/account/security?changed=session"|"/account/ssh-keys"|"/account/two-factor")||profile_name(path).is_some(),
  "POST"=>matches!(path,"/account/profile"|"/account/security/password"|"/account/security/sessions"|"/account/ssh-keys"|"/account/two-factor"),
  _=>false,
 }
}
pub fn profile_name(path:&str)->Option<&str>{
 let name=path.strip_prefix("/u/")?;
 (name.len()<=32&&name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
  &&name.bytes().all(|c|c.is_ascii_lowercase()||c.is_ascii_digit()||matches!(c,b'.'|b'_'|b'-'))).then_some(name)
}
pub fn catalogue_target(path:&str)->bool{
 if path=="/"{return true;}
 if path.len()>4096||path.bytes().any(|b|!(33..127).contains(&b)||b==b'#'){return false;}
 let Some(query)=path.strip_prefix("/?")else{return false};
 let mut seen=0;
 for field in query.split('&'){
  let Some((name,_))=field.split_once('=')else{return false};
  let bit=match name{"q"=>1,"filter"=>2,"topic"=>4,"page"=>8,_=>return false};
  if seen&bit!=0{return false;}
  seen|=bit;
 }
 seen!=0
}
#[path="collaboration_routes.rs"]
mod collaboration_routes;
pub use collaboration_routes::Action as Collaboration;
#[path="../../public_events.rs"]
pub mod public_events;

pub fn lane<'a>(path:&'a str,method:&str)->Option<(Lane,Option<&'a str>)>{
 if path=="/search"{return matches!(method,"GET"|"POST").then_some((Lane::Nested,None))}
 if path.len()>4096||!path.is_ascii()||path.bytes().any(|b|!(33..127).contains(&b))||path.contains('#'){return None}
 if account_route(path,method){return Some((Lane::Gate,None));}
 if let Some((slug,_))=public_events::request(path){return (method=="GET").then_some((Lane::Nested,Some(slug)))}
 if matches!(path,"/diff-view"|"/reviewed-file"){return (method=="POST").then_some((Lane::Gate,None))}
 if catalogue_target(path)||matches!(path,"/login"|"/login?reset"|"/logout"|"/locale"|"/favicon.ico"|"/assets/forge-mark.svg"|"/assets/forge.css"|"/assets/forge-instrument-sans-regular.woff2"|"/assets/forge-instrument-sans-bold.woff2"|"/assets/forge-instrument-mono.woff2"){return Some((Lane::Gate,None))}
 if method=="GET"&&settings_page(path).is_some(){
  return Some((Lane::Gate,path.strip_prefix("/r/").and_then(|r|r.split_once('/')).map(|(slug,_)|slug)))
 }
 if method=="POST"&&matches!(path,"/users"|"/roles"){return Some((Lane::Gate,None))}
 if matches!(path,"/repos"|"/repos/new"){return Some((Lane::Gate,None))}
 if path=="/repos/new?import"{return (method=="GET").then_some((Lane::Gate,None))}
 if path=="/branches"{return (method=="POST").then_some((Lane::Nested,None))}
 if path=="/tokens"&&method=="GET"{return Some((Lane::Gate,None))}
 if path=="/native/accounts"{return Some((Lane::Stopped,None))}
 if let Some((name,_))=repository_copy(path){return matches!(method,"GET"|"POST").then_some((Lane::Nested,Some(name)))}
 if let Some((name,_))=fork_transfer(path){return matches!(method,"GET"|"POST").then_some((Lane::Nested,Some(name)))}
 if let Some(rest)=path.strip_prefix("/native/agents/"){
  let (name,op)=rest.split_once('/').unwrap_or((rest,""));if !slug(name)||rest.ends_with('/')||!matches!(op,""|"create"|"revoke"|"rotate"){return None}
  // Only actual mutation handlers take their own exclusive gate.
  return Some((if method=="POST"&&!op.is_empty(){Lane::Nested}else{Lane::Gate},Some(name)))
 }
 let (p,q)=path.split_once('?').map_or((path,false),|(p,_)|(p,true));let rest=p.strip_prefix("/r/")?;
 let (name,op)=rest.split_once('/').unwrap_or((rest,""));if !slug(name)||p.ends_with('/'){return None}
 if editor_source(p).is_some(){return (method=="GET"&&q||method=="POST"&&!q).then_some((Lane::Nested,Some(name)))}
 if branch_delete(p).is_some(){return (method=="POST"&&!q).then_some((Lane::Nested,Some(name)))}
 if matches!(op,"reactions"|"pull-ready"){return (method=="POST"&&!q).then_some((Lane::Nested,Some(name)))}
 if workspace_section(op){return (method=="GET"||method=="POST"&&!q).then_some((Lane::Nested,Some(name)))}
 if Collaboration::from_path(op).is_some(){return (method=="POST"&&!q).then_some((Lane::Nested,Some(name)))}
 if op=="search" && (method=="GET" || (method=="POST" && !q)){return Some((Lane::Nested,Some(name)))}
 if op=="history" && method=="GET" && q{return Some((Lane::Nested,Some(name)))}
 if matches!(op,"pulls/create"|"pulls/merge"|"pulls/merge-commit"|"pulls/squash"|"pulls/update-branch"|"pulls/resolve"|"pulls/comment"|"pulls/close"){return (method=="POST"&&!q).then_some((Lane::Nested,Some(name)))}
 if op.starts_with("pulls/")&&op.ends_with("/conflicts"){return (method=="GET"&&!q&&conflict_number(op).is_some()).then_some((Lane::Nested,Some(name)))}
 if pull_review(op){return (method=="GET").then_some((Lane::Nested,Some(name)))}
 if op.starts_with("pulls/")&&op.contains("/revisions/"){
  return (method=="GET"&&review_path(path).is_some()).then_some((Lane::Nested,Some(name)))
 }
 if op=="compare" && method=="GET"{return Some((Lane::Nested,Some(name)))}
 if op=="import"{return (method=="GET"&&!q).then_some((Lane::Nested,Some(name)))}
 if matches!(op,"settings/archive"|"settings/details"|"preferences"){return (method=="POST"&&!q).then_some((Lane::Gate,Some(name)))}
 if q && method=="GET" && op.strip_prefix("commit/").is_some_and(|id|
  id.len()==40 && id.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')) && id.bytes().any(|b|b!=b'0')
 ){
  return Some((Lane::Nested,Some(name)))
 }
 if matches!(op,"settings"|"settings/set"|"tokens"|"tokens/issue"|"tokens/revoke")&&!q{return Some((Lane::Gate,Some(name)))}
 if op.is_empty()||matches!(op.split('/').next(),Some("issues"|"discussions"|"pulls")){return Some((Lane::Nested,Some(name)))}
 None
}
/// Read routes already implemented in the browser's canonical handlers.
/// Explicitly excludes settings, token issuance and all mutation paths.
pub fn peer_read(path:&str,method:&str,name:&str)->bool{
 if method!="GET"||!slug(name){return false}
 let Some((Lane::Nested,Some(member)))=lane(path,method)else{return false};
 if member!=name{return false}
 let bare=path.split('?').next().unwrap_or("");
 let Some(after)=bare.strip_prefix("/r/").and_then(|p|p.strip_prefix(name))else{return false};
 if after.strip_prefix('/').is_some_and(workspace_section){return true}
 if after.strip_prefix('/').is_some_and(|op|pull_review(op)||conflict_number(op).is_some()||review_card(op).is_some()){return false}
 after.is_empty()||matches!(after.strip_prefix('/').and_then(|p|p.split('/').next()),Some("issues"|"discussions"|"pulls"))
}
/// A live Git member has its own Git, collaboration, PAT and ACL. Anchor-only agent and PR
/// publication grants never cross over to this membership.
pub fn member_page(path:&str,method:&str,name:&str)->bool{
 if peer_read(path,method,name){return true}
 let Some((_,Some(member)))=lane(path,method)else{return false};
 if member!=name{return false}
 let bare=path.split('?').next().unwrap_or("");
 let Some((_,op))=bare.strip_prefix("/r/").and_then(|route|route.split_once('/'))else{return false};
 match op{
  "settings"|"tokens"|"history"|"compare"|"import"=>method=="GET",
  "settings/set"|"settings/archive"|"settings/details"|"preferences"|"tokens/issue"|"tokens/revoke"=>method=="POST",
  "pull-ready"=>false,
  "reactions"=>method=="POST",
  section if workspace_section(section)=>matches!(method,"GET"|"POST"),
  "search"|"fork"|"fork/sync"|"fork/review"|"template"|"edit"=>matches!(method,"GET"|"POST"),
  _ if Collaboration::from_path(op).is_some()=>method=="POST",
  _=>method=="GET"&&op.starts_with("commit/"),
 }
}
#[cfg(test)]mod tests{
 use super::*;use std::{net::TcpListener,io::{Read,Write}};
 #[test]fn transfers_connected_stream_without_http_parse(){let l=TcpListener::bind("127.0.0.1:0").unwrap();let mut client=TcpStream::connect(l.local_addr().unwrap()).unwrap();let (s,_)=l.accept().unwrap();let(a,b)=UnixDatagram::pair().unwrap();send_stream(&a,&s).unwrap();drop(s);let mut got=recv_stream(&b).unwrap();client.write_all(b"cookie bytes").unwrap();let mut data=[0;12];got.read_exact(&mut data).unwrap();assert_eq!(&data,b"cookie bytes");got.write_all(b"reply").unwrap();let mut data=[0;5];client.read_exact(&mut data).unwrap();assert_eq!(&data,b"reply");}
 #[test]fn fails_without_descriptor(){let(a,b)=UnixDatagram::pair().unwrap();a.send(b"Q").unwrap();assert!(recv_stream(&b).is_err());}
 #[test]fn peer_read_is_closed(){
  for p in ["/r/beta","/r/beta?branch=main","/r/beta/issues","/r/beta/discussions/1","/r/beta/pulls/3"]{
   assert!(peer_read(p,"GET","beta"));assert!(!peer_read(p,"POST","beta"));
  }
  for p in ["/r/beta/settings","/r/beta/tokens","/native/agents/beta","/r/alpha","/r/betax","/r/beta/mcp","/r/beta/large","/git/beta.git/info/refs"]{
   assert!(!peer_read(p,"GET","beta"),"{p}");
  }
 }
 #[test]
 fn collaboration_forms_are_nested_post_only_and_never_peer_reads() {
  for op in [
   "issues/create","issues/comment","issues/close","issues/reopen","issues/edit","issues/edit-comment",
   "discussions/category","discussions/create","discussions/reply","discussions/answer","discussions/lock",
   "discussions/unlock","discussions/hide-topic","discussions/hide-reply","discussions/edit","discussions/edit-reply"
  ] {
   let path=format!("/r/alpha/{op}");
   assert_eq!(lane(&path,"POST"),Some((Lane::Nested,Some("alpha"))));
   assert!(lane(&path,"GET").is_none());
   assert!(lane(&format!("{path}?id=4"),"POST").is_none());
   assert!(!peer_read(&path,"POST","alpha"));
   assert!(member_page(&path,"POST","alpha"));
   assert!(!member_page(&path,"POST","beta"));
   assert!(!member_page(&format!("{path}?id=4"),"POST","alpha"));
  }
 }
 #[test]
 fn live_member_can_use_its_settings_but_cannot_borrow_anchor_grants(){
  for (path,method) in [("/r/beta/settings?page=2","GET"),("/r/beta/tokens/issue","POST"),
      ("/r/beta/search","POST"),("/r/beta/history?branch=main","GET")]{
   assert!(member_page(path,method,"beta"));
   assert!(!member_page(path,method,"alpha"));
  }
  for path in ["/r/beta/pulls/create","/r/beta/pulls/merge","/native/agents/beta/create",
      "/r/beta/tokens/issue?x=1","/r/beta/settings/","/r/beta/mcp"]{
   assert!(!member_page(path,"POST","beta"));
   assert!(!member_page(path,"GET","beta"));
  }
 }
 #[test]
 fn editor_uses_only_exact_nested_member_routes(){
  let page="/r/beta/edit?mode=add&branch=main";
  let action="/r/beta/edit";
  assert_eq!(editor_source(action),Some("beta"));
  assert_eq!(lane(page,"GET"),Some((Lane::Nested,Some("beta"))));
  assert_eq!(lane(action,"POST"),Some((Lane::Nested,Some("beta"))));
  assert!(member_page(page,"GET","beta"));
  assert!(member_page(action,"POST","beta"));
  assert!(!peer_read(page,"GET","beta"));
  assert!(!member_page(action,"POST","alpha"));
  assert!(lane(action,"GET").is_none());
  assert!(lane(page,"POST").is_none());
  assert!(editor_source("/r/beta/edit/path").is_none());
 }
 #[test]
 fn member_settings_use_only_exact_owner_routes() {
    for path in ["/settings", "/settings?page=2", "/settings?page=26"] {
        assert_eq!(lane(path,"GET"),Some((Lane::Gate,None)));
        assert!(lane(path,"POST").is_none());
    }
    for path in ["/users","/roles"] {
        assert_eq!(lane(path,"POST"),Some((Lane::Gate,None)));
        assert!(lane(path,"GET").is_none());
        assert!(lane(&format!("{path}?page=2"),"POST").is_none());
    }
    assert_eq!(lane("/r/sandbox/settings?page=2","GET"),Some((Lane::Gate,Some("sandbox"))));
    assert!(lane("/r/sandbox/settings?page=2","POST").is_none());
    for path in ["/settings?","/settings?page=0","/settings?page=02","/settings?page=27",
                 "/settings?page=2&page=1","/settings?user=owner","/r/sandbox/settings?x=1",
                 "/r/sandbox/settings/set?page=2","/users/","/r/sandbox/roles"] {
        assert!(lane(path,"GET").is_none(),"{path}");
        assert!(lane(path,"POST").is_none(),"{path}");
    }
    assert_eq!(lane("/native/accounts","GET"),Some((Lane::Stopped,None)));
    assert_eq!(lane("/repos","GET"),Some((Lane::Gate,None)));
 }
 #[test]fn exact_mux_and_gates(){assert_eq!(lane("/r/alpha?branch=feature%2Fwork","GET"),Some((Lane::Nested,Some("alpha"))));assert_eq!(lane("/native/agents/alpha/create","POST"),Some((Lane::Nested,Some("alpha"))));assert_eq!(lane("/r/alpha/tokens/revoke","POST"),Some((Lane::Gate,Some("alpha"))));assert_eq!(lane("/repos/new","GET"),Some((Lane::Gate,None)));for p in ["/r/alpha/mcp","/repos/alpha/mcp","/git/alpha.git/info/refs","/r/alpha/settings/set?x=1","/native/agents/alpha/create?x=1","//evil.example","/native/raw/alpha"]{assert!(lane(p,"POST").is_none(),"{p}")}}
}
