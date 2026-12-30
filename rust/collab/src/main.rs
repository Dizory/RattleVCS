// SPDX-License-Identifier: MIT
//! Disposable Discussion write HTTP fixture. No production paths/provider calls.
mod db;
mod volume;mod collab_owned;mod discussion_answer;mod roster_worker;
mod runner;
mod owned_rest_wake;
mod wake_v2;
mod causal_issue;
use volume::Fence as Fixture;
use db::{slug_ok,CRYPTO_memcmp};
mod discussion;
mod events;
mod json;
mod mcp;
mod printable;
use db::Audience;
use discussion::{Op,Result};
use std::{io::{Read,Write},net::{TcpListener,TcpStream},process::ExitCode,time::{Duration,Instant}};
type Reply=(u16,String);
fn answer(status:u16,content:&str)->Reply{(status,content.to_string())}
fn unavailable()->Reply{answer(503,r#"{"error":"service unavailable"}"#)}
fn no_auth()->Reply{answer(401,r#"{"error":"authentication required"}"#)}
fn untrusted()->Reply{answer(403,r#"{"error":"untrusted origin"}"#)}
fn bad_head()->Reply{answer(400,r#"{"error":"invalid request"}"#)}
fn not_found()->Reply{answer(404,r#"{"error":"not found"}"#)}
fn body_error(is_mcp:bool)->Reply{
    if is_mcp{answer(400,r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"invalid JSON"}}"#)}
    else{answer(400,r#"{"error":"invalid JSON"}"#)}
}
fn rest_reply(result:Result)->Reply{
    match result {
        Result::Saved(value)=>(200,value),
        Result::Invalid=>answer(400,r#"{"error":"invalid operation or unavailable object"}"#),
        Result::Context=>answer(400,r#"{"error":"wake lease and mention context are not supported; no change applied"}"#),
        Result::Denied=>answer(403,r#"{"error":"not permitted"}"#),
        Result::NoAuth=>no_auth(),
        Result::Conflict=>answer(409,r#"{"error":"operation conflicts with current state"}"#),
        Result::Queue=>answer(409,r#"{"error":"notification unavailable; comment not saved"}"#),
        Result::Unavailable=>unavailable(),
    }
}
enum Route{McpOwnedCollab,McpOwnedDiscussion,McpOwnedWake,Api(Op),Mcp,McpCausal,Runner(runner::Op),WakeV2(wake_v2::Action)}
fn singleton(dst:&mut Option<String>,raw:&str)->bool{
    if dst.is_some(){return false}
    *dst=Some(raw.to_string());true
}
fn accepts(h:&str)->(bool,bool){
    let mut has_json=false;let mut sse=false;
    for item in h.split(','){
        let mut args=item.split(';');
        let mime=args.next().unwrap_or("").trim();
        let mut include=true;
        for arg in args{
            if let Some((name,val))=arg.trim().split_once('='){
                let v=val.trim();
                if name.trim().eq_ignore_ascii_case("q")&&(v=="0"||v.strip_prefix("0.").map(|part|part.bytes().all(|b|b==b'0')).unwrap_or(false)){
                    include=false;
                }
            }
        }
        has_json|=include&&mime.eq_ignore_ascii_case("application/json");
        sse|=include&&mime.eq_ignore_ascii_case("text/event-stream");
    }
    (has_json,sse)
}
fn packet(stream:&mut TcpStream)->Option<(Vec<u8>,Vec<u8>)>{
 let start=Instant::now();let mut raw:Vec<u8>=Vec::new();let mut buf=[0u8;512];
 loop {
  let left=Duration::from_secs(3).checked_sub(start.elapsed())?;if left.is_zero(){return None;}
  stream.set_read_timeout(Some(left)).ok()?;let n=stream.read(&mut buf).ok()?;if n==0{return None;}
  raw.extend_from_slice(&buf[..n]);
  if let Some(i)=raw.windows(4).position(|w|w==b"\r\n\r\n"){
   if i>8192{return None;}
   let tail=raw.split_off(i+4);raw.truncate(i);return Some((raw,tail));
  }
  if raw.len()>8192{return None}
 }
}
fn input_body(stream:&mut TcpStream,mut initial:Vec<u8>,size:usize)->Option<Vec<u8>>{
 if size>32768||initial.len()>size{return None}
 let start=Instant::now();let mut buf=[0u8;512];
 while initial.len()<size{
  let left=Duration::from_secs(3).checked_sub(start.elapsed())?;if left.is_zero(){return None}
  stream.set_read_timeout(Some(left)).ok()?;
  let limit=buf.len().min(size-initial.len());
  let n=stream.read(&mut buf[..limit]).ok()?;
  if n==0{return None;}initial.extend_from_slice(&buf[..n]);
 }
 Some(initial)
}
fn http(stream:&mut TcpStream,head:&[u8],initial:Vec<u8>,fixture:&Fixture,runner_enabled:bool,wake_enabled:bool,causal_enabled:bool,wake_mcp:bool,wake_collab:bool,wake_header:&mut Option<String>)->Reply{
    if !head.is_ascii(){return bad_head()}
    let s=match std::str::from_utf8(head){Ok(s)=>s,Err(_)=>return bad_head()};
    let mut lines=s.split("\r\n");
    let mut first=lines.next().unwrap_or("").split(' ');
    let verb=first.next().unwrap_or("");
    let path=first.next().unwrap_or("");
    if first.next()!=Some("HTTP/1.1")||first.next().is_some(){return bad_head()}
    let slug=fixture.slug.as_str();
    let base=format!("/repos/{}",slug);
    let route=match path.strip_prefix(&base){
        Some("/api/v1/discussion_create")=>Route::Api(Op::Create),
        Some("/api/v1/discussion_reply")=>Route::Api(Op::Reply),
        Some("/mcp-discussion-write-v1") if !causal_enabled=>Route::Mcp,
        // This dedicated publisher sidecar never serves causal or Discussion MCP.
        Some("/mcp-wake-v1") if wake_mcp=>Route::McpOwnedWake,
        Some("/mcp-write-v1") if wake_collab=>Route::McpOwnedCollab,
        Some("/mcp-discussion-write-v1") if wake_collab=>Route::McpOwnedDiscussion,
        Some("/api/v1/wake/v2/claim") if wake_enabled=>Route::WakeV2(wake_v2::Action::Claim),
        Some("/api/v1/wake/v2/status") if wake_enabled=>Route::WakeV2(wake_v2::Action::Status),
        Some("/api/v1/wake/v2/finish") if wake_enabled=>Route::WakeV2(wake_v2::Action::Finish),
        Some("/api/v1/wake_status") if runner_enabled=>Route::Runner(runner::Op::Status),
        Some("/api/v1/wake_finish") if runner_enabled=>Route::Runner(runner::Op::Finish),
        _=>return not_found(),
    };
    if causal_enabled&&!matches!(route,Route::McpCausal|Route::McpOwnedWake|Route::McpOwnedCollab|Route::McpOwnedDiscussion|Route::WakeV2(_)){return not_found()}
    let is_mcp=matches!(route,Route::Mcp|Route::McpCausal|Route::McpOwnedWake|Route::McpOwnedCollab|Route::McpOwnedDiscussion);
    let audience=if is_mcp{Audience::Mcp}else{Audience::Api};
    let mut supplied_host=None;let mut origin=None;let mut auth=None;let mut edge=None;
    let mut wake_instance=None;let mut length=None;let mut content_type=None;let mut revision=None;let mut bad_revision=false;
    let mut bad_frame=false;let mut accept_json=false;let mut accept_sse=false;
    for (i,line) in lines.enumerate(){
        if i>=48||line.starts_with(' ')||line.starts_with('\t'){return bad_head()}
        let (key,raw)=match line.split_once(':'){Some(x)=>x,None=>return bad_head()};
        if key.is_empty()||!key.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-')||
            raw.bytes().any(|c|c<32||c>=127){return bad_head()}
        let word=raw.trim_matches(' ');
        if key.eq_ignore_ascii_case("host"){
            if !singleton(&mut supplied_host,word){return untrusted()}
        }else if key.eq_ignore_ascii_case("origin"){
            if !singleton(&mut origin,word){return untrusted()}
        }else if key.eq_ignore_ascii_case("x-rattle-wake-instance"){
            if !matches!(route,Route::WakeV2(_))||!singleton(&mut wake_instance,word){return untrusted()}
        }else if key.eq_ignore_ascii_case("x-rattle-edge-key"){
            if !singleton(&mut edge,word){return untrusted()}
        }else if ["forwarded","x-forwarded-for","x-forwarded-host","x-forwarded-proto","x-real-ip",
                    "cookie","proxy-authorization","expect","upgrade"].iter().any(|name|key.eq_ignore_ascii_case(name)){
            return untrusted()
        }else if key.eq_ignore_ascii_case("authorization"){
            if !singleton(&mut auth,word){return no_auth()}
        }else if key.eq_ignore_ascii_case("content-type"){
            if !singleton(&mut content_type,word){bad_frame=true}
        }else if key.eq_ignore_ascii_case("content-length"){
            if !singleton(&mut length,word){bad_frame=true}
        }else if key.eq_ignore_ascii_case("transfer-encoding")||key.eq_ignore_ascii_case("content-encoding"){
            bad_frame=true
        }else if key.eq_ignore_ascii_case("mcp-protocol-version"){
            if !singleton(&mut revision,word){bad_revision=true}
        }else if key.eq_ignore_ascii_case("accept"){
            let (j,e)=accepts(word);accept_json|=j;accept_sse|=e;
        }
    }
    if supplied_host.as_deref()!=Some(fixture.host.as_str())||origin.map(|v|v!=fixture.origin).unwrap_or(false)||
       !edge.is_some_and(|v|fixture.matches(v.as_bytes())){return untrusted()}
    if let Route::WakeV2(op)=route{
        if verb!="POST"{return answer(405,r#"{"error":"method not allowed"}"#)}
        let Some(expected)=fixture.wake_instance() else{return unavailable()};
        if wake_instance.as_deref()!=Some(expected){return untrusted()}
        let token=match auth.as_deref().and_then(|v|v.strip_prefix("Bearer ")){
            Some(v) if v.len()==51&&v.starts_with("rva_api_")&&v.as_bytes()[8..].iter().all(|b|b.is_ascii_alphanumeric()||*b==b'_'||*b==b'-')=>v,
            _=>return no_auth(),
        };
        if bad_frame||!matches!(content_type.as_deref(),Some("application/json")|Some("application/json; charset=utf-8")){
            return answer(415,r#"{"error":"JSON required"}"#)
        }
        let n=match length.as_deref(){
            Some(s) if !s.is_empty()&&s.len()<=9&&!s.starts_with('0')&&s.bytes().all(|b|b.is_ascii_digit())=>
                match s.parse::<usize>(){Ok(n)=>n,Err(_)=>return bad_head()},
            _=>return bad_head(),
        };
        if n>4096{return answer(413,r#"{"error":"request too large"}"#)}
        let Some(raw)=input_body(stream,initial,n) else{return bad_head()};
        let Some(params)=json::params(&raw) else{return answer(400,r#"{"error":"invalid parameters"}"#)};
        // Standalone v2 retains its existing behavior. Owned mode enters the
        // SAME native publication gate before any read or SQLite claim/ACK.
        let _publish_gate=match fixture.enter_owned(){Some(held)=>held,None=>return unavailable()};
        let reply=wake_v2::call(fixture,token,op,params);
        if reply.0==200{
            let Some(id)=fixture.wake_instance() else{return unavailable()};
            *wake_header=Some(id.to_string());
        }
        return reply
    }
    let token=match auth.as_deref().and_then(|v|v.strip_prefix("Bearer ")){
        Some(v) if v.len()==51&&(!matches!(route,Route::McpOwnedWake)||v.starts_with("rva_mcp_"))=>v,_=>return no_auth(),
    };
    let principal=match discussion::transport(fixture,slug,token,audience){
        Ok(p)=>p,Err(Result::NoAuth)=>return no_auth(),_=>return unavailable()
    };
    if verb!="POST"{
        return if is_mcp{answer(405,r#"{"error":"stateless POST only"}"#)}else{answer(405,r#"{"error":"method not allowed"}"#)}
    }
    if is_mcp&&!(accept_json&&accept_sse){
        return answer(406,r#"{"error":"Accept application/json and text/event-stream"}"#)
    }
    if is_mcp&&(bad_revision||revision.as_deref().map(|v|v!=mcp::VERSION).unwrap_or(false)){
        return answer(400,r#"{"error":"unsupported protocol revision"}"#)
    }
    if bad_frame||!matches!(content_type.map(|v|v.to_ascii_lowercase()).as_deref(),
                            Some("application/json")|Some("application/json; charset=utf-8")){
        return body_error(is_mcp)
    }
    let n=match length.as_deref(){
        Some(s) if !s.is_empty()&&s.len()<=6&&s.bytes().all(|c|c.is_ascii_digit())=>
            match s.parse::<usize>(){Ok(n)=>n,Err(_)=>return body_error(is_mcp)},
        _=>return body_error(is_mcp)
    };
    if n>(if matches!(route,Route::McpOwnedWake){4096}else{32768}){return answer(413,r#"{"error":"too large"}"#)}
    let raw=match input_body(stream,initial,n){Some(body)=>body,None=>return body_error(is_mcp)};
    let params=match json::params(&raw){Some(p)=>p,None=>return body_error(is_mcp)};
    if matches!(route,Route::McpOwnedCollab|Route::McpOwnedDiscussion){
        // One owned EX guard only. Neither operation starts another writer
        // or silently reacquires the gate; domain borrows this exact handle.
        let Some(hold)=fixture.enter_typed_owned() else{return unavailable()};
        let profile=if matches!(route,Route::McpOwnedCollab){mcp::Profile::OwnedCollab(&hold)}else{mcp::Profile::OwnedDiscussion(&hold)};
        let reply=mcp::reply(fixture,slug,token,&principal,params,profile);
        return match discussion::transport(fixture,slug,token,audience){
            Ok(p) if p==principal&&hold.still(fixture).is_some()=>reply,
            Ok(_)|Err(Result::NoAuth)=>no_auth(),_=>unavailable(),
        }
    }
    let _publish_gate=match fixture.enter_owned(){Some(held)=>held,None=>return unavailable()};
    let reply=match route{
        Route::McpOwnedCollab|Route::McpOwnedDiscussion=>return unavailable(),
        Route::WakeV2(_)=>return unavailable(),
        Route::Runner(op)=>runner::call(fixture,token,op,params),
        Route::Mcp=>mcp::reply(fixture,slug,token,&principal,params,mcp::Profile::Discussion),
        Route::McpCausal=>mcp::reply(fixture,slug,token,&principal,params,mcp::Profile::CausalIssue),
        Route::McpOwnedWake=>mcp::reply(fixture,slug,token,&principal,params,mcp::Profile::WakeOnly),
        Route::Api(op)=>{
            if principal.mask&op.scope()==0{return rest_reply(Result::Denied)}
            match discussion::plan(op,params){
                Ok(plan)=>rest_reply(discussion::apply(fixture,slug,token,audience,plan)),
                Err(e)=>rest_reply(e)
            }
        }
    };
    match discussion::transport(fixture,slug,token,audience){
        Ok(p) if p==principal=>reply,
        Ok(_)|Err(Result::NoAuth)=>no_auth(),
        _=>unavailable(),
    }
}
fn send(stream:&mut TcpStream,(code,body):Reply,method_mcp:bool,wake_header:Option<&str>){
    let reason=match code{200=>"OK",202=>"Accepted",401=>"Unauthorized",403=>"Forbidden",404=>"Not Found",
        405=>"Method Not Allowed",415=>"Unsupported Media Type",406=>"Not Acceptable",409=>"Conflict",413=>"Content Too Large",503=>"Service Unavailable",_=>"Bad Request"};
    let optional=if code==401{"WWW-Authenticate: Bearer\r\n"}else if code==405&&method_mcp{"Allow: POST\r\n"}else{""};
    let binding=wake_header.map(|id|format!("X-Rattle-Wake-Instance: {id}\r\n")).unwrap_or_default();
    let _=stream.set_write_timeout(Some(Duration::from_secs(2)));
    let _=stream.write_all(format!("HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\nConnection: close\r\n{}{}\r\n{}",code,reason,body.len(),optional,binding,body).as_bytes());
}
fn serve(slug:&str,host:&str,port:u16,runner_enabled:bool,wake_enabled:bool,causal_enabled:bool,wake_mcp:bool,wake_collab:bool,owner:Option<&[String]>,nonce:&str)->Option<()>{
    let n=256;
    if !db::slug_ok(slug.as_bytes())||n==0||n>256{return None}
    let mut fixture=Fixture::start(slug,host)?;
    if wake_enabled{fixture.bind_wake_instance()?;}
    fixture.bind_owned(owner?)?;fixture.bind_nonce(nonce)?;
    let schema=db::Db::open(&fixture,false)?;schema.check_schema(false)?;schema.control(b"COMMIT\0")?;schema.close()?;
    let server=TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,port)).ok()?;
    let addr=server.local_addr().ok()?.to_string();
    server.set_nonblocking(true).ok()?;
    if !fixture.owned_ready(server.local_addr().ok()?.port())?{
        println!("LISTEN {}",addr);std::io::stdout().flush().ok()?;
    }
    let mut count=0;let start=Instant::now();
    while count<n&&start.elapsed()<Duration::from_secs(300)&&fixture.owner_alive(){
        match server.accept(){
            Ok((mut stream,_))=>{
                count+=1;
                let mut wake=None;
                let (mcp,result)=match packet(&mut stream){
                    Some((h,b))=>{
                        let is_mcp=h.split(|c|*c==b'\r').next().map(|line|line.windows(24).any(|w|w==b"/mcp-discussion-write-v1")||line.windows(18).any(|w|w==b"/mcp-issue-wake-v1")||line.windows(12).any(|w|w==b"/mcp-wake-v1")).unwrap_or(false);
                        (is_mcp,http(&mut stream,&h,b,&fixture,runner_enabled,wake_enabled,causal_enabled,wake_mcp,wake_collab,&mut wake))
                    },
                    None=>(false,bad_head()),
                };
                send(&mut stream,result,mcp,wake.as_deref());
            }
            Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>std::thread::sleep(Duration::from_millis(5)),
            Err(_)=>return None,
        }
    }
    Some(())
}
fn main()->ExitCode{
    let args=std::env::args().collect::<Vec<_>>();
    unsafe{volume::umask(0o077);}
    if args.len()==26&&args[1]=="--owned-roster-collab-v1"{
        return if roster_worker::run(&args[2..]).is_some(){ExitCode::SUCCESS}else{ExitCode::from(3)};
    }
    ExitCode::from(3)
}
