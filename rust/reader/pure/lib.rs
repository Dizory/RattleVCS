// SPDX-License-Identifier: MIT
//! Bounded Rust MCP protocol and typed-fact rendering. No repository I/O or bearer identity.
pub(crate) use rv_git::json;
mod domain;
mod one_tool;
mod db_plan;
pub(super) mod read_tools;
mod git_plan;
const MAX_BODY:usize=32768;
const READ_FRAME:usize=5+1+1+2+1+13+4+MAX_BODY+4+db_plan::FACT_MAX;
const MAX_OUTPUT:usize=4096;
const MAX_HEADER_LENGTH:u32=999999;
fn u32_at(v:&[u8])->Option<u32>{
    if v.len()!=4{return None}
    Some(u32::from_be_bytes([v[0],v[1],v[2],v[3]]))
}
fn answer(status:u16,body:&str)->Option<Vec<u8>>{
    if !matches!(status,200|202|400|401|405|406|413|503)||body.len()>MAX_OUTPUT||
       (status==202&&!body.is_empty())||(status!=202&&body.is_empty()){return None}
    let mut b=b"RMR1R".to_vec();b.extend_from_slice(&status.to_be_bytes());
    b.extend_from_slice(&(body.len() as u32).to_be_bytes());b.extend_from_slice(body.as_bytes());Some(b)
}
fn invalid_json()->Option<Vec<u8>>{
    answer(400,r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"invalid JSON"}}"#)
}
fn header(v:&[u8])->Option<Vec<u8>>{
    if v.len()!=11{return None}
    let auth=v[0];let post=v[1];let accept=v[2];let revision=v[3];
    let ct=v[4];let framed_bad=v[5];let valid_length=v[6];let declared=u32_at(&v[7..])?;
    // Internal malformed frames never emit a purported protocol response.
    if auth>2||post>1||accept>3||revision>2||ct>2||framed_bad>1||valid_length>1||
       (valid_length==0&&declared!=0)||(valid_length==1&&declared>MAX_HEADER_LENGTH){return None}
    // These are typed facts supplied by the independent native transport;
    // the real principal is never passed and N is NOT an authorization.
    if auth==0{return answer(401,r#"{"error":"authentication required"}"#)}
    if auth==1{return answer(503,r#"{"error":"service unavailable"}"#)}
    if post==0{return answer(405,r#"{"error":"stateless POST only"}"#)}
    if accept!=3{return answer(406,r#"{"error":"Accept application/json and text/event-stream"}"#)}
    if revision==2{return answer(400,r#"{"error":"unsupported protocol revision"}"#)}
    if framed_bad!=0||ct==0||valid_length==0{return invalid_json()}
    if declared as usize>MAX_BODY{return answer(413,r#"{"error":"too large"}"#)}
    let mut out=b"RMR1N".to_vec();out.extend_from_slice(&declared.to_be_bytes());Some(out)
}
fn body(v:&[u8],ping_only:bool)->Option<Vec<u8>>{
    if v.len()<4{return None}
    let n=u32_at(&v[..4])? as usize;
    if n>MAX_BODY||v.len()!=n+4{return None}
    let (status,text)=domain::dispatch(&v[4..],ping_only);
    if status==0{
        if !text.is_empty(){return None}
        return Some(b"RMR1D".to_vec())
    }
    answer(status,&text)
}
pub(super) fn run(v:&[u8])->Option<Vec<u8>>{
    if v.len()<5||v.len()>READ_FRAME||&v[..4]!=b"RMP1"{return None}
    match v[4]{b'H'=>header(&v[5..]),b'B'=>body(&v[5..],false),b'P'=>body(&v[5..],true),b'I'=>read_tools::plan(&v[5..]),b'F'=>read_tools::fact(&v[5..]),_=>None}
}
