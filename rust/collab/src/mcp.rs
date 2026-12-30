// SPDX-License-Identifier: MIT
//! An experimental stateless two-write MCP surface, not official Forge /mcp.
use crate::{answer, no_auth, Fixture, db::{Audience,Principal}, discussion::{self,Op,Result}, json::{self,Field,Params}};

pub const VERSION:&str="2025-11-25";
#[derive(Clone,Copy)]
pub enum Profile<'a>{Discussion,CausalIssue,WakeOnly,OwnedCollab(&'a crate::volume::OwnedCall<'a>),OwnedRoster{hold:&'a crate::volume::OwnedCall<'a>,archived:bool},OwnedDiscussion(&'a crate::volume::OwnedCall<'a>)}
const CREATE:&str=r#"{"name":"discussion_create","description":"Open a new discussion in an existing category.","inputSchema":{"type":"object","properties":{"category_number":{"type":"integer","minimum":1,"maximum":2147483647},"title":{"type":"string","maxLength":4096},"body":{"type":"string","maxLength":4096}},"required":["category_number","title","body"],"additionalProperties":false},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":false,"openWorldHint":false}}"#;
const REPLY:&str=r#"{"name":"discussion_reply","description":"Add a reply to this discussion.","inputSchema":{"type":"object","properties":{"number":{"type":"integer","minimum":1,"maximum":2147483647},"body":{"type":"string","maxLength":4096},"parent_number":{"anyOf":[{"type":"integer","minimum":1,"maximum":2147483647},{"type":"null"}]}},"required":["number","body"],"additionalProperties":false},"outputSchema":{"type":"object"},"annotations":{"readOnlyHint":false,"openWorldHint":false}}"#;
fn arg<'a>(p:&'a Params,k:&str)->Option<&'a Field>{p.iter().find(|(n,_)|n==k).map(|i|&i.1)}
fn text<'a>(p:&'a Params,k:&str)->Option<&'a str>{match arg(p,k){Some(Field::Text(v))=>Some(v),_=>None}}
fn object<'a>(p:&'a Params,k:&str)->Option<&'a Params>{match arg(p,k){Some(Field::Object(v))=>Some(v),_=>None}}
fn result(id:&str,body:&str)->String{format!(r#"{{"jsonrpc":"2.0","id":{},"result":{}}}"#,id,body)}
fn error(id:&str,code:i32,message:&str)->String{
    format!(r#"{{"jsonrpc":"2.0","id":{},"error":{{"code":{},"message":{}}}}}"#,id,code,json::quote(message))
}
fn tool(id:&str,value:Result)->(u16,String){
    let message=match value{
        Result::Saved(value)=>return (200,result(id,&format!(r#"{{"isError":false,"content":[{{"type":"text","text":{}}}],"structuredContent":{}}}"#,
                                              json::quote(&value),value))),
        Result::NoAuth=>return no_auth(),
        Result::Invalid|Result::Denied|Result::Conflict=>"Not permitted, invalid arguments or object unavailable.",
        Result::Context=>"Wake lease and mention context are not supported; no change applied.",
        Result::Queue=>"Notification unavailable; comment not saved.",
        Result::Unavailable=>"Repository service unavailable.",
    };
    (200,result(id,&format!(r#"{{"isError":true,"content":[{{"type":"text","text":{}}}]}}"#,json::quote(message))))
}
pub fn reply(fixture:&Fixture,slug:&str,token:&str,principal:&Principal,body:Params,profile:Profile<'_>)->(u16,String){
    let method=match text(&body,"method"){
        Some(s) if text(&body,"jsonrpc")==Some("2.0")=>s,
        _=>return (400,error("null",-32600,"invalid request")),
    };
    let id=match arg(&body,"id"){
        None if method=="notifications/initialized"=>return (202,String::new()),
        None=>return (400,error("null",-32600,"invalid notification")),
        Some(Field::Text(v)) if v.chars().count()<=128=>json::quote(v),
        Some(Field::Int(v))=>v.to_string(),
        _=>return (400,error("null",-32600,"invalid request")),
    };
    let empty=Vec::new();
    let params=match arg(&body,"params"){
        None=>&empty,Some(Field::Object(p))=>p,_=>return (200,error(&id,-32602,"invalid params")),
    };
    let reply=match method{
        "initialize"=>{
            let valid=|p:&Params,n:&str|text(p,n).map(|x|!x.is_empty()&&x.chars().count()<=128).unwrap_or(false);
            if text(params,"protocolVersion").is_none()||object(params,"capabilities").is_none()||
                !object(params,"clientInfo").map(|p|valid(p,"name")&&valid(p,"version")).unwrap_or(false){
                error(&id,-32602,"invalid initialize params")
            }else{
                result(&id,&format!(r#"{{"protocolVersion":"{}","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"RattleVCS Discussion Write Lab","version":"0.1.0"}},"instructions":"Disposable write fixture, no provider execution."}}"#,VERSION))
            }
        }
        "ping"=>result(&id,"{}"),
        "tools/list"=>{
            if arg(params,"cursor").is_some(){error(&id,-32602,"invalid cursor")}
            else if let Profile::OwnedRoster{archived,..}=profile{
                let names=match principal.mask{
                 16 if archived&&fixture.scoped_roster()=>vec![crate::causal_issue::STATUS.to_string()],
                 _ if archived=>Vec::new(),
                 64=>crate::collab_owned::roster_definitions(fixture.expanded_roster()),
                 4 if fixture.expanded_roster()=>vec![CREATE.to_string(),REPLY.to_string(),crate::discussion_answer::TOOL.replace(
                    r#","wake_job_id":{"type":"integer","minimum":1,"maximum":2147483647},"wake_lease_token":{"type":"string","maxLength":160}"#,"")],
                 4=>vec![CREATE.to_string(),REPLY.to_string()],
                 256 if fixture.expanded_roster()=>crate::collab_owned::scoped_pr_definitions(),
                 256 if fixture.scoped_roster()=>vec![crate::collab_owned::scoped_pr_definition()],
                 16 if fixture.scoped_roster()=>crate::causal_issue::definitions(16).iter().map(|s|s.to_string()).collect(),
                 _=>Vec::new(),
                };
                result(&id,&format!(r#"{{"tools":[{}]}}"#,names.join(",")))
            }
            else if let Profile::OwnedCollab(_)=profile{
                result(&id,&format!(r#"{{"tools":[{}]}}"#,crate::collab_owned::definitions(principal.mask).join(",")))
            }
            else if let Profile::OwnedDiscussion(_)=profile{
                let values=if principal.mask&Op::Create.scope()!=0{vec![CREATE,REPLY,crate::discussion_answer::TOOL]}else{Vec::new()};
                result(&id,&format!(r#"{{"tools":[{}]}}"#,values.join(",")))
            }
            else if matches!(profile,Profile::WakeOnly|Profile::CausalIssue){
                use crate::causal_issue::{CLAIM,STATUS,FINISH};
                let entries=if matches!(profile,Profile::WakeOnly){if principal.mask&16!=0{vec![CLAIM,STATUS,FINISH]}else{Vec::new()}}else{crate::causal_issue::definitions(principal.mask)};
                result(&id,&format!(r#"{{"tools":[{}]}}"#,entries.join(",")))
            }
            else if principal.mask&Op::Create.scope()==0{result(&id,r#"{"tools":[]}"#)}
            else{result(&id,&format!(r#"{{"tools":[{},{}]}}"#,CREATE,REPLY))}
        }
        "tools/call"=>{
            if let Profile::OwnedRoster{hold,archived}=profile{
                let Some(name)=text(params,"name")else{return (200,error(&id,-32602,"unknown tool"))};
                let Some(args)=object(params,"arguments").filter(|_|params.len()==2)else{return tool(&id,Result::Invalid)};
                if archived && name!="wake_status"{return tool(&id,Result::Denied);}
                if principal.mask==64&&(matches!(name,"issue_create"|"issue_comment")
                    ||fixture.expanded_roster()&&matches!(name,"issue_close"|"issue_reopen")){
                    if args.iter().any(|(k,_)|!matches!(k.as_str(),"number"|"title"|"body")){return tool(&id,Result::Invalid);}
                    return tool(&id,crate::collab_owned::call(fixture,hold,token,principal.mask,name,args))
                }
                if fixture.scoped_roster()&&principal.mask==256&&(name=="pr_comment"||fixture.expanded_roster()&&name=="pr_close"){
                    return tool(&id,crate::collab_owned::call(fixture,hold,token,principal.mask,name,args))
                }
                if fixture.scoped_roster()&&principal.mask==16&&matches!(name,"wake_claim"|"wake_status"|"wake_finish"){
                    return tool(&id,crate::causal_issue::call_owned_wake(fixture,hold,token,name,args))
                }
                if fixture.expanded_roster()&&principal.mask==4&&name=="discussion_answer"{
                    if args.iter().any(|(key,_)|!matches!(key.as_str(),"number"|"reply_number")){return tool(&id,Result::Invalid)}
                    return tool(&id,crate::discussion_answer::call(fixture,hold,token,args))
                }
                if principal.mask==4{
                    let op=match name{"discussion_create"=>Op::Create,"discussion_reply"=>Op::Reply,_=>return (200,error(&id,-32602,"unknown tool"))};
                    return tool(&id,match discussion::plan(op,copy_values(args)){
                     Ok(plan)=>discussion::apply_owned(fixture,hold,slug,token,plan),Err(e)=>e,
                    });
                }
                return (200,error(&id,-32602,"unknown tool"));
            }
            if let Profile::OwnedCollab(hold)=profile{
                let Some(name)=text(params,"name").filter(|n|crate::collab_owned::known(n))else{return (200,error(&id,-32602,"unknown tool"))};
                let Some(args)=object(params,"arguments").filter(|_|params.len()==2)else{return tool(&id,Result::Invalid)};
                return tool(&id,crate::collab_owned::call(fixture,hold,token,principal.mask,name,args))
            }
            if let Profile::OwnedDiscussion(hold)=profile{
                if text(params,"name")==Some("discussion_answer"){
                    if principal.mask&Op::Create.scope()==0{return tool(&id,Result::Denied)}
                    let Some(args)=object(params,"arguments").filter(|_|params.len()==2)else{return tool(&id,Result::Invalid)};
                    return tool(&id,crate::discussion_answer::call(fixture,hold,token,args))
                }
                if hold.still(fixture).is_none(){return tool(&id,Result::Unavailable)}
            }
            if matches!(profile,Profile::WakeOnly|Profile::CausalIssue){
                let Some(name @ ("issue_comment"|"wake_claim"|"wake_status"|"wake_finish"))=text(params,"name")
                    else{return (200,error(&id,-32602,"unknown tool"))};
                if matches!(profile,Profile::WakeOnly)&&name=="issue_comment"{return (200,error(&id,-32602,"unknown tool"))}
                if params.iter().any(|(n,_)|n!="name"&&n!="arguments"){return tool(&id,Result::Invalid)}
                let args=match arg(params,"arguments"){
                    None=>&empty,Some(Field::Object(p))=>p,_=>return tool(&id,Result::Invalid),
                };
                return tool(&id,crate::causal_issue::call(fixture,token,principal.mask,name,args))
            }
            let op=match text(params,"name"){
                Some("discussion_create")=>Op::Create,Some("discussion_reply")=>Op::Reply,
                _=>return (200,error(&id,-32602,"unknown tool")),
            };
            if principal.mask&op.scope()==0{return tool(&id,Result::Denied)}
            let values=match arg(params,"arguments"){
                None=>Vec::new(),Some(Field::Object(v))=>copy_values(v),_=>return tool(&id,Result::Invalid),
            };
            return tool(&id,match discussion::plan(op,values){
                Ok(plan)=>match profile{Profile::OwnedDiscussion(hold)=>discussion::apply_owned(fixture,hold,slug,token,plan),_=>discussion::apply(fixture,slug,token,Audience::Mcp,plan)},Err(e)=>e
            })
        }
        _=>error(&id,-32601,"method not found"),
    };
    (200,reply)
}
fn copy_values(p:&Params)->Params{
    p.iter().map(|(k,v)|(k.clone(),match v{
        Field::Text(s)=>Field::Text(s.clone()),Field::Int(n)=>Field::Int(*n),Field::Null=>Field::Null,
        _=>Field::Other
    })).collect()
}
