// SPDX-License-Identifier: MIT
//! Single read-only operation domain; no HTTP or API bearer forwarding.
use crate::{check_live,issue,json,storage,Db,Principal};
use crate::json::{Field,Params};
use std::io::{self,Read,Write};
use std::time::Instant;

#[derive(Copy,Clone,PartialEq,Eq)]
pub enum Tool{Info,Branches,Browse,DiscList,DiscGet,IssueList,IssueGet,PrList,PrGet}
pub const TOOLS:[Tool;9]=[Tool::Info,Tool::Branches,Tool::Browse,Tool::DiscList,Tool::DiscGet,
                          Tool::IssueList,Tool::IssueGet,Tool::PrList,Tool::PrGet];
impl Tool {
    pub fn from(s:&str)->Option<Self>{
        match s {"repo_info"=>Some(Self::Info),"repo_branches"=>Some(Self::Branches),"repo_browse"=>Some(Self::Browse),
                  "discussion_list"=>Some(Self::DiscList),"discussion_get"=>Some(Self::DiscGet),
                  "issue_list"=>Some(Self::IssueList),"issue_get"=>Some(Self::IssueGet),
                  "pr_list"=>Some(Self::PrList),"pr_get"=>Some(Self::PrGet),_=>None}
    }
    pub fn scope(self)->i64 {
        match self {
            Self::Info|Self::Branches|Self::Browse=>1,
            Self::DiscList|Self::DiscGet=>2,
            Self::IssueList|Self::IssueGet=>32,
            Self::PrList|Self::PrGet=>128,
        }
    }
    fn is_disc(self)->bool{matches!(self,Self::DiscList|Self::DiscGet)}
}

enum Input { Info,Branches,Browse(storage::Browse),Collab{pr:bool,disc:bool,get:bool,num:u32,cat:u32,edge:u32,limit:u8} }

fn browse(p:&Params)->Option<storage::Browse>{
    let mut branch="main".to_string();let mut path=String::new();let mut tip=None;
    let mut file=false;let mut history=false;
    for (k,v) in p {
        let word=match v{Field::Text(word)=>word,_=>return None};
        match k.as_str(){
            "branch"=>branch=word.clone(),
            "path"=>path=word.clone(),
            "expected_tip"=>tip=Some(word.clone()),
            "section"=>{
                if word=="file"{file=true}else if word=="history"{history=true}else if word!="tree"{return None}
            }
            _=>return None,
        }
    }
    storage::Browse::new(branch,path,tip,file,history)
}

fn params(t:Tool,p:&Params)->Option<Input> {
    match t {
        Tool::Info=>return p.is_empty().then_some(Input::Info),
        Tool::Branches=>return p.is_empty().then_some(Input::Branches),
        Tool::Browse=>return Some(Input::Browse(browse(p)?)),
        _=>{},
    }
    let get=matches!(t,Tool::IssueGet|Tool::PrGet|Tool::DiscGet);
    let pr=matches!(t,Tool::PrGet|Tool::PrList);let disc=t.is_disc();
    let bound=if get{"after"}else{"before"};
    let mut number=0;let mut category=0;let mut cursor=0;let mut limit=20;
    for (key,value) in p {
        let n=match value {
            Field::Int(v) if *v>0&&*v<=2147483647=>*v as u32,
            Field::Null if key==bound||(disc&&!get&&key=="category_number")=>continue,
            _=>return None,
        };
        if key=="limit"&&n<=50{limit=n as u8}
        else if key==bound{cursor=n}
        else if get&&key=="number"{number=n}
        else if disc&&!get&&key=="category_number"{category=n}
        else{return None}
    }
    if get&&number==0{return None}
    Some(Input::Collab{pr,disc,get,num:number,cat:category,edge:cursor,limit})
}

struct Witness{repo:storage::Repo,refs:Vec<(String,String)>,until:Instant}
pub struct Prepared{pub body:String,git:Option<Witness>}
impl Prepared {
    // Invoked after the MCP envelope is prepared: data cannot be returned
    // solely on the previously read, cached effective branch set.
    pub fn still(&self,slug:&str)->bool{
        if let Some(w)=&self.git{w.repo.still(&w.refs,w.until,slug).is_some()}else{true}
    }
}
pub enum ReadResult{Data(Prepared),Denied,Unavailable}
fn data(body:String)->ReadResult{ReadResult::Data(Prepared{body,git:None})}

fn pause(enabled:bool,kind:&str)->Option<()>{
    if !enabled{return Some(())}
    // QA-only selected at process startup. Never taken from an HTTP field.
    #[repr(C)]
    struct PollFd{fd:i32,events:i16,revents:i16}
    unsafe extern "C" { fn poll(p:*mut PollFd,n:usize,timeout:i32)->i32; }
    println!("DOMAIN READY {}",kind);
    io::stdout().flush().ok()?;
    let mut p=PollFd{fd:0,events:1,revents:0};
    if unsafe{poll(&mut p,1,3200)}!=1||p.revents&1==0{return None}
    let mut value=[0;1];io::stdin().read_exact(&mut value).ok()?;
    if value[0]==b'G'{Some(())}else{None}
}

fn collaboration(slug:&str,token:&str,current:&Principal,input:&Input)->Option<ReadResult>{
    let (pr,disc,get,num,cat,edge,limit)=match input{
        Input::Collab{pr,disc,get,num,cat,edge,limit}=>(*pr,*disc,*get,*num,*cat,*edge,*limit),
        _=>return None,
    };
    let db=Db::open()?;
    db.check_schema()?;
    let same=db.check(slug.as_bytes(),token.as_bytes())?.map(|x|x==*current)==Some(true);
    if !same{return Some(ReadResult::Denied)}
    let response=if disc {
        issue::discussion(&db,slug.as_bytes(),get,num,cat,edge,limit)?
    }else{
        issue::issue(&db,slug.as_bytes(),pr,if get{2}else{1},num,edge,limit)?
    };
    db.control(b"COMMIT\0")?;
    db.close()?;
    if let Some(v)=response.strip_prefix("200 "){Some(data(v.to_string()))}
    else if response=="400"||response=="403"||response=="401"{Some(ReadResult::Denied)}
    else{Some(ReadResult::Unavailable)}
}

pub fn call(slug:&str, token:&str, current:&Principal,t:Tool,p:&Params,qa:bool)->ReadResult{
    // This is the operation's own authority check, not only a UI/tool-list filter.
    if current.mask&t.scope()==0{return ReadResult::Denied}
    let input=match params(t,p){Some(x)=>x,None=>return ReadResult::Denied};
    match check_live(slug,token){
        Some(Some(p)) if p==*current=>{},
        Some(_)=>return ReadResult::Denied,
        None=>return ReadResult::Unavailable,
    }
    match &input {
        Input::Info=>{
            let mut body=String::from(r#"{"slug":"#);
            json::escape(&mut body,slug);body.push_str(r#","visibility":"private","actor":"#);
            json::escape(&mut body,&format!("agent:{}",current.id));body.push('}');
            data(body)
        }
        Input::Branches|Input::Browse(_)=>{
            let until=storage::budget();
            let view=(||{
                let repo=storage::Repo::open(slug)?;let refs=repo.refs(until)?;
                let body=match &input{Input::Browse(br)=>repo.tree(&refs,br,until)?,_=>storage::json_branches(&refs)};
                Some(Prepared{body,git:Some(Witness{repo,refs,until})})
            })();
            match view{
                Some(next)=>{
                    if pause(qa,"git").is_some(){ReadResult::Data(next)}else{ReadResult::Unavailable}
                }
                None=>ReadResult::Denied,
            }
        }
        Input::Collab{disc,..}=>{
            let first=collaboration(slug,token,current,&input).unwrap_or(ReadResult::Unavailable);
            match first{
                ReadResult::Data(v)=>{
                    if pause(qa,"record").is_none(){return ReadResult::Unavailable}
                    // Visibility may have changed while the first response
                    // was prepared. Never reuse the older discussion text.
                    if *disc {collaboration(slug,token,current,&input).unwrap_or(ReadResult::Unavailable)}
                    else{ReadResult::Data(v)}
                }
                other=>other,
            }
        }
    }
}
