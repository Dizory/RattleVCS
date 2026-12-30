// SPDX-License-Identifier: MIT
//! Literal search over the registered reader's verified reachable objects.
//! No client paths reach the filesystem; all object references come from
//! canonical Rattle commit/tree records under an authenticated branch pin.
#[path="unicode.rs"]
pub(super) mod unicode;
use crate::{branch_policy,graph_links,json::{self,Field,Params}};
use super::{Catalogue,Repo,Rows,MAX_PATH,MAX_PARTS};
use std::time::{Duration,Instant};
use std::sync::Mutex;

const ENTRIES:usize=512;
const OBJECTS:usize=448;
const READ_BYTES:usize=48*1024*1024;
const ORIGINAL_RESERVATION:usize=16*1024*1024;
const TEXT_BYTES:usize=4*1024*1024;
const FILE_BYTES:usize=crate::ordinary_limits::PREVIEW_BYTES;
const RESULT_BYTES:usize=96*1024;
const WIRE_BYTES:usize=112*1024;
const SNIPPET:usize=240;
pub const WORK:Duration=Duration::from_secs(5);
const CHECK_DELAY:Duration=Duration::from_millis(700);
static LAST:Mutex<Option<Instant>>=Mutex::new(None);

pub enum Failure { Invalid, Stale, Unavailable }
enum Stop { Limit(&'static str), Invalid, Unavailable }

pub struct Selection {query:String,branch:String,tip:String,path:String,content:bool,by_path:bool,limit:usize,html_lines:bool}
fn good_segment(s:&str)->bool{
    graph_links::name_ok(s.as_bytes())&&!s.chars().any(unicode::name)
}
pub fn valid_query(query:&str)->bool{
    query.len()<=256&&query.chars().count()<=128&&!query.trim().is_empty()&&
        !query.chars().any(unicode::other)
}
impl Selection {
    pub fn parse(p:&Params,html_lines:bool)->Option<Self>{
        let mut q=None;let mut branch=None;let mut tip=None;
        let mut path=String::new();let mut content=true;let mut by_path=false;let mut limit=20;
        for (k,v) in p {
            match (k.as_str(),v){
                ("query",Field::Text(s))=>q=Some(s.clone()),
                ("branch",Field::Text(s))=>branch=Some(s.clone()),
                ("expected_tip",Field::Text(s))=>tip=Some(s.clone()),
                ("path",Field::Text(s))=>path=s.clone(),
                ("mode",Field::Text(s)) if s=="path"||s=="content"||(html_lines&&s=="all")=>{
                    content=s!="path";by_path=s!="content";
                }
                ("limit",Field::Int(v)) if (1..=40).contains(v)=>limit=*v as usize,
                _=>return None,
            }
        }
        let query=q?;let branch=branch?;let tip=tip?;
        if !valid_query(&query)||!branch_policy::good_short(branch.as_bytes())||
           !super::super::hex_id(tip.as_bytes())||tip.bytes().all(|b|b==b'0')||path.len()>MAX_PATH||
           (!path.is_empty()&&(path.split('/').count()>MAX_PARTS||path.split('/').any(|p|!good_segment(p)))){
            return None;
        }
        Some(Self{query,branch,tip,path,content,by_path,limit,html_lines})
    }
}
pub fn reserve()->Option<()>{
    // The two isolated readers are already single-threaded. This limits
    // each reader to one scan at a time plus a monotonic 0.8s cooldown.
    let now=Instant::now();
    let mut seen=LAST.try_lock().ok()?;
    if seen.is_some_and(|x|now.saturating_duration_since(x)<Duration::from_millis(800)){
        return None
    }
    *seen=Some(now);Some(())
}

/// The UI consumes the same bounded matches as the machine protocol. A text
/// hit stores Unicode scalar offsets, exactly as defined by the wire format.
pub struct SearchHit {
    pub path: String,
    pub location: Option<SearchLocation>,
}

pub struct SearchLocation {
    pub line: usize,
    pub snippet: String,
    pub start: usize,
    pub end: usize,
}

pub struct SearchReport {
    pub hits: Vec<SearchHit>,
    pub stop: Option<&'static str>,
    pub entries: usize,
    pub text_files: usize,
    pub binary: usize,
    pub lfs: usize,
    pub oversized: usize,
    pub path_encoding: usize,
}

struct Budget {
    limit:usize,until:Instant,entries:usize,objects:usize,read_bytes:usize,text_files:usize,text_bytes:usize,
    binary:usize,lfs:usize,oversized:usize,path_encoding:usize,rows:Vec<String>,estimate:usize,wire:usize,
    reason:Option<&'static str>,hits:Vec<SearchHit>,
}
impl Budget {
    fn new(limit:usize,until:Instant)->Self{
        Self{limit,until,entries:0,objects:0,read_bytes:0,text_files:0,text_bytes:0,
             binary:0,lfs:0,oversized:0,path_encoding:0,rows:Vec::new(),estimate:0,wire:0,reason:None,hits:Vec::new()}
    }
    fn clock(&self)->Result<(),Stop>{if Instant::now()<self.until{Ok(())}else{Err(Stop::Limit("time"))}}
    fn object(&mut self)->Result<(),Stop>{
        self.clock()?;
        if self.objects>=OBJECTS{return Err(Stop::Limit("objects"))}
        if self.read_bytes+ORIGINAL_RESERVATION>READ_BYTES{return Err(Stop::Limit("read-bytes"))}
        self.objects+=1;Ok(())
    }
    fn entry(&mut self)->Result<(),Stop>{
        if self.entries>=ENTRIES{return Err(Stop::Limit("entries"))}
        self.entries+=1;Ok(())
    }
    fn record(&mut self,path:&str,location:Option<(usize,&str,usize,usize)>)->Result<(),Stop>{
        if self.rows.len()>=self.limit{return Err(Stop::Limit("results"))}
        let estimate=path.len()+location.map_or(0,|(_,line,_,_)|line.len())+72;
        if self.estimate+estimate>RESULT_BYTES{return Err(Stop::Limit("output"))}
        let mut out=String::from("{\"path\":");json::escape(&mut out,path);
        if let Some((number,sample,a,b))=location{
            out.push_str(&format!(",\"line\":{},\"snippet\":",number));json::escape(&mut out,sample);
            out.push_str(&format!(",\"span\":[{},{}]}}",a,b));
        }else{out.push_str(",\"line\":null,\"snippet\":null,\"span\":null}");}
        if self.wire+out.len()+1>WIRE_BYTES{return Err(Stop::Limit("output"))}
        self.hits.push(SearchHit {
            path: path.into(),
            location: location.map(|(line, snippet, start, end)| SearchLocation {
                line, snippet: snippet.into(), start, end,
            }),
        });
        self.estimate+=estimate;self.wire+=out.len()+1;self.rows.push(out);Ok(())
    }
    fn render(self,s:&Selection)->(String,SearchReport){
        let mut out=String::from("{\"branch\":");json::escape(&mut out,&s.branch);
        out.push_str(",\"tip\":");json::escape(&mut out,&s.tip);
        out.push_str(",\"path\":");json::escape(&mut out,&s.path);
        let mode=if s.content {"content"} else {"path"};
        out.push_str(&format!(",\"mode\":\"{}\",\"results\":[",mode));
        out.push_str(&self.rows.join(","));
        out.push_str(if self.reason.is_some(){ "],\"truncated\":true,\"stop_reason\":" }else{ "],\"truncated\":false,\"stop_reason\":" });
        if let Some(r)=self.reason {json::escape(&mut out,r);}else{out.push_str("null");}
        out.push_str(&format!(",\"skipped\":{{\"binary\":{},\"lfs\":{},\"oversized\":{},\"path_encoding\":{}}},\"stats\":{{\"entries\":{},\"object_reads\":{},\"text_files\":{},\"text_bytes\":{},\"read_bytes\":{}}}}}",
          self.binary,self.lfs,self.oversized,self.path_encoding,self.entries,self.objects,self.text_files,self.text_bytes,self.read_bytes));
        let report = SearchReport {
            hits:self.hits, stop:self.reason, entries:self.entries, text_files:self.text_files,
            binary:self.binary, lfs:self.lfs, oversized:self.oversized, path_encoding:self.path_encoding,
        };
        (out,report)
    }
}

pub(super) fn lfs(raw:&[u8])->bool{
    if raw.len()>1024{return false}
    // Python bytes.splitlines semantics for LF, CRLF and CR (drop final empty).
    let mut rows=Vec::new();let mut start=0;let mut at=0;
    while at<raw.len(){
        if raw[at]==b'\n'||raw[at]==b'\r'{
            rows.push(&raw[start..at]);
            if raw[at]==b'\r'&&raw.get(at+1)==Some(&b'\n'){at+=1;}
            start=at+1;
        }
        at+=1;
    }
    if start<raw.len(){rows.push(&raw[start..]);}
    if rows.len()<3||rows[0]!=b"version https://git-lfs.github.com/spec/v1"{return false}
    let n=rows.len();
    let Some(oid)=rows[n-2].strip_prefix(b"oid sha256:") else{return false};
    let Some(size)=rows[n-1].strip_prefix(b"size ") else{return false};
    oid.len()==64&&oid.iter().all(|&b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&
    (1..=19).contains(&size.len())&&(size.len()==1||size[0]!=b'0')&&size.iter().all(u8::is_ascii_digit)&&
    rows[1..n-2].iter().all(|s|s.starts_with(b"ext-"))
}
pub(super) fn control(c:char)->bool{
    let n=c as u32;
    n<=8||matches!(n,11|12)||(14..=31).contains(&n)||(127..=159).contains(&n)
}
fn snippet(line:&str, byte:usize, width:usize)->(String,usize,usize){
    let at=line[..byte].chars().count();
    let begin=at.saturating_sub(64);
    let max=begin+SNIPPET;
    let mut out=String::new();let mut right=false;
    if begin!=0{out.push('…');}
    for (i,c) in line.chars().enumerate(){
        if i<begin{continue}
        if i==max{right=true;break}
        out.push(if c=='\r'||unicode::format(c){'�'}else{c});
    }
    if right{out.push('…');}
    let start=at-begin+(begin!=0) as usize;
    (out,start,start+width)
}

struct Entry {label:Vec<u8>,oid:String,dir:bool}
struct Reader<'a>{repo:&'a Repo,pack:&'a Catalogue,physical:usize}
impl Reader<'_> {
    fn raw(&mut self,oid:&str,kind:&[u8],budget:&mut Budget)->Result<Vec<u8>,Stop>{
        budget.object()?;
        let body=self.repo.object(oid,kind,&mut self.physical,budget.until,Some(self.pack));
        let body=match body {
            Some(v)=>v,
            None=>{budget.clock()?;return Err(Stop::Unavailable)}
        };
        budget.read_bytes+=body.len();Ok(body)
    }
    fn root(&mut self,tip:&str,budget:&mut Budget)->Result<String,Stop>{
        let body=self.raw(tip,b"commit",budget)?;
        let mut cmd=b"C".to_vec();cmd.extend_from_slice(&body);
        let wire=graph_links::packet(&cmd).ok_or(Stop::Unavailable)?;
        if wire.len()<26||wire[0]!=b'+'||wire.len()!=26+20*wire[5] as usize{return Err(Stop::Unavailable)}
        Ok(super::hex(&wire[6..26]))
    }
    fn tree(&mut self,oid:&str,budget:&mut Budget)->Result<Vec<Entry>,Stop>{
        let raw=self.raw(oid,b"tree",budget)?;
        let mut cmd=b"T".to_vec();cmd.extend_from_slice(&raw);
        let row=graph_links::packet(&cmd).ok_or(Stop::Unavailable)?;
        if row.len()<5||row[0]!=b'+'{return Err(Stop::Unavailable)}
        let n=u32::from_be_bytes([row[1],row[2],row[3],row[4]]) as usize;
        if n>super::MAX_ENTRIES{return Err(Stop::Unavailable)}
        let mut entries=Vec::new();let mut p=5;
        for _ in 0..n{
            if row.len()-p<2{return Err(Stop::Unavailable)}
            let mode=row[p];let k=row[p+1] as usize;p+=2;
            if row.len()-p<k+20||mode>2{return Err(Stop::Unavailable)}
            let label=row[p..p+k].to_vec();p+=k;
            let oid=super::hex(&row[p..p+20]);p+=20;
            entries.push(Entry{label,oid,dir:mode==0});
        }
        if p!=row.len(){return Err(Stop::Unavailable)}
        Ok(entries)
    }
    fn blob(&mut self,path:&str,oid:&str,s:&Selection,b:&mut Budget)->Result<(),Stop>{
        let raw=self.raw(oid,b"blob",b)?;
        if raw.len()>FILE_BYTES{b.oversized+=1;return Ok(())}
        if lfs(&raw){b.lfs+=1;return Ok(())}
        let text=match std::str::from_utf8(&raw) {
            Ok(t) if !t.chars().any(control)=>t,
            _=>{b.binary+=1;return Ok(())}
        };
        if b.text_bytes+raw.len()>TEXT_BYTES{return Err(Stop::Limit("text-bytes"))}
        b.text_bytes+=raw.len();b.text_files+=1;
        // HTML parses both CRLF and lone CR as a single newline. Charge the
        // original bytes and keep the Git and MCP representations untouched.
        let normalized;
        let text=if s.html_lines && text.contains('\r') {
            normalized=text.replace("\r\n","\n").replace('\r',"\n");
            normalized.as_str()
        }else{text};
        let width=s.query.chars().count();
        for (i,line) in text.split('\n').enumerate(){
            if i%128==0{b.clock()?;}
            if let Some(byte)=line.find(&s.query){
                let (v,a,z)=snippet(line,byte,width);
                b.record(path,Some((i+1,&v,a,z)))?;
            }
        }
        Ok(())
    }
}

fn scan(r:&mut Reader,s:&Selection,b:&mut Budget)->Result<(),Stop>{
    let mut root=r.root(&s.tip,b)?;
    let mut parents=Vec::new();
    if !s.path.is_empty(){
        for branch in s.path.split('/'){
            if parents.contains(&root){return Err(Stop::Unavailable)}
            parents.push(root.clone());
            let mut found=None;
            for e in r.tree(&root,b)?{
                b.clock()?;b.entry()?;
                if e.dir&&e.label.as_slice()==branch.as_bytes(){found=Some(e.oid);break}
            }
            root=found.ok_or(Stop::Invalid)?;
        }
    }
    let depth=if s.path.is_empty(){0}else{s.path.split('/').count()};
    let mut stack=vec![(Entry{label:Vec::new(),oid:root,dir:true},s.path.clone(),parents,depth,true)];
    while let Some((node,parent,parents,depth,initial))=stack.pop(){
        b.clock()?;
        let path=if initial{parent}else{
            b.entry()?;
            let label=match std::str::from_utf8(&node.label){
                Ok(n) if good_segment(n)=>n,
                _=>{b.path_encoding+=1;continue}
            };
            let full=if parent.is_empty(){label.to_string()}else{format!("{}/{}",parent,label)};
            if depth>MAX_PARTS||full.len()>MAX_PATH{b.path_encoding+=1;continue}
            full
        };
        if node.dir{
            if parents.contains(&node.oid){return Err(Stop::Unavailable)}
            let mut next=parents;next.push(node.oid.clone());
            let records=r.tree(&node.oid,b)?;
            let room=(ENTRIES-b.entries).min(ENTRIES-stack.len());
            if records.len()>room{b.reason=Some("entries")}
            for item in records.into_iter().take(room).rev(){
                stack.push((item,path.clone(),next.clone(),depth+1,false))
            }
        }else{
            if s.by_path&&path.contains(&s.query){
                b.record(&path,None)?;
            }
            if s.content{
                r.blob(&path,&node.oid,s,b)?;
            }
        }
    }
    Ok(())
}

pub fn run(repo:&Repo,refs:&Rows,s:&Selection,pack:&Catalogue,until:Instant)->Result<(String,SearchReport),Failure>{
    if refs.iter().find(|(branch,_)|branch==&s.branch).map(|(_,id)|id)!=Some(&s.tip){return Err(Failure::Stale)}
    let mut budget=Budget::new(s.limit,until-CHECK_DELAY);
    let mut reader=Reader{repo,pack,physical:0};
    match scan(&mut reader,s,&mut budget){
        Ok(())=>{},
        Err(Stop::Invalid)=>return Err(Failure::Invalid),
        Err(Stop::Unavailable)=>return Err(Failure::Unavailable),
        Err(Stop::Limit(reason))=>budget.reason=Some(reason),
    }
    if Instant::now()>=until{return Err(Failure::Unavailable)}
    Ok(budget.render(s))
}
