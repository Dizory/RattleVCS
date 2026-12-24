// SPDX-License-Identifier: MIT
//! Pure selectors and page rendering for .29 read-only DB operations 4..10.
use super::json::{self,Field,Params};
const MAX:u32=2147483647;
pub const VALUE_MAX:usize=1024*1024;
pub const FACT_MAX:usize=VALUE_MAX+1024;
fn push32(out:&mut Vec<u8>,n:u32){out.extend_from_slice(&n.to_be_bytes())}
fn take32(v:&mut &[u8])->Option<u32>{let (x,rest)=v.split_at_checked(4)?;*v=rest;Some(u32::from_be_bytes([x[0],x[1],x[2],x[3]]))}
fn take16(v:&mut &[u8])->Option<usize>{let(x,rest)=v.split_at_checked(2)?;*v=rest;Some(u16::from_be_bytes([x[0],x[1]]) as usize)}
fn take8(v:&mut &[u8])->Option<u8>{let(x,rest)=v.split_first()?;*v=rest;Some(*x)}
fn take<'a>(v:&mut &'a [u8],n:usize)->Option<&'a[u8]>{let(x,rest)=v.split_at_checked(n)?;*v=rest;Some(x)}
pub fn scope(op:u8)->Option<u16>{match op{4|5=>Some(32),6|7=>Some(128),8|9=>Some(2),10=>Some(1),_=>None}}
pub fn facts(op:u8,p:&Params)->Option<Vec<u8>>{
 scope(op)?;
 if op==10{
   if p.len()!=2{return None}
   let mut family=None;let mut number=None;
   for (k,v) in p{match(k.as_str(),v){
     ("family",Field::Text(s)) if family.is_none()=>family=Some(match s.as_str(){"discussion"=>1u8,"issue"=>2u8,"pr"=>3u8,_=>return None}),
     ("number",Field::Int(n)) if number.is_none()&&(1..=2147483647).contains(n)=>number=Some(*n as u32),
     _=>return None
   }}
   let mut out=vec![family?];push32(&mut out,number?);return Some(out)
 }
 // Exact old read_domain::params Collab defaults, null and range grammar.
 let get=matches!(op,5|7|9);let disc=matches!(op,8|9);
 let bound=if get{"after"}else{"before"};
 let mut number=0;let mut category=0;let mut cursor=0;let mut limit=20;
 for (key,value) in p{
  let n=match value{Field::Int(v) if *v>0&&*v<=2147483647=>*v as u32,
   Field::Null if key==bound||(disc&&!get&&key=="category_number")=>continue,_=>return None};
  if key=="limit"&&n<=50{limit=n as u8}
  else if key==bound{cursor=n}
  else if get&&key=="number"{number=n}
  else if disc&&!get&&key=="category_number"{category=n}
  else{return None}
 }
 if get&&number==0{return None}
 let mut out=Vec::new();push32(&mut out,number);push32(&mut out,category);push32(&mut out,cursor);out.push(limit);Some(out)
}
pub fn permits(op:u8,mask:u16,plan:&[u8])->bool{
 let Some(bit)=scope(op)else{return false};
 if mask&bit==0||mask>1023{return false}
 if op==10{
  if plan.len()!=5{return false}
  let needed=match plan[0]{1=>2,2=>32,3=>128,_=>return false};
  mask&needed!=0
 }else{plan.len()==13}
}
struct Page{rows:Vec<String>,cursor:u32}
impl Page{fn cursor(&self)->String{if self.cursor==0{"null".to_string()}else{self.cursor.to_string()}}}
fn page(v:&mut &[u8],limit:usize)->Option<Page>{
 let n=take8(v)? as usize;let cursor=take32(v)?;
 if n>limit||cursor>MAX||(cursor!=0&&n!=limit){return None}
 let mut rows=Vec::new();
 for _ in 0..n{
   let len=take16(v)?;if len<2||len>32768{return None}
   let raw=take(v,len)?;
   // Fixed SQLite json_object produces a valid object, not an interpolated
   // JSON fragment. Preserve exact bytes; the existing pure parser checks.
   json::params(raw)?;
   rows.push(std::str::from_utf8(raw).ok()?.to_string());
 }
 Some(Page{rows,cursor})
}
fn id_ok(s:&[u8])->bool{s.len()==22&&s.iter().all(|x|x.is_ascii_alphanumeric()||*x==b'-'||*x==b'_')}
fn alias_ok(s:&[u8])->bool{s.len()==19&&s.starts_with(b"@agent-")&&s[7..].iter().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(b))}
fn recipients(mut v:&[u8])->Option<String>{
 let n=take8(&mut v)? as usize;if n>32{return None}
 let mut rows:Vec<(String,String,String)>=Vec::new();
 for _ in 0..n{
   let id=take(&mut v,22)?;let alias=take(&mut v,19)?;let aud=take8(&mut v)?;
   if !id_ok(id)||!alias_ok(alias)||aud>1{return None}
   let id=std::str::from_utf8(id).ok()?.to_string();
   if rows.iter().any(|(_,first,_)|first==&id){return None}
   rows.push((std::str::from_utf8(alias).ok()?.to_string(),id,if aud==0{"forge-api".to_string()}else{"forge-mcp".to_string()}));
 }
 if !v.is_empty(){return None}
 rows.sort_by(|a,b|a.0.cmp(&b.0));
 let mut out=String::from(r#"{"targets":["#);
 for(i,(alias,id,audience))in rows.iter().enumerate(){
   if i!=0{out.push(',')}
   out.push_str(&format!(r#"{{"agent_id":"{}","alias":"{}","audience":"{}"}}"#,id,alias,audience));
 }
 out.push_str("]}");(out.len()<=4096).then_some(out)
}
pub fn render(op:u8,plan:&[u8],mut facts:&[u8])->Option<String>{
 if facts.len()>FACT_MAX{return None}
 if op==10{if plan.len()!=5{return None}return recipients(facts)}
 if plan.len()!=13{return None}
 let limit=plan[12] as usize;if limit==0||limit>50{return None}
 let value=match op{
   4|6=>{let r=page(&mut facts,limit)?;format!(r#"{{"items":[{}],"next_before":{}}}"#,r.rows.join(","),r.cursor())}
   8=>{let r=page(&mut facts,limit)?;let cats=page(&mut facts,24)?;if cats.cursor!=0{return None}
       format!(r#"{{"items":[{}],"categories":[{}],"next_before":{}}}"#,r.rows.join(","),cats.rows.join(","),r.cursor())}
   5|7|9=>{
     let mut item=page(&mut facts,1)?;if item.cursor!=0||item.rows.len()!=1{return None}
     let mut row=item.rows.pop()?;if row.pop()!=Some('}'){return None}
     let comments=page(&mut facts,limit)?;
     let label=if op==9{"replies"}else{"comments"};
     format!(r#"{},"{}":[{}],"next_after":{}}}"#,row,label,comments.rows.join(","),comments.cursor())
   }
   _=>return None
 };
 if !facts.is_empty(){return None}
 Some(value)
}
