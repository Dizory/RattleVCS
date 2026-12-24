// SPDX-License-Identifier: MIT
//! Pure old .29 Git selector grammar. No paths/FDs/objects are accessed.
use super::json::{Field,Params};
#[path="git_plan_branch.rs"]mod branch;
#[path="git_plan_name.rs"]mod component;
#[path="git_plan_unicode.rs"]mod unicode;
const MAX_PATH:usize=4094;
const MAX_PARTS:usize=64;
fn hex(s:&str)->bool{s.len()==40&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn path(s:&str,search:bool)->bool{
 s.len()<=MAX_PATH&&(s.is_empty()||(s.split('/').count()<=MAX_PARTS&&s.split('/').all(|p|
  component::name_ok(p.as_bytes())&&(!search||!p.chars().any(unicode::name)))))
}
fn bytes8(b:&mut Vec<u8>,s:&str)->Option<()>{
 if s.len()>255{return None}b.push(s.len() as u8);b.extend_from_slice(s.as_bytes());Some(())
}
fn bytes16(b:&mut Vec<u8>,s:&str)->Option<()>{
 if s.len()>65535{return None}b.extend_from_slice(&(s.len() as u16).to_be_bytes());b.extend_from_slice(s.as_bytes());Some(())
}
// RMR1T op payload only. Selector rules copied from old read_domain::params,
// storage::Browse::new, and storage::search::Selection::parse.
pub fn facts(op:u8,p:&Params)->Option<Vec<u8>>{
 if op==1{return p.is_empty().then_some(Vec::new())}
 if op==2{
  let mut name="main";let mut selected="";let mut tip=None;let mut section=0u8;
  for (k,v) in p{
   let word=match v{Field::Text(w)=>w.as_str(),_=>return None};
   match k.as_str(){
    "branch"=>name=word,"path"=>selected=word,"expected_tip"=>tip=Some(word),
    "section"=>{section=match word{"tree"=>0,"file"=>1,"history"=>2,_=>return None}},
    _=>return None,
   }
  }
  if !branch::good_short(name.as_bytes())||!path(selected,false)||
    tip.is_some_and(|t|!hex(t))||(section==1&&selected.is_empty())||(section==2&&!selected.is_empty()){return None}
  let mut b=vec![section];bytes8(&mut b,name)?;bytes16(&mut b,selected)?;
  if let Some(t)=tip{b.push(1);b.extend_from_slice(t.as_bytes())}else{b.push(0)}
  return Some(b)
 }
 if op!=3{return None}
 let (mut query,mut name,mut tip)=(None,None,None);let mut selected="";let mut mode=1u8;let mut limit=20u8;
 for (k,v) in p{
  match(k.as_str(),v){
   ("query",Field::Text(s))=>query=Some(s.as_str()),
   ("branch",Field::Text(s))=>name=Some(s.as_str()),
   ("expected_tip",Field::Text(s))=>tip=Some(s.as_str()),
   ("path",Field::Text(s))=>selected=s.as_str(),
   ("mode",Field::Text(s)) if s=="path"||s=="content"=>mode=if s=="path"{0}else{1},
   ("limit",Field::Int(n)) if (1..=40).contains(n)=>limit=*n as u8,
   _=>return None,
  }
 }
 let q=query?;let n=name?;let t=tip?;
 if q.len()>256||q.chars().count()>128||q.trim().is_empty()||q.chars().any(unicode::other)||
    !branch::good_short(n.as_bytes())||!hex(t)||t.bytes().all(|b|b==b'0')||!path(selected,true){return None}
 let mut b=vec![mode,limit];bytes16(&mut b,q)?;bytes8(&mut b,n)?;bytes16(&mut b,selected)?;b.extend_from_slice(t.as_bytes());Some(b)
}
