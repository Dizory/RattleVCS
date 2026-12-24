// SPDX-License-Identifier: MIT
//! Bounded, read-only .29 Issue/Discussion projection inside the authenticated SQLite snapshot.
//! The four SQL shapes are inherited from the verified Rattle legacy reader.
use super::{Admission,ColdError,ColdRead,Db,ReadGate,DONE,ROW,TEXT,ok,sqlite3_bind_int64};
use std::{ffi::c_void,ptr,time::Instant};

#[derive(Clone,Copy)]
pub enum CollabQuery{
 PrList{before:u32,limit:u8},
 PrGet{number:u32,after:u32,limit:u8},
 IssueList{before:u32,limit:u8},
 IssueGet{number:u32,after:u32,limit:u8},
 DiscussionList{category_number:u32,before:u32,limit:u8},
 DiscussionGet{number:u32,after:u32,limit:u8},
}
impl CollabQuery{
 fn scope(self)->i64{match self{Self::IssueList{..}|Self::IssueGet{..}=>32,Self::PrList{..}|Self::PrGet{..}=>128,_=>2}}
 fn project(self,db:&Db,slug:&[u8])->Option<String>{
  const MAX:u32=2147483647;
  match self{
   Self::PrList{before,limit}=>issue(db,slug,true,1,0,before,limit),
   Self::PrGet{number,after,limit}=>issue(db,slug,true,2,number,after,limit),
   Self::IssueList{before,limit}=>issue(db,slug,false,1,0,before,limit),
   Self::IssueGet{number,after,limit}=>issue(db,slug,false,2,number,after,limit),
   Self::DiscussionList{category_number,before,limit} if category_number<=MAX&&before<=MAX&&(1..=50).contains(&limit)
    =>discussion(db,slug,false,0,category_number,before,limit),
   Self::DiscussionGet{number,after,limit} if (1..=MAX).contains(&number)&&after<=MAX&&(1..=50).contains(&limit)
    =>discussion(db,slug,true,number,0,after,limit),
   _=>Some("400".to_owned()),
  }
 }
}
pub const PROJECTION_BYTES:usize=8192;
#[derive(Debug)]
pub enum CollabReply{Json(String),Missing,Invalid}

struct Budget{stop:Instant,remaining:u32}
extern "C"{
 fn sqlite3_progress_handler(db:super::DB,n:i32,cb:Option<unsafe extern "C" fn(*mut c_void)->i32>,arg:*mut c_void);
}
unsafe extern "C" fn progress(ctx:*mut c_void)->i32{
 let b=&mut *(ctx.cast::<Budget>());
 if b.remaining==0||Instant::now()>=b.stop{return 1;}
 b.remaining-=1;0
}
struct Progress<'a,'b>{db:&'a Db,_budget:&'b mut Budget}
impl<'a,'b> Progress<'a,'b>{
 fn new(db:&'a Db,b:&'b mut Budget)->Self{
  unsafe{sqlite3_progress_handler(db.0,1000,Some(progress),(b as *mut Budget).cast());}
  Self{db,_budget:b}
 }
}
impl Drop for Progress<'_,'_>{fn drop(&mut self){unsafe{sqlite3_progress_handler(self.db.0,0,None,ptr::null_mut());}}}
impl ColdRead{
 pub fn collab(&self,claim:&Admission,gate:&ReadGate<'_>,token:&[u8],until:Instant,query:CollabQuery)
 ->Result<CollabReply,ColdError>{
  self.collab_for(claim,gate,token,until,query,crate::PrAudience::Mcp)
 }
 pub fn collab_api(&self,claim:&Admission,gate:&ReadGate<'_>,token:&[u8],until:Instant,query:CollabQuery)->Result<CollabReply,ColdError>{
  self.collab_for(claim,gate,token,until,query,crate::PrAudience::Api)
 }
 fn collab_for(&self,claim:&Admission,gate:&ReadGate<'_>,token:&[u8],until:Instant,query:CollabQuery,audience:crate::PrAudience)->Result<CollabReply,ColdError>{
  self.guard_for(claim,gate,token,until,audience,|db,p|{
   if p.mask!=query.scope(){return Err(ColdError::Denied);}
   let mut budget=Budget{stop:until,remaining:1000};
   let _hook=Progress::new(db,&mut budget);
   let mut s=query.project(db,claim.slug().as_bytes()).ok_or(ColdError::Unavailable)?;
   if s=="403"{return Ok(CollabReply::Missing);}
   if s=="400"{return Ok(CollabReply::Invalid);}
   if !s.starts_with("200 {")||s.len()>PROJECTION_BYTES+4{return Err(ColdError::Unavailable);}
   s.drain(..4);
   Ok(CollabReply::Json(s))
  }).map(|(_,value)|value)
 }
}

struct Page{rows:Vec<String>,cursor:String}
fn rows(db:&Db,sql:&[u8],slug:&[u8],args:&[i64],limit:usize)->Option<Page>{
 let s=db.query(sql)?;
 s.bind_text(1,slug)?;
 for (i,value) in args.iter().enumerate(){ok(unsafe{sqlite3_bind_int64(s.p,2+i as i32,*value)})?;}
 let mut r=Vec::new();let mut last=0i64;let mut more=false;let mut bytes=0usize;
 loop{
  let rc=s.step();if rc==DONE{break;}if rc!=ROW||more{return None;}
  if r.len()==limit{more=true;continue;}
  let text=String::from_utf8(s.field(0,TEXT,PROJECTION_BYTES.saturating_sub(bytes))?).ok()?;
  bytes=bytes.checked_add(text.len()+1)?;
  if bytes>PROJECTION_BYTES{return None;}
  last=s.integer(1)?;if !(1..=2147483647).contains(&last){return None;}
  r.push(text);
 }
 s.finish()?;Some(Page{rows:r,cursor:if more{last.to_string()}else{"null".to_string()}})
}
const ISSUE_COLS:&str="json_object('slug',i.slug,'number',i.number,'title',i.title,'body',i.body,'author',i.author,'status',i.status,'created_at',i.created_at,'updated_at',i.updated_at,'closed_by',i.closed_by,'closed_at',i.closed_at,'comment_count',(SELECT count(*) FROM main.issue_comments c WHERE c.slug=i.slug AND c.issue_number=i.number))";
const PR_COLS:&str="json_object('slug',i.slug,'number',i.number,'title',i.title,'body',i.body,'author',i.author,'source',i.source,'target',i.target,'source_oid',i.source_oid,'target_oid',i.target_oid,'status',i.status,'created_at',i.created_at,'updated_at',i.updated_at,'merged_oid',i.merged_oid,'merged_by',i.merged_by,'closed_by',i.closed_by,'comment_count',(SELECT count(*) FROM main.pull_request_comments c WHERE c.slug=i.slug AND c.pr_number=i.number),'merge_state',coalesce(m.state,'none'))";
pub(super) fn issue(db:&Db,slug:&[u8],pr:bool,op:u8,number:u32,edge:u32,limit:u8)->Option<String>{
 let max=2147483647u32;
 let cols=if pr{PR_COLS}else{ISSUE_COLS};
 let from=if pr{"main.pull_requests i LEFT JOIN main.pull_request_merges m ON m.slug=i.slug AND m.pr_number=i.number"}else{"main.issues i"};

 if limit==0||limit>50||edge>max || (op==1&&number!=0)||(op==2&&(number==0||number>max))||!(op==1||op==2){return Some("400".to_string())}
 if op==1 {
  let q=format!("SELECT {},i.number FROM {} WHERE i.slug=?1 AND i.number<?2 ORDER BY i.number DESC LIMIT ?3\0",cols,from);
  let r=rows(db,q.as_bytes(),slug,&[if edge==0{2147483648}else{edge as i64},limit as i64+1],limit as usize)?;
  return Some(format!("200 {{\"items\":[{}],\"next_before\":{}}}",r.rows.join(","),r.cursor))
 }
 let q=format!("SELECT {},i.number FROM {} WHERE i.slug=?1 AND i.number=?2\0",cols,from);
 let mut item=rows(db,q.as_bytes(),slug,&[number as i64],1)?.rows;
 if item.is_empty(){return Some("403".to_string())}
 let mut row=item.pop()?;if row.pop()!=Some('}'){return None}
 let cs=if pr{b"SELECT json_object('number',c.number,'author',c.author,'body',c.body,'created_at',c.created_at),c.number FROM main.pull_request_comments c WHERE c.slug=?1 AND c.pr_number=?2 AND c.number>?3 ORDER BY c.number LIMIT ?4\0".as_slice()}else{b"SELECT json_object('number',c.number,'author',c.author,'body',c.body,'created_at',c.created_at),c.number FROM main.issue_comments c WHERE c.slug=?1 AND c.issue_number=?2 AND c.number>?3 ORDER BY c.number LIMIT ?4\0".as_slice()};
 let comments=rows(db,cs,slug,&[number as i64,edge as i64,limit as i64+1],limit as usize)?;
 Some(format!("200 {},\"comments\":[{}],\"next_after\":{}}}",row,comments.rows.join(","),comments.cursor))
}
const TOPIC:&str="json_object('number',t.number,'category_number',t.category_number,'category_name',c.name,'kind',c.kind,'title',CASE WHEN t.hidden=0 THEN t.title END,'body',CASE WHEN t.hidden=0 THEN t.body END,'author',CASE WHEN t.hidden=0 THEN t.author END,'created_at',t.created_at,'updated_at',t.updated_at,'locked',json(CASE WHEN t.locked THEN 'true' ELSE 'false' END),'hidden',json(CASE WHEN t.hidden THEN 'true' ELSE 'false' END),'accepted_reply',t.accepted_reply,'reply_count',CASE WHEN t.hidden=0 THEN (SELECT count(*) FROM main.discussion_replies r WHERE r.slug=t.slug AND r.topic_number=t.number) ELSE 0 END)";
const FROM_TOPIC:&str="main.discussion_topics t JOIN main.discussion_categories c ON t.slug=c.slug AND t.category_number=c.number";
pub(super) fn discussion(db:&Db,slug:&[u8],get:bool,num:u32,cat:u32,edge:u32,limit:u8)->Option<String>{
 if !get{
  let cq=b"SELECT json_object('number',number,'name',name,'kind',kind,'created_by',created_by,'created_at',created_at),number FROM main.discussion_categories WHERE slug=?1 ORDER BY number LIMIT 24\0";
  let cats=rows(db,cq,slug,&[],24)?;
  if cat!=0 {
   let qs=b"SELECT json_object('number',number),number FROM main.discussion_categories WHERE slug=?1 AND number=?2\0";
   if rows(db,qs,slug,&[cat as i64],1)?.rows.is_empty(){return Some("403".to_string())}
  }
  let q=format!("SELECT {},t.number FROM {} WHERE t.slug=?1 AND t.number<?2 AND (?3=0 OR t.category_number=?3) ORDER BY t.number DESC LIMIT ?4\0",TOPIC,FROM_TOPIC);
  let r=rows(db,q.as_bytes(),slug,&[if edge==0{2147483648}else{edge as i64},cat as i64,limit as i64+1],limit as usize)?;
  return Some(format!("200 {{\"items\":[{}],\"categories\":[{}],\"next_before\":{}}}",r.rows.join(","),cats.rows.join(","),r.cursor))
 }
 let q=format!("SELECT {},t.number FROM {} WHERE t.slug=?1 AND t.number=?2\0",TOPIC,FROM_TOPIC);
 let mut topic=rows(db,q.as_bytes(),slug,&[num as i64],1)?.rows;
 if topic.is_empty(){return Some("403".to_string())}
 let mut row=topic.pop()?;if row.pop()!=Some('}'){return None}
 let qr=b"SELECT json_object('number',r.number,'parent_number',r.parent_number,'depth',r.depth,'body',CASE WHEN r.hidden=0 THEN r.body END,'author',CASE WHEN r.hidden=0 THEN r.author END,'created_at',r.created_at,'hidden',json(CASE WHEN r.hidden THEN 'true' ELSE 'false' END)),r.number FROM main.discussion_replies r JOIN main.discussion_topics t ON t.slug=r.slug AND t.number=r.topic_number WHERE r.slug=?1 AND r.topic_number=?2 AND t.hidden=0 AND r.number>?3 ORDER BY r.number LIMIT ?4\0";
 let r=rows(db,qr,slug,&[num as i64,edge as i64,limit as i64+1],limit as usize)?;
 Some(format!("200 {},\"replies\":[{}],\"next_after\":{}}}",row,r.rows.join(","),r.cursor))
}
