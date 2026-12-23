// SPDX-License-Identifier: MIT
use super::*;
// Same snapshot as the bound service credential. No interpolated values in SQL.
const ISSUE_COLS:&str="json_object('slug',i.slug,'number',i.number,'title',i.title,'body',i.body,'author',i.author,'status',i.status,'created_at',i.created_at,'updated_at',i.updated_at,'closed_by',i.closed_by,'closed_at',i.closed_at,'comment_count',(SELECT count(*) FROM main.issue_comments c WHERE c.slug=i.slug AND c.issue_number=i.number))";
const PR_COLS:&str="json_object('slug',i.slug,'number',i.number,'title',i.title,'body',i.body,'author',i.author,'source',i.source,'target',i.target,'source_oid',i.source_oid,'target_oid',i.target_oid,'status',i.status,'created_at',i.created_at,'updated_at',i.updated_at,'merged_oid',i.merged_oid,'merged_by',i.merged_by,'closed_by',i.closed_by,'comment_count',(SELECT count(*) FROM main.pull_request_comments c WHERE c.slug=i.slug AND c.pr_number=i.number),'merge_state',coalesce(m.state,'none'))";
fn row_text(stmt:&Stmt)->Option<String>{
 unsafe{
  if sqlite3_column_type(stmt.0,0)!=3{return None;}
  let n=sqlite3_column_bytes(stmt.0,0);if n<2||n>32768{return None}
  let p=sqlite3_column_text(stmt.0,0);if p.is_null(){return None}
  Some(str::from_utf8(std::slice::from_raw_parts(p,n as usize)).ok()?.to_string())
 }
}
struct Page { rows:Vec<String>,cursor:String }
fn rows(db:&Db,sql:&[u8],slug:&[u8],args:&[i64],limit:usize)->Option<Page>{
 let s=db.prepare(sql,true)?;
 sqlite_ok(unsafe{sqlite3_bind_text(s.0,1,slug.as_ptr(),slug.len() as i32,None)})?;
 for (i,value) in args.iter().enumerate(){sqlite_ok(unsafe{sqlite3_bind_int64(s.0,2+i as i32,*value)})?;}
 let mut r=Vec::new();let mut last=0i64;let mut more=false;
 loop{let rc=unsafe{sqlite3_step(s.0)};if rc==SQLITE_DONE{break}if rc!=SQLITE_ROW||more{return None}
  if r.len()==limit{more=true;continue}
  let text=row_text(&s)?;
  if unsafe{sqlite3_column_type(s.0,1)}!=SQLITE_INTEGER{return None}
  last=unsafe{sqlite3_column_int64(s.0,1)};if last<=0||last>2147483647{return None}
  r.push(text);
 }
 s.finish()?;Some(Page{rows:r,cursor:if more{last.to_string()}else{"null".to_string()}})
}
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
