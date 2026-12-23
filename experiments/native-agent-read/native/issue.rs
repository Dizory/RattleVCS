// SPDX-License-Identifier: MIT
use super::*;
// Same snapshot as the bound service credential. No interpolated values in SQL.
const COLS:&str="json_object('slug',i.slug,'number',i.number,'title',i.title,'body',i.body,'author',i.author,'status',i.status,'created_at',i.created_at,'updated_at',i.updated_at,'closed_by',i.closed_by,'closed_at',i.closed_at,'comment_count',(SELECT count(*) FROM main.issue_comments c WHERE c.slug=i.slug AND c.issue_number=i.number))";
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
pub(super) fn issue(db:&Db,slug:&[u8],op:u8,number:u32,edge:u32,limit:u8)->Option<String>{
 let max=2147483647u32;
 if limit==0||limit>50||edge>max || (op==1&&number!=0)||(op==2&&(number==0||number>max))||!(op==1||op==2){return Some("400".to_string())}
 if op==1 {
  let q=format!("SELECT {},i.number FROM main.issues i WHERE i.slug=?1 AND i.number<?2 ORDER BY i.number DESC LIMIT ?3\0",COLS);
  let r=rows(db,q.as_bytes(),slug,&[if edge==0{2147483648}else{edge as i64},limit as i64+1],limit as usize)?;
  return Some(format!("200 {{\"items\":[{}],\"next_before\":{}}}",r.rows.join(","),r.cursor))
 }
 let q=format!("SELECT {},i.number FROM main.issues i WHERE i.slug=?1 AND i.number=?2\0",COLS);
 let mut item=rows(db,q.as_bytes(),slug,&[number as i64],1)?.rows;
 if item.is_empty(){return Some("403".to_string())}
 let mut row=item.pop()?;if row.pop()!=Some('}'){return None}
 let cs=b"SELECT json_object('number',c.number,'author',c.author,'body',c.body,'created_at',c.created_at),c.number FROM main.issue_comments c WHERE c.slug=?1 AND c.issue_number=?2 AND c.number>?3 ORDER BY c.number LIMIT ?4\0";
 let comments=rows(db,cs,slug,&[number as i64,edge as i64,limit as i64+1],limit as usize)?;
 Some(format!("200 {},\"comments\":[{}],\"next_after\":{}}}",row,comments.rows.join(","),comments.cursor))
}
