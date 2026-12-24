// SPDX-License-Identifier: MIT
//! Typed native SQLite access only; pure Rattle owns admission/page rendering.
use super::{check_live,edge,policy,Principal,Reply,Db,db_io,mention_io};
const VALUE_MAX:usize=1024*1024;
const FACT_MAX:usize=VALUE_MAX+1024;
const RAW_MAX:usize=32768;
const MAX:u32=2147483647;
#[derive(Clone,Copy)]
struct Plan{op:u8,number:u32,cat:u32,edge:u32,limit:u8,family:u8}
fn be(v:&[u8])->Option<u32>{Some(u32::from_be_bytes(v.try_into().ok()?))}
fn put32(v:&mut Vec<u8>,n:u32){v.extend_from_slice(&n.to_be_bytes())}
impl Plan{
 fn parse(op:u8,v:&[u8],mask:i64)->Option<Self>{
  // Guest nomination is never permission; check own real current mask too.
  if !(1..=1023).contains(&mask){return None}
  if op==10{
   if v.len()!=5{return None}let family=v[0];let number=be(&v[1..])?;
   let bit=match family{1=>2,2=>32,3=>128,_=>return None};
   if mask&1==0||mask&bit==0||number==0||number>MAX{return None}
   return Some(Self{op,number,cat:0,edge:0,limit:0,family})
  }
  let bit=match op{4|5=>32,6|7=>128,8|9=>2,_=>return None};
  if mask&bit==0||v.len()!=13{return None}
  let number=be(&v[..4])?;let cat=be(&v[4..8])?;let edge=be(&v[8..12])?;let limit=v[12];
  let get=matches!(op,5|7|9);
  if number>MAX||cat>MAX||edge>MAX||limit==0||limit>50||(get&&number==0)||(!get&&number!=0)||(op!=8&&cat!=0){return None}
  Some(Self{op,number,cat,edge,limit,family:0})
 }
 fn wire(self)->Vec<u8>{
   if self.op==10{let mut v=vec![self.family];put32(&mut v,self.number);return v}
   let mut v=Vec::new();put32(&mut v,self.number);put32(&mut v,self.cat);put32(&mut v,self.edge);v.push(self.limit);v
 }
 fn disc(self)->bool{matches!(self.op,8|9)}
}
enum Fact{Data(Vec<u8>),TooLarge,Denied,Unavailable}
fn pages(plan:Plan,p:Vec<db_io::Page>)->Option<Fact>{
 let limits:Vec<usize>=match plan.op{4|6=>vec![plan.limit as usize],5|7|9=>vec![1,plan.limit as usize],8=>vec![plan.limit as usize,24],_=>return None};
 if p.len()!=limits.len(){return None}
 let mut sum=0usize;
 for(i,pg)in p.iter().enumerate(){
  let limit=limits[i];
  if pg.rows.len()>limit||pg.cursor>MAX||(pg.cursor!=0&&pg.rows.len()!=limit)
   ||(matches!(plan.op,5|7|9)&&i==0&&(pg.rows.len()!=1||pg.cursor!=0))||(plan.op==8&&i==1&&pg.cursor!=0){return None}
  for row in &pg.rows{if row.len()<2||row.len()>32768{return None}sum=sum.checked_add(row.len())?;}
 }
 // The exact assembled legacy JSON necessarily contains every raw row
 // byte. This lower bound proves VALUE_MAX overflow, without truncation
 // or copying an oversized result into the typed guest.
 if sum>VALUE_MAX{return Some(Fact::TooLarge)}
 let mut v=Vec::new();
 for pg in p{
  v.push(pg.rows.len() as u8);put32(&mut v,pg.cursor);
  for row in pg.rows{
   v.extend_from_slice(&(row.len() as u16).to_be_bytes());v.extend_from_slice(row.as_bytes());
  }
 }
 if v.len()>FACT_MAX{return None}
 Some(Fact::Data(v))
}
fn collaboration(fence:&edge::Fence,token:&str,current:&Principal,p:Plan)->Option<Fact>{
 // Original same deferred credential and data snapshot. Only fixed pinned
 // SQL statements in db_io, exact scope already checked in typed Plan.
 let db=Db::open(fence)?;db.check_schema()?;
 let slug=&fence.slug;
 let same=db.check(slug.as_bytes(),token.as_bytes())?.map(|x|x==*current)==Some(true);
 if !same{return Some(Fact::Denied)}
 let response=if p.disc(){
  db_io::discussion(&db,slug.as_bytes(),p.op==9,p.number,p.cat,p.edge,p.limit)?
 }else{
  db_io::issue(&db,slug.as_bytes(),matches!(p.op,6|7),if matches!(p.op,5|7){2}else{1},p.number,p.edge,p.limit)?
 };
 db.identity(fence)?;db.control(b"COMMIT\0")?;db.close()?;fence.live()?;
 match response{db_io::RowsResult::Denied=>Some(Fact::Denied),db_io::RowsResult::Pages(v)=>pages(p,v)}
}
fn encode_recipients(rows:Vec<mention_io::Recipient>)->Option<Vec<u8>>{
 if rows.len()>32{return None}
 let mut v=vec![rows.len() as u8];
 for(alias,id,aud)in rows{
  if id.len()!=22||alias.len()!=19{return None}
  v.extend_from_slice(id.as_bytes());v.extend_from_slice(alias.as_bytes());v.push(match aud.as_str(){"forge-api"=>0,"forge-mcp"=>1,_=>return None});
 }
 Some(v)
}
fn render(policy:&policy::Request<'_>,body:&[u8],p:Plan,mask:i64,f:Fact)->Option<Reply>{
 if body.len()>RAW_MAX||!(1..=1023).contains(&mask){return None}
 let mut v=b"RMP1F".to_vec();v.push(0x80|p.op);
 let(kind,rows)=match f{Fact::Denied=>(0u8,Vec::new()),Fact::Unavailable=>(1,Vec::new()),Fact::Data(v)=>(2,v),Fact::TooLarge=>(3,Vec::new())};
 if rows.len()>FACT_MAX{return None}
 v.push(kind);v.extend_from_slice(&(mask as u16).to_be_bytes());let plan=p.wire();v.push(plan.len() as u8);v.extend_from_slice(&plan);
 put32(&mut v,body.len() as u32);v.extend_from_slice(body);put32(&mut v,rows.len() as u32);v.extend_from_slice(&rows);
 // Dedicated, bounded read-fact envelope; ordinary B/I/F Info unchanged.
 let answer=policy.run_read_fact_frame(&v)?;
 policy::decode_read_reply(&answer)
}
pub(super) fn reply(policy:&policy::Request<'_>,body:&[u8],fence:&edge::Fence,token:&str,initial:&Principal,op:u8,wire:&[u8])->Option<Reply>{
 let p=Plan::parse(op,wire,initial.mask)?;
 // Original read_domain::call performs a fresh identity recheck for
 // every real tool, separately from the outer HTTP auth snapshots.
 match check_live(fence,token){
  Some(Some(current)) if current==*initial=>{},
  Some(_)=>return render(policy,body,p,initial.mask,Fact::Denied),
  None=>return render(policy,body,p,initial.mask,Fact::Unavailable)
 }
 if op==10{
  let q=mention_io::Request::new(p.family,p.number)?;
  let hold=match fence.read_gate(){Some(Some(v))=>v,_=>return render(policy,body,p,initial.mask,Fact::Unavailable)};
  let first=match mention_io::snapshot(fence,token,initial,q){
   Some(Some(v))=>v,Some(None)=>return render(policy,body,p,initial.mask,Fact::Denied),
   None=>return render(policy,body,p,initial.mask,Fact::Unavailable)
  };
  let prepared=render(policy,body,p,initial.mask,Fact::Data(encode_recipients(first.clone())?))?;
  // Old Prepared::still compares freshly projected exact recipient bytes.
  // Native list is already sorted by alias in byte-identical old order,
  // each tuple has fixed alphabets, so tuple equality is exact projection
  // equality. Pure Rattle renders the same sorted list after checked facts.
  if fence.same_gate(Some(&hold)).is_some()&&
     matches!(mention_io::snapshot(fence,token,initial,q),Some(Some(v)) if v==first)&&
     matches!(check_live(fence,token),Some(Some(v)) if v==*initial){return Some(prepared)}
  return render(policy,body,p,initial.mask,Fact::Denied)
 }
 let first=collaboration(fence,token,initial,p).unwrap_or(Fact::Unavailable);
 // Exact old discussion reread before rendering: never use earlier
 // moderation text. TooLarge represents a data result, not a denial.
 let data=if p.disc()&&matches!(&first,Fact::Data(_)|Fact::TooLarge){
  collaboration(fence,token,initial,p).unwrap_or(Fact::Unavailable)
 }else{first};
 let prepared_data=matches!(&data,Fact::Data(_)|Fact::TooLarge);
 let result=render(policy,body,p,initial.mask,data)?;
 if prepared_data {
  if fence.live().is_none()||!matches!(check_live(fence,token),Some(Some(v)) if v==*initial){
   return render(policy,body,p,initial.mask,Fact::Denied)
  }
 }
 Some(result)
 // Outer existing HTTP check_live equality still runs before any headers.
}
