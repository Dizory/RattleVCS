// SPDX-License-Identifier: MIT
use crate::{db::{self,Db,Val::{Text as T,Num as N}}, json::{Field,Params}, Fixture};
use crate::volume::HookControl;
use std::ffi::c_void;
type Reply=(u16,String);
const TARGET:&str="fixture-sink";
const VISIBLE:&str="NOT EXISTS (SELECT 1 FROM main.forge_merge_event_gates g JOIN main.forge_events held ON held.slug=g.slug AND held.event_id=g.event_id WHERE g.slug=e.slug AND held.sequence<=e.sequence)";
const FILTER:&str="(d.kind='webhook.test' OR EXISTS (SELECT 1 FROM main.forge_webhook_filters f WHERE f.hook_id=d.hook_id AND f.kind=d.kind))";
fn conflict()->Reply{(409,String::from(r#"{"error":"webhook operation unavailable"}"#))}
fn denied()->Reply{(403,String::from(r#"{"error":"not permitted"}"#))}
fn ok(x:String)->Reply{(200,x)}
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(&x))}
fn id(s:&str)->bool{hex(s,32)}
fn allowed(s:&str)->bool{matches!(s,
 "discussion.category.created"|"discussion.topic.created"|"discussion.reply.created"|"discussion.answer.changed"|"discussion.lock.changed"|
 "pr.opened"|"pr.closed"|"pr.reply.created"|"pr.merged"|"issue.opened"|"issue.closed"|"issue.reopened"|"issue.reply.created")}
fn permitted_kind(s:&str)->bool{allowed(s)||matches!(s,"discussion.content.hidden"|"discussion.mention.created"|"pr.mention.created"|"issue.mention.created")}
fn entity(kind:&str,value:&str)->bool{
 if kind=="webhook.test"{return value=="test"}
 let mut p=value.split(':');let family=p.next().unwrap_or("");
 let number=|s:&str|!s.is_empty()&&s.len()<=10&&!s.starts_with('0')&&s.bytes().all(|b|b.is_ascii_digit())&&s.parse::<i32>().ok().is_some_and(|n|n>0);
 if !p.next().is_some_and(number){return false}
 if kind.starts_with("issue."){return family=="issue"&&p.next().is_none()}
 if kind.starts_with("pr."){return family=="pr"&&p.next().is_none()}
 match kind{
  "discussion.category.created"=>family=="category"&&p.next().is_none(),
  "discussion.reply.created"=>family=="reply"&&p.next().is_some_and(number)&&p.next().is_none(),
  "discussion.content.hidden"|"discussion.mention.created"=>match family{"topic"=>p.next().is_none(),"reply"=>p.next().is_some_and(number)&&p.next().is_none(),_=>false},
  _=>family=="topic"&&p.next().is_none()
 }
}
pub struct Request{op:String,token:String,csrf:String,hook:Option<String>,event:Option<String>,kinds:Vec<String>}
pub fn request(input:Params)->Option<Request>{
 let mut op=None;let mut token=None;let mut csrf=None;let mut hook=None;let mut event=None;let mut kinds=None;let mut target=None;
 for (name,val) in input{
  let Field::Text(s)=val else{return None};
  match name.as_str(){
   "op"=>op=Some(s),"session" if db::tokenword(&s)=>token=Some(s),"csrf" if db::tokenword(&s)=>csrf=Some(s),
   "hook" if id(&s)=>hook=Some(s),"event" if id(&s)=>event=Some(s),
   "events" if s.len()<=512=>{
    let mut k=Vec::<String>::new();
    for name in s.split(','){
     let n=name.trim_matches(' ');
     if !allowed(n)||k.len()>=13||k.iter().any(|x|x==n){return None}k.push(n.to_string());
    }
    kinds=Some(k)
   },
   "target" if s==TARGET=>target=Some(s),
   _=>return None
  }
 }
 let op=op?;
 match op.as_str(){
  "register" if target.is_some()&&kinds.is_some()&&hook.is_none()&&event.is_none()=>{},
  "list" if target.is_none()&&kinds.is_none()&&hook.is_none()&&event.is_none()=>{},
  "history"|"rotate"|"disable"|"test"|"stage"|"dispatch" if target.is_none()&&kinds.is_none()&&hook.is_some()&&event.is_none()=>{},
  "retry" if target.is_none()&&kinds.is_none()&&hook.is_some()&&event.is_some()=>{},
  _=>return None,
 }
 Some(Request{op,token:token?,csrf:csrf?,hook,event,kinds:kinds.unwrap_or_default()})
}
struct Hook{owner:String,salt:String,generation:i64,enabled:bool,cursor:i64,last_test:i64}
struct Policy{pin:String,custody:String}
impl Policy{
 fn new(x:&HookControl)->Option<Self>{
  let address=format!("https://fixture-webhook.invalid:{}/sink\n127.0.0.1",x.port);
  Some(Self{pin:db::pin(address.as_bytes())?,custody:db::hex(&db::hmac(&x.seed_bytes,b"forge/webhook/custody/v1")?[..16])})
 }
}
fn hook(c:&Db,f:&Fixture,x:&HookControl,p:&Policy,h:&str)->Option<Option<Hook>>{
 let mut rows=c.rowv(b"SELECT owner,key_salt,generation,enabled,after_sequence,last_test FROM main.forge_webhooks
   WHERE slug=?1 AND binding=?2 AND endpoint=?3 AND pin=?4 AND custody=?5 AND hook_id=?6\0",
   &[T(&f.slug),T(&x.binding),T(TARGET),T(&p.pin),T(&p.custody),T(h)],6,1)?;
 let Some(r)=rows.pop() else{return Some(None)};
 let generation=r[2].parse::<i64>().ok()?;let cursor=r[4].parse::<i64>().ok()?;let last_test=r[5].parse::<i64>().ok()?;
 let enabled=match r[3].as_str(){"1" if id(&r[1])=>true,"0" if r[1].is_empty()=>false,_=>return None};
 if generation<=0||cursor<0||last_test<0{return None}
 Some(Some(Hook{owner:r[0].clone(),salt:r[1].clone(),generation,enabled,cursor,last_test}))
}
fn filters(c:&Db,h:&str)->Option<Vec<String>>{
 let rows=c.rowv(b"SELECT kind FROM main.forge_webhook_filters WHERE hook_id=?1 ORDER BY kind LIMIT 14\0",&[T(h)],1,13)?;
 if rows.is_empty()||rows.iter().any(|x|!allowed(&x[0])){return None}
 Some(rows.into_iter().map(|r|r[0].clone()).collect())
}
fn commit(c:Db,f:&Fixture,x:&HookControl,w:bool)->Option<()>{
 if w{c.identify_and_size(f)?}else{c.identity(f)?}
 x.live(f)?;
 c.control(b"COMMIT\0")?;c.close()?;x.live(f)?;
 Some(())
}
fn watermark(c:&Db,f:&Fixture)->Option<i64>{
 let q=format!("SELECT coalesce(max(e.sequence),0) FROM main.forge_events e WHERE e.slug=?1 AND {VISIBLE}\0");
 c.number(q.as_bytes(),&[T(&f.slug)])
}
fn queue(c:&Db,h:&str)->Option<i64>{
 let n=c.number(b"SELECT count(*) FROM main.forge_webhook_deliveries WHERE hook_id=?1 AND state IN ('queued','leased')\0",&[T(h)])?;
 (0..=64).contains(&n).then_some(n)
}
fn trim(c:&Db,h:&str)->Option<()>{
 c.exec(b"DELETE FROM main.forge_webhook_deliveries WHERE hook_id=?1 AND event_id IN
 (SELECT event_id FROM main.forge_webhook_deliveries WHERE hook_id=?1 AND state IN ('delivered','dead','cancelled')
 ORDER BY created_at DESC,event_id DESC LIMIT -1 OFFSET 24)\0",&[T(h)])
}
fn cancel(c:&Db,h:&str)->Option<()>{
 c.exec(b"UPDATE main.forge_webhook_deliveries SET state='cancelled',lease=NULL,expires=0
  WHERE hook_id=?1 AND state IN ('queued','leased')\0",&[T(h)])?;
 trim(c,h)
}
fn insert(c:&Db,h:&str,e:&str,g:i64,k:&str,ent:&str,now:i64)->Option<i64>{
 if !id(e)||!(permitted_kind(k)||k=="webhook.test")||!entity(k,ent){return None}
 c.exec(b"INSERT INTO main.forge_webhook_deliveries(hook_id,event_id,generation,kind,entity,state,due,attempts,created_at)
 VALUES (?1,?2,?3,?4,?5,'queued',?6,0,?6) ON CONFLICT(hook_id,event_id) DO NOTHING\0",&[T(h),T(e),N(g),T(k),T(ent),N(now)])?;
 c.number(b"SELECT changes()\0",&[])
}
pub fn is_dispatch(r:&Request)->bool{r.op=="dispatch"}
pub fn preflight(f:&Fixture,x:&HookControl)->Option<()>{
 let _publication=f.enter_owned()?;
 let c=Db::open(f,false)?;c.check_schema(false)?;Policy::new(x)?;commit(c,f,x,false)
}
pub fn run(f:&Fixture,x:&HookControl,r:&Request)->Option<Reply>{
 let p=Policy::new(x)?;
 if r.op=="dispatch"{return dispatch(f,x,&p,r)}
 let writing=!matches!(r.op.as_str(),"list"|"history");
 let _publication=f.enter_owned()?;
 let c=Db::open(f,writing)?;c.check_schema(writing)?;
 let Some(owner)=c.owner(&f.slug,&r.token,&r.csrf)? else{return Some(denied())};
 let out=match r.op.as_str(){
  "list"=>{
   let v=c.text(b"SELECT json_group_array(json_object('hook_id',h.hook_id,'enabled',json(CASE WHEN h.enabled=1 THEN 'true' ELSE 'false' END),
      'generation',h.generation,'endpoint',h.endpoint,'managed',json(CASE WHEN h.owner=?6 THEN 'true' ELSE 'false' END),
      'kinds',json((SELECT json_group_array(kind) FROM (SELECT f.kind FROM main.forge_webhook_filters f WHERE f.hook_id=h.hook_id ORDER BY f.kind LIMIT 13)))))
    FROM (SELECT hook_id,enabled,generation,endpoint,owner FROM main.forge_webhooks
    WHERE slug=?1 AND binding=?2 AND endpoint=?3 AND pin=?4 AND custody=?5 ORDER BY hook_id LIMIT 8) h\0",
    &[T(&f.slug),T(&x.binding),T(TARGET),T(&p.pin),T(&p.custody),T(&owner)])?;
   format!(r#"{{"hooks":{v}}}"#)
  }
  "register"=>{
   let existing=c.rowv(b"SELECT hook_id FROM main.forge_webhooks WHERE slug=?1 AND endpoint=?2\0",&[T(&f.slug),T(TARGET)],1,1)?;
   let seq=watermark(&c,f)?;let salt=db::fresh()?;
   let (h,m)=if let Some(row)=existing.first(){
    let h=&row[0];if !id(h){return None}
    let Some(a)=hook(&c,f,x,&p,h)?else{return Some(denied())};
    if a.enabled{return Some(conflict())}
    let g=a.generation.checked_add(1)?;
    cancel(&c,h)?;
    c.exec(b"UPDATE main.forge_webhooks SET owner=?1,key_salt=?2,generation=?3,enabled=1,after_sequence=max(after_sequence,?4),last_test=0
         WHERE hook_id=?5\0",&[T(&owner),T(&salt),N(g),N(seq),T(h)])?;
    (h.clone(),g)
   }else{
    if c.number(b"SELECT count(*) FROM main.forge_webhooks\0",&[])?>=256||
       c.number(b"SELECT count(*) FROM main.forge_webhooks WHERE slug=?1\0",&[T(&f.slug)])?>=8{return Some(conflict())}
    let h=db::fresh()?;
    c.exec(b"INSERT INTO main.forge_webhooks(hook_id,slug,binding,owner,endpoint,pin,key_salt,custody,generation,enabled,after_sequence)
     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,1,1,?9)\0",&[T(&h),T(&f.slug),T(&x.binding),T(&owner),T(TARGET),T(&p.pin),T(&salt),T(&p.custody),N(seq)])?;
    (h,1)
   };
   c.exec(b"DELETE FROM main.forge_webhook_filters WHERE hook_id=?1\0",&[T(&h)])?;
   for k in &r.kinds{c.exec(b"INSERT INTO main.forge_webhook_filters(hook_id,kind) VALUES (?1,?2)\0",&[T(&h),T(k)])?;}
   format!(r#"{{"hook_id":"{h}","generation":{m}}}"#)
  }
  op=>{
   let h=r.hook.as_deref()?;
   let Some(a)=hook(&c,f,x,&p,h)?else{return Some(denied())};
   if !matches!(op,"history"|"disable")&&(a.owner!=owner||!a.enabled){return Some(denied())}
   let kinds=filters(&c,h)?;
   let now=db::now()?;
   match op{
    "history"=>{
     let q=format!("SELECT json_group_array(json_object('event_id',event_id,'kind',kind,'state',state,'attempts',attempts,'due',due,
       'retry',json(CASE WHEN ?2=1 AND generation=?3 AND state='dead' AND attempts<4 AND {FILTER} THEN 'true' ELSE 'false' END)))
       FROM (SELECT hook_id,event_id,kind,state,attempts,due,generation FROM main.forge_webhook_deliveries WHERE hook_id=?1
        ORDER BY created_at DESC,event_id DESC LIMIT 24) d\0");
     let v=c.text(q.as_bytes(),&[T(h),N(i64::from(a.owner==owner&&a.enabled)),N(a.generation)])?;
     format!(r#"{{"deliveries":{v}}}"#)
    }
    "rotate"=>{
     let g=a.generation.checked_add(1)?;let salt=db::fresh()?;let seq=watermark(&c,f)?;
     cancel(&c,h)?;
     c.exec(b"UPDATE main.forge_webhooks SET key_salt=?1,generation=?2,after_sequence=max(after_sequence,?3) WHERE hook_id=?4\0",
            &[T(&salt),N(g),N(seq),T(h)])?;
     format!(r#"{{"hook_id":"{h}","generation":{g}}}"#)
    }
    "disable"=>{
     let g=a.generation.checked_add(1)?;cancel(&c,h)?;
     c.exec(b"UPDATE main.forge_webhooks SET enabled=0,key_salt='',generation=?1 WHERE hook_id=?2\0",&[N(g),T(h)])?;
     String::from(r#"{"enabled":false}"#)
    }
    "test"=>{
     if queue(&c,h)?>=64||a.last_test!=0&&now.saturating_sub(a.last_test)<60{return Some(conflict())}
     let e=db::fresh()?;
     if insert(&c,h,&e,a.generation,"webhook.test","test",now)?!=1{return None}
     c.exec(b"UPDATE main.forge_webhooks SET last_test=?1 WHERE hook_id=?2\0",&[N(now),T(h)])?;
     format!(r#"{{"event_id":"{e}"}}"#)
    }
    "retry"=>{
     if queue(&c,h)?>=64{return Some(conflict())}
     let q=format!("UPDATE main.forge_webhook_deliveries AS d SET state='queued',due=?1 WHERE d.hook_id=?2 AND d.event_id=?3
          AND d.state='dead' AND d.generation=?4 AND d.attempts<4 AND {FILTER}\0");
     c.exec(q.as_bytes(),&[N(now),T(h),T(r.event.as_deref()?),N(a.generation)])?;
     if c.number(b"SELECT changes()\0",&[])?!=1{return Some(conflict())}
     String::from(r#"{"state":"queued"}"#)
    }
    "stage"=>{
     let cap=(64-queue(&c,h)?).min(16);
     let q=format!("SELECT e.sequence,e.event_id,e.kind,e.entity FROM main.forge_events e WHERE e.slug=?1 AND e.sequence>?2
                    AND {VISIBLE} ORDER BY e.sequence LIMIT ?3\0");
     let incoming=c.rowv(q.as_bytes(),&[T(&f.slug),N(a.cursor),N(cap)],4,16)?;
     let mut count=0;let mut cursor=a.cursor;
     for row in &incoming{
      let seq=row[0].parse::<i64>().ok()?;let e=&row[1];let k=&row[2];let ent=&row[3];
      if seq<=cursor||!id(e)||!permitted_kind(k)||!entity(k,ent){return None}
      if kinds.iter().any(|v|v==k){count+=insert(&c,h,e,a.generation,k,ent,now)?;}
      cursor=seq;
     }
     if cursor!=a.cursor{c.exec(b"UPDATE main.forge_webhooks SET after_sequence=?1 WHERE hook_id=?2\0",&[N(cursor),T(h)])?;}
     format!(r#"{{"staged":{count}}}"#)
    }
    _=>return None,
   }
  }
 };
 commit(c,f,x,writing)?;
 Some(ok(out))
}


struct Claimed{event:String,kind:String,entity:String,lease:String,attempt:i64,generation:i64}
struct Check<'a>{f:&'a Fixture,x:&'a HookControl,p:&'a Policy,r:&'a Request, claim:&'a Claimed}
fn witness(k:&Check)->Option<()>{
 let _publication=k.f.enter_owned()?;
 let c=Db::open(k.f,false)?;c.check_schema(false)?;
 let owner=c.owner(&k.f.slug,&k.r.token,&k.r.csrf)??;
 let h=k.r.hook.as_deref()?;let a=hook(&c,k.f,k.x,k.p,h)??;
 let d=k.claim;
 if !a.enabled||a.owner!=owner||a.generation!=d.generation{return None}
 let q=format!("SELECT d.lease FROM main.forge_webhook_deliveries AS d WHERE d.hook_id=?1 AND d.event_id=?2 AND d.state='leased'
                AND d.generation=?3 AND d.expires>?4 AND {FILTER}\0");
 let lease=c.text(q.as_bytes(),&[T(h),T(&d.event),N(d.generation),N(db::now()?)])?;
 if !id(&lease)||unsafe{db::CRYPTO_memcmp(lease.as_ptr(),d.lease.as_ptr(),32)}!=0{return None}
 commit(c,k.f,k.x,false)
}
unsafe extern "C" fn guard(raw:*mut c_void)->i32{
 if raw.is_null(){return 0}
 let k=unsafe{&*raw.cast::<Check>()};
 i32::from(witness(k).is_some())
}
fn dispatch(f:&Fixture,x:&HookControl,p:&Policy,r:&Request)->Option<Reply>{
 let publication=f.enter_owned()?;
 let c=Db::open(f,true)?;c.check_schema(true)?;
 let Some(owner)=c.owner(&f.slug,&r.token,&r.csrf)? else{return Some(denied())};
 let h=r.hook.as_deref()?;
 let Some(a)=hook(&c,f,x,p,h)? else{return Some(denied())};
 if !a.enabled||a.owner!=owner{return Some(denied())}
 filters(&c,h)?;
 trim(&c,h)?;
 let now=db::now()?;
 c.exec(b"UPDATE main.forge_webhook_deliveries SET state='dead',lease=NULL,expires=0
 WHERE hook_id=?1 AND state='leased' AND expires<=?2 AND attempts>=4\0",&[T(h),N(now)])?;
 if c.number(b"SELECT EXISTS(SELECT 1 FROM main.forge_webhook_deliveries WHERE hook_id=?1 AND state='leased' AND expires>?2)\0",&[T(h),N(now)])?!=0{
  commit(c,f,x,true)?;return Some(ok(String::from(r#"{"state":"idle"}"#)))
 }
 let q=format!("SELECT event_id,kind,entity,attempts FROM main.forge_webhook_deliveries AS d WHERE d.hook_id=?1
   AND d.generation=?2 AND d.attempts<4 AND ((d.state='queued' AND d.due<=?3) OR (d.state='leased' AND d.expires<=?3))
   AND {FILTER} ORDER BY due,created_at,event_id LIMIT 1\0");
 let Some(v)=c.rowv(q.as_bytes(),&[T(h),N(a.generation),N(now)],4,1)?.pop() else{
  commit(c,f,x,true)?;return Some(ok(String::from(r#"{"state":"idle"}"#)))
 };
 let d=Claimed{event:v[0].clone(),kind:v[1].clone(),entity:v[2].clone(),lease:db::fresh()?,
               attempt:v[3].parse::<i64>().ok()?.checked_add(1)?,generation:a.generation};
 if !id(&d.event)||!(allowed(&d.kind)||d.kind=="webhook.test")||!entity(&d.kind,&d.entity)||!(1..=4).contains(&d.attempt){return None}
 c.exec(b"UPDATE main.forge_webhook_deliveries SET state='leased',lease=?1,expires=?2,attempts=?3 WHERE hook_id=?4 AND event_id=?5
   AND generation=?6\0",&[T(&d.lease),N(now.checked_add(30)?),N(d.attempt),T(h),T(&d.event),N(d.generation)])?;
 if c.number(b"SELECT changes()\0",&[])?!=1{return None}
 commit(c,f,x,true)?;
 // Duty separation: durable claim, then neither file gate nor SQLite
 // handle is retained during dialing/response. TLS prerequest witness
 // briefly reacquires/releases both before any body can leave.
 drop(publication);
 let b=format!(r#"{{"entity":"{}","event_id":"{}","kind":"{}","slug":"{}"}}"#,d.entity,d.event,d.kind,f.slug);
 let target=format!("forge/webhook/delivery/v1\n{}\n{h}\n{}\n{}",x.binding,d.generation,a.salt);
 let key=db::url64(&db::hmac(&x.seed_bytes,target.as_bytes())?)?;
 let stamp=db::now()?.to_string();
 let sign=crate::signature::sign(key.as_bytes(),&stamp,b.as_bytes())?;

 let check=Check{f,x,p,r,claim:&d};
 let code=crate::transport::send(x.port,&x.ca_bytes,b.as_bytes(),&d.event,&stamp,&sign,||witness(&check).is_some());
 let now=db::now()?;
 let state=match code{
  200..=299=>"delivered",
  // A transient busy prerequest check must not silently lose a delivery.
  // Actual revocation/rotation/filter removal are handled by the live
  // generation/lease/state proof in the result transaction below.
  -1|0|408|429|500..=599 if d.attempt<4=>"queued",
  _=>"dead",
 };
 let due=if state=="queued"{now.checked_add(match d.attempt{1=>15,2=>60,3=>300,_=>return None})?}else{now};
 let _publication=f.enter_owned()?;
 let c=Db::open(f,true)?;c.check_schema(true)?;
 // Durable compare-and-set of the exact in-flight id, generation and lease.
 // An intervening rotation can cancel but never complete this older generation.
 let Some(current)=hook(&c,f,x,p,h)? else{return Some(denied())};
 let not_owner=c.owner(&f.slug,&r.token,&r.csrf)?.as_deref()!=Some(owner.as_str());
 let chosen=filters(&c,h)?.iter().any(|kind|kind==&d.kind)||d.kind=="webhook.test";
 let status=if current.generation!=d.generation||!current.enabled||not_owner||!chosen{"cancelled"}else{state};
 let due=if status=="queued"{due}else{now};
 let row=c.rowv(b"SELECT lease FROM main.forge_webhook_deliveries WHERE hook_id=?1 AND event_id=?2 AND generation=?3 AND state='leased'\0",
                &[T(h),T(&d.event),N(d.generation)],1,1)?;
 let Some(row)=row.first() else{commit(c,f,x,true)?;return Some(ok(String::from(r#"{"state":"cancelled"}"#)))};
 if !id(&row[0])||unsafe{db::CRYPTO_memcmp(row[0].as_ptr(),d.lease.as_ptr(),32)}!=0{
  commit(c,f,x,true)?;
  return Some(ok(String::from(r#"{"state":"cancelled"}"#)))
 }
 c.exec(b"UPDATE main.forge_webhook_deliveries SET state=?1,due=?2,lease=NULL,expires=0
    WHERE hook_id=?3 AND event_id=?4 AND state='leased' AND generation=?5 AND lease=?6\0",
    &[T(status),N(due),T(h),T(&d.event),N(d.generation),T(&d.lease)])?;
 if c.number(b"SELECT changes()\0",&[])?!=1{return None}
 trim(&c,h)?;
 commit(c,f,x,true)?;
 Some(ok(format!(r#"{{"state":"{status}"}}"#)))
}

// SPDX-License-Identifier: MIT
pub fn assert_stage(r:&Request)->Option<()>{
 (r.op=="stage"&&r.hook.as_deref().is_some_and(id)).then_some(())
}

// Read-only, non-authorizing wakeup optimization. It makes no changes
// and exports nothing. Every mutation reopens and reauthorizes its own
// real SQLite txn under the verified publication gate. Merging visibility
// remains governed by the same predicate, not by timing of a journal hint.
fn inspect(f:&Fixture,x:&HookControl,p:&Policy,r:&Request)->Option<Option<(bool,i64)>>{
 let c=Db::open(f,false)?;c.check_schema(false)?;
 let h=r.hook.as_deref()?;
 let owner=c.owner(&f.slug,&r.token,&r.csrf)?;
 let a=hook(&c,f,x,p,h)?;
 let (Some(owner),Some(a))=(owner,a) else{commit(c,f,x,false)?;return Some(None)};
 if !a.enabled||a.owner!=owner{commit(c,f,x,false)?;return Some(None)}
 let backfill=queue(&c,h)?<64&&watermark(&c,f)?>a.cursor;
 let q=format!("SELECT coalesce((SELECT min(expires) FROM main.forge_webhook_deliveries
  WHERE hook_id=?1 AND generation=?2 AND state='leased'),
  (SELECT min(d.due) FROM main.forge_webhook_deliveries AS d
   WHERE d.hook_id=?1 AND d.generation=?2 AND d.state='queued' AND d.attempts<4 AND {FILTER}),0)\0");
 let due=c.number(q.as_bytes(),&[T(h),N(a.generation)])?;
 commit(c,f,x,false)?;
 Some(Some((backfill,due)))
}
pub fn foreground(f:&Fixture,x:&HookControl,r:&Request)->Option<crate::dispatch::Delay>{
 use crate::dispatch::Delay;
 let p=Policy::new(x)?;
 let (backfill,due)=match inspect(f,x,&p,r){
  Some(Some(plan))=>plan,Some(None)=>return Some(Delay::Idle),None=>return Some(Delay::Busy)
 };
 if backfill{
  // Current native run() acquires and releases the real owner gate itself.
  // Never reuse the old outer lock: that would deadlock the Rust worker.
  return match run(f,x,r){
    Some((200,_))=>Some(Delay::Seen),
    Some((403,_))=>Some(Delay::Idle),
    None|Some((503,_))=>Some(Delay::Busy),
    _=>None,
  }
 }
 if due==0{return Some(Delay::Idle)}
 if due>db::now()?{return Some(Delay::At(due))}
 match dispatch(f,x,&p,r){
  Some((403,_))=>Some(Delay::Idle),
  Some((200,_))=>Some(Delay::Seen),
  Some((503,_))=>Some(Delay::Busy),
  _=>None,
 }
}
