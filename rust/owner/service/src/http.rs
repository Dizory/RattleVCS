use crate::{auth,gitread::{Source,Failure}, guest::Guest,wire::{Plan,PlanError,NamedWire},push,refs::{Snapshot,BranchMap},packed::{self,Storage,Catalogue}};
use rv_owner_custody::{self as fence,FixtureOutcome};
use std::sync::{Mutex,atomic::{AtomicBool,Ordering}};
use std::{io::{self,Read,Write},net::TcpStream,time::{Duration,Instant}};

const HEADER_CAP:usize=4096;
const BODY_CAP:usize=256*1024;
const HEADER_TIMEOUT:Duration=Duration::from_secs(3);
const WORK:Duration=Duration::from_secs(60);
const ADVERT:&str="application/x-git-upload-pack-advertisement";
const UPLOAD:&str="application/x-git-upload-pack-result";
const JSON:&str="application/json; charset=utf-8";
const NAK:&[u8]=b"0008NAK\n";

struct Request {
    post:bool,
    receive:bool,
    basic:Option<String>,
    length:Option<usize>,
    initial_body:Vec<u8>,
    v1:bool,
}
enum TransportCredentials {
    Pat(auth::Credentials),
    Ssh(fence::ssh_access::Registration),
}
enum Bad { Invalid, TooLarge, Method, Missing, UnsupportedType }
fn bytes_until(socket:&mut TcpStream,buf:&mut [u8],deadline:Instant)->io::Result<usize> {
    let left=deadline.saturating_duration_since(Instant::now());
    if left.is_zero() { return Err(io::ErrorKind::TimedOut.into()); }
    socket.set_read_timeout(Some(left))?;
    socket.read(buf)
}
fn parse(socket:&mut TcpStream,host:&str,slug:&str)->Result<Request,Bad> {
    let stop=Instant::now()+HEADER_TIMEOUT;
    let mut raw=Vec::new(); let mut chunk=[0;512];
    let (head,body)=loop {
        let n=bytes_until(socket,&mut chunk,stop).map_err(|_|Bad::Invalid)?;
        if n==0 { return Err(Bad::Invalid); }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(at)=raw.windows(4).position(|x|x==b"\r\n\r\n") {
            if at+4>HEADER_CAP { return Err(Bad::TooLarge); }
            let head=std::str::from_utf8(&raw[..at]).map_err(|_|Bad::Invalid)?;
            if !head.is_ascii() { return Err(Bad::Invalid); }
            break (head,raw[at+4..].to_vec());
        }
        if raw.len()>HEADER_CAP { return Err(Bad::TooLarge); }
    };
    let mut lines=head.split("\r\n");
    let mut first=lines.next().ok_or(Bad::Invalid)?.split(' ');
    let (meth,path,proto)=(first.next(),first.next(),first.next());
    if proto!=Some("HTTP/1.1") || first.next().is_some() { return Err(Bad::Invalid); }
    let advertised=format!("/git/{slug}.git/info/refs?service=git-upload-pack");
    let uploaded=format!("/git/{slug}.git/git-upload-pack");
    let writable=format!("/git/{slug}.git/info/refs?service=git-receive-pack");
    let received=format!("/git/{slug}.git/git-receive-pack");
    let (post,receive)=match (meth,path) {
        (Some("GET"),Some(p)) if p==advertised=>(false,false),
        (Some("POST"),Some(p)) if p==uploaded=>(true,false),
        (Some("GET"),Some(p)) if p==writable=>(false,true),
        (Some("POST"),Some(p)) if p==received=>(true,true),
        (_,Some(p)) if p==advertised||p==uploaded||p==writable||p==received=>return Err(Bad::Method),
        _=>return Err(Bad::Missing),
    };
    let (mut found_host,mut origin,mut authorization,mut len,mut ctype,mut protocol)=(false,false,None,None,None,None);
    for (i,line) in lines.enumerate() {
        if i>=32 { return Err(Bad::TooLarge); }
        let (name,val)=line.split_once(':').ok_or(Bad::Invalid)?;
        if name.is_empty() || !name.bytes().all(|b|b==b'-' || b.is_ascii_alphanumeric())
            || !val.bytes().all(|b|b==b'\t' || (32..127).contains(&b)) { return Err(Bad::Invalid); }
        let val=val.trim_matches([' ','\t']);
        match name.to_ascii_lowercase().as_str() {
            "host" if !found_host && val==host => found_host=true,
            "origin" if !origin && val.strip_prefix("http://")==Some(host)=>origin=true,
            "authorization" if authorization.is_none() && val.len()<=128=>authorization=Some(val.to_owned()),
            "content-length" if len.is_none() && (1..=9).contains(&val.len()) && val.bytes().all(|x|x.is_ascii_digit())=>
                len=Some(val.parse::<usize>().map_err(|_|Bad::Invalid)?),
            "content-type" if ctype.is_none()=>ctype=Some(val),
            "git-protocol" if protocol.is_none() && matches!(val,"version=0"|"version=1"|"version=2")=>protocol=Some(val),
            "host"|"origin"|"authorization"|"content-length"|"content-type"|"git-protocol"|"cookie"|
            "transfer-encoding"|"content-encoding"|"expect"|"upgrade"|"forwarded"|"proxy-authorization"=>return Err(Bad::Invalid),
            _=>{}
        }
    }
    if !found_host || body.len()>len.unwrap_or(0) { return Err(Bad::Invalid); }
    if post {
        let (expected,limit)=if receive {("application/x-git-receive-pack-request",push::MAX_REQUEST)}
                            else {("application/x-git-upload-pack-request",BODY_CAP)};
        if ctype!=Some(expected) { return Err(Bad::UnsupportedType); }
        if !len.is_some_and(|n|n>0 && n<=limit) { return Err(Bad::TooLarge); }
    } else if len.unwrap_or(0)!=0 || !body.is_empty() {
        return Err(Bad::Invalid);
    }
    Ok(Request{post,receive,basic:authorization,length:len,initial_body:body,v1:protocol==Some("version=1")})
}
pub(super) struct Reply { status:&'static str,mime:&'static str,body:Vec<u8>,extra:&'static str }
pub(super) struct GraphCopy<'a>{pub branch:&'a str,pub before:Option<[u8;20]>,pub tip:[u8;20],pub inaugural:bool}
impl Reply {
    pub(super) fn git_payload(self) -> Option<Vec<u8>> {
        (self.status == "200 OK" && self.mime.starts_with("application/x-git-")).then_some(self.body)
    }
    fn error(status:&'static str,text:&'static [u8])->Self {
        Self{status,mime:JSON,body:text.to_vec(),extra:""}
    }
    fn success(mime:&'static str,body:Vec<u8>)->Self { Self{status:"200 OK",mime,body,extra:""} }
    pub(super) fn unauthorized()->Self {
        let mut msg=Self::error("401 Unauthorized",b"{\"error\":\"authentication required\"}\n");
        msg.extra="WWW-Authenticate: Basic realm=\"RattleVCS Fixture\"\r\n";
        msg
    }
    fn receive(branch:&str,ok:bool)->Self {
        const MIME:&str="application/x-git-receive-pack-result";
        let line=if ok {format!("ok refs/heads/{branch}\n")}
                 else {format!("ng refs/heads/{branch} update refused\n")};
        let lines:[&[u8];2]=[if ok{b"unpack ok\n"}else{b"unpack error\n"},line.as_bytes()];
        let mut body=Vec::new();
        for line in lines {
            body.extend_from_slice(format!("{:04x}",line.len()+4).as_bytes());
            body.extend_from_slice(line);
        }
        body.extend_from_slice(b"0000");
        Self::success(MIME,body)
    }
    fn deletion_refused(branch:&str,reason:&str)->Self {
        let line=format!("ng refs/heads/{branch} {reason}\n");
        let mut body=b"000eunpack ok\n".to_vec();
        body.extend_from_slice(format!("{:04x}",line.len()+4).as_bytes());
        body.extend_from_slice(line.as_bytes());
        body.extend_from_slice(b"0000");
        Self::success("application/x-git-receive-pack-result",body)
    }
    fn wire(e:PlanError)->Self{
        match e {
            PlanError::Unpublished=>Self::tip(Failure::Stale),
            PlanError::Malformed=>Self::parse(Bad::Invalid),
            PlanError::Unavailable=>Self::unavailable(),
        }
    }
    fn uncertain()->Self {
        Self::error("503 Service Unavailable",b"{\"error\":\"publication uncertain; stop and reconcile offline\"}\n")
    }
    fn unavailable()->Self { Self::error("503 Service Unavailable",b"{\"error\":\"fixture service unavailable\"}\n") }
    fn tip(error:Failure)->Self {
        match error {
            Failure::Stale=>Self::error("409 Conflict",b"{\"error\":\"pinned tip changed\"}\n"),
            Failure::Unavailable=>Self::unavailable(),
        }
    }
    fn parse(error:Bad)->Self {
        match error {
            Bad::Invalid=>Self::error("400 Bad Request",b"{\"error\":\"request refused\"}\n"),
            Bad::TooLarge=>Self::error("413 Content Too Large",b"{\"error\":\"request too large\"}\n"),
            Bad::Method=>Self::error("405 Method Not Allowed",b"{\"error\":\"method unavailable\"}\n"),
            Bad::Missing=>Self::error("404 Not Found",b"{\"error\":\"not found\"}\n"),
            Bad::UnsupportedType=>Self::error("415 Unsupported Media Type",b"{\"error\":\"unsupported media type\"}\n"),
        }
    }
    pub(super) fn send(self,mut socket:TcpStream) {
        // A stock clone can receive up to the ordinary full-pack limit.
        // Keep the worker's response deadline bounded independently of reads.
        let seconds=if self.mime==UPLOAD && self.body.len()>1024*1024 {30}else{3};
        let stop=Instant::now()+Duration::from_secs(seconds);
        let head=format!("HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
            Cache-Control: no-store\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n{}\r\n",
            self.status,self.mime,self.body.len(),self.extra);
        for chunk in [head.as_bytes(),self.body.as_slice()].into_iter().flat_map(|s|s.chunks(16*1024)) {
            let mut rest=chunk;
            while !rest.is_empty() {
                let remaining=stop.saturating_duration_since(Instant::now());
                if remaining.is_zero() || socket.set_write_timeout(Some(remaining)).is_err() { return; }
                match socket.write(rest) {
                    Ok(n) if n>0=>rest=&rest[n..],
                    Err(e) if e.kind()==io::ErrorKind::Interrupted=>{},
                    _=>return,
                }
            }
        }
    }
}

pub struct Smart {
    pub slug:String,
    pub repo:Source,
    pub expected:std::sync::Arc<Mutex<BranchMap>>,
    pub claim:std::sync::Arc<fence::Admission>,
    pub rv:Guest,
    pub packed_baseline:packed::Baseline,
    pub writer_pack_pin:[u8;32],
    pub wire:NamedWire,
    pub incoming:push::Incoming,
    pub write_halted:std::sync::Arc<AtomicBool>,
    pub multi_mode:bool,
}
impl Smart {
    fn permit(&self,who:&TransportCredentials,write:bool,stop:Instant)->Result<(),Reply> {
        if write && self.write_halted.load(Ordering::Acquire) {return Err(Reply::uncertain());}
        let result=match who {
            TransportCredentials::Pat(c) if write=>fence::permit_registered(&self.claim,&c.username,&c.pat,stop),
            TransportCredentials::Pat(c)=>fence::permit_read_registered(&self.claim,&c.username,&c.pat,stop),
            TransportCredentials::Ssh(key)=>fence::ssh_access::permit(&self.claim,key.owner.as_bytes(),&key.id,write,stop),
        };
        match result{
            FixtureOutcome::Permitted=>Ok(()),
            FixtureOutcome::Denied=>Err(Reply::unauthorized()),
            _=>Err(Reply::unavailable()),
        }
    }
    fn view(&self,stop:Instant)->Result<Snapshot,Reply>{
        self.claim.verify().map_err(|_|Reply::unavailable())?;
        let snap=self.repo.capture(&self.rv,stop).map_err(Reply::tip)?;
        let current=self.expected.lock().map_err(|_|Reply::unavailable())?;
        if snap.effective!=*current{return Err(Reply::tip(Failure::Stale));}
        Ok(snap)
    }
    fn storage(&self,stop:Instant)->Result<Storage,Reply>{
        let snapshot=self.repo.storage(stop).map_err(|_|Reply::unavailable())?;
        if snapshot.baseline!=self.packed_baseline {return Err(Reply::tip(Failure::Stale));}
        Ok(snapshot)
    }
    fn halt(&self)->Reply {self.write_halted.store(true,Ordering::Release);Reply::uncertain()}
    pub(super) fn edit_browser_file(&self,request:&fence::browser_edit::Edit<'_>)->fence::browser_branch::Outcome{
        use fence::browser_branch::Outcome;
        let stop=Instant::now()+Duration::from_secs(8);
        let Ok(gate)=self.claim.enter()else{return Outcome::Unavailable};
        let Ok(before)=self.view(stop)else{return Outcome::Unavailable};
        let expected=if request.expected=="0000000000000000000000000000000000000000"{None}
            else{match crate::gitread::oid(request.expected.as_bytes()){
                Ok(oid)=>Some(oid),Err(_)=>return Outcome::Conflict,
            }};
        if before.effective.get(request.branch).copied()!=expected{return Outcome::Conflict}
        if self.claim.receipts_complete_publish(&gate,self.writer_pack_pin,stop).is_err(){
            self.write_halted.store(true,Ordering::Release);
            return Outcome::Uncertain
        }
        match fence::publish_file_edit(&self.claim,&gate,request,self.writer_pack_pin,stop){
            Ok(tip)=>self.confirm_browser_publication(&gate,&before,request.branch,tip,Outcome::Created,
                Instant::now()+Duration::from_secs(2)),
            Err(outcome)=>{
                if outcome==Outcome::Uncertain{self.write_halted.store(true,Ordering::Release);}
                outcome
            }
        }
    }
    pub(super) fn create_browser_branch(&self,request:&fence::browser_branch::Create<'_>)->fence::browser_branch::Outcome{
        use fence::browser_branch::Outcome;
        let stop=Instant::now()+Duration::from_secs(8);
        let Ok(gate)=self.claim.enter()else{return Outcome::Unavailable};
        let Ok(before)=self.view(stop)else{return Outcome::Unavailable};
        let Ok(target)=crate::gitread::oid(request.expected.as_bytes())else{return Outcome::Conflict};
        if before.effective.get(request.source)!=Some(&target)||before.effective.contains_key(request.target){
            return Outcome::Conflict
        }
        let outcome=fence::create_browser_branch(&self.claim,&gate,request,self.writer_pack_pin,stop);
        self.confirm_browser_publication(&gate,&before,request.target,target,outcome,stop)
    }
    pub(super) fn delete_browser_branch(&self,request:&fence::browser_branch::Delete<'_>)->fence::browser_branch::DeleteOutcome{
        use fence::browser_branch::DeleteOutcome::*;
        if self.write_halted.load(Ordering::Acquire){return Uncertain;}
        let stop=Instant::now()+Duration::from_secs(8);
        let Ok(gate)=self.claim.enter()else{return Unavailable};
        let Ok(before)=self.view(stop)else{return Unavailable};
        let result=fence::branch_delete::browser(&self.claim,&gate,request,self.writer_pack_pin,stop);
        if result==Deleted&&!self.confirm_deletion(&gate,&before,request.branch,stop)||result==Uncertain{
            self.write_halted.store(true,Ordering::Release);
            return Uncertain;
        }
        result
    }
    fn confirm_deletion(&self,gate:&fence::PublishGate<'_>,before:&Snapshot,branch:&str,stop:Instant)->bool{
        let mut projected=before.effective.clone();
        projected.remove(branch);
        self.repo.capture(&self.rv,stop).ok().is_some_and(|after|after.effective==projected)
            && self.storage(stop).is_ok()
            && self.claim.receipts_complete_publish(gate,self.writer_pack_pin,stop).is_ok()
            && self.expected.lock().ok().is_some_and(|mut tip|{
                if *tip!=before.effective{return false;}
                *tip=projected;true
            })
    }
    pub(super) fn initialize_browser_repository(&self,source:&Self,request:&fence::browser_fork::Copy<'_>)->fence::browser_branch::Outcome{
        use fence::{browser_branch::Outcome,browser_fork::CopyKind};
        let stop=Instant::now()+Duration::from_secs(8);
        let Ok(gate)=self.claim.enter()else{return Outcome::Unavailable};
        match fence::permit_repository_copy(&source.claim,&self.claim,&gate,request){
            Some(true)=>{},Some(false)=>return Outcome::Denied,None=>return Outcome::Unavailable,
        }
        let (Ok(before),Ok(source_snapshot))=(self.view(stop),source.view(stop))else{return Outcome::Unavailable};
        let Ok(target)=crate::gitread::oid(request.expected.as_bytes())else{return Outcome::Conflict};
        if !before.effective.is_empty()||source_snapshot.effective.get(request.branch)!=Some(&target){
            return Outcome::Conflict
        }
        if self.claim.receipts_complete_publish(&gate,self.writer_pack_pin,stop).is_err(){
            self.write_halted.store(true,Ordering::Release);
            return Outcome::Uncertain
        }
        if request.kind==CopyKind::Fork{
            let plan=GraphCopy{branch:"main",before:None,tip:target,inaugural:true};
            if self.copy_published_objects(source,&gate,&before,plan,stop).is_err(){return Outcome::Unavailable}
        }
        if source.view(stop).ok().is_none_or(|fresh|!fresh.same_ref_namespace(&source_snapshot)){
            return Outcome::Conflict
        }
        match fence::publish_repository_copy(&source.claim,&self.claim,&gate,request,self.writer_pack_pin,stop){
            Ok(tip)=>self.confirm_browser_publication(&gate,&before,"main",tip,Outcome::Created,
                Instant::now()+Duration::from_secs(2)),
            Err(outcome)=>{
                if outcome==Outcome::Uncertain{self.write_halted.store(true,Ordering::Release);}
                outcome
            }
        }
    }
    pub(super) fn browser_fork_transfer(parent:&Self,fork:&Self,request:&fence::browser_fork::Transfer<'_>)->fence::browser_branch::Outcome{
        use fence::{browser_branch::Outcome,browser_fork::Action};
        let stop=Instant::now()+Duration::from_secs(8);
        let (source,destination)=match request.action{Action::Sync=>(parent,fork),Action::Review=>(fork,parent)};
        let Ok(gate)=destination.claim.enter()else{return Outcome::Unavailable};
        match fence::permit_fork_transfer(&parent.claim,&fork.claim,&gate,request,stop){
            Some(true)=>{},Some(false)=>return Outcome::Denied,None=>return Outcome::Unavailable,
        }
        let (Ok(parent_refs),Ok(fork_refs))=(parent.view(stop),fork.view(stop))else{return Outcome::Unavailable};
        let Ok(parent_pin)=crate::gitread::oid(request.parent_pin.as_bytes())else{return Outcome::Conflict};
        let Ok(fork_pin)=crate::gitread::oid(request.fork_pin.as_bytes())else{return Outcome::Conflict};
        if parent_refs.effective.get(request.parent_branch)!=Some(&parent_pin)||fork_refs.effective.get(request.fork_branch)!=Some(&fork_pin){
            return Outcome::Conflict
        }
        let Some(witness)=fork.claim.registration_witness()else{return Outcome::Unavailable};
        let imported=request.review_branch(&witness);
        let (before,source_refs,branch,old,new)=match request.action{
            Action::Sync=>(&fork_refs,&parent_refs,"main",Some(fork_pin),parent_pin),
            Action::Review=>(&parent_refs,&fork_refs,imported.as_str(),None,fork_pin),
        };
        let current=before.effective.get(branch).copied();
        let imported_already=request.action==Action::Review&&current==Some(new);
        if current!=old&&!imported_already{return Outcome::Conflict}
        if destination.claim.receipts_complete_publish(&gate,destination.writer_pack_pin,stop).is_err(){
            destination.write_halted.store(true,Ordering::Release);
            return Outcome::Uncertain
        }
        let plan=GraphCopy{branch,before:old,tip:new,inaugural:false};
        if !imported_already&&destination.copy_published_objects(source,&gate,before,plan,stop).is_err(){return Outcome::Conflict}
        if source.view(stop).ok().is_none_or(|fresh|!fresh.same_ref_namespace(source_refs)){return Outcome::Conflict}
        let outcome=fence::publish_fork_transfer(&parent.claim,&fork.claim,&gate,request,destination.writer_pack_pin,stop);
        destination.confirm_browser_publication(&gate,before,branch,new,outcome,stop)
    }
    // The caller holds the shared publication gate and has already checked
    // access and the exact source pin. Reuse the stock pack quarantine. This
    // prepares immutable objects only, leaving ref publication to custody.
    pub(super) fn copy_published_objects(&self,source:&Self,gate:&fence::PublishGate<'_>,snapshot:&Snapshot,copy:GraphCopy<'_>,stop:Instant)->io::Result<()>{
        let refused=||io::Error::other("registered Git graph copy refused");
        if !self.claim.same_roster(&source.claim){return Err(refused())}
        self.claim.receipts_complete_publish(gate,self.writer_pack_pin,stop)?;
        let target=self.storage(stop).map_err(|_|refused())?;
        let catalogue=Catalogue::load(&target,stop)?;
        let mut plan=crate::wire::Receive{branch:copy.branch.to_owned(),old:copy.before,new:copy.tip,pack:&[],count:0,delete:false};
        if !copy.inaugural{
            if let Ok(objects)=self.incoming.prepare(&self.repo,snapshot,&self.rv,&catalogue,&plan,stop,false){
                return objects.install(&self.repo,&self.rv,catalogue.count(),target.stored_bytes,stop)
            }
        }
        let original=source.storage(stop).map_err(|_|refused())?;
        let capsule=Catalogue::load(&original,stop)?;
        let pack=source.repo.pack(&[copy.tip],&source.rv,&capsule,stop).map_err(|_|refused())?;
        plan.count=u32::from_be_bytes(pack.get(8..12).and_then(|b|b.try_into().ok()).ok_or_else(refused)?) as usize;
        plan.pack=&pack;
        let objects=self.incoming.prepare(&self.repo,snapshot,&self.rv,&catalogue,&plan,stop,copy.inaugural)?;
        source.storage(stop).map_err(|_|refused())?;
        objects.install(&self.repo,&self.rv,catalogue.count(),target.stored_bytes,stop)
    }
    fn confirm_browser_publication(&self,gate:&fence::PublishGate<'_>,before:&Snapshot,branch:&str,target:[u8;20],
        outcome:fence::browser_branch::Outcome,stop:Instant)->fence::browser_branch::Outcome{
        use fence::browser_branch::Outcome;
        if outcome==Outcome::Created{
            let mut projected=before.effective.clone();
            projected.insert(branch.to_owned(),target);
            let confirmed=self.repo.capture(&self.rv,stop).is_ok_and(|after|after.effective==projected)
                &&self.storage(stop).is_ok()
                &&self.claim.receipts_complete_publish(gate,self.writer_pack_pin,stop).is_ok()
                &&self.expected.lock().ok().is_some_and(|mut current|{
                    if *current!=before.effective{return false}
                    *current=projected;
                    true
                });
            if !confirmed{
                self.write_halted.store(true,Ordering::Release);
                return Outcome::Uncertain
            }
        }else if outcome==Outcome::Uncertain{
            self.write_halted.store(true,Ordering::Release);
        }
        outcome
    }
    pub(super) fn final_check(&self,stop:Instant,strict_receipts:bool)->io::Result<()> {
        let bad=||io::Error::other("registered epoch final validation refused");
        if self.write_halted.load(Ordering::Acquire){return Err(bad())}
        let guard=self.claim.enter_read()?;
        if fence::pending_pr_guard(&self.claim)!=Some(true){return Err(bad())}
        // A single anchor can also publish stock Git writes using its
        // existing PAT ACL. Verified-stop epochs therefore require the
        // same non-mutating complete receipt+pack checks even without a
        // multi-repo roster. No recover(false), terminal repair, or fsync.
        if self.multi_mode||strict_receipts {self.claim.receipts_complete_read(&guard,self.writer_pack_pin,stop)?;self.storage(stop).map_err(|_|bad())?;}
        self.view(stop).map_err(|_|bad())?;guard.verify()
    }
    fn receive_request(&self,who:&TransportCredentials,view:&Snapshot,cat:&Catalogue,body:&[u8],stop:Instant,guard:Option<fence::ReadGate<'_>>)->Reply {
        let inaugural=self.claim.dynamic_new()&&view.effective.is_empty();
        let deletion=fence::branch_delete::supported(&self.claim);
        let plan=match self.wire.receive(view,body,stop,inaugural,deletion){Ok(p)=>p,Err(e)=>return Reply::wire(e)};
        if self.claim.dynamic_new()&&((inaugural&&(plan.branch!="main"||plan.count==0))||(!inaugural&&!self.claim.named_dynamic()&&(plan.branch!="main"||plan.count==0||plan.old.is_none()))){return Reply::receive(&plan.branch,false)}
        let prepared=if plan.delete{None}else{
            match self.incoming.prepare(&self.repo,view,&self.rv,cat,&plan,stop,inaugural){
                Ok(q)=>Some(q),Err(_)=>return Reply::receive(&plan.branch,false),
            }
        };
        if let Some(g)=guard.as_ref(){if self.claim.receipts_complete_read(g,self.writer_pack_pin,stop).is_err(){return self.halt()}}
        drop(guard);
        let Ok(publishing)=self.claim.enter() else {
            return Reply::error("409 Conflict",b"{\"error\":\"competing named update; refresh refs\"}\n");
        };
        if let Err(e)=self.permit(who,true,stop){return e;}
        if self.multi_mode {
            if fence::pending_pr_guard(&self.claim)!=Some(true)||self.claim.receipts_complete_publish(&publishing,self.writer_pack_pin,stop).is_err(){return self.halt()}
            if self.claim.dynamic_new(){match fence::dynamic_receive_budget(&self.claim,&publishing,stop){
                (fence::NamedRecovery::Ready(refs),can) if refs==view.effective=>{if !can{return Reply::receive(&plan.branch,false)}},
                _=>return self.halt(),
            }}
        }
        let fresh=match self.view(stop){Ok(v)=>v,Err(e)=>return e};
        if !view.same_ref_namespace(&fresh){return Reply::tip(Failure::Stale);}
        if plan.delete{
            use fence::browser_branch::DeleteOutcome::*;
            let Some(old)=plan.old else{return Reply::wire(PlanError::Malformed)};
            let result=match who {
                TransportCredentials::Pat(c)=>fence::branch_delete::git(&self.claim,&publishing,&c.username,&c.pat,&plan.branch,old,self.writer_pack_pin,stop),
                TransportCredentials::Ssh(k)=>fence::branch_delete::ssh(&self.claim,&publishing,k.owner.as_bytes(),&k.id,&plan.branch,old,self.writer_pack_pin,stop),
            };
            return match result {
                Deleted=>if self.confirm_deletion(&publishing,&fresh,&plan.branch,stop){Reply::receive(&plan.branch,true)}else{self.halt()},
                Denied=>Reply::unauthorized(),
                Protected=>Reply::deletion_refused(&plan.branch,"branch is protected"),
                Dependencies=>Reply::deletion_refused(&plan.branch,"branch is used by an open review or a repository artifact"),
                Packed=>Reply::deletion_refused(&plan.branch,"branch has a packed reference"),
                Stale=>Reply::deletion_refused(&plan.branch,"branch moved; refresh refs"),
                Uncertain=>self.halt(),
                Unavailable=>Reply::deletion_refused(&plan.branch,"branch deletion unavailable"),
            };
        }
        if plan.old.is_none()&&deletion{
            match fence::branch_delete::retired(&self.claim,&publishing,&plan.branch,self.writer_pack_pin,stop){
                Ok(false)=>{},
                Ok(true)=>return Reply::deletion_refused(&plan.branch,"branch name is reserved by a deletion receipt"),
                Err(_)=>return self.halt(),
            }
        }
        let capsule=match self.storage(stop){Ok(c)=>c,Err(e)=>return e};
        let Some(prepared)=prepared else{return self.halt()};
        let user=match who {
            TransportCredentials::Pat(c)=>c.username.as_slice(),
            TransportCredentials::Ssh(k)=>k.owner.as_bytes(),
        };
        use fence::lfs_locks::{self,Query};
        let locked=match lfs_locks::list(&self.claim,&publishing,Query{limit:lfs_locks::LOCKS_PER_REPO,..Default::default()}){
            Ok(page) if page.next_after.is_none()=>page.locks,
            _=>return Reply::deletion_refused(&plan.branch,"file locks unavailable"),
        };
        let paths=locked.iter().filter(|lock|lock.owner.as_bytes()!=user).map(|lock|lock.path.as_str());
        match prepared.respects_lfs_locks(paths,stop){
            Ok(true)=>{},
            Ok(false)=>return Reply::deletion_refused(&plan.branch,"file locked by another account"),
            Err(_)=>return Reply::deletion_refused(&plan.branch,"file locks could not be verified"),
        }
        if self.repo.anchored().is_err()||prepared.install(&self.repo,&self.rv,cat.count(),capsule.stored_bytes,stop).is_err(){
            return Reply::receive(&plan.branch,false);
        }
        let ready=match self.view(stop){Ok(v)=>v,Err(e)=>return e};
        // Our immutable object install modifies only objects/ directory
        // metadata. Preserve all ref file/inode and namespace witnesses.
        if !fresh.same_ref_namespace(&ready){return Reply::tip(Failure::Stale);}
        if let Err(e)=self.storage(stop){return e;}
        if self.claim.verify().is_err(){return Reply::unavailable();}
        let result=match who {
            TransportCredentials::Pat(c)=>fence::publish_registered(&self.claim,&publishing,&c.username,&c.pat,&plan.branch,plan.old,plan.new,self.writer_pack_pin,stop),
            TransportCredentials::Ssh(k)=>fence::ssh_access::publish_ref(&self.claim,&publishing,k.owner.as_bytes(),&k.id,&plan.branch,plan.old,plan.new,self.writer_pack_pin,stop),
        };
        match result {
            FixtureOutcome::Durable|FixtureOutcome::AlreadyDurable=>{
                let mut projected=ready.effective.clone();
                projected.insert(plan.branch.clone(),plan.new);
                let matched=self.repo.capture(&self.rv,stop).ok().is_some_and(|after|after.effective==projected);
                let confirmed=matched&&self.storage(stop).is_ok()&&
                  (!self.multi_mode||(fence::pending_pr_guard(&self.claim)==Some(true)&&self.claim.receipts_complete_publish(&publishing,self.writer_pack_pin,stop).is_ok()))&&
                  self.expected.lock().ok().is_some_and(|mut tip|{
                     if *tip!=ready.effective{return false;}
                     *tip=projected;
                     true
                  });
                if confirmed{Reply::receive(&plan.branch,true)}else{
                    self.write_halted.store(true,Ordering::Release);
                    Reply::uncertain()
                }
            }
            FixtureOutcome::Uncertain=>{
                self.write_halted.store(true,Ordering::Release);
                Reply::uncertain()
            }
            FixtureOutcome::Denied=>Reply::unauthorized(),
            _=>Reply::receive(&plan.branch,false),
        }
    }
    pub(super) fn request(&self,socket:&mut TcpStream,host:&str)->Reply {
        let mut req=match parse(socket,host,&self.slug) {Ok(v)=>v,Err(e)=>return Reply::parse(e)};
        let who=match req.basic.as_deref().and_then(|b|auth::decode_basic(b).ok()) {
            Some(c)=>TransportCredentials::Pat(c),None=>return Reply::unauthorized(),
        };
        let start=Instant::now()+WORK;
        if let Err(reply)=self.permit(&who,req.receive,start){return reply;}
        if req.post {
            let want=req.length.unwrap_or(0);let mut bytes=[0u8;16384];
            while req.initial_body.len()<want {let capacity=(want-req.initial_body.len()).min(bytes.len());
                let n=match bytes_until(socket,&mut bytes[..capacity],start){Ok(n) if n>0=>n,_=>return Reply::parse(Bad::Invalid)};
                req.initial_body.extend_from_slice(&bytes[..n]);}
        }
        self.request_body(&who,req.receive,req.post,req.v1,&req.initial_body,start)
    }
    pub(super) fn ssh_request(&self,key:fence::ssh_access::Registration,receive:bool,post:bool,body:&[u8])->Reply {
        let start=Instant::now()+WORK;
        let who=TransportCredentials::Ssh(key);
        if let Err(reply)=self.permit(&who,receive,start){return reply;}
        self.request_body(&who,receive,post,false,body,start)
    }
    fn request_body(&self,who:&TransportCredentials,receive:bool,post:bool,v1:bool,body:&[u8],start:Instant)->Reply {
        let guard=if self.multi_mode {
            let g=match self.claim.enter_read(){Ok(g)=>g,Err(_)=>return Reply::unavailable()};
            if let Err(reply)=self.permit(who,receive,start){return reply;}
            if fence::pending_pr_guard(&self.claim)!=Some(true)||self.claim.receipts_complete_read(&g,self.writer_pack_pin,start).is_err(){return self.halt()}
            Some(g)
        }else{None};
        let view=match self.view(start){Ok(s)=>s,Err(e)=>return e};
        let capsule=match self.storage(start){Ok(s)=>s,Err(e)=>return e};
        // Stock Git probes authentication with an empty packet before
        // starting a large chunked receive request. It has no ref update.
        if post && receive && body==b"0000" {
            return Reply::success("application/x-git-receive-pack-result",Vec::new());
        }
        let cat=match Catalogue::load(&capsule,start){
            Ok(s)=>s,Err(_)=>return Reply::unavailable(),
        };
        // The release catalogue contributes only to the upload view. Its
        // pins cannot confer publication authority or act as branch roots.
        let tags=if receive{Vec::new()}else{
            match fence::published_releases(&self.claim,start)
                .and_then(|tags|self.repo.reachable_release_tags(&view,tags,&self.rv,&cat,start)) {
                Ok(tags)=>tags,Err(_)=>return Reply::unavailable(),
            }
        };
        let answer=if post {
            if receive{
                return self.receive_request(who,&view,&cat,body,start,guard);
            }
            match self.wire.plan(&view,&tags,body,start) {
                Ok(Plan::Continue)=>Reply::success(UPLOAD,NAK.to_vec()),
                Ok(Plan::FindCommon{wants,haves})=>{
                    let common=match self.repo.common_commits(&wants,&haves,&self.rv,&cat,start){
                        Ok(ids)=>ids,Err(_)=>return Reply::tip(Failure::Unavailable),
                    };
                    let mut body=Vec::new();
                    for id in common {
                        body.extend_from_slice(format!("0038ACK {} common\n",crate::gitread::hex(&id)).as_bytes());
                    }
                    body.extend_from_slice(NAK);
                    Reply::success(UPLOAD,body)
                },
                Ok(Plan::Final{wants,haves})=>{
                    let (pack,ack)=match self.repo.pack_with_haves(&wants,&haves,&self.rv,&cat,start) {Ok(p)=>p,Err(e)=>return Reply::tip(e)};
                    let mut body=Vec::with_capacity(pack.len()+49);
                    if let Some(id)=ack {
                        body.extend_from_slice(format!("0031ACK {}\n",crate::gitread::hex(&id)).as_bytes());
                    } else {
                        body.extend_from_slice(NAK);
                    }
                    body.extend_from_slice(&pack);
                    Reply::success(UPLOAD,body)
                },
                Err(e)=>return Reply::wire(e),
            }
        } else if receive {
            match self.wire.advertise_receive(&view,start,fence::branch_delete::supported(&self.claim)) {
                Ok(body)=>Reply::success("application/x-git-receive-pack-advertisement",body),
                Err(_)=>return Reply::unavailable(),
            }
        } else {
            if let Err(e)=self.repo.verify_tips(&view,&self.rv,&cat,start){return Reply::tip(e);}
            match self.wire.advertise_tags(&view,&tags,v1,start) {
                Ok(body)=>Reply::success(ADVERT,body),Err(_)=>return Reply::unavailable(),
            }
        };
        if let Err(e)=self.permit(who,receive,start){return e;}
        if let Err(e)=self.storage(start){return e;}
        if let Some(g)=guard.as_ref(){if fence::pending_pr_guard(&self.claim)!=Some(true)||self.claim.receipts_complete_read(g,self.writer_pack_pin,start).is_err(){return self.halt()}}
        match self.view(start){
            Ok(latest) if view.same_ref_namespace(&latest)=>answer,
            Ok(_)=>Reply::tip(Failure::Stale),
            Err(e)=>e,
        }
    }
}
