use crate::{auth,gitread::{Source,Failure}, guest::Guest,wire::{Plan,PlanError,NamedWire},linux,push,refs::{Snapshot,BranchMap},packed::{self,Storage,Catalogue}};
use rv_native_reusable_packed_branches::{self as fence,FixtureOutcome};
use std::{path::PathBuf,sync::{Mutex,atomic::{AtomicBool,AtomicUsize,Ordering}}};
use std::{io::{self,Read,Write},net::{TcpListener,TcpStream},thread,time::{Duration,Instant}};

const HEADER_CAP:usize=4096;
const BODY_CAP:usize=32_768;
const HEADER_TIMEOUT:Duration=Duration::from_secs(3);
const WORK:Duration=Duration::from_secs(60);
const WORKERS:usize=4;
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
            "content-length" if len.is_none() && (1..=6).contains(&val.len()) && val.bytes().all(|x|x.is_ascii_digit())=>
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
struct Reply { status:&'static str,mime:&'static str,body:Vec<u8>,extra:&'static str }
impl Reply {
    fn error(status:&'static str,text:&'static [u8])->Self {
        Self{status,mime:JSON,body:text.to_vec(),extra:""}
    }
    fn success(mime:&'static str,body:Vec<u8>)->Self { Self{status:"200 OK",mime,body,extra:""} }
    fn unauthorized()->Self {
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
    fn send(self,mut socket:TcpStream) {
        let stop=Instant::now()+Duration::from_secs(3);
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
    pub expected:Mutex<BranchMap>,
    pub claim:fence::Admission,
    pub rv:Guest,
    pub packed_guest:Guest,
    pub packed_baseline:packed::Baseline,
    pub writer_pack_pin:[u8;32],
    pub wire:NamedWire,
    pub incoming:push::Incoming,
    pub write_halted:AtomicBool,
}
impl Smart {
    fn permit_write(&self,who:&auth::Credentials,stop:Instant)->Result<(),Reply> {
        if self.write_halted.load(Ordering::Acquire) {return Err(Reply::uncertain());}
        let result=fence::permit_registered(&self.claim,&who.username,&who.pat,stop);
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
    fn receive_request(&self,who:&auth::Credentials,view:&Snapshot,cat:&Catalogue<'_>,body:&[u8],stop:Instant)->Reply {
        let plan=match self.wire.receive(view,body,stop){Ok(p)=>p,Err(e)=>return Reply::wire(e)};
        let prepared=match self.incoming.prepare(&self.repo,view,&self.rv,cat,&plan,stop){
            Ok(q)=>q,Err(_)=>return Reply::receive(&plan.branch,false),
        };
        let Ok(publishing)=self.claim.enter() else {
            return Reply::error("409 Conflict",b"{\"error\":\"competing named update; refresh refs\"}\n");
        };
        if let Err(e)=self.permit_write(who,stop){return e;}
        let fresh=match self.view(stop){Ok(v)=>v,Err(e)=>return e};
        if !view.same_ref_namespace(&fresh){return Reply::tip(Failure::Stale);}
        let capsule=match self.storage(stop){Ok(c)=>c,Err(e)=>return e};
        if self.repo.anchored().is_err()||prepared.install(&self.repo,&self.rv,cat.count(),capsule.stored_bytes,stop).is_err(){
            return Reply::receive(&plan.branch,false);
        }
        let ready=match self.view(stop){Ok(v)=>v,Err(e)=>return e};
        // Our immutable object install modifies only objects/ directory
        // metadata. Preserve all ref file/inode and namespace witnesses.
        if !fresh.same_ref_namespace(&ready){return Reply::tip(Failure::Stale);}
        if let Err(e)=self.storage(stop){return e;}
        if self.claim.verify().is_err(){return Reply::unavailable();}
        if self.claim.verify().is_err(){return Reply::unavailable();}
        let result=fence::publish_registered(&self.claim,&publishing,&who.username,&who.pat,
                                          &plan.branch,plan.old,plan.new,self.writer_pack_pin,stop);
        match result {
            FixtureOutcome::Durable|FixtureOutcome::AlreadyDurable=>{
                let mut projected=ready.effective.clone();
                projected.insert(plan.branch.clone(),plan.new);
                let matched=self.repo.capture(&self.rv,stop).ok().is_some_and(|after|after.effective==projected);
                let confirmed=matched&&self.storage(stop).is_ok()&&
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
    fn request(&self,socket:&mut TcpStream,host:&str)->Reply {
        let mut req=match parse(socket,host,&self.slug) {Ok(v)=>v,Err(e)=>return Reply::parse(e)};
        let who=match req.basic.as_deref().and_then(|b|auth::decode_basic(b).ok()) {
            Some(c)=>c,None=>return Reply::unauthorized(),
        };
        let start=Instant::now()+WORK;
        if req.receive {
            if let Err(reply)=self.permit_write(&who,start){return reply;}
        } else {
            match fence::permit_read_registered(&self.claim,&who.username,&who.pat,start){FixtureOutcome::Permitted=>{},FixtureOutcome::Denied=>return Reply::unauthorized(),_=>return Reply::unavailable()}
        }
        let view=match self.view(start){Ok(s)=>s,Err(e)=>return e};
        let capsule=match self.storage(start){Ok(s)=>s,Err(e)=>return e};
        let cat=match Catalogue::load(&self.packed_guest,&capsule,start){
            Ok(s)=>s,Err(_)=>return Reply::unavailable(),
        };
        let answer=if req.post {
            let want=req.length.unwrap_or(0);
            let mut bytes=[0u8;4096];
            while req.initial_body.len()<want {
                let capacity=(want-req.initial_body.len()).min(bytes.len());
                let n=match bytes_until(socket,&mut bytes[..capacity],start) {
                    Ok(n) if n>0=>n,_=>return Reply::parse(Bad::Invalid),
                };
                req.initial_body.extend_from_slice(&bytes[..n]);
            }
            if req.receive{
                return self.receive_request(&who,&view,&cat,&req.initial_body,start);
            }
            match self.wire.plan(&view,&req.initial_body,start) {
                Ok(Plan::Continue)=>Reply::success(UPLOAD,NAK.to_vec()),
                Ok(Plan::Final(wants))=>{
                    let pack=match self.repo.pack(&wants,&self.rv,&cat,start) {Ok(p)=>p,Err(e)=>return Reply::tip(e)};
                    let mut body=Vec::with_capacity(pack.len()+NAK.len());
                    body.extend_from_slice(NAK);
                    body.extend_from_slice(&pack);
                    Reply::success(UPLOAD,body)
                },
                Err(e)=>return Reply::wire(e),
            }
        } else if req.receive {
            match self.wire.advertise_receive(&view,start) {
                Ok(body)=>Reply::success("application/x-git-receive-pack-advertisement",body),
                Err(_)=>return Reply::unavailable(),
            }
        } else {
            if let Err(e)=self.repo.verify_tips(&view,&self.rv,&cat,start){return Reply::tip(e);}
            match self.wire.advertise(&view,req.v1,start) {
                Ok(body)=>Reply::success(ADVERT,body),Err(_)=>return Reply::unavailable(),
            }
        };
        if req.receive {
            if let Err(e)=self.permit_write(&who,start){return e;}
        } else {
            match fence::permit_read_registered(&self.claim,&who.username,&who.pat,start){FixtureOutcome::Permitted=>{},FixtureOutcome::Denied=>return Reply::unauthorized(),_=>return Reply::unavailable()}
        }
        if let Err(e)=self.storage(start){return e;}
        match self.view(start){
            Ok(latest) if view.same_ref_namespace(&latest)=>answer,
            Ok(_)=>Reply::tip(Failure::Stale),
            Err(e)=>e,
        }
    }
    pub fn run(self,port:u16,maximum:usize)->io::Result<()> {
        self.claim.verify()?;
        let listener=TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,port))?;
        listener.set_nonblocking(true)?;
        let host=listener.local_addr()?.to_string();
        let stop=Instant::now()+Duration::from_secs(240);
        let active=AtomicUsize::new(0);
        println!("LISTEN {host}");
        io::stdout().flush()?;
        thread::scope(|scope| -> io::Result<()>{
            let mut serviced=0;
            while serviced<maximum && Instant::now()<stop {
                match listener.accept() {
                    Ok((mut socket,peer))=>{
                        serviced+=1;
                        if !peer.ip().is_loopback()||!peer.is_ipv4(){continue;}
                        if active.fetch_add(1,Ordering::AcqRel)>=WORKERS {
                            active.fetch_sub(1,Ordering::AcqRel);
                            // Drop the excess socket without an unbounded
                            // accept-loop write or queued Task allocation.
                            continue;
                        }
                        let (active,host)=(&active,&host);
                        let service=&self;
                        thread::Builder::new().stack_size(768*1024).spawn_scoped(scope,move||{
                            struct Worker<'a>(&'a AtomicUsize);
                            impl Drop for Worker<'_>{fn drop(&mut self){self.0.fetch_sub(1,Ordering::AcqRel);}}
                            let _quota=Worker(active);
                            service.request(&mut socket,host).send(socket);
                        })?;
                    },
                    Err(e) if e.kind()==io::ErrorKind::WouldBlock=>thread::sleep(Duration::from_millis(10)),
                    Err(e) if e.kind()==io::ErrorKind::Interrupted=>{},
                    Err(e)=>return Err(e),
                }
            }
            Ok(())
        })
    }
}
