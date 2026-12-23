use crate::{auth::{self, Authorizer},gitread::{Source,Failure}, guest::Guest,wire::{Plan,UploadWire}};
use std::{io::{self,Read,Write},net::{TcpListener,TcpStream},thread,time::{Duration,Instant}};

const HEADER_CAP:usize=4096;
const BODY_CAP:usize=32_768;
const HEADER_TIMEOUT:Duration=Duration::from_secs(3);
const WORK:Duration=Duration::from_secs(12);
const ADVERT:&str="application/x-git-upload-pack-advertisement";
const UPLOAD:&str="application/x-git-upload-pack-result";
const JSON:&str="application/json; charset=utf-8";
const NAK:&[u8]=b"0008NAK\n";

struct Request {
    upload:bool,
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
    let upload=match (meth,path) {
        (Some("GET"),Some(p)) if p==advertised=>false,
        (Some("POST"),Some(p)) if p==uploaded=>true,
        (_,Some(p)) if p==advertised || p==uploaded => return Err(Bad::Method),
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
    if upload {
        if ctype!=Some("application/x-git-upload-pack-request") { return Err(Bad::UnsupportedType); }
        if !len.is_some_and(|n|n>0 && n<=BODY_CAP) { return Err(Bad::TooLarge); }
    } else if len.unwrap_or(0)!=0 || !body.is_empty() {
        return Err(Bad::Invalid);
    }
    Ok(Request{upload,basic:authorization,length:len,initial_body:body,v1:protocol==Some("version=1")})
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
    pub rv:Guest,
    pub wire:UploadWire,
    pub auth:Authorizer,
}
impl Smart {
    fn request(&self,socket:&mut TcpStream,host:&str)->Reply {
        let mut req=match parse(socket,host,&self.slug) {Ok(v)=>v,Err(e)=>return Reply::parse(e)};
        let who=match req.basic.as_deref().and_then(|b|auth::decode_basic(b).ok()) {
            Some(c)=>c,None=>return Reply::unauthorized(),
        };
        let start=Instant::now()+WORK;
        match self.auth.permit(&self.slug,&who,start) {
            Ok(true)=>{},Ok(false)=>return Reply::unauthorized(),Err(_)=>return Reply::unavailable(),
        }
        let pin=match self.repo.check_pin() {Ok(t)=>t,Err(e)=>return Reply::tip(e)};
        let answer=if req.upload {
            let want=req.length.unwrap_or(0);
            let mut bytes=[0u8;4096];
            while req.initial_body.len()<want {
                let capacity=(want-req.initial_body.len()).min(bytes.len());
                let n=match bytes_until(socket,&mut bytes[..capacity],start) {
                    Ok(n) if n>0=>n,_=>return Reply::parse(Bad::Invalid),
                };
                req.initial_body.extend_from_slice(&bytes[..n]);
            }
            match self.wire.plan(&pin,&req.initial_body,start) {
                Ok(Plan::Continue)=>Reply::success(UPLOAD,NAK.to_vec()),
                Ok(Plan::Final)=>{
                    let pack=match self.repo.pack(&self.rv,start) {Ok(p)=>p,Err(e)=>return Reply::tip(e)};
                    let mut body=Vec::with_capacity(pack.len()+NAK.len());
                    body.extend_from_slice(NAK);
                    body.extend_from_slice(&pack);
                    Reply::success(UPLOAD,body)
                },
                Err(_)=>return Reply::parse(Bad::Invalid),
            }
        } else {
            match self.wire.advertise(&pin,req.v1,start) {
                Ok(body)=>Reply::success(ADVERT,body),Err(_)=>return Reply::unavailable(),
            }
        };
        if let Err(e)=self.repo.check_pin() { return Reply::tip(e); }
        match self.auth.permit(&self.slug,&who,start) {
            Ok(true)=>answer,Ok(false)=>Reply::unauthorized(),Err(_)=>Reply::unavailable(),
        }
    }
    pub fn run(self,port:u16,maximum:usize)->io::Result<()> {
        let listener=TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,port))?;
        listener.set_nonblocking(true)?;
        let host=listener.local_addr()?.to_string();
        println!("LISTEN {host}");
        io::stdout().flush()?;
        let stop=Instant::now()+Duration::from_secs(60);
        let mut serviced=0;
        while serviced<maximum && Instant::now()<stop {
            match listener.accept() {
                Ok((mut socket,peer))=>{
                    if peer.ip().is_loopback() && peer.is_ipv4() {
                        self.request(&mut socket,&host).send(socket);
                    }
                    serviced+=1;
                },
                Err(e) if e.kind()==io::ErrorKind::WouldBlock=>thread::sleep(Duration::from_millis(10)),
                Err(e) if e.kind()==io::ErrorKind::Interrupted=>{},
                Err(e)=>return Err(e),
            }
        }
        Ok(())
    }
}
