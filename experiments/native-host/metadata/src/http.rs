use crate::{gitread::{Source,Failure}, guest::Guest};
use std::{io::{self, Read, Write}, net::{TcpListener,TcpStream}, thread, time::{Duration,Instant}};

const MAX_HEADER: usize = 4096;
const HEADER_DEADLINE: Duration = Duration::from_secs(3);
const WORK: Duration = Duration::from_secs(8);
const ENDPOINT: &str = "/v1/main";

enum Request { Main, Bad, TooLarge, Method, Missing }

fn parse(stream: &mut TcpStream, host: &str) -> io::Result<Request> {
    let deadline=Instant::now()+HEADER_DEADLINE;
    let mut inbound=Vec::new();
    let mut block=[0;512];
    loop {
        let left=deadline.saturating_duration_since(Instant::now());
        if left.is_zero() { return Ok(Request::Bad); }
        stream.set_read_timeout(Some(left))?;
        let n=match stream.read(&mut block) {
            Ok(0)=>return Ok(Request::Bad),
            Ok(n)=>n,
            Err(e) if matches!(e.kind(),io::ErrorKind::TimedOut|io::ErrorKind::WouldBlock) => return Ok(Request::Bad),
            Err(e)=>return Err(e),
        };
        if inbound.len()+n>MAX_HEADER { return Ok(Request::TooLarge); }
        inbound.extend_from_slice(&block[..n]);
        if let Some(at)=inbound.windows(4).position(|s| s==b"\r\n\r\n") {
            if at+4!=inbound.len() { return Ok(Request::Bad); } // no body or pipeline
            let text=match std::str::from_utf8(&inbound[..at]) { Ok(t) if t.is_ascii()=>t,_=>return Ok(Request::Bad) };
            let mut lines=text.split("\r\n");
            let mut req=lines.next().unwrap_or("").split(' ');
            let (method,path,version)=(req.next().unwrap_or(""),req.next().unwrap_or(""),req.next().unwrap_or(""));
            if req.next().is_some() || version!="HTTP/1.1" || !path.starts_with('/')
                || !path.bytes().all(|b| b.is_ascii_graphic()) || method.is_empty()
                || !method.bytes().all(|b| b.is_ascii_uppercase()) { return Ok(Request::Bad); }

            let mut got_host=false;
            let mut got_length=false;
            let mut got_origin=false;
            for (index,line) in lines.enumerate() {
                if index>=32 { return Ok(Request::TooLarge); }
                let Some((name,value))=line.split_once(':') else { return Ok(Request::Bad); };
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    || !value.bytes().all(|b| b==b'\t' || (32..127).contains(&b))
                { return Ok(Request::Bad); }
                let value=value.trim_matches([' ','\t']);
                match name.to_ascii_lowercase().as_str() {
                    "host" if !got_host && value==host => got_host=true,
                    "content-length" if !got_length && value=="0" => got_length=true,
                    "origin" if !got_origin && value.strip_prefix("http://")==Some(host) => got_origin=true,
                    "host"|"content-length"|"origin"|"transfer-encoding"|"authorization"|
                    "cookie"|"expect"|"upgrade"|"proxy-authorization"|"forwarded" => return Ok(Request::Bad),
                    _=>{}
                }
            }
            if !got_host { return Ok(Request::Bad); }
            if path!=ENDPOINT { return Ok(Request::Missing); }
            if method!="GET" { return Ok(Request::Method); }
            return Ok(Request::Main);
        }
    }
}

fn response(mut socket: TcpStream, host: &str, repo: &Source, guest: &Guest) {
    let parsed=match parse(&mut socket,host) { Ok(v)=>v,Err(_)=>return };
    let (status,body,headers)=match parsed {
        Request::Main => match repo.request(guest,Instant::now()+WORK) {
            Ok(body)=>("200 OK",body,""),
            Err(Failure::Stale)=>("409 Conflict","{\"error\":\"pinned tip changed\"}\n".into(),""),
            Err(Failure::Unavailable)=>("503 Service Unavailable","{\"error\":\"fixture data unavailable\"}\n".into(),""),
        },
        Request::Bad=>("400 Bad Request","{\"error\":\"request refused\"}\n".into(),""),
        Request::TooLarge=>("431 Request Header Fields Too Large","{\"error\":\"headers too large\"}\n".into(),""),
        Request::Method=>("405 Method Not Allowed","{\"error\":\"GET only\"}\n".into(),"Allow: GET\r\n"),
        Request::Missing=>("404 Not Found","{\"error\":\"not found\"}\n".into(),""),
    };
    if socket.set_write_timeout(Some(Duration::from_secs(2))).is_err() { return; }
    let _=write!(socket,"HTTP/1.1 {status}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\
        Cache-Control: no-store\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\
        Content-Security-Policy: default-src 'none'; sandbox\r\n{headers}\r\n{body}",body.len());
}

pub fn run(port:u16,maximum:usize,repo:Source,guest:Guest)->io::Result<()> {
    let listener=TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,port))?;
    listener.set_nonblocking(true)?;
    let addr=listener.local_addr()?;
    let host=addr.to_string();
    // Only synthetic loopback plus this finite run. No concurrent workers,
    // background service, process pool or listening on public addresses.
    println!("LISTEN {host}");
    io::stdout().flush()?;
    let stop=Instant::now()+Duration::from_secs(60);
    let mut serviced=0;
    while serviced<maximum && Instant::now()<stop {
        match listener.accept() {
            Ok((socket,peer)) => {
                if peer.ip().is_loopback() && peer.is_ipv4() {
                    response(socket,&host,&repo,&guest);
                }
                serviced+=1;
            }
            Err(e) if e.kind()==io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
            Err(e) if e.kind()==io::ErrorKind::Interrupted => {},
            Err(e)=>return Err(e),
        }
    }
    Ok(())
}
