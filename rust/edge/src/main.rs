// SPDX-License-Identifier: MIT
//! Private reverse-proxy ingress. TLS remains with the operator's proxy.
//! A request reaches the existing owner only after the complete body has
//! passed a bounded HTTP/1.1 framing check. No authentication is substituted.
#![cfg(target_os="linux")]
use std::{collections::BTreeMap,fs::{File,OpenOptions},io::{self,BufRead,BufReader,Read,Write,Seek,SeekFrom},net::{Ipv4Addr,SocketAddrV4,TcpListener,TcpStream,Shutdown},os::unix::fs::{MetadataExt,OpenOptionsExt},path::{Path,PathBuf},time::{Duration,Instant}};
const LFS_LIMIT:u64=64*1024*1024;
const GIT_LIMIT:u64=40*1024*1024+64*1024;
const RETURN_LIMIT:u64=256*1024*1024;
const HEAD:usize=24*1024;
#[path="../../public_events.rs"]
mod public_events;
#[derive(Clone,Copy,Debug,Eq,PartialEq)]enum Lane{Git,Lfs,Mcp,Browser,Events}
struct Config { bind:SocketAddrV4,peer:Ipv4Addr,upstream:SocketAddrV4,host:String,mcp:PathBuf,browser:PathBuf,spool:PathBuf }
fn fail()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"edge refused")}
fn left(t:Instant)->io::Result<Duration>{t.checked_duration_since(Instant::now()).filter(|x|!x.is_zero()).ok_or_else(fail)}
fn private(ip:Ipv4Addr)->bool{ip.is_loopback()||ip.is_private()}
#[allow(dead_code)]
#[path="../../authority_policy.rs"] mod authority_policy;
fn host(v:&str)->bool{authority_policy::canonical(v)}
fn parse_config()->io::Result<Config>{
 let mut a=std::env::args().skip(1);let mut m=BTreeMap::new();
 while let Some(k)=a.next(){if !["--bind","--trusted-peer","--owner","--host","--mcp-key","--browser-key","--spool"].contains(&k.as_str())||m.insert(k,a.next().ok_or_else(fail)?).is_some(){return Err(fail())}}
 let get=|k:&str|m.get(k).cloned().ok_or_else(fail);
 let c=Config{bind:get("--bind")?.parse().map_err(|_|fail())?,peer:get("--trusted-peer")?.parse().map_err(|_|fail())?,
  upstream:get("--owner")?.parse().map_err(|_|fail())?,host:get("--host")?,mcp:get("--mcp-key")?.into(),browser:get("--browser-key")?.into(),spool:get("--spool")?.into()};
 if !private(*c.bind.ip())||!private(c.peer)||!c.upstream.ip().is_loopback()||c.upstream.port()==0||c.bind==c.upstream||!host(&c.host)||!safe_dir(&c.spool){return Err(fail())} 
 Ok(c)
}
unsafe extern "C"{fn geteuid()->u32;}
fn safe_dir(p:&Path)->bool{p.is_absolute()&&p.canonicalize().ok().as_deref()==Some(p)&&p.metadata().is_ok_and(|m|m.is_dir()&&m.uid()==unsafe{geteuid()}&&m.mode()&0o7777==0o700)}
fn key(path:&Path)->io::Result<Vec<u8>>{
 if path.file_name().and_then(|x|x.to_str())!=Some(".rv-edge-key")||!path.parent().is_some_and(safe_dir)||path.canonicalize()?!=path{return Err(fail())}
 #[cfg(target_arch="x86_64")]const NOFOLLOW:i32=0o400000;
 #[cfg(target_arch="aarch64")]const NOFOLLOW:i32=0o100000;
 let mut f=OpenOptions::new().read(true).custom_flags(NOFOLLOW|0o4000).open(path)?;
 let stamp=|m:&std::fs::Metadata|(m.dev(),m.ino(),m.len(),m.ctime(),m.ctime_nsec(),m.mode(),m.uid(),m.nlink());
 let m=f.metadata()?;if !m.is_file()||m.nlink()!=1||m.uid()!=unsafe{geteuid()}||m.mode()&0o7777!=0o600||m.len()!=65{return Err(fail())}
 let mut v=vec![];(&mut f).take(66).read_to_end(&mut v)?;
 if v.len()!=65||v[64]!=b'\n'||!v[..64].iter().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(b))||stamp(&m)!=stamp(&f.metadata()?)||stamp(&m)!=stamp(&path.symlink_metadata()?){v.fill(0);return Err(fail())}
 v.pop();Ok(v)
}
fn slug(s:&str)->bool{!s.is_empty()&&s.len()<=63&&!s.starts_with('-')&&!s.ends_with('-')&&s.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')}
fn lane(p:&str)->Option<Lane>{
 if p.len()>4096||!p.starts_with('/')||p.starts_with("//")||p.contains('#')||p.contains('\\')||!p.bytes().all(|b|(33..127).contains(&b)){return None}
 if public_events::request(p).is_some(){return Some(Lane::Events)}
 let path=p.split('?').next()?;
 if let Some((repo,tail))=path.strip_prefix("/git/").and_then(|s|s.split_once(".git/")){
  if !slug(repo){return None}return if tail.starts_with("info/lfs/"){Some(Lane::Lfs)}else if matches!(tail,"info/refs"|"git-upload-pack"|"git-receive-pack"){Some(Lane::Git)}else{None}
 }
 if let Some((repo,tail))=path.strip_prefix("/repos/").and_then(|s|s.split_once('/')).or_else(||path.strip_prefix("/r/").and_then(|s|s.split_once('/'))){
  if !slug(repo){return None}if tail=="mcp"||(path.starts_with("/repos/")&&(tail=="api/v1"||tail.starts_with("api/v1/"))){return Some(Lane::Mcp)}
 }
 if path.starts_with("/__")||path.starts_with("/repos/")&&path!="/repos/new"{return None}
 Some(Lane::Browser)
}
fn line<R:BufRead>(r:&mut R,limit:usize)->io::Result<Vec<u8>>{
 let mut b=Vec::new();
 loop{let chunk=r.fill_buf()?;if chunk.is_empty(){return Err(fail())}
 let end=chunk.iter().position(|v|*v==b'\n').map(|i|i+1).unwrap_or(chunk.len());
 if b.len()+end>limit{return Err(fail())}b.extend_from_slice(&chunk[..end]);r.consume(end);
 if b.last()==Some(&b'\n'){if b.ends_with(b"\r\n"){b.truncate(b.len()-2);return Ok(b)}return Err(fail())}}
}
struct Request{method:String,path:String,lane:Lane,fields:BTreeMap<String,Vec<String>>,length:Option<u64>,chunked:bool,expect:bool}
fn singleton<'a>(m:&'a BTreeMap<String,Vec<String>>,k:&str)->Option<&'a str>{let a=m.get(k)?;if a.len()==1{Some(&a[0])}else{None}}
fn read_request<R:BufRead>(r:&mut R,host:&str)->io::Result<Request>{
 let mut budget=HEAD;let first=line(r,4096)?;budget=budget.checked_sub(first.len()+2).ok_or_else(fail)?;
 let s=std::str::from_utf8(&first).map_err(|_|fail())?;let mut bits=s.split(' ');let method=bits.next().ok_or_else(fail)?;let path=bits.next().ok_or_else(fail)?;
 if !matches!(method,"GET"|"HEAD"|"POST"|"PUT"|"DELETE")||bits.next()!=Some("HTTP/1.1")||bits.next().is_some(){return Err(fail())}
 let lane=lane(path).ok_or_else(fail)?;
 // HEAD is needed for the browser's public icon, CSS and fonts. Do not
 // make other routes/queries (or any Git/LFS/MCP action) valid via HEAD.
 if method=="HEAD" && !matches!(path,"/favicon.ico"|"/assets/forge-mark.svg"|"/assets/forge.css"|"/assets/forge-instrument-sans-regular.woff2"|"/assets/forge-instrument-sans-bold.woff2"|"/assets/forge-instrument-mono.woff2"){return Err(fail())}
 let mut fields:BTreeMap<String,Vec<String>>=BTreeMap::new();let mut ended=false;
 for _ in 0..49{
  let row=line(r,budget)?;budget=budget.checked_sub(row.len()+2).ok_or_else(fail)?;
  if row.is_empty(){ended=true;break}let row=std::str::from_utf8(&row).map_err(|_|fail())?;
  let (k,v)=row.split_once(':').ok_or_else(fail)?;if !k.bytes().all(|x|x.is_ascii_alphanumeric()||x==b'-')||k.is_empty()||!v.bytes().all(|x|x==b'\t'||(32..127).contains(&x))||k.len()>100{return Err(fail())}
  let k=k.to_ascii_lowercase();let values=fields.entry(k.clone()).or_default();
  if (!values.is_empty()&&k!="cookie"&&k!="accept")||values.len()>=8{return Err(fail())}values.push(v.trim_matches([' ','\t']).to_owned());
 }
 if !ended||budget==0||singleton(&fields,"host")!=Some(host)||singleton(&fields,"x-forwarded-proto")!=Some("https")||
 fields.contains_key("x-rattle-edge-key")||fields.contains_key("proxy-authorization")||fields.contains_key("trailer")||fields.contains_key("upgrade")||fields.contains_key("content-encoding"){return Err(fail())}
 if fields.get("x-forwarded-host").is_some_and(|_|singleton(&fields,"x-forwarded-host")!=Some(host)){return Err(fail())}
 if singleton(&fields,"connection").is_some_and(|v|!matches!(v.to_ascii_lowercase().as_str(),"close"|"keep-alive")){return Err(fail())}
 if singleton(&fields,"origin").is_some_and(|v|v!=format!("https://{host}")){return Err(fail())}
 let length=singleton(&fields,"content-length").map(|v|{if v.is_empty()||v.len()>10||!v.bytes().all(|b|b.is_ascii_digit()){Err(fail())}else{v.parse::<u64>().map_err(|_|fail())}}).transpose()?;
 let chunked=match singleton(&fields,"transfer-encoding"){None=>false,Some(v) if v.eq_ignore_ascii_case("chunked")=>true,_=>return Err(fail())};
 let expect=match singleton(&fields,"expect"){None=>false,Some(v) if v.eq_ignore_ascii_case("100-continue")=>true,_=>return Err(fail())};
 // A browser normalizes LF to CRLF and percent-encodes each byte. In the
 // worst case 8 KiB of manual edits need 48 KiB plus form metadata.
 let resolving=method=="POST"&&path.strip_prefix("/r/").and_then(|s|s.strip_suffix("/pulls/resolve")).is_some_and(slug);
 let locks=lane==Lane::Lfs && path.split_once(".git/info/lfs/").is_some_and(|(_,tail)|tail.starts_with("locks"));
 let limit=match lane{Lane::Git=>GIT_LIMIT,Lane::Lfs if locks=>8192,Lane::Lfs=>LFS_LIMIT,Lane::Browser if resolving=>65536,Lane::Mcp|Lane::Browser=>32768,Lane::Events=>0};
 if length.is_some_and(|n|n>limit)||chunked&&length.is_some()||((chunked||length.unwrap_or(0)>0)&&matches!(method,"GET"|"HEAD"|"DELETE"))||expect&&length.unwrap_or(0)==0&&!chunked{return Err(fail())}
 if (matches!(lane,Lane::Mcp|Lane::Browser|Lane::Events)||locks)&&chunked||lane==Lane::Events&&method!="GET"{return Err(fail())}
 Ok(Request{method:method.into(),path:path.into(),lane,fields,length,chunked,expect})
}
fn spool(dir:&Path)->io::Result<File>{
 if !safe_dir(dir){return Err(fail())}let mut random=[0u8;16];File::open("/dev/urandom")?.read_exact(&mut random)?;
 let n=format!("rv-body-{}",random.iter().map(|b|format!("{b:02x}")).collect::<String>());let path=dir.join(n);
 let f=OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path)?;
 std::fs::remove_file(&path)?;Ok(f)
}
fn copy_n<R:Read,W:Write>(r:&mut R,w:&mut W,mut n:u64,t:Instant)->io::Result<()>{
 let mut b=[0u8;32768];while n>0{left(t)?;let cap=n.min(b.len() as u64)as usize;let got=r.read(&mut b[..cap])?;
 if got==0{return Err(fail())}w.write_all(&b[..got])?;n-=got as u64;}Ok(())
}
fn body<R:BufRead,W:Write>(r:&mut R,w:&mut W,q:&Request,t:Instant)->io::Result<u64>{
 if !q.chunked{let n=q.length.unwrap_or(0);copy_n(r,w,n,t)?;return Ok(n)}
 let limit=if q.lane==Lane::Lfs{LFS_LIMIT}else{GIT_LIMIT};
 let mut total=0u64;for _ in 0..16384{left(t)?;let l=line(r,16)?;let s=std::str::from_utf8(&l).map_err(|_|fail())?;
  if s.is_empty()||!s.bytes().all(|b|b.is_ascii_hexdigit()){return Err(fail())}let n=u64::from_str_radix(s,16).map_err(|_|fail())?;
  if n==0{if !line(r,2)?.is_empty(){return Err(fail())}return Ok(total)}
  total=total.checked_add(n).filter(|n|*n<=limit).ok_or_else(fail)?;copy_n(r,w,n,t)?;
  let mut crlf=[0u8;2];r.read_exact(&mut crlf)?;if crlf!=*b"\r\n"{return Err(fail())}
 }Err(fail())
}
fn wait_for_lfs(q: &Request, size: u64) -> bool {
    q.lane == Lane::Lfs && q.method == "PUT" && size != 0
}

// Stock Git LFS can probe an upload without credentials first. A large
// write to an already closed upstream socket would hide its 401 challenge
// behind an I/O error. Let the owner verify the request before streaming.
// The internal 100 is consumed here, never forwarded to the public client.
const LFS_CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
fn upload_decision(upstream: &mut impl Read, client: &mut impl Write) -> io::Result<bool> {
    let mut prefix = [0; LFS_CONTINUE.len()];
    upstream.read_exact(&mut prefix)?;
    if prefix == LFS_CONTINUE {
        return Ok(true);
    }
    if !prefix.starts_with(b"HTTP/1.1 ") || !matches!(prefix[9], b'4' | b'5')
        || !prefix[10..12].iter().all(u8::is_ascii_digit) || prefix[12] != b' ' {
        return Err(fail());
    }
    client.write_all(&prefix)?;
    Ok(false)
}
fn forwarded(q:&Request,c:&Config,n:u64)->io::Result<Vec<u8>>{
 let h=match q.lane{Lane::Git=>c.upstream.to_string(),Lane::Lfs=>"127.0.0.1".into(),_=>c.host.clone()};
 let mut out=format!("{} {} HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n",q.method,q.path).into_bytes();
 let mut field=|k:&str,v:&str|{out.extend_from_slice(k.as_bytes());out.extend_from_slice(b": ");out.extend_from_slice(v.as_bytes());out.extend_from_slice(b"\r\n");};
 if q.length.is_some()||q.chunked{field("Content-Length",&n.to_string())}
 if wait_for_lfs(q,n){field("Expect","100-continue")}
 for (k,v) in &q.fields{
  let allowed=match q.lane{Lane::Git=>matches!(k.as_str(),"authorization"|"content-type"|"git-protocol"|"accept"|"user-agent"),
   Lane::Lfs=>matches!(k.as_str(),"authorization"|"content-type"|"accept"|"user-agent"|"content-range"|"range"),
   Lane::Mcp=>matches!(k.as_str(),"authorization"|"content-type"|"accept"|"mcp-protocol-version"|"origin"),
   Lane::Events=>matches!(k.as_str(),"authorization"|"accept"|"origin"),
   Lane::Browser=>matches!(k.as_str(),"content-type"|"accept"|"cookie"|"origin"|"sec-fetch-site"|"sec-fetch-mode"|"sec-fetch-dest")};
  if allowed{for v in v{field(k,v)}}
 }
 match q.lane{Lane::Mcp|Lane::Browser|Lane::Events=>{let mut b=key(if q.lane==Lane::Mcp{&c.mcp}else{&c.browser})?;
 let val=std::str::from_utf8(&b).map_err(|_|fail())?;field("X-Rattle-Edge-Key",val);b.fill(0)},_=>{}}
 out.extend_from_slice(b"\r\n");Ok(out)
}
fn rejection(s:&mut TcpStream,code:u16){let _=s.set_write_timeout(Some(Duration::from_secs(2)));let _=s.write_all(format!("HTTP/1.1 {code} Refused\r\nConnection: close\r\nContent-Length: 0\r\nCache-Control: no-store\r\n\r\n").as_bytes());}
struct Timed<'a>{s:&'a TcpStream,end:Instant}
impl Read for Timed<'_>{fn read(&mut self,b:&mut [u8])->io::Result<usize>{self.s.set_read_timeout(Some(left(self.end)?.min(Duration::from_secs(5))))?;let mut r=self.s;r.read(b)}}
fn request(mut s:TcpStream,c:&Config){
 if s.peer_addr().ok().map(|a|a.ip())!=Some(c.peer.into()){rejection(&mut s,403);return}
 let _=s.set_read_timeout(Some(Duration::from_secs(5)));let _=s.set_write_timeout(Some(Duration::from_secs(5)));
 let mut r=BufReader::new(Timed{s:&s,end:Instant::now()+Duration::from_secs(8)});let q=match read_request(&mut r,&c.host){Ok(x)=>x,Err(_)=>{drop(r);rejection(&mut s,400);return}};
 r.get_mut().end=Instant::now()+Duration::from_secs(120);
 if q.expect{let mut w=&s;if w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err(){return}}
 let result=(||->io::Result<(File,u64)>{
  let mut f=spool(&c.spool)?;let n=body(&mut r,&mut f,&q,Instant::now()+Duration::from_secs(120))?;
  if !r.buffer().is_empty(){return Err(fail())}f.seek(SeekFrom::Start(0))?;Ok((f,n))
 })();
 drop(r);let (mut f,n)=match result{Ok(x)=>x,Err(_)=>{rejection(&mut s,400);return}};
 let mut h=match forwarded(&q,c,n){Ok(x)=>x,Err(_)=>{rejection(&mut s,503);return}};
 let mut u=match TcpStream::connect_timeout(&c.upstream.into(),Duration::from_secs(2)){Ok(x)=>x,Err(_)=>{rejection(&mut s,503);return}};
 let _=u.set_read_timeout(Some(Duration::from_secs(60)));let _=u.set_write_timeout(Some(Duration::from_secs(10)));
 let t=Instant::now()+Duration::from_secs(180);
 let sent=u.write_all(&h);h.fill(0);
 if sent.is_err(){rejection(&mut s,503);return}
 let forward=if wait_for_lfs(&q,n){
  match upload_decision(&mut u,&mut s){Ok(send)=>send,Err(_)=>{rejection(&mut s,503);return}}
 }else{true};
 if forward&&copy_n(&mut f,&mut u,n,t).is_err(){rejection(&mut s,503);return}
 drop(f);let _=u.shutdown(Shutdown::Write);
 // The pinned owner uses explicit lengths + Connection: close. Do not retry
 // after any upstream bytes have been sent: mutation outcome may be unknown.
 let mut b=[0u8;32768];let mut received=if forward{0u64}else{LFS_CONTINUE.len() as u64};
 loop{if left(t).is_err(){return}match u.read(&mut b){Ok(0)=>{if received==0{rejection(&mut s,503)}return},Ok(k)=>{received+=k as u64;if received>RETURN_LIMIT||s.write_all(&b[..k]).is_err(){return}},Err(_)=>{if received==0{rejection(&mut s,503)}return}}}
}
fn main(){
 let result=(||->io::Result<()>{let c=parse_config()?;if unsafe{geteuid()}==0{return Err(fail())}
 let mut a=key(&c.mcp)?;a.fill(0);let mut b=key(&c.browser)?;b.fill(0);
 let l=TcpListener::bind(c.bind)?;println!("LISTEN {}",l.local_addr()?);io::stdout().flush()?;
 for s in l.incoming(){request(s?,&c)}Ok(())})();
 if result.is_err(){eprintln!("Private edge refused");std::process::exit(1)}
}
#[cfg(test)]mod tests{
 use super::*;use std::io::Cursor;
 #[test]fn production_https_origin_is_exact(){
 let configured="git.example.org";
 let req=|h:&str,p:&str,o:&str,x:&str|read_request(&mut Cursor::new(format!("POST /repos/alpha/mcp HTTP/1.1\r\nHost: {h}\r\nX-Forwarded-Proto: {p}\r\nOrigin: {o}\r\n{x}\r\n")),configured);
 assert!(req(configured,"https","https://git.example.org","").is_ok());
 assert!(req(configured,"https","https://git.example.org","X-Forwarded-Host: git.example.org\r\n").is_ok());
 for (h,p,o,x) in [("bad.example.org","https","https://git.example.org",""),
  ("git.example.org:443","https","https://git.example.org",""),
  ("git.example.org","http","https://git.example.org",""),
  ("git.example.org","https","https://git.example.org:443",""),
  ("git.example.org","https","https://bad.example.org",""),
  ("git.example.org","https","https://git.example.org","X-Forwarded-Host: bad.example.org\r\n"),
  ("git.example.org","https","https://git.example.org","X-Rattle-Edge-Key: fake\r\n"),
  ("git.example.org","https","https://git.example.org","Origin: https://git.example.org\r\n")]{
  assert!(req(h,p,o,x).is_err());
 }
 }
 fn parse(s:&str)->io::Result<Request>{read_request(&mut Cursor::new(s),"git.example.invalid")}
 #[test]
 fn expanded_editor_form_limit_is_scoped_to_its_post_route(){
  let req=|path:&str,n:usize|parse(&format!("POST {path} HTTP/1.1\r\nHost: git.example.invalid\r\nX-Forwarded-Proto: https\r\nContent-Length: {n}\r\n\r\n"));
  let editor="/r/test-project/pulls/resolve";
  assert_eq!(req(editor,65536).unwrap().lane,Lane::Browser);
  assert!(req(editor,65537).is_err());
  for path in ["/r/demo/pulls/create","/r/demo/pulls/merge","/r/demo/pulls/resolve?a=b","/r/demo/pulls/resolve/","/r/a/b/pulls/resolve","/pulls/resolve","/repos/demo/mcp"]{
   assert!(req(path,32769).is_err(),"{path}");
  }
 }
 #[test]fn framing(){for h in ["Content-Length: 4\r\nTransfer-Encoding: chunked\r\n","Content-Length: 4\r\nContent-Length: 4\r\n","Host: duplicate\r\n","X-Rattle-Edge-Key: fake\r\n","Connection: X-Forwarded-Proto\r\n","Upgrade: x\r\n","Origin: https://bad.invalid\r\n","Content-Length: +4\r\n"]{assert!(parse(&format!("POST /git/test.git/git-receive-pack HTTP/1.1\r\nHost: git.example.invalid\r\nX-Forwarded-Proto: https\r\n{h}\r\n")).is_err(),"{h}")}
 assert!(parse("GET / HTTP/1.1\r\nHost: git.example.invalid\r\n\r\n").is_err());
 assert!(parse("GET /__rv_repository_maintenance_ready HTTP/1.1\r\nHost: git.example.invalid\r\nX-Forwarded-Proto: https\r\n\r\n").is_err());}
 #[test]
 fn lfs_probe_keeps_the_owners_original_challenge() {
    let mut client = Vec::new();
    let mut input = Cursor::new(b"HTTP/1.1 100 Continue\r\n\r\nremaining");
    assert!(upload_decision(&mut input, &mut client).unwrap());
    assert!(client.is_empty());
    assert_eq!(input.position(), 25);
    for status in ["401 Unauthorized", "403 Forbidden", "507 Insufficient Storage"] {
        let response = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        client.clear();
        let mut input = Cursor::new(response.as_bytes());
        assert!(!upload_decision(&mut input, &mut client).unwrap());
        input.read_to_end(&mut client).unwrap();
        assert_eq!(client, response.as_bytes());
    }
    for response in ["HTTP/1.1 100 Cont", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"] {
        assert!(upload_decision(&mut Cursor::new(response), &mut Vec::new()).is_err());
    }
 }
 #[test]fn only_public_assets_support_bodyless_head(){
 let req=|path:&str,h:&str|parse(&format!("HEAD {path} HTTP/1.1\r\nHost: git.example.invalid\r\nX-Forwarded-Proto: https\r\n{h}\r\n"));
 for p in ["/favicon.ico","/assets/forge-mark.svg","/assets/forge.css","/assets/forge-instrument-sans-regular.woff2","/assets/forge-instrument-sans-bold.woff2","/assets/forge-instrument-mono.woff2"] {let q=req(p,"").unwrap();assert_eq!(q.lane,Lane::Browser);assert_eq!(q.method,"HEAD");}
 for p in ["/","/repos/alpha/mcp","/git/alpha.git/info/refs","/favicon.ico?x","/assets/forge-mark.svg?x","/assets/forge.css?other","/r/alpha"]{assert!(req(p,"").is_err());}
 for h in ["Content-Length: 1\r\n","Transfer-Encoding: chunked\r\n"]{assert!(req("/assets/forge.css",h).is_err());}
 }
 #[test]fn chunks(){let q=parse("POST /git/test.git/git-receive-pack HTTP/1.1\r\nHost: git.example.invalid\r\nX-Forwarded-Proto: https\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
 let mut out=vec![];assert_eq!(body(&mut Cursor::new(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"),&mut out,&q,Instant::now()+Duration::from_secs(1)).unwrap(),5);assert_eq!(&out,b"abcde");
 for invalid in [b"3;a=1\r\nabc\r\n0\r\n\r\n".as_slice(),b"2\r\na\r\n0\r\n\r\n",b"0\r\nX-Foo: bar\r\n\r\n",b"FFFFFFFFFF\r\n"]{assert!(body(&mut Cursor::new(invalid),&mut vec![],&q,Instant::now()+Duration::from_secs(1)).is_err())}}
}
