// SPDX-License-Identifier: MIT
//! QA-only socket wrapper for the actual native LargeReadGate upload lane.
//! Bounded loopback, genuine scoped PAT. No receive-pack, no ordinary owner.
use rv_owner_custody::LargeAdmission;
use rv_owner_large_bridge::{ClassicReadOnly,wire::UploadReply};
use rv_large::{LargeRepo,repo::Snapshot};
use std::{env,io::{self,BufRead,BufReader,Read,Write},net::{TcpListener,TcpStream},path::Path,time::{Duration,Instant}};
fn bad()->io::Error{io::ErrorKind::InvalidData.into()}
fn basic(s:&str)->io::Result<(Vec<u8>,Vec<u8>)>{
 let s=s.strip_prefix("Basic ").ok_or_else(bad)?.as_bytes();
 if s.len()>256||s.len()%4!=0{return Err(bad());}
 let mut bytes=Vec::new();
 let val=|v:u8|match v{b'A'..=b'Z'=>Some(v-b'A'),b'a'..=b'z'=>Some(v-b'a'+26),b'0'..=b'9'=>Some(v-b'0'+52),b'+'=>Some(62),b'/'=>Some(63),_=>None};
 for (i,p) in s.chunks_exact(4).enumerate(){
  let a=val(p[0]).ok_or_else(bad)?;let b=val(p[1]).ok_or_else(bad)?;
  bytes.push(a<<2|b>>4);
  if p[2]==b'='{
   if p[3]!=b'='||b&15!=0||(i+1)*4!=s.len(){return Err(bad())}break
  }
  let c=val(p[2]).ok_or_else(bad)?;bytes.push(b<<4|c>>2);
  if p[3]==b'='{
   if c&3!=0||(i+1)*4!=s.len(){return Err(bad())}break
  }
  bytes.push(c<<6|val(p[3]).ok_or_else(bad)?);
 }
 let at=bytes.iter().position(|&b|b==b':').ok_or_else(bad)?;
 if bytes[at+1..].contains(&b':'){return Err(bad());}
 Ok((bytes[..at].to_vec(),bytes[at+1..].to_vec()))
}
fn header(stream:&mut TcpStream,code:u16,kind:&str,n:usize)->io::Result<()>{
 write!(stream,"HTTP/1.1 {code} {}\r\nContent-Type: {kind}\r\nContent-Length: {n}\r\nConnection: close\r\nCache-Control: no-cache\r\n\r\n",if code==200{"OK"}else{"Rejected"})
}
fn request(stream:&mut TcpStream,owner:&LargeAdmission,bridge:&ClassicReadOnly,pinned:&Snapshot)->io::Result<()>{
 stream.set_read_timeout(Some(Duration::from_secs(30)))?;stream.set_write_timeout(Some(Duration::from_secs(40)))?;
 let mut reader=BufReader::new(stream.try_clone()?);
 let mut line=String::new();reader.read_line(&mut line)?;
 if line.len()>4096{return Err(bad());}
 let mut fields=line.trim().split_ascii_whitespace();
 let method=fields.next().ok_or_else(bad)?.to_owned();let route=fields.next().ok_or_else(bad)?.to_owned();
 if fields.next()!=Some("HTTP/1.1")||fields.next().is_some(){return Err(bad());}
 let mut auth=None;let mut size=None;let mut protocol=None;let mut end=false;
 for _ in 0..64{
  line.clear();if reader.read_line(&mut line)?==0||line.len()>8192{return Err(bad());}
  if line=="\r\n"{end=true;break}
  let (k,v)=line.split_once(':').ok_or_else(bad)?;
  if k.eq_ignore_ascii_case("authorization"){if auth.replace(basic(v.trim())?).is_some(){return Err(bad());}}
  if k.eq_ignore_ascii_case("content-length"){if size.replace(v.trim().parse::<usize>().map_err(|_|bad())?).is_some(){return Err(bad());}}
  if k.eq_ignore_ascii_case("git-protocol"){if protocol.replace(v.trim().to_owned()).is_some(){return Err(bad());}}
  if k.eq_ignore_ascii_case("transfer-encoding")||k.eq_ignore_ascii_case("content-encoding"){return Err(bad());}
 }
 if !end{return Err(bad());}
 let (user,pat)=auth.ok_or(io::ErrorKind::PermissionDenied)?;
 let gate=owner.enter_read()?;let until=Instant::now()+Duration::from_secs(120);
 if method=="GET"&&route==format!("/git/{}.git/info/refs?service=git-upload-pack",owner.slug()){
  let response=bridge.upload_advertisement(&gate,&user,&pat,pinned,protocol.as_deref()==Some("version=1"),until)?;
  header(stream,200,"application/x-git-upload-pack-advertisement",response.len())?;
  stream.write_all(&response)?;
 }else if method=="POST"&&route==format!("/git/{}.git/git-upload-pack",owner.slug()){
  let n=size.ok_or_else(bad)?;
  if n==0||n>256*1024{return Err(bad());}
  let mut body=vec![0;n];reader.read_exact(&mut body)?;
  match bridge.upload(&gate,&user,&pat,pinned,&body,until)?{
   UploadReply::Continue{packet}=>{
    header(stream,200,"application/x-git-upload-pack-result",packet.len())?;stream.write_all(&packet)?;
   },
   UploadReply::Pack{prefix,mut file,size}=>{
    // Retain gate through response for the test. Production route can drop
    // after preparation of the entirely verified anonymous spool.
    header(stream,200,"application/x-git-upload-pack-result",prefix.len()+size)?;
    stream.write_all(&prefix)?;
    if io::copy(&mut file,stream)?!=size as u64{return Err(bad());}
   }
  }
 }else{return Err(io::ErrorKind::PermissionDenied.into());}
 Ok(())
}
fn main()->io::Result<()>{
 let a:Vec<_>=env::args().skip(1).collect();let p=Path::new(a.first().ok_or_else(bad)?);
 let slug=a.get(1).ok_or_else(bad)?;
 if p.parent()!=Some(Path::new("/tmp"))||!p.file_name().unwrap().to_string_lossy().starts_with("rv-large-owner-"){return Err(io::ErrorKind::PermissionDenied.into());}
 let owner=LargeAdmission::cold_large_registry(&p.join("fixture/original"),&p.join("fixture/copy"),&p.join("state"),&p.join("control"),slug,Instant::now()+Duration::from_secs(60))?;
 let gate=owner.enter_read()?;
 let bridge=ClassicReadOnly::from_owner(&gate,Instant::now()+Duration::from_secs(30))?;
 let pinned=LargeRepo::registered(gate.repo()?,gate.registration())?.snapshot(Instant::now()+Duration::from_secs(30))?;
 drop(gate);
 let listener=TcpListener::bind(("127.0.0.1",0))?;
 println!("{}",listener.local_addr()?.port());io::stdout().flush()?;
 for incoming in listener.incoming(){let mut s=incoming?;if request(&mut s,&owner,&bridge,&pinned).is_err(){let _=header(&mut s,403,"text/plain",0);}}
 Ok(())
}
