// SPDX-License-Identifier: MIT
//! Isolated, one-main QA HTTP fixture. Never ship this handler: no accounts,
//! authentication, production gate, recovery journal, or chunked requests.
//! Business-layer object handling is the exact native rv-large library.
use rv_large::{LargeRepo,repo::{hex,oid},files};
use std::{
 env,fs::{self,File},io::{self,BufRead,BufReader,Read,Write,Seek},net::{TcpListener,TcpStream},
 path::Path,time::{Duration,Instant},
};
fn bad()->io::Error{io::ErrorKind::InvalidData.into()}
fn pkt(payload:&[u8])->Vec<u8>{let mut out=format!("{:04x}",payload.len()+4).into_bytes();out.extend(payload);out}
fn packet(r:&mut impl Read)->io::Result<Option<Vec<u8>>>{
 let mut h=[0;4];r.read_exact(&mut h)?;
 let n=usize::from_str_radix(std::str::from_utf8(&h).map_err(|_|bad())?,16).map_err(|_|bad())?;
 if n==0{return Ok(None)}
 if !(4..=8192).contains(&n){return Err(bad());}
 let mut b=vec![0;n-4];r.read_exact(&mut b)?;Ok(Some(b))
}
fn response(stream:&mut TcpStream,code:u16,kind:&str,n:usize)->io::Result<()>{
 write!(stream,"HTTP/1.1 {code} {}\r\nContent-Type: {kind}\r\nContent-Length: {n}\r\nConnection: close\r\nCache-Control: no-cache\r\n\r\n",if code==200{"OK"}else{"Rejected"})
}
fn reply(stream:&mut TcpStream,kind:&str,b:&[u8])->io::Result<()>{
 response(stream,200,kind,b.len())?;stream.write_all(b)
}

fn serve(stream:&mut TcpStream,path:&Path,marker:&[u8])->io::Result<()>{
 stream.set_read_timeout(Some(Duration::from_secs(30)))?;stream.set_write_timeout(Some(Duration::from_secs(40)))?;
 let input=stream.try_clone()?;let mut r=BufReader::new(input);
 let mut line=String::new();r.read_line(&mut line)?;
 if line.len()>4096{return Err(bad());}
 let mut fields=line.trim().split_ascii_whitespace();
 let method=fields.next().ok_or_else(bad)?.to_owned();let route=fields.next().ok_or_else(bad)?.to_owned();
 if fields.next()!=Some("HTTP/1.1")||fields.next().is_some(){return Err(bad());}
 let mut size=None;
 for _ in 0..64{
  line.clear();if r.read_line(&mut line)?==0||line.len()>8192{return Err(bad());}
  if line=="\r\n"{break}
  if let Some((key,value))=line.split_once(':'){
   if key.eq_ignore_ascii_case("content-length"){
    if size.replace(value.trim().parse::<usize>().map_err(|_|bad())?).is_some(){return Err(bad());}
   }
   if key.eq_ignore_ascii_case("transfer-encoding")||key.eq_ignore_ascii_case("content-encoding"){return Err(bad());}
  }else{return Err(bad());}
 }
 let open=||LargeRepo::registered(File::open(path)?,marker);
 let repo=open()?;let until=Instant::now()+Duration::from_secs(140);
 let snapshot=repo.snapshot(until)?;
 let old=snapshot.heads.get("main").copied();
 if method=="GET"&&matches!(route.as_str(),"/r.git/info/refs?service=git-receive-pack"|"/r.git/info/refs?service=git-upload-pack"){
  let receive=route.ends_with("receive-pack");
  let service=if receive{"git-receive-pack"}else{"git-upload-pack"};
  let mut out=pkt(format!("# service={service}\n").as_bytes());out.extend(b"0000");
  if receive{
   let id=old.unwrap_or([0;20]);let name=if old.is_some(){"refs/heads/main"}else{"capabilities^{}"};
   out.extend(pkt(format!("{} {name}\0report-status ofs-delta agent=rv-native-qa/1\n",hex(&id)).as_bytes()));
  }else if let Some(tip)=old{
   out.extend(pkt(format!("{} HEAD\0symref=HEAD:refs/heads/main ofs-delta agent=rv-native-qa/1\n",hex(&tip)).as_bytes()));
   out.extend(pkt(format!("{} refs/heads/main\n",hex(&tip)).as_bytes()));
  }
  out.extend(b"0000");
  return reply(stream,&format!("application/x-{service}-advertisement"),&out);
 }
 if method!="POST"{return Err(bad());}
 let count=size.ok_or_else(bad)?;
 if count>40*1024*1024+4096||count==0{return Err(bad());}
 let mut request=r.take(count as u64);
 if route=="/r.git/git-receive-pack"{
  let row=packet(&mut request)?.ok_or_else(bad)?;
  let text=row.split(|&v|v==0).next().ok_or_else(bad)?;
  let refs:Vec<_>=text.split(|&v|v==b' ').collect();
  if refs.len()!=3||refs[2]!=b"refs/heads/main"&&refs[2]!=b"refs/heads/main\n"{return Err(bad());}
  let source=if refs[0]==b"0000000000000000000000000000000000000000"{None}else{Some(oid(refs[0])?)};
  if source!=old{return Err(bad());}let target=oid(refs[1])?;
  if packet(&mut request)?.is_some(){return Err(bad());}
  let mut spool=repo.scratch()?;
  io::copy(&mut request,&mut spool)?;if request.limit()!=0{return Err(bad());}
  let prepared=repo.prepare_push("main",old,target,&spool,0,until)?;
  prepared.install(&open()?,marker,until,||true)?;
  // TEST ONLY publication, same single server thread and private generated
  // fixture; not the production journal/ACL/staged CAS.
  let root=File::open(path)?;let mid=files::mount(&root)?;
  let heads=files::directory(&files::directory(&root,"refs",mid)?,"heads",mid)?;
  if open()?.snapshot(until)?.heads.get("main").copied()!=old{return Err(bad());}
  files::write_once(&heads,"main.lock",mid,format!("{}\n",hex(&target)).as_bytes())?;
  files::rename(&heads,"main.lock","main",old.is_none())?;heads.sync_all()?;
  let mut report=pkt(b"unpack ok\n");report.extend(pkt(b"ok refs/heads/main\n"));report.extend(b"0000");
  return reply(stream,"application/x-git-receive-pack-result",&report)
 }
 if route=="/r.git/git-upload-pack"{
  let tip=old.ok_or_else(bad)?;
  let mut wants=0;let mut done=false;
  while request.limit()!=0{
   if let Some(row)=packet(&mut request)?{
    if row==b"done\n"{done=true;continue}
    if row.starts_with(b"want ")&&row.len()>=45&&oid(&row[5..45])?==tip{wants+=1;continue}
    return Err(bad());
   }
  }
  if wants==0||!done{return Err(bad());}
  let (mut f,n)=repo.export(&["refs/heads/main".to_owned()],until)?;
  response(stream,200,"application/x-git-upload-pack-result",8+n)?;
  stream.write_all(b"0008NAK\n")?;
  f.rewind()?;
  if io::copy(&mut f,stream)?!=n as u64{return Err(bad());}
  return Ok(())
 }
 Err(bad())
}
fn main()->io::Result<()>{
 let path=env::args().nth(1).ok_or_else(bad)?;
 let path=Path::new(&path);
 if !path.components().any(|c|c.as_os_str().to_string_lossy().starts_with("rv-large-native-qa.")){return Err(io::ErrorKind::PermissionDenied.into());}
 let marker=fs::read(path.join(".rv-forge-registration"))?;
 LargeRepo::registered(File::open(path)?,&marker)?;
 let listener=TcpListener::bind(("127.0.0.1",0))?;
 println!("{}",listener.local_addr()?.port());io::stdout().flush()?;
 for incoming in listener.incoming(){let mut s=incoming?;if let Err(e)=serve(&mut s,path,&marker){eprintln!("QA request refused: {}",e.kind());let _=response(&mut s,400,"text/plain",0);}}
 Ok(())
}
