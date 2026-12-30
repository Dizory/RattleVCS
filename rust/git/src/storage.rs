// SPDX-License-Identifier: MIT
//! Private marked fixture snapshot. Query strings never become OS paths.
use super::{branch_policy,graph_links,named_refs,oid,packed_refs,zlib};
mod packed_storage;
pub(crate) mod merge;
#[path="storage/search.rs"]
pub mod search;
pub mod commit;
pub mod file_history;
pub mod snapshot;
pub use packed_storage::Catalogue;
use std::fs::{self,File,OpenOptions};
use std::io::{self,Read};
use std::os::unix::{fs::{MetadataExt,OpenOptionsExt},io::AsRawFd};
use std::time::{Duration,Instant};

unsafe extern "C" { fn geteuid()->u32; }

// Linux AArch64 intentionally follows the historical ARM open-flag ABI.
#[cfg(target_arch="x86_64")]
const RD:i32=0o400000|0o4000|0o2000000;
#[cfg(target_arch="aarch64")]
const RD:i32=0o100000|0o4000|0o2000000;
#[cfg(target_arch="x86_64")]
const DIR:i32=0o200000;
#[cfg(target_arch="aarch64")]
const DIR:i32=0o40000;
const HEAD:&[u8]=b"ref: refs/heads/main\n";
const CONFIG:&[u8]=b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n";
const PACKED:usize=1024*1024;
use crate::ordinary_limits::{body_limit, canonical_limit, LOOSE_BYTES, PREVIEW_BYTES, TREE_ENTRIES};
const READ_TOTAL:usize=16*1024*1024;
const MAX_PATH:usize=4094;
const MAX_PARTS:usize=64;
const MAX_COMMITS:usize=20;
const MAX_ENTRIES:usize=TREE_ENTRIES;
const MAX_REF_FILES:usize=1280;
const MAX_LISTING:usize=256*1024;

fn anchored(f:&File,name:&str)->String{format!("/proc/self/fd/{}/{}",f.as_raw_fd(),name)}

fn mount(f:&File)->Option<u64>{
 let mut input=String::new();
 File::open(format!("/proc/self/fdinfo/{}",f.as_raw_fd())).ok()?.take(4096).read_to_string(&mut input).ok()?;
 for line in input.lines(){if let Some(v)=line.strip_prefix("mnt_id:"){return v.trim().parse::<u64>().ok()}}
 None
}
fn owner(f:&File,mid:u64)->Option<std::fs::Metadata>{
 let m=f.metadata().ok()?;
 if m.uid()!=unsafe{geteuid()}||m.mode()&0o022!=0||mount(f)?!=mid{return None}
 if !(m.is_dir()||m.is_file()&&m.nlink()==1){return None}
 Some(m)
}
fn dir_path(path:&str)->Option<File>{
 let f=OpenOptions::new().read(true).custom_flags(RD|DIR).open(path).ok()?;
 let m=owner(&f,mount(&f)?)?;
 m.is_dir().then_some(f)
}
fn root_dir(p:&str)->Option<File>{dir_path(p)}
fn dir_at(f:&File,name:&str,mid:u64)->Option<File>{
 let fd=dir_path(&anchored(f,name))?;
 owner(&fd,mid)?;
 Some(fd)
}
fn same(a:&File,b:&File)->Option<bool>{
 let x=a.metadata().ok()?;let y=b.metadata().ok()?;
 Some((x.dev(),x.ino())==(y.dev(),y.ino())&&mount(a)?==mount(b)?)
}
fn read(f:&File,cap:usize,mid:u64)->Option<Vec<u8>>{
 let m=owner(f,mid)?;
 if !m.is_file()||m.len()>cap as u64{return None}
 let mut data=Vec::new();
 f.take((cap+1) as u64).read_to_end(&mut data).ok()?;
 let fresh=owner(f,mid)?;
 (data.len()<=cap&&data.len() as u64==m.len()&&m.len()==fresh.len()
   && m.mtime()==fresh.mtime()&&m.mtime_nsec()==fresh.mtime_nsec()).then_some(data)
}
fn file_at(f:&File,name:&str)->io::Result<File>{OpenOptions::new().read(true).custom_flags(RD).open(anchored(f,name))}
fn get(f:&File,name:&str,cap:usize,mid:u64)->Option<Vec<u8>>{read(&file_at(f,name).ok()?,cap,mid)}
fn optional(f:&File,name:&str,cap:usize,mid:u64)->Option<Option<Vec<u8>>>{
 match file_at(f,name){
  Ok(file)=>Some(Some(read(&file,cap,mid)?)),
  Err(e) if e.kind()==io::ErrorKind::NotFound=>Some(None),
  _=>None,
 }
}

type Rows=Vec<(String,String)>;
type BranchBytes=Vec<(Vec<u8>,Vec<u8>)>;
struct Refs{rows:BranchBytes,dirs:Vec<Vec<u8>>,locks:Vec<Vec<u8>>,seen:usize}
fn visit(dir:&File,prefix:&str,state:&mut Refs,mid:u64,until:Instant)->Option<()>{
 if Instant::now()>=until{return None}
 for entry in fs::read_dir(anchored(dir,".")).ok()?{
  if Instant::now()>=until||state.seen>=MAX_REF_FILES{return None}
  state.seen+=1;
  let entry=entry.ok()?;
  let raw=entry.file_name().into_string().ok()?;
  if raw.len()>69||raw.is_empty()||raw.contains('/')||raw=="."||raw==".."{return None}
  let rooted=if prefix.is_empty(){raw.clone()}else{format!("{}/{}",prefix,raw)};
  let child=file_at(dir,&raw).ok()?;
  let info=owner(&child,mid)?;
  if let Some(lock)=rooted.strip_suffix(".lock"){
   if !branch_policy::good_short(lock.as_bytes())||!info.is_file()||info.len()>41{return None}
   state.locks.push(lock.as_bytes().to_vec());
   continue;
  }
  if !branch_policy::good_short(rooted.as_bytes()){return None}
  if info.is_dir(){
   if rooted.len()+2>192||rooted.bytes().filter(|&c|c==b'/').count()>=7{return None}
   state.dirs.push(rooted.as_bytes().to_vec());
   visit(&child,&rooted,state,mid,until)?;
  }else{
   let raw=read(&child,41,mid)?;
   if raw.len()!=41||raw[40]!=b'\n'||!super::hex_id(&raw[..40])||state.rows.len()>=128{return None}
   state.rows.push((rooted.as_bytes().to_vec(),raw[..40].to_vec()));
  }
 }
 Some(())
}
fn packed(raw:&[u8])->Option<BranchBytes>{
 let decoded=packed_refs::parse(raw)?;
 if decoded.first()!=Some(&b'+'){return None}
 let mut result=Vec::new();
 for line in decoded[1..].split(|b|*b==b'\n'){
  if line.is_empty(){continue;}
  if line.len()<42||line[40]!=b' '||result.len()>=128{return None}
  result.push((line[41..].to_vec(),line[..40].to_vec()));
 }
 Some(result)
}
fn count(out:&mut Vec<u8>,value:usize)->Option<()>{
 if value>1280{return None;}
 out.extend_from_slice(&(value as u16).to_be_bytes());Some(())
}
fn name(out:&mut Vec<u8>,value:&[u8])->Option<()>{
 count(out,value.len())?;out.extend_from_slice(value);Some(())
}

pub struct Repo{root:File,heads:File,objects:File,mid:u64}
impl Repo{
 pub fn registered(root:File,registration:&[u8])->Option<Self>{
  let mid=mount(&root)?;
  if get(&root,"HEAD",64,mid)?!=HEAD||get(&root,"config",256,mid)?!=CONFIG||
     get(&root,".rv-forge-registration",128,mid)?!=registration{return None}
  let refs=dir_at(&root,"refs",mid)?;let heads=dir_at(&refs,"heads",mid)?;
  let objects=dir_at(&root,"objects",mid)?;
  Some(Self{root,heads,objects,mid})
 }
 pub fn same_registered(&self,current:&Self)->Option<()>{
  (same(&self.root,&current.root)?&&same(&self.heads,&current.heads)?&&same(&self.objects,&current.objects)?).then_some(())
 }
 pub fn archive_tip(&self,pin:crate::ArchivedBranch)->Option<String>{
  use crate::ordinary_limits::{branch_archive_ordinal, BRANCH_ARCHIVE_DIRECTORY, BRANCH_ARCHIVE_NAMESPACE};
  let name=format!("{:04}",pin.ordinal);
  if branch_archive_ordinal(&name)!=Some(pin.ordinal){return None}
  let refs=dir_at(&self.root,"refs",self.mid)?;
  let namespace=dir_at(&refs,BRANCH_ARCHIVE_NAMESPACE,self.mid)?;
  let directory=dir_at(&namespace,BRANCH_ARCHIVE_DIRECTORY,self.mid)?;
  let directory_meta=owner(&directory,self.mid)?;
  if (directory_meta.dev(),directory_meta.ino())!=pin.directory{return None}
  let file=file_at(&directory,&name).ok()?;
  let file_meta=owner(&file,self.mid)?;
  if !file_meta.is_file()||file_meta.nlink()!=1||(file_meta.dev(),file_meta.ino())!=pin.inode{return None}
  let tip=crate::merge_hex(pin.tip);
  (read(&file,41,self.mid)?==format!("{tip}\n").as_bytes()).then_some(tip)
 }
 pub fn refs(&self,until:Instant)->Option<Rows>{
  let mut state=Refs{rows:Vec::new(),dirs:Vec::new(),locks:Vec::new(),seen:0};
  visit(&self.heads,"",&mut state,self.mid,until)?;
  let mut from_pack=optional(&self.root,"packed-refs",PACKED,self.mid)?.map_or(Some(Vec::new()),|raw|packed(&raw))?;
  from_pack.sort_unstable();state.rows.sort_unstable();state.dirs.sort_unstable();state.locks.sort_unstable();
  let mut frame=Vec::new();
  for n in [from_pack.len(),state.rows.len(),state.dirs.len(),state.locks.len()]{count(&mut frame,n)?;}
  for rows in [&from_pack,&state.rows]{for (key,value) in rows{name(&mut frame,key)?;frame.extend_from_slice(value);}}
  for names in [&state.dirs,&state.locks]{for key in names{name(&mut frame,key)?;}}
  if frame.len()>272*1024||Instant::now()>=until{return None}
  named_refs::exposed_branch_rows(&frame)
 }
 fn object(&self,id:&str,kind:&[u8],total:&mut usize,until:Instant,packed:Option<&Catalogue>)->Option<Vec<u8>>{
  self.object_with_budget(id,kind,total,until,packed,READ_TOTAL)
 }
 fn object_with_budget(&self,id:&str,kind:&[u8],total:&mut usize,until:Instant,packed:Option<&Catalogue>,limit:usize)->Option<Vec<u8>>{
  if !super::hex_id(id.as_bytes())||Instant::now()>=until{return None}
  let from_pack=|n:&mut usize|->Option<Vec<u8>>{
   let raw=packed?.object(id,kind,until)?;
   *n=n.checked_add(raw.len())?;
   (*n<=limit).then_some(raw)
  };
  // Fall back only on ENOENT. A malformed, redirected, unreadable or
  // unexpected loose entry is never silently bypassed.
  let dir=match OpenOptions::new().read(true).custom_flags(RD|DIR).open(anchored(&self.objects,&id[..2])){
   Ok(f)=>{let m=owner(&f,self.mid)?;if !m.is_dir(){return None}f},
   Err(e) if e.kind()==io::ErrorKind::NotFound=>return from_pack(total),
   _=>return None,
  };
  let loose=match file_at(&dir,&id[2..]){
   Ok(f)=>f,Err(e) if e.kind()==io::ErrorKind::NotFound=>return from_pack(total),_=>return None,
  };
  let raw=read(&loose,LOOSE_BYTES,self.mid)?;
  *total=total.checked_add(raw.len())?;
  if *total>limit{return None}
  let data=zlib::decode_bounded(&raw,canonical_limit(kind))?;
  *total=total.checked_add(data.len())?;
  if *total>limit||hex(&oid::digest_bytes(&data)?)!=id{return None}
  let i=data.iter().position(|&b|b==0)?;
  let hdr=&data[..i];let body=&data[i+1..];
  if hdr.len()<=kind.len()+1||!hdr.starts_with(kind)||hdr[kind.len()]!=b' '||body.len()>body_limit(kind){return None}
  let size=&hdr[kind.len()+1..];
  if size.len()>7||size.len()>1&&size[0]==b'0'||!size.iter().all(|b|b.is_ascii_digit()){return None}
  if std::str::from_utf8(size).ok()?.parse::<usize>().ok()?!=body.len(){return None}
  Some(body.to_vec())
 }

 fn native_tree(&self,id:&str,total:&mut usize,until:Instant,packed:Option<&Catalogue>)->Option<Vec<TreeEntry>>{
  let raw=self.object(id,b"tree",total,until,packed)?;
  let mut cmd=b"T".to_vec();cmd.extend_from_slice(&raw);
  let row=graph_links::packet(&cmd)?;
  if row.len()<5||row[0]!=b'+'{return None;}
  let count=u32::from_be_bytes([row[1],row[2],row[3],row[4]]) as usize;
  if count>MAX_ENTRIES{return None}
  let mut entries=Vec::new();let mut p=5;
  for _ in 0..count {
   if row.len()-p<2{return None}
   let mode=row[p];let n=row[p+1] as usize;p+=2;
   if row.len()-p<n+20||mode>2{return None}
   let label=row[p..p+n].to_vec();p+=n;
   let id=hex(&row[p..p+20]);p+=20;
   entries.push(TreeEntry{label,id,dir:mode==0,executable:mode==2});
  }
  (p==row.len()).then_some(entries)
 }

 pub fn tree(&self,rows:&Rows,spec:&Browse,until:Instant,packed:Option<&Catalogue>)->Option<String>{
  let tip=rows.iter().find(|(name,_)|name==&spec.branch).map(|(_,id)|id.as_str());
  if spec.tip.is_some()&&spec.tip.as_deref()!=tip{return None}
  let mut history=String::from("[");
  let mut res=String::from("{\"path\":");
  super::json::escape(&mut res,&spec.path);
  res.push_str(",\"entries\":[");
  let mut omitted=false;
  if let Some(id)=tip{
   let mut prev=Some(id.to_string());let mut seen=Vec::new();let mut tree=String::new();let mut total=0;
   // Match .29's metadata integrity policy: even a tree query checks up to
   // twenty first-parent commits. Do not expose commit text in this slice.
   for i in 0..MAX_COMMITS{
    let value=match prev.take(){Some(v)=>v,None=>break};
    if seen.contains(&value){return None}
    let current=commit::parse(&self.object(&value,b"commit",&mut total,until,packed)?)?;
    if spec.history{
     let subj=current.subject;
     if i!=0{history.push(',');}history.push_str("{\"oid\":");super::json::escape(&mut history,&value);
     history.push_str(",\"subject\":");super::json::escape(&mut history,&subj);history.push('}');
    }
    if i==0{tree=current.tree;}
    prev=current.parents.into_iter().next();
    seen.push(value);
   }
   if !spec.path.is_empty(){
    let mut parts=spec.path.split('/').peekable();
    while let Some(component)=parts.next(){
     let nodes=self.native_tree(&tree,&mut total,until,packed)?;
     let selected=nodes.iter().find(|node|node.label.as_slice()==component.as_bytes())?;
     if spec.file&&parts.peek().is_none(){
      if selected.dir{return None}
      let blob=self.object(&selected.id,b"blob",&mut total,until,packed)?;
      let mut out=String::from("{\"path\":");super::json::escape(&mut out,&spec.path);
      let large=blob.len()>PREVIEW_BYTES;
      let preview=if large{None}else{std::str::from_utf8(&blob).ok().filter(|v|
       !v.bytes().any(|b|b<32&&!matches!(b,9|10|13)||b==127))};
      out.push_str(",\"text\":");
      if let Some(v)=preview{super::json::escape(&mut out,v)}else{out.push_str("null");}
      out.push_str(if preview.is_none()&&!large{",\"binary\":true"}else{",\"binary\":false"});
      out.push_str(if large{",\"preview_limited\":true"}else{",\"preview_limited\":false"});
      out.push_str(",\"tip\":");super::json::escape(&mut out,id);out.push('}');
      return (Instant::now()<until).then_some(out)
     }
     if !selected.dir{return None}tree=selected.id.clone();
    }
   }
   let nodes=self.native_tree(&tree,&mut total,until,packed)?;
   if spec.history{
    history.push(']');let mut out=String::from("{\"tip\":");super::json::escape(&mut out,id);
    out.push_str(",\"bounded_first_parent\":true,\"commits\":");out.push_str(&history);out.push('}');return (Instant::now()<until).then_some(out)
   }
   let depth=if spec.path.is_empty(){0}else{spec.path.split('/').count()};
   let mut room=MAX_LISTING;let mut comma=false;
   for node in &nodes{
    let label=match std::str::from_utf8(&node.label){Ok(s)=>s,Err(_)=>{omitted=true;continue}};
    let path=if spec.path.is_empty(){label.to_string()}else{format!("{}/{}",spec.path,label)};
    if depth>=MAX_PARTS||path.len()>MAX_PATH{omitted=true;continue}
    if path.len()>room{omitted=true;break}
    room-=path.len();
    if comma{res.push(',');}comma=true;
    res.push_str("{\"name\":");super::json::escape(&mut res,label);
    res.push_str(if node.dir{",\"kind\":\"tree\",\"path\":"}else{",\"kind\":\"blob\",\"path\":"});
    super::json::escape(&mut res,&path);res.push('}');
   }
  }else if spec.branch!="main"||!spec.path.is_empty(){return None}
  if spec.history&&tip.is_none(){return Some("{\"tip\":null,\"bounded_first_parent\":true,\"commits\":[]}".to_string())}
  res.push_str(if omitted{"],\"entries_omitted\":true,\"tip\":"}else{"],\"entries_omitted\":false,\"tip\":"});
  if let Some(id)=tip{super::json::escape(&mut res,id);}else{res.push_str("null");}
  res.push('}');
  (Instant::now()<until).then_some(res)
 }
}

struct TreeEntry{label:Vec<u8>,id:String,dir:bool,executable:bool}
fn hex(oid:&[u8])->String{
 let mut out=String::new();
 let h=b"0123456789abcdef";
 for &b in oid{out.push(h[(b>>4) as usize] as char);out.push(h[(b&15) as usize] as char);}
 out
}

pub struct Browse{branch:String,path:String,tip:Option<String>,file:bool,history:bool}
impl Browse{
 pub fn new(branch:String,path:String,tip:Option<String>,file:bool,history:bool)->Option<Self>{
  if !branch_policy::good_short(branch.as_bytes())||path.len()>MAX_PATH{return None}
  if !path.is_empty()&&(path.split('/').count()>MAX_PARTS||path.split('/').any(|x|!graph_links::name_ok(x.as_bytes()))){return None}
  if let Some(t)=&tip {
   // .29 validates the 40 lowercase hex shape; expected all-zero will
   // follow the normal stale/unavailable path rather than select an object.
   if t.len()!=40||!t.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return None}
  }
  if file&&path.is_empty()||history&&!path.is_empty(){return None} Some(Self{branch,path,tip,file,history})
 }
}
pub fn budget()->Instant{Instant::now()+Duration::from_secs(4)}

pub fn json_branches(rows:&Rows)->String{
 let mut text=String::from("{\"branches\":{");
 let mut comma=false;
 for (branch,id) in rows{
  if comma{text.push(',');}comma=true;
  super::json::escape(&mut text,branch);text.push(':');super::json::escape(&mut text,id);
 }
 text.push_str("},\"default\":\"main\"}");
 text
}

pub(crate) mod pr;
