// SPDX-License-Identifier: MIT
//! Ordinary SHA-1 Git storage pilot. Rattle verifies incoming zlib members.
//! Linux anonymous files and established libz/OpenSSL handle bounded
//! interoperable loose framing, hash witnesses and PACK streaming.
use crate::{core,files::{self,bad,Stamp},Oid};
use std::{collections::BTreeMap,ffi::{c_char,c_int,c_uint,c_ulong,c_void},fs::File,
 io::{self,Seek,Write},os::{fd::{AsRawFd,FromRawFd},unix::fs::{FileExt,MetadataExt,PermissionsExt}},
 time::Instant};

pub const CHUNK:usize=64*1024;
pub const BLOB:usize=32*1024*1024;
pub const METADATA:usize=256*1024;
pub const COMPRESSED:usize=33*1024*1024;
pub const IN_WIRE:usize=40*1024*1024;
pub const OUT_WIRE:usize=57*1024*1024;
pub const GRAPH:usize=56*1024*1024;
pub const COUNT:usize=128;
pub const RETAINED:u64=96*1024*1024;
const RAW_IN:usize=48*1024*1024;
const HEAD:usize=32;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Kind{Commit=1,Tree=2,Blob=3}
impl Kind{
 pub fn name(self)->&'static str{match self{Self::Commit=>"commit",Self::Tree=>"tree",Self::Blob=>"blob"}}
 fn from(n:u8)->io::Result<Self>{match n{1=>Ok(Self::Commit),2=>Ok(Self::Tree),3=>Ok(Self::Blob),_=>Err(bad())}}
 fn maximum(self)->usize{if self==Self::Blob{BLOB}else{METADATA}}
}

#[repr(C)]
struct Z{
 input:*mut u8, avail_in:c_uint,total_in:c_ulong,
 output:*mut u8,avail_out:c_uint,total_out:c_ulong,
 message:*mut c_char,state:*mut c_void,
 alloc:Option<unsafe extern "C" fn(*mut c_void,c_uint,c_uint)->*mut c_void>,
 free:Option<unsafe extern "C" fn(*mut c_void,*mut c_void)>, opaque:*mut c_void,
 data_type:c_int,adler:c_ulong,reserved:c_ulong,
}
extern "C"{
 fn zlibVersion()->*const c_char;
 fn inflateInit_(z:*mut Z,v:*const c_char,n:c_int)->c_int;
 fn deflateInit_(z:*mut Z,level:c_int,v:*const c_char,n:c_int)->c_int;
 fn inflate(z:*mut Z,mode:c_int)->c_int;
 fn deflate(z:*mut Z,mode:c_int)->c_int;
 fn inflateEnd(z:*mut Z)->c_int;
 fn deflateEnd(z:*mut Z)->c_int;
 fn EVP_MD_CTX_new()->*mut c_void;
 fn EVP_MD_CTX_free(ctx:*mut c_void);
 fn EVP_sha1()->*const c_void;
 fn EVP_DigestInit_ex(ctx:*mut c_void,typ:*const c_void,engine:*mut c_void)->c_int;
 fn EVP_DigestUpdate(ctx:*mut c_void,data:*const c_void,n:usize)->c_int;
 fn EVP_DigestFinal_ex(ctx:*mut c_void,out:*mut u8,n:*mut c_uint)->c_int;
 fn openat(fd:i32,leaf:*const c_char,flags:i32,...)->i32;
 fn linkat(a:i32,src:*const c_char,b:i32,dst:*const c_char,flags:i32)->i32;
}
struct Codec{z:Box<Z>,encoding:bool,ended:bool}
impl Codec{
 fn new(encoding:bool)->io::Result<Self>{
  // libz's stream may retain the address. Keep it stable in a Box.
  let mut z=Box::new(unsafe{std::mem::zeroed()});
  let rc=unsafe{
   let v=zlibVersion();let n=std::mem::size_of::<Z>() as i32;
   if encoding{deflateInit_(&mut *z,6,v,n)}else{inflateInit_(&mut *z,v,n)}
  };
  if rc!=0{return Err(bad());}
  Ok(Self{z,encoding,ended:false})
 }
 fn feed(&mut self,input:&[u8],finish:bool,stop:Instant,mut emit:impl FnMut(&[u8])->io::Result<()>)->io::Result<()>{
  if input.len()>CHUNK||self.ended&&!input.is_empty(){return Err(bad());}
  if self.ended{return Ok(());}
  self.z.input=input.as_ptr().cast_mut();self.z.avail_in=input.len() as u32;
  let mut buf=[0u8;CHUNK];
  loop{
   core::time(stop)?;
   self.z.output=buf.as_mut_ptr();self.z.avail_out=CHUNK as u32;
   let before=self.z.avail_in;
   let rc=unsafe{if self.encoding{deflate(&mut *self.z,if finish{4}else{0})}
                  else{inflate(&mut *self.z,if finish{4}else{0})}};
   let n=CHUNK-self.z.avail_out as usize;
   if rc==1{
    if self.z.avail_in!=0{return Err(bad());}
    if n>0{emit(&buf[..n])?;}
    self.ended=true;return Ok(());
   }
   if rc!=0&&rc!=-5{return Err(bad());}
   if n>0{emit(&buf[..n])?;}
   if self.z.avail_in==0&&n<CHUNK&&!finish{return Ok(());}
   if n==0&&self.z.avail_in==before{return Err(bad());}
  }
 }
}
impl Drop for Codec{
 fn drop(&mut self){unsafe{if self.encoding{deflateEnd(&mut *self.z);}else{inflateEnd(&mut *self.z);}}}
}
struct Digest(*mut c_void);
impl Digest{
 fn new()->io::Result<Self>{
  let p=unsafe{EVP_MD_CTX_new()};
  if p.is_null(){return Err(bad());}
  let d=Self(p);
  if unsafe{EVP_DigestInit_ex(p,EVP_sha1(),std::ptr::null_mut())}!=1{return Err(bad());}
  Ok(d)
 }
 fn add(&mut self,b:&[u8])->io::Result<()>{
  if unsafe{EVP_DigestUpdate(self.0,b.as_ptr().cast(),b.len())}!=1{return Err(bad());}Ok(())
 }
 fn finish(self)->io::Result<Oid>{
  let mut b=[0;20];let mut n=0;
  if unsafe{EVP_DigestFinal_ex(self.0,b.as_mut_ptr(),&mut n)}!=1||n!=20{return Err(bad());}
  Ok(b)
 }
}
impl Drop for Digest{fn drop(&mut self){unsafe{EVP_MD_CTX_free(self.0);}}}
fn exact(f:&File,buf:&mut[u8],at:u64,stop:Instant)->io::Result<()>{
 core::time(stop)?;f.read_exact_at(buf,at)
}
fn out(f:&mut File,b:&[u8],maximum:usize,len:&mut usize,stop:Instant)->io::Result<()>{
 core::time(stop)?;
 *len=len.checked_add(b.len()).filter(|&n|n<=maximum).ok_or_else(bad)?;
 f.write_all(b)
}
#[repr(C)]
struct Vfs{blocks_size:c_ulong,fragment:c_ulong,blocks:c_ulong,free:c_ulong,available:c_ulong,
 files:c_ulong,files_free:c_ulong,files_available:c_ulong,fsid:c_ulong,flags:c_ulong,namemax:c_ulong,reserved:[c_int;6]}
extern "C"{fn fstatvfs(fd:i32,p:*mut Vfs)->c_int;}
pub fn disk_budget(d:&File)->io::Result<()>{
 let mut detail=std::mem::MaybeUninit::<Vfs>::zeroed();
 if unsafe{fstatvfs(d.as_raw_fd(),detail.as_mut_ptr())}!=0{return Err(io::Error::last_os_error());}
 let v=unsafe{detail.assume_init()};
 // Four regular request slots and at most one staging job, with
 // headroom for concurrent bounded exports and block rounding. No
 // guarantee against unrelated external disk consumption.
 if v.available.saturating_mul(v.fragment)<192*1024*1024 || (v.files!=0&&v.files_available<512){return Err(bad());}
 Ok(())
}
pub fn scratch(d:&File)->io::Result<File>{
 let mid=files::mount(d)?;let owner=files::owned(d,true,mid)?;
 let m=0o20000000|files::DIRECTORY;
 let fd=unsafe{openat(d.as_raw_fd(),c".".as_ptr(),m|2|files::CLOEXEC,0o600u32)};
 if fd<0{return Err(io::Error::last_os_error());}
 let f=unsafe{File::from_raw_fd(fd)};
 let p=f.metadata()?;
 if !p.is_file()||p.nlink()!=0||p.uid()!=owner.uid()||p.dev()!=owner.dev()||files::mount(&f)?!=mid||p.mode()&0o7777!=0o600{
  return Err(bad());
 }
 Ok(f)
}
pub fn install(f:&File,dir:&File,name:&str,stop:Instant)->io::Result<bool>{
 core::time(stop)?;
 if name.len()!=38||!name.bytes().all(|c|c.is_ascii_digit()||(b'a'..=b'f').contains(&c)){return Err(bad());}
 let mid=files::mount(dir)?;let target=files::owned(dir,true,mid)?;
 let m=f.metadata()?;
 if !m.is_file()||m.nlink()!=0||m.mode()&0o7777!=0o400||m.uid()!=target.uid()||m.len()>COMPRESSED as u64||files::mount(f)?!=mid{return Err(bad());}
 f.sync_all()?;
 let from=std::ffi::CString::new(format!("/proc/self/fd/{}",f.as_raw_fd())).map_err(|_|bad())?;
 let till=std::ffi::CString::new(name).map_err(|_|bad())?;
 let x=unsafe{linkat(-100,from.as_ptr(),dir.as_raw_fd(),till.as_ptr(),0x400)};
 if x!=0{
  let e=io::Error::last_os_error();
  return if e.kind()==io::ErrorKind::AlreadyExists{Ok(false)}else{Err(e)};
 }
 if f.metadata()?.nlink()!=1{return Err(bad());}
 f.sync_all()?;dir.sync_all()?;Ok(true)
}
pub fn byte_hash(f:&File,begin:u64,n:u64,stop:Instant)->io::Result<Oid>{
 let mut buf=[0u8;CHUNK];let mut h=Digest::new()?;let mut pos=0;
 while pos<n{
  let k=(n-pos).min(CHUNK as u64) as usize;
  exact(f,&mut buf[..k],begin.checked_add(pos).ok_or_else(bad)?,stop)?;h.add(&buf[..k])?;pos+=k as u64;
 }
 h.finish()
}

fn lead(kind:Kind,len:usize)->String{format!("{} {}\0",kind.name(),len)}
fn sizes(raw:&[u8],kind:Kind)->io::Result<usize>{
 let name=kind.name().as_bytes();
 let digits=raw.strip_prefix(name).and_then(|s|s.strip_prefix(b" ")).ok_or_else(bad)?;
 if digits.is_empty()||digits.len()>8||digits.len()>1&&digits[0]==b'0'||!digits.iter().all(u8::is_ascii_digit){return Err(bad());}
 let size=std::str::from_utf8(digits).map_err(|_|bad())?.parse::<usize>().map_err(|_|bad())?;
 if size>kind.maximum(){return Err(bad());}
 Ok(size)
}
// Second protection on every stored object: single exact standard zlib
// stream, canonical loose header and complete Git OID. Works on a
// staged (nlink=0) or installed (nlink=1) regular file.
pub fn inspect(f:&File,oid:Oid,kind:Kind,stop:Instant,mut emit:impl FnMut(&[u8])->io::Result<()>)->io::Result<usize>{
 let m=f.metadata()?;let stamp=Stamp::of(&m);
 if !m.is_file()||m.len()<8||m.len()>COMPRESSED as u64||m.nlink()>1{return Err(bad());}
 let mut codec=Codec::new(false)?;
 let mut digest=Digest::new()?;let mut header=Vec::with_capacity(HEAD);
 let mut seen=0;let mut declared=None;let mut total=0;
 let mut buf=[0u8;CHUNK];
 while total<m.len(){
  let n=(m.len()-total).min(CHUNK as u64) as usize;
  exact(f,&mut buf[..n],total,stop)?;total+=n as u64;
  codec.feed(&buf[..n],total==m.len(),stop,|raw|{
   digest.add(raw)?;
   let mut body=raw;
   if declared.is_none(){
    if let Some(i)=raw.iter().position(|&b|b==0){
     if header.len()+i>=HEAD{return Err(bad());}
     header.extend_from_slice(&raw[..i]);declared=Some(sizes(&header,kind)?);
     body=&raw[i+1..];
    }else{
     if header.len()+raw.len()>=HEAD{return Err(bad());}
     header.extend_from_slice(raw);body=&[];
    }
   }
   if let Some(limit)=declared{
    seen+=body.len();if seen>limit{return Err(bad());}
    if !body.is_empty(){emit(body)?;}
   }
   Ok(())
  })?;
 }
 if !codec.ended||declared!=Some(seen)||digest.finish()?!=oid||stamp!=Stamp::of(&f.metadata()?){return Err(bad());}
 Ok(seen)
}
// A single zlib member may end inside the last read. Return exactly the
// physical compressed bytes consumed; the following PACK header/trailer
// is never treated as another member. Hash/frame checks happen separately.
fn native_member(source:&File,at:u64,size:usize,boundary:u64,stop:Instant,mut accept:impl FnMut(&[u8])->io::Result<()>)->io::Result<u64>{
 let mut codec=Codec::new(false)?;
 let mut consumed=0u64;let mut body=0usize;
 let(mut input,mut output)=([0u8;CHUNK],[0u8;CHUNK]);
 loop {
  core::time(stop)?;
  if at+consumed>=boundary || consumed>=COMPRESSED as u64{return Err(bad());}
  let count=(boundary-at-consumed).min(CHUNK as u64).min(COMPRESSED as u64-consumed) as usize;
  exact(source,&mut input[..count],at+consumed,stop)?;
  codec.z.input=input.as_mut_ptr();codec.z.avail_in=count as c_uint;
  loop{
   core::time(stop)?;
   codec.z.output=output.as_mut_ptr();codec.z.avail_out=CHUNK as c_uint;
   let before=codec.z.avail_in;
   let status=unsafe{inflate(&mut *codec.z,0)};
   let n=CHUNK-codec.z.avail_out as usize;
   body=body.checked_add(n).filter(|&v|v<=size).ok_or_else(bad)?;
   if n>0{accept(&output[..n])?}
   if status==1{
    codec.ended=true;
    consumed+=u64::from(count as u32-codec.z.avail_in);
    return if body==size&&consumed>=8{Ok(consumed)}else{Err(bad())};
   }
   if status!=0&&status!=-5{return Err(bad());}
   if codec.z.avail_in==0&&n<CHUNK{consumed+=count as u64;break}
   if n==0&&codec.z.avail_in==before{return Err(bad());}
  }
 }
}
pub struct Staged{pub kind:Kind,pub size:usize,pub file:File}
pub struct Delta<'a>{pub scratch:&'a File}
const MAX_PROGRAM:usize=4*1024*1024;
const PROGRAMS:usize=8*1024*1024;
const MAX_BASES:usize=128*1024*1024;
const DEPTH:u8=8;

pub fn emit_loose(dir:&File,kind:Kind,size:usize,stop:Instant,
    ingest:impl FnOnce(&mut dyn FnMut(&[u8])->io::Result<()>)->io::Result<()>)->io::Result<(Oid,Staged)>{
 if size>kind.maximum(){return Err(bad());}
 let mut digest=Digest::new()?;let mut compression=Codec::new(true)?;
 let mut f=scratch(dir)?;let mut written=0;
 let canonical=lead(kind,size);digest.add(canonical.as_bytes())?;
 compression.feed(canonical.as_bytes(),false,stop,|b|out(&mut f,b,COMPRESSED,&mut written,stop))?;
 let mut checked=0;
 ingest(&mut |raw|{
  checked+=raw.len();if checked>size{return Err(bad());}
  digest.add(raw)?;compression.feed(raw,false,stop,|b|out(&mut f,b,COMPRESSED,&mut written,stop))
 })?;
 if checked!=size{return Err(bad());}
 compression.feed(&[],true,stop,|b|out(&mut f,b,COMPRESSED,&mut written,stop))?;
 let oid=digest.finish()?;
 if oid==[0;20]||inspect(&f,oid,kind,stop,|_|Ok(()))?!=size{return Err(bad());}
 f.set_permissions(std::fs::Permissions::from_mode(0o400))?;
 f.sync_all()?;
 Ok((oid,Staged{kind,size,file:f}))
}
fn byte(f:&File,at:&mut u64,end:u64,until:Instant)->io::Result<u8>{
 if *at>=end{return Err(bad());}let mut one=[0];
 exact(f,&mut one,*at,until)?;*at+=1;Ok(one[0])
}
fn delta_number(f:&File,at:&mut u64,n:u64,until:Instant)->io::Result<usize>{
 let mut value=0usize;
 for step in 0..5{
  let b=byte(f,at,n,until)?;
  value|=((b&127) as usize)<<(step*7);
  if value>BLOB{return Err(bad());}
  if b&128==0{return if step==0||b!=0{Ok(value)}else{Err(bad())};}
 }
 Err(bad())
}
// Git delta bytecode (pack-format): execute with bounded positioned
// reads of the materialized base, never a peer pathname or executable.
fn apply_delta(base:&File,from:usize,target:usize,program:&File,until:Instant,
              accept:&mut dyn FnMut(&[u8])->io::Result<()>)->io::Result<()>{
 let end=program.metadata()?.len();let mut at=0;
 if delta_number(program,&mut at,end,until)?!=from||delta_number(program,&mut at,end,until)?!=target{return Err(bad());}
 let mut output=0usize;let mut buf=[0u8;CHUNK];
 while at<end{
  let code=byte(program,&mut at,end,until)?;
  if code==0{return Err(bad());}
  if code&128!=0{
   let mut offset=0usize;let mut size=0usize;
   for i in 0..4{if code&(1<<i)!=0{offset|=(byte(program,&mut at,end,until)? as usize)<<(8*i);}}
   for i in 0..3{if code&(1<<(4+i))!=0{size|=(byte(program,&mut at,end,until)? as usize)<<(8*i);}}
   if size==0{size=65536;}
   if offset.checked_add(size).is_none_or(|v|v>from)||output.checked_add(size).is_none_or(|v|v>target){return Err(bad());}
   output+=size;
   while size>0{let n=size.min(CHUNK);exact(base,&mut buf[..n],offset as u64,until)?;accept(&buf[..n])?;size-=n;offset+=n;}
  }else{
   let n=code as usize;
   if at.checked_add(n as u64).is_none_or(|v|v>end)||output.checked_add(n).is_none_or(|v|v>target){return Err(bad());}
   exact(program,&mut buf[..n],at,until)?;accept(&buf[..n])?;at+=n as u64;output+=n;
  }
 }
 if output!=target{return Err(bad());}
 Ok(())
}
pub fn intake(source:&File,offset:u64,dir:&File,delta:Option<&Delta<'_>>,stop:Instant)->io::Result<BTreeMap<Oid,Staged>>{
 intake_with_bases(source,offset,dir,delta,stop,|_|Ok(None))
}

/// External REF bases may only be supplied from a caller-verified reachable
/// prior graph. No external pathname/OID lookup occurs inside this codec.
pub fn intake_with_bases(source:&File,offset:u64,dir:&File,delta:Option<&Delta<'_>>,stop:Instant,
 mut external:impl FnMut(Oid)->io::Result<Option<Staged>>)->io::Result<BTreeMap<Oid,Staged>>{
 let m=source.metadata()?;let stamp=Stamp::of(&m);let total=m.len().checked_sub(offset).ok_or_else(bad)?;
 if !m.is_file()||m.nlink()!=0||!(32..=IN_WIRE as u64).contains(&total){return Err(bad());}
 let mut head=[0;12];let mut seal=[0;20];
 let boundary=m.len()-20;
 exact(source,&mut head,offset,stop)?;exact(source,&mut seal,boundary,stop)?;
 if &head[..8]!=b"PACK\0\0\0\x02"||byte_hash(source,offset,total-20,stop)?!=seal{return Err(bad());}
 let n=u32::from_be_bytes(head[8..12].try_into().map_err(|_|bad())?) as usize;
 if n>COUNT{return Err(bad());}
 let mut at=offset+12;
 let mut raw_sum=0usize;let mut program_sum=0usize;let mut bases=0usize;let mut deltas=0;
 let mut result=BTreeMap::<Oid,Staged>::new();
 let mut offsets=BTreeMap::<u64,Oid>::new();
 let mut depths=BTreeMap::<Oid,u8>::new();
 let mut borrowed=BTreeMap::<Oid,Staged>::new();let mut borrowed_bytes=0usize;
 for _ in 0..n{
  let entry=at;
  let mut digit=byte(source,&mut at,boundary,stop)?;
  let typ=(digit>>4)&7;
  let mut size=(digit&15) as usize;let mut shift=4;
  while digit&128!=0{
   if shift>=32{return Err(bad());}
   digit=byte(source,&mut at,boundary,stop)?;
   size=size.checked_add(((digit&127) as usize)<<shift).ok_or_else(bad)?;
   if digit==0{return Err(bad());}
   shift+=7;
  }
  let (oid,item,depth)=if matches!(typ,6|7){
   let delta=delta.ok_or_else(bad)?;
   deltas+=1;program_sum=program_sum.checked_add(size).ok_or_else(bad)?;
   if deltas>32||!(2..=MAX_PROGRAM).contains(&size)||program_sum>PROGRAMS{return Err(bad());}
   let base_oid=if typ==6{
    let mut b=byte(source,&mut at,boundary,stop)?;
    let mut distance=(b&127) as u64;
    while b&128!=0{
     if distance>IN_WIRE as u64{return Err(bad());}
     b=byte(source,&mut at,boundary,stop)?;distance=(distance+1)*128+(b&127) as u64;
    }
    if distance==0{return Err(bad());}
    *offsets.get(&entry.checked_sub(distance).ok_or_else(bad)?).ok_or_else(bad)?
   }else{
    if at.checked_add(20).ok_or_else(bad)?>boundary{return Err(bad());}
    let mut v=[0;20];exact(source,&mut v,at,stop)?;at+=20;v
   };
   // Backward staged objects or a REF base independently admitted from
   // the old reachable graph. Forward-only in-pack references fail closed.
   if !result.contains_key(&base_oid)&&!borrowed.contains_key(&base_oid){
    if typ!=7 || borrowed.len()>=16{return Err(bad());}
    let candidate=external(base_oid)?.ok_or_else(bad)?;
    borrowed_bytes=borrowed_bytes.checked_add(candidate.size).ok_or_else(bad)?;
    if borrowed_bytes>64*1024*1024{return Err(bad());}
    borrowed.insert(base_oid,candidate);
   }
   let base=result.get(&base_oid).or_else(||borrowed.get(&base_oid)).ok_or_else(bad)?;
   let depth=depths.get(&base_oid).copied().unwrap_or(0).checked_add(1).filter(|&d|d<=DEPTH).ok_or_else(bad)?;
   let mut program=scratch(dir)?;let mut written=0;
   let used=native_member(source,at,size,boundary,stop,|buf|out(&mut program,buf,MAX_PROGRAM,&mut written,stop))?;
   at=at.checked_add(used).filter(|&end|end<=boundary).ok_or_else(bad)?;
   let mut pos=0u64;
   let from=delta_number(&program,&mut pos,size as u64,stop)?;
   let target=delta_number(&program,&mut pos,size as u64,stop)?;
   if from!=base.size||target>base.kind.maximum(){return Err(bad());}
   bases=bases.checked_add(from).ok_or_else(bad)?;
   raw_sum=raw_sum.checked_add(target).ok_or_else(bad)?;
   if bases>MAX_BASES||raw_sum>RAW_IN{return Err(bad());}
   let mut raw=scratch(delta.scratch)?;
   if inspect(&base.file,base_oid,base.kind,stop,|buf|raw.write_all(buf))?!=from{return Err(bad());}
   let (oid,got)=emit_loose(dir,base.kind,target,stop,|sink|apply_delta(&raw,from,target,&program,stop,sink))?;
   (oid,got,depth)
  }else{
   let kind=Kind::from(typ)?;
   raw_sum=raw_sum.checked_add(size).ok_or_else(bad)?;
   if size>kind.maximum()||raw_sum>RAW_IN{return Err(bad());}
   let (oid,got)=emit_loose(dir,kind,size,stop,|sink|{
    let used=native_member(source,at,size,boundary,stop,sink)?;
    at=at.checked_add(used).filter(|&end|end<=boundary).ok_or_else(bad)?;
    Ok(())
   })?;
   (oid,got,0)
  };
  if result.insert(oid,item).is_some(){return Err(bad());}
  offsets.insert(entry,oid);depths.insert(oid,depth);
 }
 if at!=boundary||Stamp::of(&source.metadata()?)!=stamp{return Err(bad());}
 Ok(result)
}
pub struct Pack{f:File,hash:Digest,bytes:usize,remaining:usize,stop:Instant,raw:usize}
impl Pack{
 pub fn new(dir:&File,records:usize,stop:Instant)->io::Result<Self>{
  if !(1..=COUNT).contains(&records){return Err(bad());}
  let mut t=Self{f:scratch(dir)?,hash:Digest::new()?,bytes:0,remaining:records,stop,raw:0};
  t.body(b"PACK\0\0\0\x02")?;
  t.body(&(records as u32).to_be_bytes())?;Ok(t)
 }
 fn body(&mut self,data:&[u8])->io::Result<()>{
  self.hash.add(data)?;
  out(&mut self.f,data,OUT_WIRE-20,&mut self.bytes,self.stop)
 }
 fn record(&mut self,kind:Kind,size:usize)->io::Result<Codec>{
  if self.remaining==0||size>kind.maximum(){return Err(bad());}
  self.raw+=size;if self.raw>GRAPH{return Err(bad());}
  let mut prefix=[0u8;6];let mut n=size>>4;let mut len=1;
  prefix[0]=((kind as u8)<<4)|((size&15)as u8);
  while n>0{prefix[len-1]|=128;prefix[len]=(n&127) as u8;len+=1;n>>=7;}
  self.body(&prefix[..len])?;
  self.remaining-=1;
  Codec::new(true)
 }
 pub fn loose(&mut self,f:&File,oid:Oid,kind:Kind,size:usize)->io::Result<()>{
  let mut z=self.record(kind,size)?;let stop=self.stop;
  let n=inspect(f,oid,kind,stop,|body|z.feed(body,false,stop,|b|self.body(b)))?;
  if n!=size{return Err(bad());}
  z.feed(&[],true,stop,|b|self.body(b))
 }
 pub fn memory(&mut self,kind:Kind,body:&[u8])->io::Result<()>{
  let mut z=self.record(kind,body.len())?;let stop=self.stop;
  for chunk in body.chunks(CHUNK){z.feed(chunk,false,stop,|b|self.body(b))?;}
  z.feed(&[],true,stop,|b|self.body(b))
 }
 pub fn done(mut self)->io::Result<(File,usize)>{
  if self.remaining!=0{return Err(bad());}
  self.f.write_all(&self.hash.finish()?)?;
  self.f.rewind()?;
  Ok((self.f,self.bytes+20))
 }
}
