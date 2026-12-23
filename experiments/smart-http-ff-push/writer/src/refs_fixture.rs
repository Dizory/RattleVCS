// SPDX-License-Identifier: MIT
//! Descriptor-anchored CAS derived from the independent fixture-only
//! ref_publish.rs. This module is private: the owning transaction stays in
//! the same process as rename. No application SQL or user secrets here.
use std::ffi::{c_char,CStr};
use std::fs::{File,Metadata,OpenOptions};
use std::io::{self,Read,Write};
use std::os::fd::{AsRawFd,FromRawFd};
use std::os::unix::fs::{MetadataExt,OpenOptionsExt};
use std::path::{Path,PathBuf};

const RD:i32=0;
const WR:i32=1;
const CREATE:i32=0o100;
const EXCL:i32=0o200;
const NONBLOCK:i32=0o4000;
const CLOEXEC:i32=0o2000000;
#[cfg(target_arch="x86_64")] const DIRECTORY:i32=0o200000;
#[cfg(target_arch="x86_64")] const NOFOLLOW:i32=0o400000;
#[cfg(target_arch="aarch64")] const DIRECTORY:i32=0o040000;
#[cfg(target_arch="aarch64")] const NOFOLLOW:i32=0o100000;
const FIXTURE:&CStr=c".rv-ref-cas-fixture";
const FENCE:&CStr=c".rv-write-fence-fixture";
const PLAN:&CStr=c".rv-write-plan-v1";
const ROOT_LOCK:&CStr=c".rv-write-repo-lock";
const MAIN:&CStr=c"main";
const MAIN_LOCK:&CStr=c"main.lock";
const INTENT:&CStr=c".rv-write-intent-v1";

extern "C" {
    fn openat(dir:i32,p:*const c_char,flags:i32,...)->i32;
    fn renameat(dir:i32,old:*const c_char,new_dir:i32,new:*const c_char)->i32;
    fn unlinkat(dir:i32,p:*const c_char,flags:i32)->i32;
    fn flock(fd:i32,operation:i32)->i32;
    fn geteuid()->u32;
}

fn err()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"invalid fixture")}

fn at(dir:&File,name:&CStr,flags:i32)->io::Result<File>{
    let fd=unsafe{openat(dir.as_raw_fd(),name.as_ptr(),flags|NOFOLLOW|CLOEXEC|NONBLOCK,0o600)};
    if fd<0 {return Err(io::Error::last_os_error());}
    Ok(unsafe{File::from_raw_fd(fd)})
}

fn optional(dir:&File,name:&CStr)->io::Result<Option<File>>{
    match at(dir,name,RD){
        Ok(f)=>Ok(Some(f)),
        Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(None),
        Err(e)=>Err(e),
    }
}

fn mount(f:&File)->io::Result<u64>{
    let mut info=String::new();
    File::open(format!("/proc/self/fdinfo/{}",f.as_raw_fd()))?.take(4096).read_to_string(&mut info)?;
    for line in info.lines(){
        if let Some(v)=line.strip_prefix("mnt_id:"){return v.trim().parse().map_err(|_|err());}
    }
    Err(err())
}

fn owns(file:&File,dir:bool,want_mount:u64)->io::Result<Metadata>{
    let m=file.metadata()?;
    let mode=m.mode()&0o7777;
    if m.uid()!=unsafe{geteuid()}||mount(file)?!=want_mount||mode&0o022!=0
        || (dir&&(!m.is_dir()||mode!=0o700))||(!dir&&(!m.is_file()||m.nlink()!=1)){
        return Err(err());
    }
    Ok(m)
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct Id(u64,u64);
impl Id{
    fn from(m:&Metadata)->Self{Self(m.dev(),m.ino())}
}

fn contents(file:&File,max:u64)->io::Result<Vec<u8>>{
    if file.metadata()?.len()>max{return Err(err());}
    let mut bytes=Vec::new();
    file.take(max+1).read_to_end(&mut bytes)?;
    if bytes.len() as u64>max{return Err(err());}
    Ok(bytes)
}

fn get(dir:&File,name:&CStr,mid:u64,max:u64)->io::Result<(Vec<u8>,Id)>{
    let f=at(dir,name,RD)?;
    let id=Id::from(&owns(&f,false,mid)?);
    Ok((contents(&f,max)?,id))
}

fn unlink_same(dir:&File,name:&CStr,mid:u64,id:Id)->io::Result<()>{
    let f=at(dir,name,RD)?;
    if Id::from(&owns(&f,false,mid)?)!=id{return Err(err());}
    if unsafe{unlinkat(dir.as_raw_fd(),name.as_ptr(),0)}!=0{
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn oid(raw:&[u8])->bool{
    raw.len()==41 && raw[40]==b'\n'
        && raw[..40].iter().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(b))
        && raw[..40].iter().any(|&b|b!=b'0')
}

#[derive(Clone,Debug,PartialEq,Eq)]
struct Plan{old:[u8;41],new:[u8;41]}
impl Plan{
    fn parse(buf:&[u8])->io::Result<Self>{
        if buf.len()!=82||!oid(&buf[..41])||!oid(&buf[41..])||buf[..41]==buf[41..]{return Err(err());}
        Ok(Self{old:buf[..41].try_into().map_err(|_|err())?,new:buf[41..].try_into().map_err(|_|err())?})
    }
}

pub struct Fixture {
    path:PathBuf,
    root:File,
    refs:File,
    heads:File,
    root_lock:File,
    mid:u64,
    plan:Plan,
}

fn open_root(p:&Path)->io::Result<File>{
    if !p.is_absolute()||p.canonicalize()?!=p{return Err(err());}
    let root=OpenOptions::new().read(true).custom_flags(DIRECTORY|NOFOLLOW|CLOEXEC|NONBLOCK).open(p)?;
    owns(&root,true,mount(&root)?)?;
    Ok(root)
}

impl Fixture {
    pub fn open(p:&Path)->io::Result<Self>{
        let root=open_root(p)?;
        let mid=mount(&root)?;
        if get(&root,FIXTURE,mid,96)?.0!=b"Rattle synthetic branch publication v1\n"
            || get(&root,FENCE,mid,96)?.0!=b"Rattle synthetic single-repo write fence v1\n"{return Err(err());}
        let root_lock=at(&root,ROOT_LOCK,RD)?;
        let meta=owns(&root_lock,false,mid)?;
        if meta.mode()&0o7777!=0o600||meta.len()!=0{return Err(err());}
        if unsafe{flock(root_lock.as_raw_fd(),2|4)}!=0{
            return Err(io::Error::last_os_error());
        }
        let refs=at(&root,c"refs",RD|DIRECTORY)?;
        owns(&refs,true,mid)?;
        let heads=at(&refs,c"heads",RD|DIRECTORY)?;
        owns(&heads,true,mid)?;
        let plan=Plan::parse(&get(&root,PLAN,mid,82)?.0)?;
        let out=Self{path:p.to_owned(),root,refs,heads,root_lock,mid,plan};
        out.verify()?;
        Ok(out)
    }
    fn verify(&self)->io::Result<()>{
        let root=open_root(&self.path)?;
        let refs=at(&root,c"refs",RD|DIRECTORY)?;
        let heads=at(&refs,c"heads",RD|DIRECTORY)?;
        let lock=at(&root,ROOT_LOCK,RD)?;
        for (cur,old,dir) in [(&root,&self.root,true),(&refs,&self.refs,true),(&heads,&self.heads,true),
                              (&lock,&self.root_lock,false)]{
            if Id::from(&owns(cur,dir,self.mid)?)!=Id::from(&owns(old,dir,self.mid)?){return Err(err());}
        }
        if self.plan!=Plan::parse(&get(&root,PLAN,self.mid,82)?.0)?{return Err(err());}
        Ok(())
    }
    pub fn agrees(&self,old:&[u8;20],new:&[u8;20])->bool{
        fn row(oid:&[u8;20])->[u8;41]{
            let chars=b"0123456789abcdef";
            let mut out=[b'\n';41];
            for (i,b) in oid.iter().enumerate(){
                out[2*i]=chars[(b>>4) as usize];
                out[2*i+1]=chars[(b&15) as usize];
            }
            out
        }
        self.plan.old==row(old)&&self.plan.new==row(new)
    }
    pub fn prepare(&self)->io::Result<Stage<'_>>{
        self.verify()?;
        if optional(&self.root,INTENT)?.is_some(){return Err(err());}
        let mut lock=at(&self.heads,MAIN_LOCK,WR|CREATE|EXCL)?;
        let lid=Id::from(&owns(&lock,false,self.mid)?);
        let mut cleanup=Cleanup{dir:&self.heads,lit:lid,mid:self.mid,active:true};
        let (old_bytes,old)=get(&self.heads,MAIN,self.mid,41)?;
        if old_bytes!=self.plan.old{return Err(err());}
        lock.write_all(&self.plan.new)?;
        lock.sync_all()?;
        self.heads.sync_all()?;
        let stamp=Intent{plan:self.plan.clone(),old,new:lid};
        let mut intent=at(&self.root,INTENT,WR|CREATE|EXCL)?;
        // Once there may be an intent, preserve the staged file on both
        // errors and process crashes. Partial intent cannot authorize replay.
        cleanup.active=false;
        let iid=Id::from(&owns(&intent,false,self.mid)?);
        intent.write_all(&stamp.encode())?;
        intent.sync_all()?;
        self.root.sync_all()?;
        Ok(Stage{f:self,stamp,iid,renamed:false})
    }
}

struct Cleanup<'a>{dir:&'a File,lit:Id,mid:u64,active:bool}
impl Drop for Cleanup<'_>{
    fn drop(&mut self){
        if self.active{
            let _=unlink_same(self.dir,MAIN_LOCK,self.mid,self.lit);
            let _=self.dir.sync_all();
        }
    }
}

struct Intent{plan:Plan,old:Id,new:Id}
impl Intent{
    fn encode(&self)->Vec<u8>{
        let mut data=b"RV-WRITE-INTENT-1\0".to_vec();
        data.extend_from_slice(&self.plan.old);
        data.extend_from_slice(&self.plan.new);
        for n in [self.old.0,self.old.1,self.new.0,self.new.1]{
            data.extend_from_slice(&n.to_be_bytes());
        }
        data
    }
    fn parse(data:&[u8])->io::Result<Self>{
        let d=data.strip_prefix(b"RV-WRITE-INTENT-1\0").ok_or_else(err)?;
        if d.len()!=114{return Err(err());}
        let p=Plan::parse(&d[..82])?;
        let u=|i| u64::from_be_bytes(d[i..i+8].try_into().unwrap());
        let old=Id(u(82),u(90));
        let new=Id(u(98),u(106));
        if old==new||old.0!=new.0||old.1==0||new.1==0{return Err(err());}
        Ok(Self{plan:p,old,new})
    }
}

pub struct Stage<'a>{f:&'a Fixture,stamp:Intent,iid:Id,renamed:bool}
impl Stage<'_>{
    fn intent(&self)->io::Result<()>{
        let (contents,inode)=get(&self.f.root,INTENT,self.f.mid,256)?;
        if inode!=self.iid||contents!=self.stamp.encode(){return Err(err());}
        Ok(())
    }
    fn ready(&self)->io::Result<()>{
        self.f.verify()?;
        self.intent()?;
        let (live,old)=get(&self.f.heads,MAIN,self.f.mid,41)?;
        let (staged,candidate)=get(&self.f.heads,MAIN_LOCK,self.f.mid,41)?;
        if self.renamed||old!=self.stamp.old||live!=self.stamp.plan.old
            || candidate!=self.stamp.new||staged!=self.stamp.plan.new{return Err(err());}
        Ok(())
    }
    pub fn cancel(&mut self)->io::Result<()>{
        self.ready()?;
        unlink_same(&self.f.root,INTENT,self.f.mid,self.iid)?;
        self.f.root.sync_all()?;
        unlink_same(&self.f.heads,MAIN_LOCK,self.f.mid,self.stamp.new)?;
        self.f.heads.sync_all()
    }
    pub fn rename(&mut self)->io::Result<()>{
        self.ready()?;
        if unsafe{renameat(self.f.heads.as_raw_fd(),MAIN_LOCK.as_ptr(),self.f.heads.as_raw_fd(),MAIN.as_ptr())}!=0{
            return Err(io::Error::last_os_error());
        }
        self.renamed=true;
        Ok(())
    }
    pub fn durable(&self)->io::Result<()>{
        self.f.heads.sync_all()?;
        self.f.verify()?;
        self.intent()?;
        let (bytes,id)=get(&self.f.heads,MAIN,self.f.mid,41)?;
        if !self.renamed||optional(&self.f.heads,MAIN_LOCK)?.is_some()
            || self.stamp.new!=id||bytes!=self.stamp.plan.new{return Err(err());}
        Ok(())
    }
}

pub enum Seen{None,Held,Published,Unknown}

pub fn inspect(path:&Path)->io::Result<Seen>{
    let f=Fixture::open(path)?;
    let present=optional(&f.root,INTENT)?;
    let locked=optional(&f.heads,MAIN_LOCK)?;
    let (live,live_id)=get(&f.heads,MAIN,f.mid,41)?;
    match present{
        None=>Ok(if locked.is_none()&&live==f.plan.old{Seen::None}else{Seen::Unknown}),
        Some(receipt)=>{
            owns(&receipt,false,f.mid)?;
            let stamp=match Intent::parse(&contents(&receipt,256)?){Ok(i)=>i,Err(_)=>return Ok(Seen::Unknown)};
            if stamp.plan!=f.plan{return Ok(Seen::Unknown);}
            if live==stamp.plan.new&&live_id==stamp.new&&locked.is_none(){
                f.heads.sync_all()?;
                f.verify()?;
                let (bytes,id)=get(&f.heads,MAIN,f.mid,41)?;
                if bytes==stamp.plan.new&&id==stamp.new{return Ok(Seen::Published);}
            }
            if live==stamp.plan.old&&live_id==stamp.old {
                if let Some(lock)=locked{
                    let id=Id::from(&owns(&lock,false,f.mid)?);
                    if id==stamp.new&&contents(&lock,41)?==stamp.plan.new{return Ok(Seen::Held);}
                }
            }
            Ok(Seen::Unknown)
        }
    }
}
