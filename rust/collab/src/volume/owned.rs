// SPDX-License-Identifier: MIT
//! This worker never acquires an independent .29 Forge lease. It accepts
//! precisely two held OFDs directly from its native parent plus its private
//! lifetime stream. The per-call EX gate is the actual Git publication gate.
use super::{at, by_id, decimal, dir_ok, exact_file, fdmid, ident,
    kept, no_overlap, open, path_ok, Fence as Fixture, DIRECTORY};
use std::{fs::File, io::{Read,Write}, os::fd::{AsRawFd,FromRawFd},
    os::unix::{fs::MetadataExt,net::UnixStream}, path::{Path,PathBuf}};
unsafe extern "C" {
    fn fcntl(fd:i32,cmd:i32,arg:i32)->i32;
    fn flock(fd:i32,operation:i32)->i32;
    fn recv(fd:i32,buf:*mut u8,size:usize,flags:i32)->isize;
    fn __errno_location()->*const i32;
}
pub struct Owned {
    old:File,copy:File,parent:UnixStream,side:File,gate:PathBuf,side_mid:u64,
    side_id:(u64,u64),gate_id:(u64,u64),old_id:(u64,u64),copy_id:(u64,u64),
}
fn lease(f:&File,id:(u64,u64))->Option<()>{
    let m=f.metadata().ok()?;
    exact_file(&m,0)?;
    if ident(&m)!=id||unsafe{fcntl(f.as_raw_fd(),3,0)}&3!=0{return None}
    // Per descriptor identity evidence, not a probe whether some other
    // process has the path locked.
    let mut bytes=String::new();
    File::open(format!("/proc/self/fdinfo/{}",f.as_raw_fd())).ok()?.take(4097).read_to_string(&mut bytes).ok()?;
    if bytes.len()>4096{return None}
    let mut locks=bytes.lines().filter(|s|s.starts_with("lock:"));
    let w=locks.next()?.split_ascii_whitespace().collect::<Vec<_>>();
    let mut p=w.get(6)?.split(':');
    let major=u64::from_str_radix(p.next()?,16).ok()?;
    let minor=u64::from_str_radix(p.next()?,16).ok()?;
    let inode=decimal(p.next()?)?;
    let dev=(major&0xfff)<<8 | (major&!0xfff)<<32 | (minor&0xff) | (minor&!0xff)<<12;
    (w.len()==9 && w[2..5]==["FLOCK","ADVISORY","WRITE"] && w[7..]==["0","EOF"]
      &&p.next().is_none()&&(dev,inode)==id&&locks.next().is_none()).then_some(())
}
fn startup_fd(s:&str)->Option<i32>{
    let fd=i32::try_from(decimal(s)?).ok()?;
    (fd>=3&&unsafe{fcntl(fd,1,0)}>=0).then_some(fd)
}
impl Owned {
    pub(super) fn take(f:&Fixture,a:&[String])->Option<Self>{
        if a.len()!=19{return None}
        let x=startup_fd(&a[0])?;let y=startup_fd(&a[1])?;let z=startup_fd(&a[2])?;
        if x==y||y==z||x==z{return None}
        for fd in [x,y,z] {if unsafe{fcntl(fd,2,1i32)}<0{return None}}
        let (old,copy,parent)=unsafe{(File::from_raw_fd(x),File::from_raw_fd(y),UnixStream::from_raw_fd(z))};
        parent.peer_addr().ok()?; // established unnamed Unix stream
        if parent.local_addr().ok()?.as_pathname().is_some()||parent.peer_addr().ok()?.as_pathname().is_some(){return None}
        let gate=PathBuf::from(&a[3]);
        let root=gate.parent()?;
        if !path_ok(gate.to_str()?)||root.canonicalize().ok()?.as_path()!=root||
            gate.file_name()?.to_str()?!=".rv-native-publish.lock"||
            !no_overlap(root,&f.plan.ro)||!no_overlap(root,&f.plan.rw){return None}
        let vals=a[4..].iter().map(|s|decimal(s)).collect::<Option<Vec<_>>>()?;
        let (side_mid,side_id,gate_id,old_id,copy_id)=(vals[0],(vals[1],vals[2]),(vals[3],vals[4]),(vals[5],vals[6]),(vals[7],vals[8]));
        // Corroborate actual physical copy, git registration file location
        // and shared SQLite identity using the existing RO/RW mount fence.
        if old_id==copy_id||f.plan.ids[0]!=(vals[9],vals[10])||
           f.plan.ids[3]!=(vals[11],vals[12])||f.plan.ids[4]!=(vals[13],vals[14]){return None}
        if ident(&by_id(&f.held.ro,".rv-forge.lock",copy_id,0)?)!=copy_id{return None}
        let side=open(root,DIRECTORY).ok()?;
        let out=Self{old,copy,parent,side,gate,side_mid,side_id,gate_id,old_id,copy_id};
        out.live(f)?;Some(out)
    }
    pub(super) fn alive(&self)->bool{
        let mut one=0u8;
        // Input is one-time only in the child->parent direction. EOF or any
        // byte from parent disables new work. MSG_DONTWAIT | MSG_PEEK.
        let n=unsafe{recv(self.parent.as_raw_fd(),&mut one,1,0x40|2)};
        n<0&&unsafe{*__errno_location()}==11
    }
    pub(super) fn ready(&self,port:u16)->Option<()>{
        if !self.alive(){return None}
        self.parent.set_write_timeout(Some(std::time::Duration::from_secs(2))).ok()?;
        let p=port.to_be_bytes();(&self.parent).write_all(&[b'R',b'V',b'C',b'1',p[0],p[1]]).ok()
    }
    fn gate_fd(&self)->Option<File>{
        let root=self.gate.parent()?;
        let live=open(root,DIRECTORY).ok()?;
        if ident(&dir_ok(&live,self.side_mid)?)!=self.side_id||
           ident(&dir_ok(&self.side,self.side_mid)?)!=self.side_id{return None}
        // Verify leaf before opening and keep exact actual opened inode. This
        // sidecar is deliberately disjoint from the auth volume and repo mount.
        by_id(&self.side,".rv-native-publish.lock",self.gate_id,0)?;
        let gate=at(&self.side,".rv-native-publish.lock",0).ok()?;
        if fdmid(&gate)?!=self.side_mid||
            gate.metadata().ok()?.gid()!=self.side.metadata().ok()?.gid(){return None}
        kept(&gate,&self.side,".rv-native-publish.lock",0,b"")?;
        (ident(&gate.metadata().ok()?)==self.gate_id).then_some(gate)
    }
    pub(super) fn live(&self,f:&Fixture)->Option<()>{
        if !self.alive(){return None}
        lease(&self.old,self.old_id)?;lease(&self.copy,self.copy_id)?;
        by_id(&f.held.ro,".rv-forge.lock",self.copy_id,0)?;
        self.gate_fd()?;
        Some(())
    }
    pub(super) fn verify_guard(&self,f:&Fixture,held:&File)->Option<()>{
        f.live()?;
        lease(held,self.gate_id)?;
        super::same(held,&self.gate_fd()?)
    }
    pub(super) fn borrow(&self,f:&Fixture,arg:&str)->Option<File>{
        let fd=startup_fd(arg)?;
        if [self.old.as_raw_fd(),self.copy.as_raw_fd(),self.parent.as_raw_fd()].contains(&fd){return None;}
        if unsafe{fcntl(fd,2,1i32)}<0{return None;}
        let borrowed=unsafe{File::from_raw_fd(fd)};
        self.verify_guard(f,&borrowed)?;
        Some(borrowed)
    }
    pub(super) fn enter(&self,f:&Fixture)->Option<File>{
        f.live()?;
        let gate=self.gate_fd()?;
        if unsafe{flock(gate.as_raw_fd(),2|4)}!=0{return None}
        // Kept for whole request database transaction. No explicit LOCK_UN.
        f.live()?;Some(gate)
    }
}
