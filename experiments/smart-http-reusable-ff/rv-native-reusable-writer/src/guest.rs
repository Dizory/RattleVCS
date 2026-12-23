// SPDX-License-Identifier: MIT
//! Bounded transport only. All identity, role, grant, scope and time decisions
//! use the installed Rattle policy. The guest never receives credentials.
use std::ffi::OsStr;
use std::fs;
use std::io::{self,Read,Write};
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::{fs::PermissionsExt,net::UnixStream};
use std::path::PathBuf;
use std::process::{Child,Command,Stdio};
use std::thread;
use std::time::{Duration,Instant};

#[derive(Default)]
pub struct PolicyInput {
    pub role:Vec<u8>,
    pub grant:Vec<u8>,
    pub scope:Vec<u8>,
    pub matched:bool,
    pub now:i64,
    pub created:i64,
    pub expires:i64,
}

impl PolicyInput{
    fn encode(&self)->Option<Vec<u8>>{
        if self.role.len()>16||self.grant.len()>16||self.scope.len()>8{return None;}
        let mut line=b"RAP1".to_vec();
        line.extend_from_slice(&[self.matched.into(),self.role.len() as u8,self.grant.len() as u8,self.scope.len() as u8]);
        line.extend_from_slice(&self.role);
        line.extend_from_slice(&self.grant);
        line.extend_from_slice(&self.scope);
        for n in [self.now,self.created,self.expires]{line.extend_from_slice(&n.to_be_bytes());}
        Some(line)
    }
}

pub struct Worker{
    pipe:UnixStream,
    child:Option<Child>,
    until:Instant,
    pub statements:[Vec<u8>;2],
}
fn executable(value: &OsStr)->Option<PathBuf>{
    let path=PathBuf::from(value);
    if !path.is_absolute()||path.canonicalize().ok()?!=path{return None;}
    let stat=fs::symlink_metadata(&path).ok()?;
    let mode=stat.permissions().mode();
    (stat.is_file()&&mode&0o022==0&&mode&0o111!=0).then_some(path)
}

impl Worker{
    pub fn connect(until:Instant)->Option<Self>{
        let app=executable(&std::env::var_os("RV_WRITE_POLICY")?)?;
        let mut cmd=match std::env::var_os("RV_WRITE_POLICY_QEMU"){
            Some(qemu)=>{
                let mut cmd=Command::new(executable(&qemu)?);
                cmd.arg(app);
                cmd
            },
            None=>Command::new(app),
        };
        let (pipe,guest)=UnixStream::pair().ok()?;
        let peer:OwnedFd=guest.try_clone().ok()?.into();
        let peer2:OwnedFd=guest.into();
        let child=cmd.env_clear().stdin(Stdio::from(peer)).stdout(Stdio::from(peer2)).stderr(Stdio::null()).spawn().ok()?;
        drop(cmd);
        let mut w=Self{pipe,child:Some(child),until,statements:[Vec::new(),Vec::new()]};
        let mut setup=[0u8;9];
        w.read_exact(&mut setup)?;
        if &setup[..5]!=b"RAPQ1"{return None;}
        for i in 0..2 {
            let x=5+i*2;
            let bytes=u16::from_be_bytes([setup[x],setup[x+1]]) as usize;
            if !(10..=768).contains(&bytes){return None;}
            let mut query=vec![0;bytes];
            w.read_exact(&mut query)?;
            let content=&query[..bytes-1];
            // Trusted Rattle installation supplies fixed SQL; keep this
            // transport guard and sqlite3_stmt_readonly as independent fences.
            if query[bytes-1]!=0||!content.starts_with(b"SELECT ")||!content.is_ascii()
                || content.contains(&0)||content.contains(&b';'){return None;}
            w.statements[i]=query;
        }
        Some(w)
    }
    fn remaining(&self)->Option<Duration>{
        self.until.checked_duration_since(Instant::now()).filter(|x|!x.is_zero())
    }
    fn read(&mut self,data:&mut [u8])->Option<usize>{
        loop{
            self.pipe.set_read_timeout(Some(self.remaining()?)).ok()?;
            match self.pipe.read(data){
                Ok(n)=>return Some(n),
                Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
                Err(_)=>return None,
            }
        }
    }
    fn read_exact(&mut self,data:&mut [u8])->Option<()>{
        let mut at=0;
        while at<data.len(){
            let n=self.read(&mut data[at..])?;
            if n==0{return None;}
            at+=n;
        }
        Some(())
    }
    pub fn decide(mut self, fields:&PolicyInput)->Option<bool>{
        let data=fields.encode()?;
        let mut at=0;
        while at<data.len(){
            self.pipe.set_write_timeout(Some(self.remaining()?)).ok()?;
            match self.pipe.write(&data[at..]){
                Ok(n) if n>0=>at+=n,
                Err(e) if e.kind()==io::ErrorKind::Interrupted=>continue,
                _=>return None,
            }
        }
        self.pipe.shutdown(Shutdown::Write).ok()?;
        let mut reply=[0u8;6];
        self.read_exact(&mut reply)?;
        if &reply[..5]!=b"RAPA1"||reply[5]>1||self.read(&mut [0u8;1])?!=0{return None;}
        loop{
            let remaining=self.remaining()?;
            if let Some(status)=self.child.as_mut()?.try_wait().ok()?{
                self.child.take();
                return status.success().then_some(reply[5]==1);
            }
            thread::sleep(remaining.min(Duration::from_micros(100)));
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self){
        if let Some(mut child)=self.child.take(){
            let _=child.kill();
            let _=child.wait();
        }
    }
}
