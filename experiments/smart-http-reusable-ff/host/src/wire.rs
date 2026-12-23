use crate::{gitread::hex,guest::run_exact,linux};
use std::{io,process::Command,time::Instant};

pub enum Plan { Continue, Final }
pub struct UploadWire {
    core:linux::Executable, emulator:Option<linux::Executable>, wrapper:Option<linux::Executable>,
}
fn invalid()->io::Error {io::Error::new(io::ErrorKind::InvalidData,"native wire verifier refused")}
impl UploadWire {
    pub fn new(core:linux::Executable,emulator:Option<linux::Executable>,wrapper:Option<linux::Executable>)->Self {
        Self{core,emulator,wrapper}
    }
    fn command(&self)->io::Result<Command> {
        let core=self.core.fd_path()?;
        match (&self.emulator,&self.wrapper) {
            (None,None)=>Ok(Command::new(core)),
            (Some(emu),None)=>{let mut c=Command::new(emu.fd_path()?);c.arg(core);Ok(c)},
            (Some(emu),Some(wrapper))=>{let mut c=Command::new(wrapper.fd_path()?);c.arg(emu.fd_path()?).arg(core);Ok(c)},
            _=>Err(invalid()),
        }
    }
    pub fn advertise(&self,tip:&[u8;20],v1:bool,stop:Instant)->io::Result<Vec<u8>> {
        let mut cmd=self.command()?;
        let tip=hex(tip);
        cmd.env_clear().arg("advertise").arg(if v1 {"1"} else {"0"}).arg(&tip);
        let bytes=run_exact(cmd,b"",512,stop)?;
        if !bytes.starts_with(b"001e# service=git-upload-pack\n0000") || !bytes.ends_with(b"0000")
            || !bytes.windows(40).any(|x|x==tip.as_bytes()) { return Err(invalid()); }
        Ok(bytes)
    }
    pub fn plan(&self,tip:&[u8;20],body:&[u8],stop:Instant)->io::Result<Plan> {
        let mut cmd=self.command()?;
        cmd.env_clear().arg("plan").arg(hex(tip));
        let result=run_exact(cmd,body,9,stop)?;
        match result.as_slice() {
            b"R0008NAK\n"=>Ok(Plan::Continue),
            b"F0008NAK\n"=>Ok(Plan::Final),
            _=>Err(invalid()),
        }
    }
}
