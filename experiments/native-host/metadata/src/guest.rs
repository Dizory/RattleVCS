use crate::linux;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn failed() -> io::Error { io::Error::new(io::ErrorKind::InvalidData, "native guest refused") }
pub(crate) fn deadline() -> io::Error { io::Error::new(io::ErrorKind::TimedOut, "native guest deadline") }

struct Reap(Child);
impl Drop for Reap {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

pub struct Guest {
    executable: linux::Executable,
    emulator: Option<linux::Executable>,
    qa_wrapper: Option<linux::Executable>,
}
impl Guest {
    pub fn new(executable: linux::Executable, emulator: Option<linux::Executable>,
               qa_wrapper: Option<linux::Executable>) -> Self {
        Self{executable,emulator,qa_wrapper}
    }
    fn command(&self) -> io::Result<Command> {
        let guest=self.executable.fd_path()?;
        match (&self.emulator,&self.qa_wrapper) {
            (None,None)=>Ok(Command::new(guest)),
            (Some(emulator),None)=>{
                let mut cmd=Command::new(emulator.fd_path()?);
                cmd.arg(guest);
                Ok(cmd)
            }
            (Some(emulator),Some(wrapper))=>{
                let mut cmd=Command::new(wrapper.fd_path()?);
                cmd.arg(emulator.fd_path()?).arg(guest);
                Ok(cmd)
            }
            _=>Err(failed()),
        }
    }

    pub fn call(&self, command: &[u8], raw: &[u8], limit: usize, stop: Instant) -> io::Result<Vec<u8>> {
        let stop = stop.min(Instant::now() + Duration::from_secs(2));
        if Instant::now() >= stop { return Err(deadline()); }
        if command.is_empty() || command.len() > 2 || raw.len() > 65_600 || limit > 65_600 {
            return Err(failed());
        }
        let mut input = Vec::with_capacity(command.len() + raw.len());
        input.extend_from_slice(command);
        input.extend_from_slice(raw);
        let mut p = Reap(self.command()?.env_clear().current_dir("/").stdin(Stdio::piped()).stdout(Stdio::piped())
            .stderr(Stdio::null()).spawn()?);
        let mut writer = p.0.stdin.take();
        let mut reader = p.0.stdout.take().ok_or_else(failed)?;
        linux::nonblocking(writer.as_ref().ok_or_else(failed)?.as_raw_fd())?;
        linux::nonblocking(reader.as_raw_fd())?;
        let mut pos = 0;
        let mut out = Vec::new();
        let mut eof = false;
        let mut buffer = [0u8; 8192];
        loop {
            if Instant::now() >= stop { return Err(deadline()); }
            let mut advanced = false;
            if let Some(w) = writer.as_mut() {
                match w.write(&input[pos..]) {
                    Ok(0) => return Err(failed()),
                    Ok(n) => {
                        pos += n;
                        advanced = true;
                        if pos == input.len() { writer = None; } // signal input EOF immediately
                    }
                    Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::Interrupted) => {}
                    Err(e) => return Err(e),
                }
            }
            if !eof {
                match reader.read(&mut buffer) {
                    Ok(0) => { eof = true; advanced = true; }
                    Ok(n) => {
                        if out.len() + n > limit + 1 { return Err(failed()); }
                        out.extend_from_slice(&buffer[..n]);
                        advanced = true;
                    }
                    Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::Interrupted) => {}
                    Err(e) => return Err(e),
                }
            }
            if eof {
                if let Some(status) = p.0.try_wait()? {
                    if !status.success() || pos != input.len() || out.first() != Some(&b'+') { return Err(failed()); }
                    return Ok(out.split_off(1));
                }
            }
            if !advanced { thread::sleep(Duration::from_millis(2)); }
        }
    }
}
