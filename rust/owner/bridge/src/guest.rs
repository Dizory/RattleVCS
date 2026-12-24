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

pub struct Guest(pub(crate) crate::pin::Program);
impl Guest{pub fn command(&self)->io::Result<Command>{self.0.command()}}
pub fn run_exact_in(command:Command,input:&[u8],limit:usize,stop:Instant,cwd:&std::path::Path)->io::Result<Vec<u8>> {
    match run_status_in(command,input,limit,stop,cwd)?{(0,bytes)=>Ok(bytes),_=>Err(failed())}
}
fn run_status_in(mut command:Command,input:&[u8],limit:usize,stop:Instant,cwd:&std::path::Path)->io::Result<(i32,Vec<u8>)> {
        let stop = stop.min(Instant::now() + Duration::from_secs(2));
        if Instant::now() >= stop { return Err(deadline()); }
        if input.len()>1_400_000 || limit==0 || limit>2_097_153 { return Err(failed()); }
        let mut p = Reap(command.current_dir(cwd).stdin(Stdio::piped()).stdout(Stdio::piped())
            .stderr(Stdio::null()).spawn()?);
        let mut writer = p.0.stdin.take();
        if input.is_empty() { writer = None; }
        let mut reader = p.0.stdout.take().ok_or_else(failed)?;
        if let Some(w) = writer.as_ref() { linux::nonblocking(w.as_raw_fd())?; }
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
                    Err(e) if e.kind()==io::ErrorKind::BrokenPipe=>{ writer=None; advanced=true; },
                    Err(e) => return Err(e),
                }
            }
            if !eof {
                match reader.read(&mut buffer) {
                    Ok(0) => { eof = true; advanced = true; }
                    Ok(n) => {
                        if out.len() + n > limit { return Err(failed()); }
                        out.extend_from_slice(&buffer[..n]);
                        advanced = true;
                    }
                    Err(e) if matches!(e.kind(),io::ErrorKind::WouldBlock|io::ErrorKind::Interrupted) => {}
                    Err(e) => return Err(e),
                }
            }
            if eof {
                if let Some(status) = p.0.try_wait()? {
                    return match status.code() {
                        Some(0) if pos==input.len()=>Ok((0,out)),
                        Some(code) if code!=0 && out.is_empty()=>Ok((code,out)),
                        _=>Err(failed()),
                    };
                }
            }
            if !advanced { thread::sleep(Duration::from_millis(2)); }
        }
    }
