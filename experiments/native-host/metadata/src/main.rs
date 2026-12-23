#![cfg(target_os = "linux")]
mod linux;
mod guest;
mod gitread;
mod http;

use std::{io,path::PathBuf};

fn bad() -> io::Error { io::Error::new(io::ErrorKind::InvalidInput,"invalid lab configuration") }

fn main_result() -> io::Result<()> {
    let (mut repo,mut executable,mut tip,mut port,mut count)=(None,None,None,None,None);
    let (mut emulator,mut wrapper)=(None,None);
    let mut args=std::env::args_os().skip(1);
    while let Some(key)=args.next() {
        let v=args.next().ok_or_else(bad)?;
        match key.to_str() {
            Some("--fixture") if repo.is_none() => repo=Some(PathBuf::from(v)),
            Some("--guest") if executable.is_none() => executable=Some(PathBuf::from(v)),
            Some("--x86-emulator") if emulator.is_none() => emulator=Some(PathBuf::from(v)),
            Some("--qa-aarch64-wrapper") if wrapper.is_none() => wrapper=Some(PathBuf::from(v)),
            Some("--expected-tip") if tip.is_none() => tip=Some(gitread::oid(v.to_str().ok_or_else(bad)?.as_bytes())?),
            Some("--port") if port.is_none() => port=Some(v.to_str().ok_or_else(bad)?.parse::<u16>().map_err(|_| bad())?),
            Some("--requests") if count.is_none() => count=Some(v.to_str().ok_or_else(bad)?.parse::<usize>().map_err(|_| bad())?),
            _=>return Err(bad()),
        }
    }
    let count=count.unwrap_or(1);
    if !(1..=64).contains(&count) { return Err(bad()); }
    let source=gitread::Source::new(linux::repo_root(&repo.ok_or_else(bad)?)?,tip.ok_or_else(bad)?)?;
    let arm=cfg!(target_arch="aarch64");
    if (arm && emulator.is_none()) || (wrapper.is_some() && (!arm || emulator.is_none())) { return Err(bad()); }
    let emulator=emulator.map(|p| linux::operator_emulator(&p, if arm { 183 } else { 62 })).transpose()?;
    let wrapper=wrapper.map(|p| linux::operator_emulator(&p,62)).transpose()?;
    let guest=guest::Guest::new(linux::trusted_guest(&executable.ok_or_else(bad)?)?,emulator,wrapper);
    http::run(port.unwrap_or(0),count,source,guest)
}
fn main() {
    if main_result().is_err() {
        eprintln!("Fixture host refused or became unavailable.");
        std::process::exit(1);
    }
}
