#![cfg(target_os="linux")]
mod linux;
mod auth;
mod guest;
mod gitread;
mod http;
mod wire;

use std::{io,path::{Path,PathBuf}};

fn bad()->io::Error {io::Error::new(io::ErrorKind::InvalidInput,"invalid git fixture configuration")}
fn valid_slug(s:&str)->bool {
    let s=s.as_bytes(); let good=|b:u8|b.is_ascii_lowercase()||b.is_ascii_digit();
    (1..=63).contains(&s.len()) && good(s[0]) && good(s[s.len()-1])
        && s.iter().all(|&b|good(b)||b==b'-')
}
fn opt_elf(path:&Option<PathBuf>,arch:u16)->io::Result<Option<linux::Executable>> {
    path.as_ref().map(|p|linux::operator_emulator(p,arch)).transpose()
}
fn required(path:&Option<PathBuf>)->io::Result<&Path> {path.as_deref().ok_or_else(bad)}

fn run()->io::Result<()> {
    let (mut fixture,mut core,mut wire,mut tip,mut port,mut count)=(None,None,None,None,None,None);
    let (mut emulator,mut wrapper,mut adapter,mut dbpath,mut slug,mut policy)=(None,None,None,None,None,None);
    let (mut qa_policy_emulator,mut qa_sysroot)=(None,None);
    let mut args=std::env::args_os().skip(1);
    while let Some(k)=args.next() {
        let v=args.next().ok_or_else(bad)?;
        match k.to_str() {
            Some("--fixture") if fixture.is_none()=>fixture=Some(PathBuf::from(v)),
            Some("--guest") if core.is_none()=>core=Some(PathBuf::from(v)),
            Some("--upload-wire") if wire.is_none()=>wire=Some(PathBuf::from(v)),
            Some("--acl-adapter") if adapter.is_none()=>adapter=Some(PathBuf::from(v)),
            Some("--pat-policy") if policy.is_none()=>policy=Some(PathBuf::from(v)),
            Some("--auth-db") if dbpath.is_none()=>dbpath=Some(PathBuf::from(v)),
            Some("--slug") if slug.is_none()=>slug=Some(v.into_string().map_err(|_|bad())?),
            Some("--x86-emulator") if emulator.is_none()=>emulator=Some(PathBuf::from(v)),
            Some("--qa-aarch64-wrapper") if wrapper.is_none()=>wrapper=Some(PathBuf::from(v)),
            Some("--qa-sysroot") if qa_sysroot.is_none()=>qa_sysroot=Some(PathBuf::from(v)),
            Some("--qa-policy-emulator") if qa_policy_emulator.is_none()=>qa_policy_emulator=Some(PathBuf::from(v)),
            Some("--expected-tip") if tip.is_none()=>tip=Some(gitread::oid(v.to_str().ok_or_else(bad)?.as_bytes())?),
            Some("--port") if port.is_none()=>port=Some(v.to_str().ok_or_else(bad)?.parse::<u16>().map_err(|_|bad())?),
            Some("--requests") if count.is_none()=>count=Some(v.to_str().ok_or_else(bad)?.parse::<usize>().map_err(|_|bad())?),
            _=>return Err(bad()),
        }
    }
    let slug=slug.ok_or_else(bad)?;
    let count=count.unwrap_or(16);
    if !valid_slug(&slug) || !(1..=64).contains(&count) { return Err(bad()); }
    let arm=cfg!(target_arch="aarch64");
    if (arm && emulator.is_none()) || (wrapper.is_some() && (!arm||emulator.is_none()))
        || (wrapper.is_some() != qa_sysroot.is_some()) || (qa_policy_emulator.is_some() && wrapper.is_none())
    { return Err(bad()); }
    if let Some(path)=&qa_sysroot {
        if path.canonicalize()?!=*path || !path.is_dir() { return Err(bad()); }
    }
    let arch=if arm {183}else{62};
    let repo=gitread::Source::new(linux::repo_root(required(&fixture)?)?,tip.ok_or_else(bad)?,&slug)?;
    let rv=guest::Guest::new(linux::trusted_guest(required(&core)?)?,opt_elf(&emulator,arch)?,opt_elf(&wrapper,62)?);
    let wire=wire::UploadWire::new(linux::trusted_upload_wire(required(&wire)?)?,opt_elf(&emulator,arch)?,opt_elf(&wrapper,62)?);
    let policy=policy.ok_or_else(bad)?;
    let policy_emulator=if let Some(p)=qa_policy_emulator {
        Some((linux::operator_emulator(&p,62)?,p))
    } else {
        emulator.as_ref().map(|p|linux::operator_emulator(p,arch).map(|fd|(fd,p.clone()))).transpose()?
    };
    let auth=auth::Authorizer::new(linux::AuthDatabase::open(required(&dbpath)?,&slug)?,
                                   linux::trusted_auth_adapter(required(&adapter)?)?,
                                   (linux::trusted_pat_policy(&policy)?,policy),
                                   policy_emulator,opt_elf(&wrapper,62)?,qa_sysroot);
    http::Smart{slug,repo,rv,wire,auth}.run(port.unwrap_or(0),count)
}
fn main() {
    if run().is_err() {
        eprintln!("Smart Git fixture refused or became unavailable.");
        std::process::exit(1);
    }
}
