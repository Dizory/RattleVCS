use crate::{guest::run_exact,linux};
use std::io;
use std::process::Command;
use std::time::Instant;

pub struct Credentials { pub(crate) username:Vec<u8>, pub(crate) pat:Vec<u8> }

fn invalid()->io::Error { io::Error::new(io::ErrorKind::InvalidData,"malformed authorization") }
fn alphabet(n:u8)->io::Result<u8> {
    match n {
        b'A'..=b'Z'=>Ok(n-b'A'),b'a'..=b'z'=>Ok(n-b'a'+26),b'0'..=b'9'=>Ok(n-b'0'+52),
        b'+'=>Ok(62),b'/'=>Ok(63),_=>Err(invalid()),
    }
}
pub fn decode_basic(header:&str)->io::Result<Credentials> {
    let (scheme,s)=header.split_once(' ').ok_or_else(invalid)?;
    if !scheme.eq_ignore_ascii_case("Basic") || !(64..=108).contains(&s.len()) || s.len()%4!=0 {
        return Err(invalid());
    }
    let mut decoded=Vec::with_capacity(81);
    let n=s.len()/4;
    for (i,x) in s.as_bytes().chunks_exact(4).enumerate() {
        let a=alphabet(x[0])?;let b=alphabet(x[1])?;
        decoded.push(a<<2 | b>>4);
        if x[2]==b'=' {
            if i+1!=n || x[3]!=b'=' || b&15!=0 { return Err(invalid()); }
            continue;
        }
        let c=alphabet(x[2])?;
        decoded.push(b<<4 | c>>2);
        if x[3]==b'=' {
            if i+1!=n || c&3!=0 { return Err(invalid()); }
        } else { decoded.push(c<<6 | alphabet(x[3])?); }
    }
    let at=decoded.iter().position(|&b|b==b':').ok_or_else(invalid)?;
    let username=decoded[..at].to_vec();
    let pat=decoded[at+1..].to_vec();
    if username.is_empty() || username.len()>32 || !username.iter().all(|v|v.is_ascii_graphic())
        || !pat.starts_with(b"rvp_") || pat.len()!=47
        || !pat[4..].iter().all(|b|b.is_ascii_alphanumeric() || *b==b'-' || *b==b'_')
    { return Err(invalid()); }
    Ok(Credentials{username,pat})
}

pub struct Authorizer {
    fixture_db:linux::AuthDatabase,
    helper:linux::Executable,
    policy:(linux::Executable,std::path::PathBuf),
    policy_emulator:Option<(linux::Executable,std::path::PathBuf)>,
    qa_wrapper:Option<linux::Executable>,
    qa_sysroot:Option<std::path::PathBuf>,
}
impl Authorizer {
    pub fn new(fixture_db:linux::AuthDatabase,helper:linux::Executable,policy:(linux::Executable,std::path::PathBuf),
               policy_emulator:Option<(linux::Executable,std::path::PathBuf)>,qa_wrapper:Option<linux::Executable>,
               qa_sysroot:Option<std::path::PathBuf>)->Self {
        Self{fixture_db,helper,policy,policy_emulator,qa_wrapper,qa_sysroot}
    }
    pub fn fixture_path(&self)->io::Result<&std::path::Path> { self.fixture_db.path() }
    pub fn permit(&self,slug:&str,who:&Credentials,stop:Instant)->io::Result<bool> {
        let helper=self.helper.fd_path()?;
        let mut cmd=if let Some(wrapper)=&self.qa_wrapper {
            let mut c=Command::new(wrapper.fd_path()?);
            if let Some(sysroot)=&self.qa_sysroot {
                // For audited QA emulation only: -L can also alias a literal
                // root open. Load GNU libc without changing fixture paths.
                let libs=sysroot.join("usr/lib/aarch64-linux-gnu");
                c.arg(libs.join("ld-linux-aarch64.so.1")).arg("--library-path").arg(libs);
            }
            c.arg(helper); c
        } else { Command::new(helper) };
        cmd.env_clear().env("RV_PAT_POLICY",self.policy.0.checked_path(&self.policy.1)?)
            .arg("check-pat").arg(self.fixture_db.path()?);
        if let Some((emulator,path))=&self.policy_emulator {
            cmd.env("RV_PAT_POLICY_QEMU",emulator.checked_path(path)?);
        }
        let mut request=b"RVACL1\0".to_vec();
        request.extend([slug.len() as u8,who.username.len() as u8,who.pat.len() as u8]);
        request.extend(slug.as_bytes());request.extend(&who.username);request.extend(&who.pat);
        let verdict=run_exact(cmd,&request,7,stop)?;
        self.policy.0.checked_path(&self.policy.1)?;
        if let Some((emulator,path))=&self.policy_emulator { emulator.checked_path(path)?; }
        self.fixture_db.path()?; // refuse replacing or rebinding the DB across the decision
        match verdict.as_slice() {
            b"+allow\n"=>Ok(true), b"+deny\n"=>Ok(false), _=>Err(invalid()),
        }
    }
}
