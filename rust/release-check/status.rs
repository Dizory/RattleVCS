// SPDX-License-Identifier: MIT
//! Small shared release status protocol. No network or mutable Forge state.
use std::{fs::OpenOptions,io::Read,os::unix::fs::OpenOptionsExt,time::{SystemTime,UNIX_EPOCH}};
pub const DIR:&str="/run/rattlevcs-release-check";
pub const FILE:&str="/run/rattlevcs-release-check/release.status";
pub const RELEASES:&str="https://github.com/Dizory/RattleVCS/releases";
pub fn now()->Option<u64>{Some(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs())}
pub fn version(raw:&str)->Option<[u32;3]> {
 let s=raw.strip_prefix('v').unwrap_or(raw);
 if s.len()>32{return None}
 let mut v=[0;3];let mut parts=s.split('.');
 for c in &mut v {let p=parts.next()?;if p.is_empty()||p.len()>10||!p.bytes().all(|b|b.is_ascii_digit())||p.len()>1&&p.starts_with('0'){return None}*c=p.parse().ok()?;}
 if parts.next().is_some(){return None}Some(v)
}
/// The release build sets this once for the CLI, browser and update checker.
/// A Cargo package version only identifies an individual workspace crate.
pub fn installed() -> Option<&'static str> {
    option_env!("RV_RELEASE_VERSION").filter(|raw| version(raw).is_some())
}
pub fn utc(epoch:u64)->Option<String>{
 if epoch>253402300799{return None}
 // Gregorian civil date from days since Unix epoch.
 let z=(epoch/86400) as i64+719468;let era=z/146097;let doe=z-era*146097;
 let yoe=(doe-doe/1460+doe/36524-doe/146096)/365;let y=yoe+era*400;
 let doy=doe-(365*yoe+yoe/4-yoe/100);let mp=(5*doy+2)/153;
 let d=doy-(153*mp+2)/5+1;let m=mp+if mp<10{3}else{-9};let y=y+if m<=2{1}else{0};
 Some(format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",(epoch%86400)/3600,(epoch%3600)/60,epoch%60))
}
pub fn release_url(tag:&str)->Option<String>{version(tag)?;Some(format!("{RELEASES}/tag/{tag}"))}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct Status{pub installed:String,pub checked:u64,pub latest:Option<String>}
impl Status {
 pub fn parse(b:&[u8])->Option<Self>{
  if b.len()>256{return None}
  let s=std::str::from_utf8(b).ok()?;let mut l=s.split_terminator('\n');
  if l.next()? != "RV-RELEASE-1"{return None}
  let installed=l.next()?.to_owned();version(&installed)?;
  let t=l.next()?;if t.len()>20||!t.bytes().all(|x|x.is_ascii_digit()){return None}
  let checked:u64=t.parse().ok()?;if checked==0||utc(checked).is_none(){return None}
  let latest=match l.next()?{"-"=>None,x=>{version(x)?;Some(x.to_owned())}};
  if l.next().is_some(){return None}Some(Self{installed,checked,latest})
 }
 pub fn encode(&self)->String{format!("RV-RELEASE-1\n{}\n{}\n{}\n",self.installed,self.checked,self.latest.as_deref().unwrap_or("-"))}
 pub fn update(&self)->bool { self.latest.as_ref().and_then(|x|version(x)).zip(version(&self.installed)).is_some_and(|(a,b)|a>b) }
}
pub fn read()->Option<Status>{
 #[cfg(target_arch="x86_64")]let nofollow=0o400000;
 #[cfg(target_arch="aarch64")]let nofollow=0o100000;
 let f=OpenOptions::new().read(true).custom_flags(nofollow|0o4000|0o2000000).open(FILE).ok()?;
 let m=f.metadata().ok()?;if !m.is_file()||m.len()>256{return None}
 let mut b=Vec::new();f.take(257).read_to_end(&mut b).ok()?;Status::parse(&b)
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn versions(){assert!(version("v1.10.0")>version("1.9.9"));for a in ["1.0","1.0.0-rc.1","v1.0.0+build","1.01.0","1.0.0/","javascript:"," 1.0.0"]{assert!(version(a).is_none());}}
 #[test]fn utc_dates(){assert_eq!(utc(0).as_deref(),Some("1970-01-01 00:00:00 UTC"));assert_eq!(utc(951782400).as_deref(),Some("2000-02-29 00:00:00 UTC"));assert_eq!(utc(253402300799).as_deref(),Some("9999-12-31 23:59:59 UTC"));assert!(utc(u64::MAX).is_none());}
 #[test]fn status(){for latest in [None,Some("v1.1.0".to_owned()),Some("0.9.0".to_owned())]{let x=Status{installed:"1.0.0".into(),checked:123,latest};assert_eq!(Status::parse(x.encode().as_bytes()),Some(x.clone()));assert_eq!(x.update(),x.latest.as_deref()==Some("v1.1.0"));}assert!(Status::parse(b"RV-RELEASE-1\n1.0.0\n123\n<script>\n").is_none());}
}
