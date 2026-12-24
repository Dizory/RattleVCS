// SPDX-License-Identifier: MIT
//! Private QA exerciser. No listener or production auth claims.
use rv_large::{LargeRepo,repo::{self,ViewSection,Preview}};
use std::{env,fs::{self,File},io,path::Path,time::{Duration,Instant}};
fn main()->io::Result<()>{
 let a:Vec<_>=env::args().skip(1).collect();
 let p=Path::new(a.get(1).ok_or_else(||io::ErrorKind::InvalidInput)?);
 // Fail closed on non-QA path. No production writer is exported by this tool.
 if !p.components().any(|c|c.as_os_str().to_string_lossy().starts_with("rv-large-native-qa.")){return Err(io::ErrorKind::PermissionDenied.into());}
 let marker=fs::read(p.join(".rv-forge-registration"))?;
 let open=||LargeRepo::registered(File::open(p)?,&marker);
 let r=open()?;
 let stop=Instant::now()+Duration::from_secs(90);
 match a.first().map(String::as_str){
  Some("push") if a.len()==5=>{
   let old=if a[2]=="0"{None}else{Some(repo::oid(a[2].as_bytes())?)};
   let new=repo::oid(a[3].as_bytes())?;
   let mut source=File::open(&a[4])?;
   let mut spool=r.scratch()?;
   io::copy(&mut source,&mut spool)?;
   let prepare=r.prepare_push("main",old,new,&spool,0,stop)?;
   // This proof fixture tests object installation. The independent stock
   // oracle advances the synthetic ref later; no CAS is asserted here.
   prepare.install(&open()?,&marker,stop,||true)?;
  },
  Some("export") if a.len()==3=>{
   let (mut f,n)=r.export(&["refs/heads/main".to_owned()],stop)?;
   let mut dest=File::create_new(&a[2])?;if io::copy(&mut f,&mut dest)?!=n as u64{return Err(io::ErrorKind::InvalidData.into());}
  },
  Some("download") if a.len()==5=>{
   let tip=repo::oid(a[2].as_bytes())?;
   let path=if a[3]=="ZIP"{None}else{Some(a[3].as_str())};
   let (mut f,n,_)=r.prepare_download("main",tip,path,stop)?.finish(&open()?,stop,||true)?;
   let mut output=File::create_new(&a[4])?;
   if io::copy(&mut f,&mut output)?!=n as u64{return Err(io::ErrorKind::InvalidData.into());}
  },
  Some("view") if a.len()==4=>{
   let expected=repo::oid(a[2].as_bytes())?;
   let view=r.prepare_view("main",Some(expected),ViewSection::File,&a[3],stop)?.finish(&open()?,stop,||true)?;
   if !matches!(view.preview,Some(Preview::Large)) {return Err(io::ErrorKind::InvalidData.into());}
   println!("VIEW_BYTES {}",view.size.ok_or(io::ErrorKind::InvalidData)?);
  },
  _=>return Err(io::ErrorKind::InvalidInput.into()),
 }
 Ok(())
}
