// SPDX-License-Identifier: MIT
//! Disposable-only accepted-stream driver; never part of production ingress.
use rv_owner_custody::Admission;
use rv_owner_lfs::{Config,Lane};
use std::{io::{self,Write},net::TcpListener,path::Path,sync::{Arc,atomic::AtomicBool},time::{Duration,Instant}};
fn run()->io::Result<()>{
 let a=std::env::args().skip(1).collect::<Vec<_>>();
 let bad=||io::Error::new(io::ErrorKind::InvalidInput,"Invalid synthetic LFS fixture");
 if a.len()!=8||!matches!(a[7].as_str(),"0"|"1"){return Err(bad())}
 let claim=Arc::new(Admission::open(Path::new(&a[0]),Path::new(&a[1]),Path::new(&a[2]),&a[3],Instant::now()+Duration::from_secs(30))?);
 let place=Lane::open(claim,Config{original_lfs:Path::new(&a[4]),copy_lfs:Path::new(&a[5]),enrollment:Path::new(&a[6]),
  public_host:"127.0.0.1",public_port:std::env::var("RV_QA_PUBLIC_PORT").ok().and_then(|v|v.parse().ok()).ok_or_else(bad)?,
  uploads:a[7]=="1"},Arc::new(AtomicBool::new(false)))?;
 let lis=TcpListener::bind(("127.0.0.1",0))?;
 println!("READY {}",lis.local_addr()?.port());io::stdout().flush()?;
 for s in lis.incoming(){place.serve_serial(s?)?;}
 Ok(())
}
fn main(){if run().is_err(){eprintln!("Synthetic LFS fixture refused.");std::process::exit(2)}}
