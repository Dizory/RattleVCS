// SPDX-License-Identifier: MIT
//! Real .29 source/copy owner-granted Large read proof; no service, no writer.
use rv_owner_custody::{Admission,LargeAdmission};
use rv_owner_large_bridge::ClassicReadOnly;
use rv_large::{LargeRepo,repo::ViewSection,repo::Preview};
use std::{env,fs::File,io::{self,BufRead,Write},path::Path,time::{Duration,Instant}};
fn main()->io::Result<()>{
 let a:Vec<_>=env::args().skip(1).collect();
 let p=Path::new(&a[0]);let slug=&a[1];
 if p.parent()!=Some(Path::new("/tmp"))||!p.file_name().unwrap().to_string_lossy().starts_with("rv-large-owner-"){return Err(io::ErrorKind::PermissionDenied.into());}
 let source=p.join("fixture/original");let copy=p.join("fixture/copy");let state=p.join("state");let control=p.join("control");
 let until=Instant::now()+Duration::from_secs(60);
 // Ordinary admission must fail old per-file census, before separate mode
 // takes leases. This is not tested while the admitted owner holds locks.
 if Admission::open(&source,&copy,&state,slug,until).is_ok(){return Err(io::ErrorKind::InvalidData.into());}
 let owner=LargeAdmission::cold_large_registry(&source,&copy,&state,&control,slug,until)?;
 let gate=owner.enter_read()?;
 let bridge=ClassicReadOnly::from_owner(&gate,until)?;
 let snapshot=LargeRepo::registered(gate.repo()?,gate.registration())?.snapshot(until)?;
 let tip=*snapshot.heads.get("main").ok_or(io::ErrorKind::InvalidData)?;
 let stdin=io::stdin();let mut lines=stdin.lock().lines();
 let user=lines.next().ok_or(io::ErrorKind::UnexpectedEof)??;
 let token=lines.next().ok_or(io::ErrorKind::UnexpectedEof)??;
 assert!(bridge.advertisement(&gate,user.as_bytes(),b"invalid", &snapshot,until).is_err());
 assert_eq!(bridge.advertisement(&gate,user.as_bytes(),token.as_bytes(),&snapshot,until)?.heads,snapshot.heads);
 let view=bridge.view(&gate,user.as_bytes(),token.as_bytes(),"main",Some(tip),ViewSection::File,"large.bin",until)?;
 assert!(matches!(view.preview,Some(Preview::Large)));
 let(mut export,bytes)=bridge.export(&gate,user.as_bytes(),token.as_bytes(),&snapshot,&["refs/heads/main".to_string()],until)?;
 let mut dest=File::create_new(p.join("native.pack"))?;
 assert_eq!(io::copy(&mut export,&mut dest)?,bytes as u64);
 drop(dest);
 assert!(bridge.export(&gate,user.as_bytes(),token.as_bytes(),&snapshot,&["refs/heads/not-found".to_string()],until).is_err());
 let mut stale=snapshot.clone();stale.heads.insert("main".to_owned(),[7;20]);
 assert!(bridge.advertisement(&gate,user.as_bytes(),token.as_bytes(),&stale,until).is_err());
 println!("OWNER_LARGE_READY");io::stdout().flush()?;
 // QA simulates fresh scoped revocation in the genuine old schema.
 let _=lines.next().ok_or(io::ErrorKind::UnexpectedEof)??;
 assert!(bridge.download(&gate,user.as_bytes(),token.as_bytes(),"main",tip,Some("large.bin"),until).is_err());
 println!("OWNER_LARGE_REVOKED_DENIED");Ok(())
}
