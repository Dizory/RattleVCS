// SPDX-License-Identifier: MIT
//! Standalone fixture demonstration of the library's two entry points.
use std::{env,io::{self,Read},path::PathBuf,time::{Duration,Instant}};
use rv_forge_push_fence_lab::{permit_write_fixture,publish_fixture,FixtureOutcome};

fn oid(row:&str)->Option<[u8;20]>{
    if row.len()!=40||!row.is_ascii(){return None;}
    let mut out=[0;20];
    for (i,byte) in out.iter_mut().enumerate(){*byte=u8::from_str_radix(&row[2*i..2*i+2],16).ok()?;}
    Some(out)
}
fn run()->Option<FixtureOutcome>{
    let mut args=env::args().skip(1);
    let db=PathBuf::from(args.next()?);
    let root=PathBuf::from(args.next()?);
    let old=oid(&args.next()?)?;
    let next=oid(&args.next()?)?;
    if args.next().is_some(){return None;}
    let mut bytes=Vec::new();
    io::stdin().take(153).read_to_end(&mut bytes).ok()?;
    let b=bytes.strip_prefix(b"RVACL1\0")?;
    if b.len()<3 || b.len()>145{return None;}
    let x=b[0] as usize+3;
    let y=x+b[1] as usize;
    if y+b[2] as usize!=b.len(){return None;}
    let (slug,user,pat)=(&b[3..x],&b[x..y],&b[y..]);
    let deadline=Instant::now()+Duration::from_secs(8);
    let out=permit_write_fixture(&db,slug,user,pat,deadline);
    if out!=FixtureOutcome::Permitted{return Some(out);}
    Some(publish_fixture(&db,&root,slug,user,pat,old,next,deadline))
}
fn main(){println!("{:?}",run().unwrap_or(FixtureOutcome::Refused));}
