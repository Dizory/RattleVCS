// SPDX-License-Identifier: MIT
//! Optional visible "Initialize with README" creates a real, ordinary Git
//! commit, PACK v2 and IDX v2 using our Git kernel. No Git subprocess and
//! no inferred LFS patterns, additional branches, or imported data.
use super::{bad,hex,put};use std::{io,path::Path,time::{SystemTime,UNIX_EPOCH}};
fn canon(t:u8,b:&[u8])->io::Result<Vec<u8>>{rv_kernel::canonical(t,b).ok_or_else(bad)}
fn oid(d:&[u8])->io::Result<[u8;20]>{let mut frame=vec![b'H'];frame.extend_from_slice(d);let r=rv_kernel::dispatch(&frame).ok_or_else(bad)?;if r.first()!=Some(&b'+'){return Err(bad())}r[1..].try_into().map_err(|_|bad())}
pub fn create(root:&Path,slug:&str)->io::Result<()>{
 let bl=canon(b'B',format!("# {slug}\n").as_bytes())?;
 let mut entry=b"100644 README.md\0".to_vec();entry.extend_from_slice(&oid(&bl)?);let tr=canon(b'T',&entry)?;
 let clock=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|bad())?.as_secs();
 let person=format!("RattleVCS <noreply@localhost> {clock} +0000");
 let cm=canon(b'C',format!("tree {}\nauthor {person}\ncommitter {person}\n\nInitial commit\n",hex(&oid(&tr)?)).as_bytes())?;
 let tip=hex(&oid(&cm)?);let mut list=3u32.to_be_bytes().to_vec();
 for obj in [bl,tr,cm]{list.extend_from_slice(&(obj.len() as u32).to_be_bytes());list.extend_from_slice(&obj)}
 let pack=rv_kernel::pack_writer::write(&list).ok_or_else(bad)?;let idx=rv_kernel::pack_reader::index_packet(&pack).ok_or_else(bad)?;
 let name=format!("pack-{}",hex(&pack[pack.len()-20..]));let dir=root.join("objects/pack");
 put(&dir.join(format!("{name}.pack")),&pack,0o400)?;put(&dir.join(format!("{name}.idx")),&idx,0o400)?;
 put(&root.join("packed-refs"),format!("# pack-refs with: peeled fully-peeled sorted \n{tip} refs/heads/main\n").as_bytes(),0o600)
}
