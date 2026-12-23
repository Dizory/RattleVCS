// SPDX-License-Identifier: MIT
//! Test-only independent SQLite writer owner and exercised real writer API.
//! No ordinary auth DB file descriptor opens or unauthorized actions.
use reviewed::{permit_write_fixture,FixtureOutcome};
use std::{ffi::{CString,c_void},io::{self,Read,Write},os::unix::ffi::OsStrExt,ptr,time::{Duration,Instant}};
extern "C"{
 fn sqlite3_open_v2(path:*const i8,db:*mut *mut c_void,flags:i32,vfs:*const i8)->i32;
 fn sqlite3_exec(db:*mut c_void,sql:*const i8,cb:*const c_void,ctx:*mut c_void,err:*mut *mut i8)->i32;
 fn sqlite3_close(db:*mut c_void)->i32;
}
struct Db(*mut c_void);
impl Drop for Db {fn drop(&mut self){if !self.0.is_null(){unsafe{sqlite3_close(self.0);}}}}
impl Db{
 fn exec(&self,s:&std::ffi::CStr){
  assert_eq!(unsafe{sqlite3_exec(self.0,s.as_ptr(),ptr::null(),ptr::null_mut(),ptr::null_mut())},0);
 }
}
fn main(){
 let arg=std::env::args_os().collect::<Vec<_>>();
 assert_eq!(arg.len(),2);
 let db_path=std::path::PathBuf::from(&arg[1]);
 let path=CString::new(db_path.as_os_str().as_bytes()).unwrap();
 let mut head=[0u8;10];let mut data=[0u8;142];
 let mut raw=io::stdin().lock();raw.read_exact(&mut head).unwrap();
 assert_eq!(&head[..7],b"RVACL1\0");
 let a=head[7] as usize;let b=a+head[8] as usize;let c=b+head[9] as usize;
 assert!(c<=data.len());
 raw.read_exact(&mut data[..c]).unwrap();
 let mut held=Db(ptr::null_mut());
 assert_eq!(unsafe{sqlite3_open_v2(path.as_ptr(),&mut held.0,0x01000002,ptr::null())},0);
 held.exec(c"PRAGMA trusted_schema=OFF; BEGIN IMMEDIATE;");
 // This calls the new deployed API, including fresh per-request O_PATH
 // witnesses being created/dropped and two actual SQLite read snapshots.
 std::thread::spawn(move||{
  for _ in 0..2{
   assert_eq!(permit_write_fixture(&db_path,&data[..a],&data[a..b],&data[b..c],
       Instant::now()+Duration::from_secs(8)),FixtureOutcome::Permitted);
  }
 }).join().unwrap();
 print!("HELD after two real per-request permits\n");io::stdout().flush().unwrap();
 let mut release=[0u8;1];raw.read_exact(&mut release).unwrap();assert_eq!(&release,b"G");
 held.exec(c"COMMIT;");
 println!("RELEASED");
}
