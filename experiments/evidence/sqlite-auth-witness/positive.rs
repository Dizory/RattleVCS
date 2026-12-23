// SPDX-License-Identifier: MIT
// Acceptance only: include the corrected, fully built Git host's production
// Linux module, never a local copy or reimplementation of its path check.
#![allow(dead_code)]
mod linux { include!(env!("RATTLE_VALIDATED_LINUX_RS")); }
use std::{ffi::{c_char,c_void,CString},io::{self,BufRead,Write},os::unix::ffi::OsStrExt,path::Path};
#[link(name="sqlite3")]
extern "C"{
 fn sqlite3_open_v2(p:*const c_char,db:*mut *mut c_void,flags:i32,vfs:*const c_char)->i32;
 fn sqlite3_close(db:*mut c_void)->i32;
 fn sqlite3_exec(db:*mut c_void,sql:*const c_char,cb:Option<unsafe extern "C" fn(*mut c_void,i32,*mut *mut c_char,*mut *mut c_char)->i32>,arg:*mut c_void,msg:*mut *mut c_char)->i32;
 fn sqlite3_busy_timeout(db:*mut c_void,ms:i32)->i32;
}
struct Db(*mut c_void);
impl Drop for Db{fn drop(&mut self){assert_eq!(unsafe{sqlite3_close(self.0)},0)}}
impl Db{
 fn open(path:&Path)->Self{let c=CString::new(path.as_os_str().as_bytes()).unwrap();let mut db=std::ptr::null_mut();assert_eq!(unsafe{sqlite3_open_v2(c.as_ptr(),&mut db,2|0x40000|0x1000000,std::ptr::null())},0);assert!(!db.is_null());assert_eq!(unsafe{sqlite3_busy_timeout(db,150)},0);Self(db)}
 fn exec(&self,q:&str){let s=CString::new(q).unwrap();assert_eq!(unsafe{sqlite3_exec(self.0,s.as_ptr(),None,std::ptr::null_mut(),std::ptr::null_mut())},0)}
}
fn ack(){let mut x=String::new();io::stdin().lock().read_line(&mut x).unwrap();assert_eq!(x,"continue\n");}
fn tell(msg:&str){println!("{msg}");io::stdout().flush().unwrap()}
fn main(){
 let args=std::env::args_os().collect::<Vec<_>>();assert_eq!(args.len(),3);
 let path=Path::new(&args[1]);let slug=args[2].to_str().unwrap();
 let anchor=linux::AuthDatabase::open(path,slug).expect("enroll positive synthetic db before any transaction");
 let db=Db::open(path);let recheck=||{
  std::thread::scope(|scope|{for _ in 0..4{let a=&anchor;scope.spawn(move||{for _ in 0..32{assert_eq!(a.path().expect("stable held witness"),path);let transient=linux::AuthDatabase::open(path,slug).expect("independent snapshot guard");assert_eq!(transient.path().expect("transient witness"),path);drop(transient);}});}});
 };
 db.exec("BEGIN DEFERRED");db.exec("SELECT value FROM sample ORDER BY id");recheck();
 tell("READ_SNAPSHOT_HELD");ack();db.exec("SELECT value FROM sample ORDER BY id");db.exec("COMMIT");tell("READ_RELEASED");ack();
 db.exec("BEGIN IMMEDIATE");db.exec("UPDATE sample SET value='completed' WHERE id=1");recheck();
 tell("WRITE_RESERVED_HELD");ack();db.exec("COMMIT");tell("WRITE_RELEASED");ack();
 recheck();tell("GIT_AUTH_POSIX_SQLITE_LOCK_ACCEPTANCE_PASS rechecks=384 phases=2");
}
