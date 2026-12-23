// SPDX-License-Identifier: MIT
// Synthetic loopback client only; uses the system OpenSSL library for TLS and PKI verification.
use std::net::TcpStream;
use std::os::fd::AsRawFd;
use std::time::Duration;
use std::ptr;

unsafe extern "C" {
    fn TLS_client_method() -> *const u8;
    fn SSL_CTX_new(method: *const u8) -> *mut u8;
    fn SSL_CTX_free(ctx: *mut u8);
    fn SSL_CTX_load_verify_locations(ctx: *mut u8, ca: *const u8, dir: *const u8) -> i32;
    fn SSL_CTX_set_verify(ctx: *mut u8, mode: i32, cb: *mut u8);
    fn SSL_new(ctx: *mut u8) -> *mut u8;
    fn SSL_set_fd(ssl: *mut u8, fd: i32) -> i32;
    fn SSL_set1_host(ssl: *mut u8, host: *const u8) -> i32;
    fn SSL_connect(ssl: *mut u8) -> i32;
    fn SSL_get_verify_result(ssl: *const u8) -> i64;
    fn SSL_write(ssl: *mut u8, buf: *const u8, len: i32) -> i32;
    fn SSL_read(ssl: *mut u8, buf: *mut u8, len: i32) -> i32;
    fn SSL_free(ssl: *mut u8);
}
fn run() -> bool {
    let args: Vec<String> = std::env::args().collect();
    if args.len()!=3 {return false;}
    let port=match args[1].parse::<u16>(){Ok(v) if v!=0=>v,_=>return false};
    let host = match args[2].as_str() {"expected"=>b"fixture.test\0".as_slice(), "other"=>b"other.test\0".as_slice(),_=>return false};
    let stream = match TcpStream::connect(("127.0.0.1",port)){Ok(v)=>v,Err(_)=>return false};
    if stream.set_read_timeout(Some(Duration::from_secs(3))).is_err()||stream.set_write_timeout(Some(Duration::from_secs(3))).is_err(){return false;}
    unsafe {
        let ctx=SSL_CTX_new(TLS_client_method());
        if ctx.is_null(){return false;}
        if SSL_CTX_load_verify_locations(ctx,b"ca.pem\0".as_ptr(),ptr::null())!=1 {SSL_CTX_free(ctx);return false;}
        SSL_CTX_set_verify(ctx,1,ptr::null_mut());
        let ssl=SSL_new(ctx);
        if ssl.is_null(){SSL_CTX_free(ctx);return false;}
        let mut byte=[0u8;1];
        let ok=SSL_set_fd(ssl,stream.as_raw_fd())==1 && SSL_set1_host(ssl,host.as_ptr())==1 &&
            SSL_connect(ssl)==1 && SSL_get_verify_result(ssl)==0 &&
            SSL_write(ssl,b"Q".as_ptr(),1)==1 && SSL_read(ssl,byte.as_mut_ptr(),1)==1 && byte[0]==b'A';
        SSL_free(ssl);SSL_CTX_free(ctx);ok
    }
}
fn main(){if !run(){std::process::exit(1)} println!("RATTLE_TLS_VERIFIED_ECHO_PASS");}
