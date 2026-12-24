// SPDX-License-Identifier: MIT
//! Never packaged; synthetic fixture source for the Rust TLS entry point.
#[path="../src/transport.rs"]mod transport;
fn main(){
 let a:Vec<_>=std::env::args().skip(1).collect();assert_eq!(a.len(),3);
 let ca=std::fs::read(&a[0]).unwrap();let port=a[1].parse().unwrap();let fresh=a[2]=="granted";
 let code=transport::send(port,&ca,b"{\"entity\":\"issue:1\"}",&"a".repeat(32),"1700000000",&"b".repeat(64),||fresh);
 println!("{code}");
}
