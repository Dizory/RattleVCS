// SPDX-License-Identifier: MIT
//! QA ONLY: real R6 signature and TLS transport; not full sender custody.
#[path="../src/transport.rs"]mod transport;
#[path="../src/signature.rs"]mod signature;
fn main(){
 let a:Vec<_>=std::env::args().skip(1).collect();assert_eq!(a.len(),4);
 let ca=std::fs::read(&a[0]).unwrap();let port=a[1].parse().unwrap();
 let stamp=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs().to_string();
 let key=std::fs::read(&a[2]).unwrap();
 let canonical=b"{\"entity\":\"topic:1\",\"event_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"kind\":\"discussion.topic.created\",\"slug\":\"sample\"}";
 let noncanonical=b"{\"slug\":\"sample\",\"kind\":\"discussion.topic.created\",\"entity\":\"topic:1\",\"event_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}";
 let body:&[u8]=if a[3]=="noncanonical"{noncanonical}else{canonical};
 let valid=signature::sign(&key,&stamp,body).unwrap();let forged="0".repeat(64);
 let sig=if a[3]=="forged"{&forged}else{&valid};
 let code=transport::send(port,&ca,body,&"a".repeat(32),&stamp,sig,||a[3]!="revoked");
 println!("{code}");
}
