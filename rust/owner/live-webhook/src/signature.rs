// SPDX-License-Identifier: MIT
//! Canonical signed metadata pulse, shared by sender and isolated probe.
use std::ffi::c_void;
#[link(name="crypto")]
unsafe extern "C"{
 fn EVP_sha256()->*const c_void;
 fn HMAC(md:*const c_void,key:*const u8,key_len:i32,data:*const u8,data_len:usize,mac:*mut u8,len:*mut u32)->*mut u8;
}
pub fn sign(key:&[u8],stamp:&str,body:&[u8])->Option<String>{
 if key.len()!=43||!key.iter().all(|b|b.is_ascii_alphanumeric()||*b==b'-'||*b==b'_')||
   stamp.is_empty()||stamp.len()>20||!stamp.bytes().all(|b|b.is_ascii_digit())||body.len()>1024{return None}
 let mut data=stamp.as_bytes().to_vec();data.push(b'.');data.extend_from_slice(body);
 let mut out=[0u8;32];let mut len=0u32;
 if unsafe{HMAC(EVP_sha256(),key.as_ptr(),43,data.as_ptr(),data.len(),out.as_mut_ptr(),&mut len)}.is_null()||len!=32{return None}
 Some(out.iter().map(|b|format!("{b:02x}")).collect())
}
