// SPDX-License-Identifier: MIT
//! Git legacy SHA-1 object identifiers, only for interoperating with SHA-1 Git repositories.
//! OpenSSL provides the digest implementation; this is not an authentication mechanism.
use std::ffi::{c_int,c_void};
#[link(name = "crypto")]
unsafe extern "C" {
 fn EVP_Digest(data:*const c_void,len:usize,out:*mut u8,out_len:*mut u32,kind:*const c_void,implementation:*mut c_void)->c_int;
 fn EVP_sha1()->*const c_void;
}
pub fn digest_bytes(bytes:&[u8])->Option<[u8;20]> {
 let mut result=[0u8;64]; // EVP_MAX_MD_SIZE
 let mut size=0;
 let ok=unsafe{EVP_Digest(bytes.as_ptr().cast(),bytes.len(),result.as_mut_ptr(),&mut size,EVP_sha1(),std::ptr::null_mut())};
 (ok==1 && size==20).then(||result[..20].try_into().expect("fixed SHA-1 length"))
}
pub fn packet(bytes:&[u8])->Option<Vec<u8>> {
 let mut result=Vec::with_capacity(21);
 result.push(b'+');
 result.extend(digest_bytes(bytes)?);
 Some(result)
}
