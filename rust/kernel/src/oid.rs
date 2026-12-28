// Standard library provider for the Git SHA-1 object-format compatibility identifier.
// Not a credential, security signature, or object authorization decision.
#[link(name = "crypto")]
extern "C" { fn SHA1(data:*const u8, len:usize, out:*mut u8) -> *mut u8; }
pub fn digest_bytes(bytes:&[u8])->[u8;20] {
    let mut out=[0u8;20];
    // SAFETY: immutable input slice remains valid for len, output has SHA_DIGEST_LENGTH bytes.
    // SHA1 with an explicit output buffer does not retain either pointer.
    let p=unsafe { SHA1(bytes.as_ptr(), bytes.len(), out.as_mut_ptr()) };
    assert_eq!(p, out.as_mut_ptr(), "Git object-id provider unavailable");
    out
}
pub fn packet(bytes:&[u8])->Option<Vec<u8>> {
    if bytes.len()>16*1024*1024+32{return None}
    let mut out=Vec::with_capacity(21);
    out.push(b'+');out.extend_from_slice(&digest_bytes(bytes));Some(out)
}
