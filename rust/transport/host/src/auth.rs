
use std::io;



pub struct Credentials { pub(crate) username:Vec<u8>, pub(crate) pat:Vec<u8> }

fn invalid()->io::Error { io::Error::new(io::ErrorKind::InvalidData,"malformed authorization") }
fn alphabet(n:u8)->io::Result<u8> {
    match n {
        b'A'..=b'Z'=>Ok(n-b'A'),b'a'..=b'z'=>Ok(n-b'a'+26),b'0'..=b'9'=>Ok(n-b'0'+52),
        b'+'=>Ok(62),b'/'=>Ok(63),_=>Err(invalid()),
    }
}
pub fn decode_basic(header:&str)->io::Result<Credentials> {
    let (scheme,s)=header.split_once(' ').ok_or_else(invalid)?;
    if !scheme.eq_ignore_ascii_case("Basic") || !(64..=108).contains(&s.len()) || s.len()%4!=0 {
        return Err(invalid());
    }
    let mut decoded=Vec::with_capacity(81);
    let n=s.len()/4;
    for (i,x) in s.as_bytes().chunks_exact(4).enumerate() {
        let a=alphabet(x[0])?;let b=alphabet(x[1])?;
        decoded.push(a<<2 | b>>4);
        if x[2]==b'=' {
            if i+1!=n || x[3]!=b'=' || b&15!=0 { return Err(invalid()); }
            continue;
        }
        let c=alphabet(x[2])?;
        decoded.push(b<<4 | c>>2);
        if x[3]==b'=' {
            if i+1!=n || c&3!=0 { return Err(invalid()); }
        } else { decoded.push(c<<6 | alphabet(x[3])?); }
    }
    let at=decoded.iter().position(|&b|b==b':').ok_or_else(invalid)?;
    let username=decoded[..at].to_vec();
    let pat=decoded[at+1..].to_vec();
    if username.is_empty() || username.len()>32 || !username.iter().all(|v|v.is_ascii_graphic())
        || !pat.starts_with(b"rvp_") || pat.len()!=47
        || !pat[4..].iter().all(|b|b.is_ascii_alphanumeric() || *b==b'-' || *b==b'_')
    { return Err(invalid()); }
    Ok(Credentials{username,pat})
}

