// Rattle Rust dialect, built using rattle-run (NOT rustc).
// Local binary framing: P{B,T,C}payload -> +git-canonical-object
// Ugit-canonical-object -> +{B,T,C}payload; otherwise '-'.
mod length;
mod graph_links;
mod decision;
mod plan;
mod refs;
mod ancestry;
mod threeway;
mod pack_writer;
mod file_decision;
mod packed_refs;
mod oid;
mod zlib;
mod merge_decision;
mod index;
use std::io::{self, Read, Write};
use std::process::ExitCode;
const MAX: usize = 16777216;
fn starts(v:&[u8], p:&[u8])->bool {
    if p.len()>v.len(){return false;}
    let mut i=0; while i<p.len(){if v[i]!=p[i]{return false;} i+=1;} true
}
fn add(out:&mut Vec<u8>,bytes:&[u8]){let mut i=0;while i<bytes.len(){out.push(bytes[i]);i+=1;}}
fn push_dec(out:&mut Vec<u8>,n:usize){
    let mut digits=[0u8;20]; let mut x=n; let mut pos=20;
    loop{pos-=1;digits[pos]=48+(x%10) as u8; x/=10; if x==0{break;}}
    add(out,&digits[pos..]);
}
fn hex_id(s:&[u8])->bool{
    if s.len()!=40{return false;}let mut j=0;let mut nz=false;
    while j<40{let c=s[j];if !((c>=48&&c<=57)||(c>=97&&c<=102)){return false;}if c!=48{nz=true;} j+=1;}nz
}
fn newline(d:&[u8],ix:usize)->usize{let mut i=ix;while i<d.len()&&d[i]!=10{i+=1;}i}
fn allowed(t:u8,p:&[u8])->bool{
    if t==66{true}else if t==84{graph_links::tree_ok(p)}else if t==67{graph_links::commit_ok(p)}else{false}
}
fn pack(t:u8,p:&[u8])->Option<Vec<u8>>{
    if p.len()>MAX||!allowed(t,p){return None;}
    let mut o=Vec::new();o.push(43);
    if t==66{add(&mut o,b"blob ");}else if t==84{add(&mut o,b"tree ");}else{add(&mut o,b"commit ");}
    push_dec(&mut o,p.len());o.push(0);add(&mut o,p);Some(o)
}
fn canonical_parts(d:&[u8])->Option<(u8,&[u8])>{
    let (t,mut i)=if starts(d,b"blob "){(66,5)}else if starts(d,b"tree "){(84,5)}else if starts(d,b"commit "){(67,7)}else{return None;};
    let begin=i;let mut n=0usize;
    while i<d.len()&&d[i]!=0{
        let c=d[i];if c<48||c>57||i-begin>0&&d[begin]==48{return None;}
        n=length::append_decimal(n,(c-48) as usize); if n>MAX{return None;} i+=1;
    }
    if i==begin||i==d.len()||n!=d.len()-i-1{return None;}
    let p=&d[i+1..];if !allowed(t,p){return None;}Some((t,p))
}
fn unpack(d:&[u8])->Option<Vec<u8>>{
    let (t,p)=canonical_parts(d)?;
    let mut o=Vec::new();o.push(43);o.push(t);add(&mut o,p);Some(o)
}
fn main()->io::Result<ExitCode>{
    let mut d=Vec::new(); let mut b=[0u8;8192]; let mut src=io::stdin();let mut dst=io::stdout();
    loop{let n=src.read(&mut b)?;if n==0{break;}let op=if d.is_empty(){b[0]}else{d[0]};let cap=if op==87{pack_writer::MAX_REQUEST+1}else{zlib::MAX_ZLIB+1};if d.len()+n>cap{dst.write_all(b"-")?;return Ok(ExitCode::SUCCESS);}add(&mut d,&b[..n]);}
    if !d.is_empty()&&d[0]==87 {
        match pack_writer::write(&d[1..]) {
            Some(bytes)=>{dst.write_all(b"+")?;dst.write_all(&bytes)?;},
            None=>dst.write_all(b"-")?,
        }
        return Ok(ExitCode::SUCCESS);
    }
    if !d.is_empty()&&(d[0]==69||d[0]==68) {
        let v=if d[0]==69{zlib::encode(&d[1..])}else{zlib::decode(&d[1..])};
        match v {Some(bytes)=>{dst.write_all(b"+")?;dst.write_all(&bytes)?;},None=>dst.write_all(b"-")?,}
        return Ok(ExitCode::SUCCESS);
    }
    if d.len()>MAX+40{dst.write_all(b"-")?;return Ok(ExitCode::SUCCESS);}
    let result=if d.len()>=1&&d[0]==76{graph_links::packet(&d[1..])}else if d.len()>=1&&d[0]==70{packed_refs::parse(&d[1..])}else if d.len()>=1&&d[0]==72&&d.len()<=MAX+1{oid::packet(&d[1..])}else if d.len()>=1&&(d[0]==71||d[0]==66){ancestry::relation(&d[1..],d[0]==66)}else if d.len()>=1&&d[0]==89{threeway::files(&d[1..])}else if d.len()>=1&&d[0]==82{refs::local(&d[1..])}else if d.len()>=1&&d[0]==81{plan::compare(&d[1..])}else if d.len()>=2&&d[0]==80{pack(d[1],&d[2..])}else if d.len()>=1&&d[0]==85{unpack(&d[1..])}else if d.len()>=1&&(d[0]==74||d[0]==75){index::convert(&d[1..],d[0]==74)}else{None};
    match result {Some(v)=>dst.write_all(&v)?,None=>dst.write_all(b"-")?,} Ok(ExitCode::SUCCESS)
}
