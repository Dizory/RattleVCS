// Rustc build. Local packet compatibility with legacy .29.
// Local binary framing: P{B,T,C}payload -> +git-canonical-object
// Ugit-canonical-object -> +{B,T,C}payload; otherwise '-'.
mod length;
#[path="../../ordinary_limits.rs"]
pub mod ordinary_limits;
pub mod graph_links;
pub mod ordinary_tree;
pub mod merge;
mod decision;
mod plan;
pub mod refs;
mod ancestry;
mod threeway;
pub mod pack_writer;
mod file_decision;
pub mod packed_refs;
pub mod oid;
pub mod zlib;
mod merge_decision;
pub mod index;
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
pub fn pack(t:u8,p:&[u8])->Option<Vec<u8>>{
    if p.len()>MAX||!allowed(t,p){return None;}
    let mut o=Vec::new();o.push(43);
    if t==66{add(&mut o,b"blob ");}else if t==84{add(&mut o,b"tree ");}else{add(&mut o,b"commit ");}
    push_dec(&mut o,p.len());o.push(0);add(&mut o,p);Some(o)
}
pub fn canonical_parts(d:&[u8])->Option<(u8,&[u8])>{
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

pub mod pack_reader { pub use super::pack_impl::{read,names,index_packet,receive,VerifiedPack,MAX_IDX,MAX_PACK}; }
#[path="pack.rs"] mod pack_impl;
pub fn canonical(kind:u8,body:&[u8])->Option<Vec<u8>> {
 let mut result=pack(kind,body)?; Some(result.split_off(1))
}
pub fn dispatch(d:&[u8])->Option<Vec<u8>> {
 if d.first()==Some(&b'W') {let mut r=vec![b'+'];r.extend(pack_writer::write(&d[1..])?);return Some(r);}
 if matches!(d.first(),Some(b'E'|b'D')) {
   let mut r=vec![b'+'];r.extend(if d[0]==b'E'{zlib::encode(&d[1..])?}else{zlib::decode(&d[1..])?});return Some(r);
 }
 if d.len()>MAX+40{return None;}
if d.len()>=1&&d[0]==76{graph_links::packet(&d[1..])}else if d.len()>=1&&d[0]==70{packed_refs::parse(&d[1..])}else if d.len()>=1&&d[0]==72&&d.len()<=MAX+1{oid::packet(&d[1..])}else if d.len()>=1&&(d[0]==71||d[0]==66){ancestry::relation(&d[1..],d[0]==66)}else if d.len()>=1&&d[0]==89{threeway::files(&d[1..])}else if d.len()>=1&&d[0]==82{refs::local(&d[1..])}else if d.len()>=1&&d[0]==81{plan::compare(&d[1..])}else if d.len()>=2&&d[0]==80{pack(d[1],&d[2..])}else if d.len()>=1&&d[0]==85{unpack(&d[1..])}else if d.len()>=1&&(d[0]==74||d[0]==75){index::convert(&d[1..],d[0]==74)}else{None}
}
