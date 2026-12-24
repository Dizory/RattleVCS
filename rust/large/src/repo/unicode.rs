// SPDX-License-Identifier: MIT
//! Legacy Unicode 15.0 portable ZIP key: NFC(NFC(name).casefold()).
//! Tables generated separately, no runtime dependency on Python.
#[path="unicode_tables.rs"]
mod tables;
use tables::{COMPOSE,CCC,NFD,FOLD,UNSAFE};
const SBASE:u32=0xac00;const LBASE:u32=0x1100;const VBASE:u32=0x1161;const TBASE:u32=0x11a7;
const LCOUNT:u32=19;const VCOUNT:u32=21;const TCOUNT:u32=28;
const NCOUNT:u32=VCOUNT*TCOUNT;const SCOUNT:u32=LCOUNT*NCOUNT;
pub fn unsafe_category(c:char)->bool{
 let x=c as u32;
 let at=UNSAFE.partition_point(|(a,_)|*a<=x);
 at>0&&x<=UNSAFE[at-1].1
}
fn ccc(n:u32)->u8{CCC.binary_search_by_key(&n,|row|row.0).ok().map_or(0,|i|CCC[i].1)}
fn ordered(v:&mut Vec<u32>,n:u32){
 let c=ccc(n);let mut i=v.len();
 v.push(n);
 if c!=0{while i>0{
  let prev=ccc(v[i-1]);if prev==0||prev<=c{break}
  v[i]=v[i-1];i-=1;
 }v[i]=n;}
}
fn decomposition(v:&mut Vec<u32>,n:u32){
 if (SBASE..SBASE+SCOUNT).contains(&n){
  let x=n-SBASE;ordered(v,LBASE+x/NCOUNT);ordered(v,VBASE+(x%NCOUNT)/TCOUNT);
  let t=TBASE+x%TCOUNT;if t!=TBASE{ordered(v,t);}return
 }
 if let Ok(i)=NFD.binary_search_by_key(&n,|row|row.0){for &n in NFD[i].1{ordered(v,n);}}
 else{ordered(v,n);}
}
fn compose(a:u32,b:u32)->Option<u32>{
 if (LBASE..LBASE+LCOUNT).contains(&a)&&(VBASE..VBASE+VCOUNT).contains(&b){
  return Some(SBASE+(a-LBASE)*NCOUNT+(b-VBASE)*TCOUNT)
 }
 if (SBASE..SBASE+SCOUNT).contains(&a)&&(a-SBASE)%TCOUNT==0&&(TBASE+1..TBASE+TCOUNT).contains(&b){
  return Some(a+b-TBASE)
 }
 COMPOSE.binary_search_by_key(&(a,b),|row|(row.0,row.1)).ok().map(|i|COMPOSE[i].2)
}
fn nfc(seq:impl Iterator<Item=u32>)->Vec<u32>{
 let mut d=Vec::new();for n in seq{decomposition(&mut d,n)}
 let mut out=Vec::new();let mut starter=None;let mut previous=0u8;
 for n in d {
  let class=ccc(n);
  if let Some(at)=starter {
   if previous==0||previous<class{
    if let Some(join)=compose(out[at],n){out[at]=join;continue}
   }
  }
  if class==0{starter=Some(out.len());}
  out.push(n);previous=class;
 }
 out
}
pub fn portable_key(name:&str)->String{
 let d=nfc(name.chars().map(|c|c as u32));
 let mut f=Vec::new();
 for n in d{
  if let Ok(i)=FOLD.binary_search_by_key(&n,|row|row.0){f.extend_from_slice(FOLD[i].1);}
  else{f.push(n);}
 }
 nfc(f.into_iter()).into_iter().map(|n|char::from_u32(n).expect("Unicode scalar table")).collect()
}

#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn normal_casefold(){
  for (raw,key) in [("A\u{30a}","å"),("K","k"),("ß","ss"),("Σς","σσ"),("Cafe\u{301}","café"),("각","각"),("İ","i\u{307}")]{assert_eq!(portable_key(raw),key);}
  assert!(unsafe_category('\u{202e}'));assert!(!unsafe_category('я'));
 }
}
