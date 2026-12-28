// v2 index codec; framing checksum is supplied/checked by the platform host.
// Wire format between adapter and core: u32be count, repeated field block (62)
// and exactly name_len unpadded path bytes. No Git magic/extensions on the wire.
use super::{add,starts};
use super::graph_links::name_ok;
fn be32(s:&[u8],i:usize)->usize{
    (((s[i] as usize)*256+s[i+1] as usize)*256+s[i+2] as usize)*256+s[i+3] as usize
}
fn path_ok(p:&[u8])->bool{
    if p.len()==0||p.len()>=4095{return false;}
    let mut start=0;let mut i=0;
    while i<p.len(){
        if p[i]==47{if !name_ok(&p[start..i]){return false;}start=i+1;}
        else if p[i]<32||p[i]==127||p[i]==92{return false;} i+=1;
    }name_ok(&p[start..])
}
pub fn convert(d:&[u8],decode:bool)->Option<Vec<u8>>{
    let mut i=0;
    if decode{if !starts(d,b"DIRC\x00\x00\x00\x02"){return None;} i=8;}
    if d.len()-i<4{return None;}
    let count=be32(d,i); if count>100000{return None;}
    let mut out=Vec::new();out.push(43);
    if !decode{add(&mut out,b"DIRC\x00\x00\x00\x02");}add(&mut out,&d[i..i+4]);i+=4;
    let mut prev_a=0;let mut prev_b=0;let mut k=0;
    while k<count{
        if d.len()-i<62{return None;}let start=i;
        let mode=be32(d,i+24);if mode!=33188&&mode!=33261{return None;}
        let n=(d[i+60] as usize)*256+d[i+61] as usize; if n==0||n>=4095{return None;}
        let mut nz=false;let mut o=i+40;while o<i+60{if d[o]!=0{nz=true;}o+=1;}if !nz{return None;}
        i+=62; if n>d.len()-i{return None;} let a=i; i+=n;
        if !path_ok(&d[a..i])||k!=0&&d[prev_a..prev_b]>=d[a..i]{return None;}
        prev_a=a;prev_b=i;add(&mut out,&d[start..i]);
        let pad=8-((62+n)%8); // includes mandatory NUL, even at aligned boundary
        if decode{
            if d.len()-i<pad{return None;}let end=i+pad;while i<end{if d[i]!=0{return None;}i+=1;}
        }else{let mut j=0;while j<pad{out.push(0);j+=1;}}
        k+=1;
    }
    if decode{
        // Only optional extensions. Reject mandatory extensions and truncated blocks.
        while i<d.len(){if d.len()-i<8||d[i]<65||d[i]>90{return None;}
            let n=be32(d,i+4);i+=8;if n>d.len()-i{return None;} i+=n;
        }
    }else if i!=d.len(){return None;}
    Some(out)
}
