use super::decision;
// Each row consists of four 21-byte values HEAD, index, disk, target.
// Values: 0+zeros absent; 1/2+object ID regular/executable files.
// Reject malformed frames and reject the whole plan before returning any operations.
pub fn compare(d:&[u8])->Option<Vec<u8>> {
    if d.len()%84!=0 || d.len()/84>100000{return None;}
    let mut out=Vec::new();out.push(43);let mut i=0;
    while i<d.len(){
        let mut j=i;while j<i+84{
            if d[j]>2{return None;}
            let mut k=j+1;let mut nonzero=false;
            while k<j+21{if d[k]!=0{nonzero=true;}k+=1;}
            if (d[j]==0)==nonzero{return None;} j+=21;
        }
        let h=&d[i..i+21];let x=&d[i+21..i+42];let w=&d[i+42..i+63];let t=&d[i+63..i+84];
        let staged=if h!=x{1}else{0};
        let dirty=if x!=w{1}else{0};
        let differs=if h!=t{1}else{0};
        let present=if t[0]==0{0}else{1};
        let act=decision::action(staged,dirty,differs,present);
        if act==0{return None;}
        out.push(act as u8);i+=84;
    }Some(out)
}
