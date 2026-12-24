// Fixed-width row = base, ours, theirs (21 bytes each = mode byte + OID).
// Result byte 1 means use ours, 2 use theirs, 0 unresolved; includes deletion.
pub fn files(data:&[u8])->Option<Vec<u8>> {
    if data.len()%63!=0||data.len()/63>100000{return None;}
    let mut result=Vec::new();result.push(43);
    let mut i=0;
    while i<data.len() {
        let b=&data[i..i+21];let o=&data[i+21..i+42];let t=&data[i+42..i+63];
        if !valid(b)||!valid(o)||!valid(t){return None;}
        result.push(super::file_decision::choose((o==t) as usize,(o==b) as usize,(t==b) as usize) as u8);
        i+=63;
    }
    Some(result)
}
fn valid(x:&[u8])->bool {
    if x[0]>2{return false;}
    let mut nonzero=false;let mut k=1;while k<21{if x[k]!=0{nonzero=true;}k+=1;}
    (x[0]==0&&!nonzero)||(x[0]!=0&&nonzero)
}
