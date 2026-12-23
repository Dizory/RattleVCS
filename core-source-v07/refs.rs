// Write/list/switch share the exact same restricted local-branch policy.
// A deliberate subset of git-check-ref-format; this is NOT a generic Git ref parser.
pub fn local(d:&[u8])->Option<Vec<u8>>{
    if d.len()==0||d.len()>64{return None;}
    let mut i=0;
    while i<d.len(){
        let x=d[i];let a=(x>=65&&x<=90)||(x>=97&&x<=122)||(x>=48&&x<=57);
        if !a&&(i==0||(x!=95&&x!=45)){return None;}i+=1;
    }
    let mut r=Vec::new();r.push(43);super::add(&mut r,d);Some(r)
}
