// Canonical graph: G || old-index:u16 || target-index:u16 || rows until EOF.
// Row i = parent-count:u8 || indexes:u16; each parent < i, no duplicates.
// Node indexes and limits are independent of FS layout; indexes are big-endian.
pub fn relation(d:&[u8],base_mode:bool)->Option<Vec<u8>> {
    if d.len()<5{return None;}
    let old=(d[0] as usize)*256+d[1] as usize;
    let new=(d[2] as usize)*256+d[3] as usize;
    let mut mask:Vec<u8>=Vec::new(); let mut offsets=Vec::new(); let mut i=4;
    while i<d.len(){
        let at=mask.len(); offsets.push(i); let n=d[i] as usize; i+=1;
        if at>=10000||n>16||d.len()-i<2*n{return None;}
        let mut m=if at==old{1u8}else{0};
        if at==new{m|=2;}
        let mut last=0;
        let mut j=0;
        while j<n{
            let p=(d[i] as usize)*256+d[i+1] as usize;i+=2;
            if p>=at||(j>0&&p<=last){return None;}last=p;
            m|=mask[p]; j+=1;
        }
        mask.push(m);
    }
    if old>=mask.len()||new>=mask.len(){return None;}
    if base_mode {
        // Accumulate which tips descend from each node in reverse topological
        // order. If a node is common and has no common child, it's a best base.
        let mut flags=vec![0u8;mask.len()];
        flags[old]|=1;flags[new]|=2;
        let mut i=flags.len();let mut result=Vec::new();
        while i>0 {
            i-=1;let f=flags[i];
            if f==3 {if !result.is_empty(){return None;}result.push(43);result.push((i>>8) as u8);result.push((i&255) as u8);}
            let next=if f&3==3{7}else{f};let at=offsets[i];let n=d[at] as usize;
            let mut j=0;while j<n {let pos=at+1+j*2;let parent=(d[pos] as usize)*256+d[pos+1] as usize;flags[parent]|=next;j+=1;}
        }
        if result.is_empty(){return None;}return Some(result);
    }
    let forward=mask[new]&1;let backward=(mask[old]>>1)&1;
    let mut out=Vec::new();out.push(43);
    out.push(super::merge_decision::choose(forward as usize,backward as usize) as u8);
    Some(out)
}
