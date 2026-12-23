use crate::{guest::Guest, linux};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use std::time::Instant;

const FIXTURE: &str = "Rattle Rust Smart Git synthetic fixture v1 ";
const CONFIG: &[u8] = b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n";
const STD_HEAD: &[u8] = b"ref: refs/heads/main\n";
pub(crate) const COMPRESSED: usize = 65_536;
pub(crate) const OBJECT: usize = 65_536;
const TREE_ROWS: usize = 64;

#[derive(Debug)]
pub enum Failure { Stale, Unavailable }

fn bad() -> io::Error { io::Error::new(io::ErrorKind::InvalidData, "fixture object refused") }
pub fn oid(input: &[u8]) -> io::Result<[u8; 20]> {
    fn nibble(b: u8) -> io::Result<u8> {
        match b { b'0'..=b'9' => Ok(b-b'0'), b'a'..=b'f' => Ok(b-b'a'+10), _ => Err(bad()) }
    }
    if input.len() != 40 { return Err(bad()); }
    let mut out = [0; 20];
    for (dst, src) in out.iter_mut().zip(input.chunks_exact(2)) {
        *dst = nibble(src[0])? << 4 | nibble(src[1])?;
    }
    if out == [0; 20] { return Err(bad()); }
    Ok(out)
}
pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &b in bytes { result.push(HEX[(b >> 4) as usize] as char); result.push(HEX[(b & 15) as usize] as char); }
    result
}

pub(crate) struct TreeRow { pub(crate) mode: &'static str, pub(crate) oid: [u8; 20] }

pub struct Source { root: File, dev: u64, expected: [u8; 20], marker: Vec<u8> }
impl Source {
    pub fn new(root: File, slug:&str) -> io::Result<Self> {
        let dev=linux::device(&root)?;
        let mut source=Self{root,dev,expected:[0;20],marker:format!("{FIXTURE}{slug}\n").into_bytes()};
        source.profile()?;
        source.expected=source.tip()?;
        Ok(source)
    }
    pub fn snapshot(&self)->io::Result<Self>{
        Ok(Self{root:self.root.try_clone()?,dev:self.dev,expected:self.expected,marker:self.marker.clone()})
    }
    pub fn expected(&self)->[u8;20] { self.expected }

    fn profile(&self) -> io::Result<()> {
        let r = &self.root;
        let d = self.dev;
        if linux::read_file(r,".rv-rust-host-fixture",d,self.marker.len())? != self.marker
            || linux::read_file(r,"config",d,CONFIG.len())? != CONFIG
            || linux::read_file(r,"HEAD",d,STD_HEAD.len())? != STD_HEAD
        { return Err(bad()); }
        linux::absent(r,"packed-refs")?;
        linux::absent(r,"shallow")?;
        let mid=linux::mount(r)?;
        let objects = linux::child_dir(r,"objects",d)?;
        linux::private_directory(&objects,mid)?;
        let info = linux::child_dir(&objects,"info",d)?;
        linux::private_directory(&info,mid)?;
        if !linux::bounded_names(&info,1)?.is_empty(){return Err(bad());}
        let pack = linux::child_dir(&objects,"pack",d)?;
        linux::private_directory(&pack,mid)?;
        if !linux::bounded_names(&pack,1)?.is_empty() {
            return Err(bad());
        }
        Ok(())
    }
    fn tip(&self) -> io::Result<[u8;20]> {
        let mid=linux::mount(&self.root)?;
        let refs = linux::child_dir(&self.root,"refs",self.dev)?;
        linux::private_directory(&refs,mid)?;
        let heads = linux::child_dir(&refs,"heads",self.dev)?;
        linux::private_directory(&heads,mid)?;
        if linux::bounded_names(&heads,1)? != ["main"]{return Err(bad());}
        let raw = linux::read_file(&heads,"main",self.dev,41)?;
        if raw.len() != 41 || raw[40] != b'\n' { return Err(bad()); }
        oid(&raw[..40])
    }
    pub fn check_pin(&self) -> Result<[u8;20],Failure> {
        self.profile().map_err(|_| Failure::Unavailable)?;
        if self.tip().map_err(|_| Failure::Unavailable)? != self.expected { return Err(Failure::Stale); }
        Ok(self.expected)
    }
    pub(crate) fn object(&self, wanted: &[u8;20], typ: &[u8], g: &Guest, stop: Instant) -> io::Result<Vec<u8>> {
        let name = hex(wanted);
        let objects = linux::child_dir(&self.root,"objects",self.dev)?;
        let fan = linux::child_dir(&objects,&name[..2],self.dev)?;
        linux::private_directory(&fan,linux::mount(&self.root)?)?;
        let compressed = linux::read_file(&fan,&name[2..],self.dev,COMPRESSED)?;
        if compressed.is_empty() { return Err(bad()); }
        let raw = g.call(b"D",&compressed,OBJECT,stop)?;
        if g.call(b"H",&raw,20,stop)? != *wanted { return Err(bad()); }
        let nul = raw.iter().take(32).position(|&b| b == 0).ok_or_else(bad)?;
        let header = &raw[..nul];
        let number = header.strip_prefix(typ).and_then(|n| n.strip_prefix(b" ")).ok_or_else(bad)?;
        if number.is_empty() || !number.iter().all(u8::is_ascii_digit)
            || (number[0] == b'0' && number.len() > 1) { return Err(bad()); }
        let declared: usize = std::str::from_utf8(number).map_err(|_| bad())?.parse().map_err(|_| bad())?;
        if raw.len() - nul - 1 != declared { return Err(bad()); }
        Ok(raw[nul+1..].to_vec())
    }

    pub(crate) fn objects(&self)->io::Result<(File,u64)> {
        Ok((linux::child_dir(&self.root,"objects",self.dev)?,self.dev))
    }
    pub fn anchored(&self,path:&std::path::Path)->io::Result<()> {
        linux::same_directory(&self.root,path)
    }
    pub fn acquire_host(&self)->io::Result<File> {
        linux::acquire_host_lease(&self.root,self.dev)
    }
    pub(crate) fn move_pin(&mut self,old:[u8;20],new:[u8;20])->io::Result<()> {
        if self.expected!=old { return Err(bad()); }
        // Only called after the attributed writer has confirmed its own
        // guard and durable publication; do not follow arbitrary movement.
        self.profile()?;
        if self.tip()?!=new { return Err(bad()); }
        self.expected=new;
        Ok(())
    }

    pub fn pack(&self, guest:&Guest, stop:Instant)->Result<Vec<u8>,Failure> {
        let tip=self.check_pin()?;
        let payload=self.collect_pack(tip,guest,stop).map_err(|_| Failure::Unavailable)?;
        self.check_pin()?;
        Ok(payload)
    }
    fn collect_pack(&self,tip:[u8;20],guest:&Guest,stop:Instant)->io::Result<Vec<u8>> {
        const LIMIT: usize=128;
        const TOTAL: usize=1024*1024;
        const MAX_PACK: usize=2*1024*1024;
        let mut seen=BTreeMap::<[u8;20],Kind>::new();
        let mut plan=vec![(tip,Kind::Commit)];
        let mut payload=vec![0u8;4];
        while let Some((id,kind))=plan.pop() {
            if Instant::now()>=stop { return Err(bad()); }
            if let Some(recorded)=seen.get(&id) {
                if *recorded!=kind { return Err(bad()); }
                continue;
            }
            if seen.len()>=LIMIT { return Err(bad()); }
            seen.insert(id,kind);
            let body=self.object(&id,kind.wire(),guest,stop)?;
            match kind {
                Kind::Commit=>{
                    let (tree,parents)=commit_links(&body,guest,stop)?;
                    for parent in parents { plan.push((parent,Kind::Commit)); }
                    plan.push((tree,Kind::Tree));
                }
                Kind::Tree=>{
                    for row in parse_tree(guest.call(b"LT",&body,OBJECT,stop)?)? {
                        plan.push((row.oid,if row.mode=="40000" {Kind::Tree}else{Kind::Blob}));
                    }
                }
                Kind::Blob=>{}
            }
            if plan.len()>LIMIT*16 { return Err(bad()); }
            let head=format!("{} {}\0",std::str::from_utf8(kind.wire()).map_err(|_|bad())?,body.len());
            if payload.len()+4+head.len()+body.len()>TOTAL { return Err(bad()); }
            payload.extend_from_slice(&((head.len()+body.len()) as u32).to_be_bytes());
            payload.extend_from_slice(head.as_bytes());
            payload.extend_from_slice(&body);
        }
        payload[..4].copy_from_slice(&(seen.len() as u32).to_be_bytes());
        let pack=guest.call(b"W",&payload,MAX_PACK,stop)?;
        if pack.len()<32 || &pack[..8]!=b"PACK\x00\x00\x00\x02"
            || pack[8..12]!=(seen.len() as u32).to_be_bytes()
        { return Err(bad()); }
        // Rattle's audited writer emits a standard complete pack. The
        // independent stock Git fixture verifies the trailer and every link.
        Ok(pack)
    }


}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Kind { Commit, Tree, Blob }
impl Kind {
    pub(crate) fn wire(self)->&'static [u8] {
        match self { Self::Commit=>b"commit",Self::Tree=>b"tree",Self::Blob=>b"blob" }
    }
}
pub(crate) fn commit_links(body:&[u8],guest:&Guest,stop:Instant)->io::Result<([u8;20],Vec<[u8;20]>)> {
    let out=guest.call(b"LC",body,345,stop)?;
    if out.len()<25 { return Err(bad()); }
    let cursor=u32::from_be_bytes(out[..4].try_into().map_err(|_|bad())?) as usize;
    let count=out[4] as usize;
    if cursor<2 || cursor>body.len() || count>16 || out.len()!=25+20*count { return Err(bad()); }
    let tree:[u8;20]=out[5..25].try_into().map_err(|_|bad())?;
    if tree==[0;20] { return Err(bad()); }
    let mut parents=Vec::with_capacity(count);
    for p in out[25..].chunks_exact(20) {
        let id:[u8;20]=p.try_into().map_err(|_|bad())?;
        if id==[0;20] { return Err(bad()); }
        parents.push(id);
    }
    Ok((tree,parents))
}

pub(crate) fn parse_tree(raw: Vec<u8>) -> io::Result<Vec<TreeRow>> {
    let prefix = raw.get(..4).ok_or_else(bad)?;
    let count = u32::from_be_bytes(prefix.try_into().map_err(|_| bad())?) as usize;
    if count>TREE_ROWS { return Err(bad()); }
    let mut rows = Vec::with_capacity(count);
    let mut names = BTreeSet::new();
    let mut index=4;
    for _ in 0..count {
        if raw.len().saturating_sub(index)<23 { return Err(bad()); }
        let mode = match raw[index] { 0=>"40000",1=>"100644",2=>"100755",_=>return Err(bad()) };
        let length = raw[index+1] as usize;
        index+=2;
        let row=raw.get(index..index+length+20).ok_or_else(bad)?;
        let name=&row[..length];
        // Intentionally small portable fixture subset. Any other valid Git filename is explicitly refused.
        if name.is_empty() || name==b"." || name==b".." ||
            !name.iter().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
        { return Err(bad()); }
        let id: [u8;20] = row[length..].try_into().map_err(|_| bad())?;
        if id == [0;20] || !names.insert(name.to_vec()) { return Err(bad()); }
        rows.push(TreeRow{mode,oid:id});
        index+=length+20;
    }
    if index!=raw.len() { return Err(bad()); }
    Ok(rows)
}
