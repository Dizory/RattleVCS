use crate::{guest::Guest, linux};
use std::collections::BTreeSet;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::time::Instant;

const FIXTURE: &[u8] = b"Rattle Rust host synthetic fixture v1\n";
const CONFIG: &[u8] = b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n";
const STD_HEAD: &[u8] = b"ref: refs/heads/main\n";
const COMPRESSED: usize = 65_600;
const OBJECT: usize = 65_536;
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
fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &b in bytes { result.push(HEX[(b >> 4) as usize] as char); result.push(HEX[(b & 15) as usize] as char); }
    result
}

struct TreeRow { mode: &'static str, oid: [u8; 20], name: String }

pub struct Source { root: File, dev: u64, expected: [u8; 20] }
impl Source {
    pub fn new(root: File, expected: [u8; 20]) -> io::Result<Self> {
        let dev = linux::device(&root)?;
        let source = Self { root, dev, expected };
        source.profile()?;
        if source.tip()? != expected { return Err(bad()); }
        Ok(source)
    }
    fn profile(&self) -> io::Result<()> {
        let r = &self.root;
        let d = self.dev;
        if linux::read_file(r,".rv-rust-host-fixture",d,FIXTURE.len())? != FIXTURE
            || linux::read_file(r,"config",d,CONFIG.len())? != CONFIG
            || linux::read_file(r,"HEAD",d,STD_HEAD.len())? != STD_HEAD
        { return Err(bad()); }
        linux::absent(r,"packed-refs")?;
        linux::absent(r,"shallow")?;
        let objects = linux::child_dir(r,"objects",d)?;
        let info = linux::child_dir(&objects,"info",d)?;
        linux::absent(&info,"alternates")?;
        linux::absent(&info,"http-alternates")?;
        let pack = linux::child_dir(&objects,"pack",d)?;
        if std::fs::read_dir(format!("/proc/self/fd/{}",pack.as_raw_fd()))?.next().is_some() {
            return Err(bad());
        }
        Ok(())
    }
    fn tip(&self) -> io::Result<[u8;20]> {
        let refs = linux::child_dir(&self.root,"refs",self.dev)?;
        let heads = linux::child_dir(&refs,"heads",self.dev)?;
        linux::absent(&heads,"main.lock")?;
        let raw = linux::read_file(&heads,"main",self.dev,41)?;
        if raw.len() != 41 || raw[40] != b'\n' { return Err(bad()); }
        oid(&raw[..40])
    }
    fn object(&self, wanted: &[u8;20], typ: &[u8], g: &Guest, stop: Instant) -> io::Result<Vec<u8>> {
        let name = hex(wanted);
        let objects = linux::child_dir(&self.root,"objects",self.dev)?;
        let fan = linux::child_dir(&objects,&name[..2],self.dev)?;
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

    pub fn request(&self, guest: &Guest, stop: Instant) -> Result<String,Failure> {
        self.profile().map_err(|_| Failure::Unavailable)?;
        if self.tip().map_err(|_| Failure::Unavailable)? != self.expected { return Err(Failure::Stale); }
        let answer = self.materialize(guest,stop).map_err(|_| Failure::Unavailable)?;
        self.profile().map_err(|_| Failure::Unavailable)?;
        if self.tip().map_err(|_| Failure::Unavailable)? != self.expected { return Err(Failure::Stale); }
        Ok(answer)
    }
    fn materialize(&self, guest:&Guest, stop:Instant) -> io::Result<String> {
        let commit = self.object(&self.expected,b"commit",guest,stop)?;
        let parsed = guest.call(b"LC",&commit,345,stop)?;
        if parsed.len()<25 { return Err(bad()); }
        let cursor = u32::from_be_bytes(parsed[..4].try_into().map_err(|_| bad())?) as usize;
        let count = parsed[4] as usize;
        if cursor<2 || cursor>commit.len() || count>16 || parsed.len()!=25+20*count {
            return Err(bad());
        }
        let tid: [u8;20] = parsed[5..25].try_into().map_err(|_| bad())?;
        if tid == [0;20] || parsed[25..].chunks_exact(20).any(|p| p.iter().all(|&b| b==0)) { return Err(bad()); }
        let tree = self.object(&tid,b"tree",guest,stop)?;
        let rows = parse_tree(guest.call(b"LT",&tree,OBJECT,stop)?)?;
        let mut answer = format!("{{\"commit\":\"{}\",\"tree\":\"{}\",\"parents\":[",hex(&self.expected),hex(&tid));
        for (i,p) in parsed[25..].chunks_exact(20).enumerate() {
            if i>0 { answer.push(','); }
            answer.push('"'); answer.push_str(&hex(p)); answer.push('"');
        }
        answer.push_str("],\"entries\":[");
        use std::fmt::Write;
        for (i,row) in rows.into_iter().enumerate() {
            if i>0 { answer.push(','); }
            write!(answer,"{{\"mode\":\"{}\",\"name\":\"{}\",\"oid\":\"{}\"}}",row.mode,row.name,hex(&row.oid))
                .map_err(|_| bad())?;
        }
        answer.push_str("]}\n");
        Ok(answer)
    }
}

fn parse_tree(raw: Vec<u8>) -> io::Result<Vec<TreeRow>> {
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
        // Intentionally small portable fixture subset: these bytes require no
        // JSON escapes. Any other valid Git filename is explicitly refused.
        if name.is_empty() || name==b"." || name==b".." ||
            !name.iter().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
        { return Err(bad()); }
        let name = String::from_utf8(name.to_vec()).map_err(|_| bad())?;
        let id: [u8;20] = row[length..].try_into().map_err(|_| bad())?;
        if id == [0;20] || !names.insert(name.clone()) { return Err(bad()); }
        rows.push(TreeRow{mode,oid:id,name});
        index+=length+20;
    }
    if index!=raw.len() { return Err(bad()); }
    Ok(rows)
}
