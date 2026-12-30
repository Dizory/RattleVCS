use crate::{guest::Guest, linux, refs::{self,Snapshot}, packed::{self,Catalogue,Storage}};
use std::collections::{BTreeMap,BTreeSet};
use std::fs::File;
use std::io;
use std::ops::Range;
use std::path::PathBuf;
use std::time::Instant;

pub(crate) use rv_kernel::ordinary_limits::{LOOSE_BYTES as COMPRESSED,METADATA_BYTES as OBJECT};
use rv_kernel::ordinary_limits::{canonical_limit, GRAPH_BYTES, GRAPH_OBJECTS, GRAPH_PENDING, EXPORT_PACK};
use crate::wire_rules::MAX_WANTS;
use rv_owner_custody::PublishedRelease;

#[derive(Debug)]
pub enum Failure { Stale, Unavailable }

type Id=[u8;20];
type Link=(Id,Kind);
struct ExportEntry { kind:Kind, links:Vec<Link>, encoded:Range<usize> }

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

pub struct Source { root:File, path:PathBuf, dev:u64, marker:Vec<u8>, allow_loose_only:bool }
impl Source {
    pub fn new(path:PathBuf,slug:&str,registration:&[u8])->io::Result<Self> { Self::new_profile(path,slug,registration,false) }
    pub(crate) fn new_profile(path:PathBuf,slug:&str,registration:&[u8],allow_loose_only:bool)->io::Result<Self> {
        if path.file_name().and_then(|n|n.to_str())!=Some(&format!("{slug}.git")) { return Err(bad()); }
        let root=linux::repo_root(&path)?;
        let dev=linux::device(&root)?;
        Ok(Self{root,path,dev,marker:registration.to_vec(),allow_loose_only})
    }
    pub fn capture(&self,guest:&Guest,stop:Instant)->Result<Snapshot,Failure> {
        self.anchored().map_err(|_|Failure::Stale)?;
        // This flag is chosen only by the owner after trusted named-dynamic
        // roster admission. The ordinary anchor retains its required main.
        refs::snapshot(&self.root,self.dev,&self.marker,guest,stop,self.allow_loose_only).map_err(|e|
            if e.kind()==io::ErrorKind::WouldBlock { Failure::Stale } else { Failure::Unavailable })
    }
    pub fn anchored(&self)->io::Result<()>{
        linux::same_directory(&self.root,&self.path)
    }
    pub fn objects(&self)->io::Result<(File,u64)>{
        self.anchored()?;
        Ok((linux::child_dir(&self.root,"objects",self.dev)?,self.dev))
    }
    pub fn storage(&self,stop:Instant)->io::Result<Storage>{
        self.anchored()?;
        packed::observe(&self.root,stop,self.allow_loose_only)
    }
    pub fn verify_tips(&self,snap:&Snapshot,g:&Guest,cat:&Catalogue,stop:Instant)->Result<(),Failure> {
        // Advertisement omits no validated branch. Refuse the entire response
        // if one effective head isn't a verified loose commit of this repo.
        for tip in &snap.tips {
            let body=self.object(tip,b"commit",g,cat,stop).map_err(|_|Failure::Unavailable)?;
            commit_links(&body,g,stop).map_err(|_|Failure::Unavailable)?;
        }
        Ok(())
    }
    pub(crate) fn object(&self, wanted: &[u8;20], typ: &[u8], g: &Guest, cat:&Catalogue, stop: Instant) -> io::Result<Vec<u8>> {
        let name = hex(wanted);
        let (objects,_)=self.objects()?;
        let mid=linux::mount(&self.root)?;
        linux::private_directory(&objects,mid)?;
        let fan=match linux::child_dir(&objects,&name[..2],self.dev){
            Ok(f)=>f,Err(e) if e.kind()==io::ErrorKind::NotFound=>return packed_body(cat,wanted,typ,stop),
            Err(e)=>return Err(e),
        };
        linux::private_directory(&fan,mid)?;
        let f=match linux::observed_leaf(&fan,&name[2..],self.dev){
            Ok(f)=>f,Err(e) if e.kind()==io::ErrorKind::NotFound=>return packed_body(cat,wanted,typ,stop),
            Err(e)=>return Err(e),
        };
        if linux::mount(&f)?!=mid{return Err(bad());}
        let (compressed,_)=linux::read_observed(&f,COMPRESSED)?;
        if compressed.is_empty() { return Err(bad()); }
        let raw = g.call(b"D",&compressed,canonical_limit(typ),stop)?;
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

    pub fn pack(&self,wants:&[[u8;20]],guest:&Guest,cat:&Catalogue,stop:Instant)->Result<Vec<u8>,Failure> {
        self.pack_with_haves(wants,&[],guest,cat,stop).map(|(pack,_)|pack)
    }
    pub fn common_commits(&self,wants:&[Id],haves:&[Id],guest:&Guest,cat:&Catalogue,stop:Instant)
        ->io::Result<Vec<Id>> {
        self.reachable_commits(wants,haves,guest,cat,stop,&mut BTreeMap::new())
    }
    fn reachable_commits(&self,roots:&[Id],ids:&[Id],guest:&Guest,cat:&Catalogue,stop:Instant,
                         history:&mut BTreeMap<Id,Vec<Id>>)->io::Result<Vec<Id>> {
        let mut pending=roots.to_vec();
        let mut seen=BTreeSet::new();
        let mut candidates=ids.iter().copied().collect::<BTreeSet<_>>();
        let mut matches=Vec::new();
        while let Some(id)=pending.pop() {
            if candidates.is_empty(){break;}
            if Instant::now()>=stop || pending.len()>GRAPH_PENDING {return Err(bad());}
            if !seen.insert(id){continue;}
            if seen.len()>GRAPH_OBJECTS{return Err(bad());}
            if !history.contains_key(&id) {
                if history.len()>=GRAPH_OBJECTS{return Err(bad());}
                let body=self.object(&id,b"commit",guest,cat,stop)?;
                let (_,parents)=commit_links(&body,guest,stop)?;
                history.insert(id,parents);
            }
            if candidates.remove(&id){matches.push(id);}
            pending.extend(&history[&id]);
        }
        Ok(matches)
    }
    pub fn reachable_release_tags(&self,snap:&Snapshot,mut tags:Vec<PublishedRelease>,guest:&Guest,
                                   cat:&Catalogue,stop:Instant)->io::Result<Vec<PublishedRelease>> {
        let mut by_tip=BTreeMap::<Id,Vec<Id>>::new();
        for tag in &tags {
            if let Some(tip)=snap.effective.get(&tag.branch) {
                by_tip.entry(*tip).or_default().push(tag.pin);
            }
        }
        let mut history=BTreeMap::new();
        let mut approved=BTreeSet::new();
        for (tip,pins) in by_tip {
            let found=self.reachable_commits(&[tip],&pins,guest,cat,stop,&mut history)?;
            approved.extend(found.into_iter().map(|pin|(tip,pin)));
        }
        tags.retain(|tag|snap.effective.get(&tag.branch).is_some_and(|tip|approved.contains(&(*tip,tag.pin))));
        Ok(tags)
    }
    pub fn pack_with_haves(&self,wants:&[Id],haves:&[Id],guest:&Guest,cat:&Catalogue,stop:Instant)
        ->Result<(Vec<u8>,Option<Id>),Failure> {
        if wants.is_empty() || wants.len()>MAX_WANTS { return Err(Failure::Unavailable); }
        self.collect_pack(wants,haves,guest,cat,stop).map_err(|_|Failure::Unavailable)
    }
    fn collect_pack(&self,wants:&[Id],haves:&[Id],guest:&Guest,cat:&Catalogue,stop:Instant)
        ->io::Result<(Vec<u8>,Option<Id>)> {
        let mut seen=BTreeMap::<Id,ExportEntry>::new();
        let mut order=Vec::new();
        let mut plan:Vec<_>=wants.iter().map(|id|(*id,Kind::Commit)).collect();
        // Encode as we walk. Keep only the compressed entries and their
        // offsets, never a second complete copy of the canonical graph.
        let mut payload=b"PACK\0\0\0\x02\0\0\0\0".to_vec();
        let mut canonical=4usize;
        while let Some((id,kind))=plan.pop() {
            if Instant::now()>=stop { return Err(bad()); }
            if let Some(recorded)=seen.get(&id) {
                if recorded.kind!=kind { return Err(bad()); }
                continue;
            }
            if seen.len()>=GRAPH_OBJECTS { return Err(bad()); }
            let body=self.object(&id,kind.wire(),guest,cat,stop)?;
            let links=match kind {
                Kind::Commit=>{
                    let (tree,parents)=commit_links(&body,guest,stop)?;
                    std::iter::once((tree,Kind::Tree))
                        .chain(parents.into_iter().map(|parent|(parent,Kind::Commit))).collect()
                }
                Kind::Tree=>parse_tree(guest.call(b"LT",&body,OBJECT,stop)?)?.into_iter()
                    .map(|row|(row.oid,if row.is_tree {Kind::Tree}else{Kind::Blob})).collect(),
                Kind::Blob=>Vec::new(),
            };
            plan.extend(links.iter().copied());
            if plan.len()>GRAPH_PENDING { return Err(bad()); }
            canonical+=4+canonical_size(kind,&body);
            if canonical>GRAPH_BYTES { return Err(bad()); }
            let start=payload.len();
            // object() has checked this exact name, type, length and body.
            rv_kernel::pack_writer::entry_header(&mut payload,kind.tag(),body.len());
            encode_member(&mut payload,&body)?;
            if payload.len()+20>EXPORT_PACK { return Err(bad()); }
            order.push(id);
            seen.insert(id,ExportEntry{kind,links,encoded:start..payload.len()});
        }
        // A have may suppress objects only below a commit actually reached
        // from the authorized wants. Unrelated or unknown IDs are ignored.
        let mut common=haves.iter().copied()
            .filter(|id|seen.get(id).is_some_and(|entry|entry.kind==Kind::Commit))
            .collect::<Vec<_>>();
        let ack=common.last().copied();
        let mut omit=BTreeSet::new();
        while let Some(id)=common.pop() {
            if Instant::now()>=stop || common.len()>GRAPH_PENDING {return Err(bad());}
            if omit.insert(id) {
                common.extend(seen.get(&id).ok_or_else(bad)?.links.iter().map(|link|link.0));
            }
        }
        let mut end=12;
        for id in order.into_iter().filter(|id|!omit.contains(id)) {
            let bytes=seen[&id].encoded.clone();
            let length=bytes.len();
            if end!=bytes.start { payload.copy_within(bytes,end); }
            end+=length;
        }
        payload.truncate(end);
        let count=(seen.len()-omit.len()) as u32;
        payload[8..12].copy_from_slice(&count.to_be_bytes());
        let trailer=rv_kernel::oid::digest_bytes(&payload);
        payload.extend_from_slice(&trailer);
        if Instant::now()>=stop || payload.len()>EXPORT_PACK { return Err(bad()); }
        Ok((payload,ack))
    }


}

#[link(name="z")]
unsafe extern "C" {
    fn compress2(dest:*mut u8,len:*mut std::ffi::c_ulong,source:*const u8,
                 size:std::ffi::c_ulong,level:std::ffi::c_int)->std::ffi::c_int;
}

fn encode_member(out:&mut Vec<u8>,body:&[u8])->io::Result<()> {
    // Compress directly into the output allocation. Incompressible members
    // use stored blocks, keeping the previous worst-case export calculation.
    if body.len()>=256 {
        let start=out.len();
        out.resize(start+body.len(),0);
        let mut n=std::ffi::c_ulong::try_from(body.len()).map_err(|_|bad())?;
        // SAFETY: disjoint slices with body.len() bytes each. zlib writes
        // at most the initial value of n and retains no pointers.
        let size=n;
        let status=unsafe{compress2(out[start..].as_mut_ptr(),&mut n,body.as_ptr(),size,1)};
        if status==0 && n<=size {
            out.truncate(start+n as usize);
            return Ok(());
        }
        out.truncate(start);
        if status != -5 { return Err(bad()); } // Z_BUF_ERROR
    }
    out.extend_from_slice(&rv_kernel::zlib::encode(body).ok_or_else(bad)?);
    Ok(())
}

#[cfg(test)]
#[test]
fn transport_members_are_independent_and_compressed_with_bounded_fallback(){
    let mut random=0x5e87cb2du32;
    let noise=(0..128*1024).map(|_|{
        random^=random<<13;
        random^=random>>17;
        random^=random<<5;
        random as u8
    }).collect::<Vec<_>>();
    let mut wire=Vec::new();
    for data in [vec![0;128*1024],vec![],vec![b'a';255],vec![b'a';256],noise] {
        let start=wire.len();
        encode_member(&mut wire,&data).unwrap();
        let member=&wire[start..];
        assert_eq!(rv_kernel::zlib::decode_bounded(member,data.len()).unwrap(),data);
        assert!(member.len()<=rv_kernel::zlib::encode(&data).unwrap().len());
        if start==0 { assert!(member.len()<data.len()/10); }
    }
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Kind { Commit, Tree, Blob }
impl Kind {
    pub(crate) fn wire(self)->&'static [u8] {
        match self { Self::Commit=>b"commit",Self::Tree=>b"tree",Self::Blob=>b"blob" }
    }
    pub(crate) fn tag(self)->u8 {
        match self { Self::Commit=>1,Self::Tree=>2,Self::Blob=>3 }
    }
}
pub(crate) fn canonical_size(kind:Kind,body:&[u8])->usize {
    kind.wire().len()+2+body.len().to_string().len()+body.len()
}
fn packed_body(cat:&Catalogue,id:&[u8;20],kind:&[u8],stop:Instant)->io::Result<Vec<u8>>{
    // RPO1 already verifies the exact Git object ID over canonical kind,
    // decimal body length and body. Don't launch a second guest per packed
    // object here. The independent writer separately rehashes its own
    // anchored packed/loose closure before publishing a reference.
    let body=cat.object(id,kind,stop)?;
    let size_header=kind.len()+2+body.len().to_string().len();
    if size_header+body.len()>canonical_limit(kind){return Err(bad());}
    Ok(body)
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

pub(crate) fn parse_tree(raw: Vec<u8>) -> io::Result<Vec<rv_kernel::ordinary_tree::Link>> {
    rv_kernel::ordinary_tree::decode(&raw).ok_or_else(bad)
}


#[cfg(test)]mod transport_tree_name_tests {
    use super::*;
    fn wire(mode:u8,n:&[u8],id:[u8;20])->Vec<u8>{
        let mut v=vec![0,0,0,1,mode,n.len()as u8];v.extend_from_slice(n);v.extend_from_slice(&id);v
    }
    #[test]fn accepts_real_graph_utf8_space_and_opaque_tree_names(){
        for name in ["чертежи".as_bytes(),"срез ø.txt".as_bytes(),b"space file".as_slice(),b"a\xff".as_slice()] {
            let mut input=b"T100644 ".to_vec();input.extend_from_slice(name);input.push(0);input.extend_from_slice(&[7;20]);
            let packet=rv_kernel::graph_links::packet(&input).expect("graph accept");assert_eq!(packet[0],b'+');
            let rows=parse_tree(packet[1..].to_vec()).expect("transport accept same graph policy");assert_eq!(rows.len(),1);assert_eq!(rows[0].oid,[7;20]);
        }
    }
    #[test]fn rejects_bad_paths_and_malformed_wire(){
        for name in [b"".as_slice(),b".",b"..",b".git",b".GiT",b"a/b",b"a\\b",b"a\0b",b"a\nb",b"a\x1fb",b"a\x7fb"] {
            assert!(parse_tree(wire(1,name,[7;20])).is_err(),"unsafe path");
        }
        assert!(parse_tree(wire(3,b"file",[7;20])).is_err());assert!(parse_tree(wire(1,b"file",[0;20])).is_err());
        let mut v=wire(1,b"a",[7;20]);v.pop();assert!(parse_tree(v).is_err());
        let mut v=wire(1,b"a",[7;20]);v[3]=2;v.extend_from_slice(&wire(1,b"a",[8;20])[4..]);assert!(parse_tree(v).is_err());
    }
}
