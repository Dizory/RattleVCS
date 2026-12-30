// SPDX-License-Identifier: MIT
//! Descriptor-anchored filesystem capture. Branch grammar, namespace-safety
//! policy and Git pkt-lines are checked by the pinned Rattle RNR1 guest.
use crate::{gitread::{hex,oid},guest::Guest,linux::{self,Witness}};
use rv_kernel::ordinary_limits::{branch_archive_ordinal, BRANCH_ARCHIVE_DIRECTORY, BRANCH_ARCHIVE_NAMESPACE, BRANCH_TRANSACTIONS};
use std::{collections::{BTreeMap,BTreeSet},fs::File,io,os::fd::AsRawFd,time::Instant};

pub use rv_kernel::ordinary_limits::ADVERTISEMENT_BYTES as ADVERT_LIMIT;
const SNAPSHOT_LIMIT:usize=272*1024;
const REF_LIMIT:usize=128;
const ENTRY_LIMIT:usize=1280;
const PACKED_BYTES:usize=128*1024;
const PATH_MAX:usize=192;

fn invalid()->io::Error {io::Error::new(io::ErrorKind::InvalidData,"fixture refs refused")}

type Id=[u8;20];
pub type BranchMap=BTreeMap<String,Id>;
#[derive(Debug,PartialEq,Eq)]
pub struct Snapshot {
    pub frame:Vec<u8>,
    pub tips:BTreeSet<Id>,
    pub effective:BranchMap,
    // Same frame alone wouldn't see e.g. an atomic replacement by the same
    // text. Keep inode/directory witnesses as well.
    witnesses:BTreeMap<String,Witness>,
}
impl Snapshot {
    pub fn same_ref_namespace(&self, other:&Self)->bool {
        self.frame==other.frame&&self.witnesses.iter().filter(|(k,_)|k.as_str()!="objects")
           .eq(other.witnesses.iter().filter(|(k,_)|k.as_str()!="objects"))
    }
}
struct Capture {
    packed:BranchMap, loose:BranchMap, directories:BTreeSet<String>, locks:BTreeSet<String>,
    witnesses:BTreeMap<String,Witness>, entries:usize
}
impl Capture {
    fn new()->Self {
        Self{packed:BranchMap::new(),loose:BranchMap::new(),directories:BTreeSet::new(),
             locks:BTreeSet::new(),witnesses:BTreeMap::new(),entries:0}
    }
    fn remember(&mut self,label:&str,stamp:Witness)->io::Result<()> {
        if self.witnesses.insert(label.to_owned(),stamp).is_some() { Err(invalid()) } else { Ok(()) }
    }
    fn regular(&mut self, parent:&File, name:&str, label:&str, dev:u64, cap:usize)
        -> io::Result<Vec<u8>>
    {
        let f=linux::observed_leaf(parent,name,dev)?;
        let (data,stamp)=linux::read_observed(&f,cap)?;
        self.remember(label,stamp)?;
        Ok(data)
    }
    fn walk(&mut self, dir:&File, prefix:&str, depth:usize, dev:u64, mid:u64, stop:Instant)->io::Result<()> {
        linux::private_directory(dir,mid)?;
        let before=linux::witness(dir)?;
        self.remember(&format!("refs/heads/{prefix}"),before)?;
        for child in dir_entries(dir)? {
            if self.entries>=ENTRY_LIMIT || depth>=8 || Instant::now()>=stop { return Err(invalid()); }
            self.entries+=1;
            let name=child?.file_name().into_string().map_err(|_|invalid())?;
            // This is only an I/O bound/single-component gate. Branch
            // grammar and canonical normalization are solely in Rattle.
            if name.len()>69 || !name.bytes().all(|b|b.is_ascii_graphic()) { return Err(invalid()); }
            let full=if prefix.is_empty(){name.clone()} else {format!("{prefix}/{name}")};
            let f=linux::observed_leaf(dir,&name,dev)?;
            if linux::mount(&f)?!=mid{return Err(invalid());}
            if f.metadata()?.is_dir() {
                if full.len()>PATH_MAX || !self.directories.insert(full.clone()) { return Err(invalid()); }
                self.walk(&f,&full,depth+1,dev,mid,stop)?;
            } else if let Some(stem)=full.strip_suffix(".lock") {
                if stem.is_empty() || stem.len()>PATH_MAX || !self.locks.insert(stem.to_owned()) { return Err(invalid()); }
                self.remember(&format!("refs/heads/{full}"),linux::witness(&f)?)?;
            } else {
                if full.len()>PATH_MAX || self.loose.len()>=REF_LIMIT { return Err(invalid()); }
                let (value,stamp)=linux::read_observed(&f,41)?;
                if value.len()!=41 || value[40]!=b'\n' { return Err(invalid()); }
                if self.loose.insert(full.clone(),oid(&value[..40])?).is_some() { return Err(invalid()); }
                self.remember(&format!("refs/heads/{full}"),stamp)?;
            }
        }
        settled(dir,before)
    }
    fn finish(self,allow_unborn:bool)->io::Result<Snapshot> {
        let mut body=Vec::new();
        for n in [self.packed.len(),self.loose.len(),self.directories.len(),self.locks.len()] {
            body.extend_from_slice(&(n as u16).to_be_bytes());
        }
        let mut all=self.packed.clone();
        all.extend(self.loose.iter().map(|(name,id)|(name.clone(),*id)));
        let tips=all.values().copied().collect();
        // The sealed named-dynamic member can begin with exactly no refs.
        // Never allow a nonempty namespace without main, including a
        // directory-only or lock-only pseudo-unborn namespace.
        if !all.contains_key("main") &&
            (!allow_unborn || !all.is_empty() || !self.directories.is_empty() || !self.locks.is_empty())
        {return Err(invalid());}
        for map in [&self.packed,&self.loose] {
            for (name,id) in map {
                field(&mut body,name);
                body.extend_from_slice(hex(id).as_bytes());
            }
        }
        for names in [&self.directories,&self.locks] {
            for name in names { field(&mut body,name); }
        }
        if body.len()>SNAPSHOT_LIMIT { return Err(invalid()); }
        let mut frame=b"RNR1".to_vec();
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.extend_from_slice(&body);
        Ok(Snapshot{frame,tips,effective:all,witnesses:self.witnesses})
    }
}
fn field(out:&mut Vec<u8>,s:&str) {
    out.extend_from_slice(&(s.len() as u16).to_be_bytes());
    out.extend_from_slice(s.as_bytes());
}
fn dir_entries(d:&File)->io::Result<std::fs::ReadDir> {
    std::fs::read_dir(format!("/proc/self/fd/{}",d.as_raw_fd()))
}
fn settled(file:&File,w:Witness)->io::Result<()> {
    if linux::witness(file)?==w {Ok(())} else {Err(io::ErrorKind::WouldBlock.into())}
}
fn empty(dir:&File)->io::Result<Witness> {
    let before=linux::witness(dir)?;
    if dir_entries(dir)?.next().is_some() { return Err(invalid()); }
    settled(dir,before)?;
    Ok(before)
}

pub fn snapshot(root:&File,dev:u64,marker:&[u8],guest:&Guest,stop:Instant,allow_unborn:bool)->io::Result<Snapshot> {
    let mut c=Capture::new();
    let mid=linux::mount(root)?;
    let root_stamp=linux::witness(root)?;
    c.remember("",root_stamp)?;
    for (name,expected) in [
        (".rv-forge-registration",marker),
        ("config",b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"),
        ("HEAD",b"ref: refs/heads/main\n"),
    ] {
        if c.regular(root,name,name,dev,expected.len())?!=expected { return Err(invalid()); }
    }
    for name in ["shallow","commondir"] { linux::absent(root,name)?; }
    match linux::observed_leaf(root,"info",dev) {
        Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
        Err(e)=>return Err(e),
        Ok(info)=>{
            if !info.metadata()?.is_dir() { return Err(invalid()); }
            linux::absent(&info,"grafts")?;
            c.remember("info",linux::witness(&info)?)?;
        },
    }
    for lock in ["packed-refs.lock","HEAD.lock","config.lock"] {
        match linux::observed_leaf(root,lock,dev) {
            Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
            Ok(_)=>return Err(io::ErrorKind::WouldBlock.into()),
            Err(e)=>return Err(e),
        }
    }
    let objects=linux::child_dir(root,"objects",dev)?;
    linux::private_directory(&objects,mid)?;
    let obj_info=linux::child_dir(&objects,"info",dev)?;
    linux::private_directory(&obj_info,mid)?;
    c.remember("objects/info",linux::witness(&obj_info)?)?;
    let pack=linux::child_dir(&objects,"pack",dev)?;
    linux::private_directory(&pack,mid)?;
    c.remember("objects/pack",linux::witness(&pack)?)?;
    c.remember("objects",linux::witness(&objects)?)?;
    match linux::observed_leaf(root,"packed-refs",dev) {
        Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
        Err(e)=>return Err(e),
        Ok(file)=>{
            if linux::mount(&file)?!=mid{return Err(invalid());}
            let (raw,stamp)=linux::read_observed(&file,PACKED_BYTES)?;
            // F intentionally does not emit non-local refs. Reject that input
            // profile before F rather than silently hiding non-branch refs.
            for line in raw.split_inclusive(|x|*x==b'\n').map(|row|row.strip_suffix(b"\n").unwrap_or(row)) {
                if !line.starts_with(b"#") && !line.get(40..).is_some_and(|r|r.starts_with(b" refs/heads/")) {
                    return Err(invalid());
                }
            }
            let parsed=guest.call(b"F",&raw,PACKED_BYTES,stop)?;
            for row in parsed.split_inclusive(|x|*x==b'\n').map(|row|row.strip_suffix(b"\n").unwrap_or(row)) {
                if c.packed.len()>=REF_LIMIT || row.get(40)!=Some(&b' ') { return Err(invalid()); }
                let name=std::str::from_utf8(&row[41..]).map_err(|_|invalid())?;
                if c.packed.insert(name.to_owned(),oid(&row[..40])?).is_some() { return Err(invalid()); }
            }
            c.remember("packed-refs",stamp)?;
        }
    }
    let refs=linux::child_dir(root,"refs",dev)?;
    linux::private_directory(&refs,mid)?;
    let refs_stamp=linux::witness(&refs)?;
    c.remember("refs",refs_stamp)?;
    let mut tags=false;
    let mut archives=false;
    for entry in dir_entries(&refs)? {
        match entry?.file_name().to_str() {
            Some("heads")=>{},
            Some("tags")=>tags=true,
            Some(BRANCH_ARCHIVE_NAMESPACE)=>archives=true,
            _=>return Err(invalid()),
        }
    }
    if tags {
        let tags=linux::child_dir(&refs,"tags",dev)?;
        linux::private_directory(&tags,mid)?;
        c.remember("refs/tags",empty(&tags)?)?;
    }
    if archives {
        let namespace=linux::child_dir(&refs,BRANCH_ARCHIVE_NAMESPACE,dev)?;
        linux::private_directory(&namespace,mid)?;
        let before=linux::witness(&namespace)?;
        let archive_path=format!("refs/{BRANCH_ARCHIVE_NAMESPACE}");
        c.remember(&archive_path,before)?;
        let children=linux::bounded_names(&namespace,1)?;
        if let Some(name)=children.first(){
            if name!=BRANCH_ARCHIVE_DIRECTORY{return Err(invalid());}
            let archive=linux::child_dir(&namespace,name,dev)?;
            linux::private_directory(&archive,mid)?;
            let stamp=linux::witness(&archive)?;
            let label=format!("{archive_path}/{name}");
            c.remember(&label,stamp)?;
            for entry in linux::bounded_names(&archive,BRANCH_TRANSACTIONS as usize)?{
                if branch_archive_ordinal(&entry).is_none()||Instant::now()>=stop{return Err(invalid());}
                let raw=c.regular(&archive,&entry,&format!("{label}/{entry}"),dev,41)?;
                if raw.len()!=41||raw[40]!=b'\n'||oid(&raw[..40]).is_err(){return Err(invalid());}
            }
            settled(&archive,stamp)?;
        }
        settled(&namespace,before)?;
    }
    let heads=linux::child_dir(&refs,"heads",dev)?;
    linux::private_directory(&heads,mid)?;
    c.walk(&heads,"",0,dev,mid,stop)?;
    settled(&refs,refs_stamp)?;
    settled(root,root_stamp)?;
    // RNR1 can encode witnessed locks for a write planner. This host has
    // no write path: don't publish a snapshot during any visible ref write.
    if !c.locks.is_empty() { return Err(io::ErrorKind::WouldBlock.into()); }
    c.finish(allow_unborn)
}

#[cfg(test)]
mod unborn_profile_tests {
    use super::*;
    #[test]
    fn only_admitted_empty_namespace_can_advertise_unborn() {
        assert!(Capture::new().finish(false).is_err());
        let snap=Capture::new().finish(true).unwrap();
        assert!(snap.effective.is_empty() && snap.tips.is_empty());
        for verb in ["advertise-upload-v0","advertise-upload-v1","advertise-receive"] {
            let bytes=crate::wire_rules::run(verb,&snap.frame,&[]).unwrap();
            assert!(bytes.windows(b"capabilities^{}".len()).any(|x|x==b"capabilities^{}"));
            assert!(bytes.ends_with(b"0000"));
        }
    }
    #[test]
    fn missing_main_with_any_other_refs_or_namespace_still_denied() {
        for allow in [false,true] {
            let mut c=Capture::new();c.loose.insert("other".to_owned(),[1;20]);
            assert!(c.finish(allow).is_err());
            let mut c=Capture::new();c.packed.insert("other".to_owned(),[2;20]);
            assert!(c.finish(allow).is_err());
            let mut c=Capture::new();c.directories.insert("other".to_owned());
            assert!(c.finish(allow).is_err());
            let mut c=Capture::new();c.locks.insert("main".to_owned());
            assert!(c.finish(allow).is_err());
            let mut c=Capture::new();c.loose.insert("main".to_owned(),[3;20]);
            assert_eq!(c.finish(allow).unwrap().effective.get("main"),Some(&[3;20]));
        }
    }
}
