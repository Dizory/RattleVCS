// SPDX-License-Identifier: MIT
//! Anchored storage capture, immutable bounded RPO1 inputs, and dispatch only.
//! IDX/PACK layouts, decompression, delta resolution and Git object ID
//! verification are the separately pinned Rattle reader's responsibility.
use crate::{gitread::{hex,oid},guest::Guest,linux::{self,Witness}};
use std::{cell::Cell,collections::BTreeMap,fs::File,io,os::{fd::AsRawFd,unix::fs::MetadataExt},time::Instant};

const PACK_BYTES:usize=512*1024;
const IDX_BYTES:usize=64*1024;
const META_BYTES:usize=512*1024;
const MAX_PAIRS:usize=4;
const TOTAL_PAIR_BYTES:usize=2*1024*1024;
const MAX_NAMES:usize=512;
const REPLAY_BYTES:usize=32*1024*1024;
use rv_kernel::ordinary_limits::body_limit;

fn bad()->io::Error {io::Error::new(io::ErrorKind::InvalidData,"backing object store unavailable")}
fn entries(d:&File)->io::Result<std::fs::ReadDir> {
    std::fs::read_dir(format!("/proc/self/fd/{}",d.as_raw_fd()))
}
/// Exact physical baseline. Object-root ctime is deliberately not part
/// of this: installing a new loose fanout directory updates that ctime.
/// Its mount/device/inode and all pack/info witnesses remain bound.
#[derive(Clone,PartialEq,Eq)]
pub struct Baseline {
    root:(u64,u64,u64),
    checked:BTreeMap<String,Witness>,
}
pub struct Storage {
    pub baseline:Baseline,
    pub stored_bytes:u64,
    paths:BTreeMap<String,Parts>,
}
#[derive(Default)]
struct Parts {
    idx:Option<(File,Witness)>, pack:Option<(File,Witness)>,
    meta:usize,
}
fn safe_file(dir:&File,name:&str,dev:u64,mid:u64,cap:usize)->io::Result<(File,Witness)> {
    let f=linux::observed_leaf(dir,name,dev)?;
    let m=f.metadata()?;
    if !m.is_file() || m.len()>cap as u64 || linux::mount(&f)?!=mid {return Err(bad());}
    let w=linux::witness(&f)?;
    Ok((f,w))
}
pub fn observe(root:&File,stop:Instant,allow_loose_only:bool)->io::Result<Storage> {
    let dev=linux::device(root)?;
    let obj=linux::child_dir(root,"objects",dev)?;
    let start=linux::witness(&obj)?;
    let mid=linux::mount(root)?;
    linux::private_directory(&obj,mid)?;
    let m=obj.metadata()?;
    let anchor=(m.dev(),m.ino(),mid);
    let mut checked=BTreeMap::new();
    let info=linux::child_dir(&obj,"info",dev)?;
    linux::private_directory(&info,mid)?;
    let mut extra=0usize;
    let info_stamp=linux::witness(&info)?;
    checked.insert("objects/info".to_owned(),info_stamp);
    for child in entries(&info)? {
        if Instant::now()>=stop {return Err(bad());}
        let name=child?.file_name().into_string().map_err(|_|bad())?;
        // Stock gc output; not trusted or interpreted as authority.
        if name!="packs" && name!="commit-graph" {return Err(bad());}
        let (f,stamp)=safe_file(&info,&name,dev,mid,META_BYTES)?;
        extra+=f.metadata()?.len() as usize;
        if extra>META_BYTES{return Err(bad());}
        if checked.insert(format!("objects/info/{name}"),stamp).is_some() {return Err(bad());}
    }
    let pack=linux::child_dir(&obj,"pack",dev)?;
    linux::private_directory(&pack,mid)?;
    let pack_stamp=linux::witness(&pack)?;
    checked.insert("objects/pack".to_owned(),pack_stamp);
    let mut paths=BTreeMap::<String,Parts>::new();
    let mut sum=0usize;
    for child in entries(&pack)? {
        if Instant::now()>=stop || checked.len()>32 {return Err(bad());}
        let name=child?.file_name().into_string().map_err(|_|bad())?;
        let (stem,suffix)=name.split_once('.').ok_or_else(bad)?;
        let raw_id=stem.strip_prefix("pack-").ok_or_else(bad)?;
        oid(raw_id.as_bytes())?;
        let cap=match suffix {
            "idx"=>IDX_BYTES,
            "pack"=>PACK_BYTES,
            "bitmap"|"rev"|"mtimes"|"keep"=>META_BYTES,
            _=>return Err(bad()), // incl. promisor, temporary files, MIDX
        };
        let (f,w)=safe_file(&pack,&name,dev,mid,cap)?;
        let size=f.metadata()?.len() as usize;
        if checked.insert(format!("objects/pack/{name}"),w).is_some() {return Err(bad());}
        let row=paths.entry(raw_id.to_owned()).or_default();
        match suffix {
            "idx" if row.idx.is_none()=>{sum+=size;row.idx=Some((f,w));},
            "pack" if row.pack.is_none()=>{sum+=size;row.pack=Some((f,w));},
            "bitmap"|"rev"|"mtimes"|"keep"=>{extra+=size;row.meta+=1;},
            _=>return Err(bad()),
        }
        if paths.len()>MAX_PAIRS || sum>TOTAL_PAIR_BYTES || extra>META_BYTES {return Err(bad());}
    }
    if (paths.is_empty()&&(!allow_loose_only||extra!=0)) || paths.values().any(|row|row.idx.is_none() || row.pack.is_none()) {return Err(bad());}
    if linux::witness(&obj)?!=start || linux::witness(&info)?!=info_stamp || linux::witness(&pack)?!=pack_stamp {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(Storage{baseline:Baseline{root:anchor,checked},stored_bytes:(sum+extra) as u64,paths})
}
struct Pair { frame:Vec<u8>, names:Vec<[u8;20]> }
pub struct Catalogue<'a> { guest:&'a Guest, pairs:Vec<Pair>, work:Cell<usize>, count:usize }
impl<'a> Catalogue<'a> {
    pub fn load(guest:&'a Guest,s:&Storage,stop:Instant)->io::Result<Self> {
        let mut cat=Self{guest,pairs:Vec::new(),work:Cell::new(REPLAY_BYTES),count:0};
        let mut count=0;
        for (key,parts) in &s.paths {
            let (idx,iw)=parts.idx.as_ref().ok_or_else(bad)?;
            let (pack,pw)=parts.pack.as_ref().ok_or_else(bad)?;
            let (idx,iw2)=linux::read_observed(idx,IDX_BYTES)?;
            let (pack,pw2)=linux::read_observed(pack,PACK_BYTES)?;
            if &iw2!=iw || &pw2!=pw {return Err(io::ErrorKind::WouldBlock.into());}
            if pack.len()<32 || hex(&pack[pack.len()-20..])!=*key {return Err(bad());}
            let mut frame=Vec::with_capacity(12+idx.len()+pack.len());
            frame.extend_from_slice(b"RPO1");
            frame.extend_from_slice(&(idx.len() as u32).to_be_bytes());
            frame.extend_from_slice(&(pack.len() as u32).to_be_bytes());
            frame.extend_from_slice(&idx);
            frame.extend_from_slice(&pack);
            let out=cat.call(&frame,"list",None,2+MAX_NAMES*20,stop)?;
            if out.get(..2)!=Some(&[b'+',0]) || (out.len()-2)%20!=0 {return Err(bad());}
            let mut names=Vec::<[u8;20]>::new();
            for chunk in out[2..].chunks_exact(20) {
                let next:[u8;20]=chunk.try_into().map_err(|_|bad())?;
                if next==[0;20] || names.last().is_some_and(|prev|prev>=&next) {return Err(bad());}
                names.push(next);
            }
            count+=names.len();
            if count>MAX_NAMES {return Err(bad());}
            cat.pairs.push(Pair{frame,names});
        }
        cat.count=count;
        Ok(cat)
    }
    pub fn count(&self)->usize{self.count}
    fn call(&self,frame:&[u8],verb:&str,value:Option<&[u8;20]>,limit:usize,stop:Instant)->io::Result<Vec<u8>> {
        self.work.set(self.work.get().checked_sub(frame.len()).ok_or_else(bad)?);
        crate::kernel_core::pair(frame,verb,value,limit,stop)
    }
    pub fn contains(&self,id:&[u8;20])->bool{
        self.pairs.iter().any(|p|p.names.binary_search(id).is_ok())
    }
    pub fn object(&self,id:&[u8;20],kind:&[u8],stop:Instant)->io::Result<Vec<u8>> {
        let backing=self.pairs.iter().find(|p|p.names.binary_search(id).is_ok()).ok_or_else(bad)?;
        let want=match kind {b"commit"=>1,b"tree"=>2,b"blob"=>3,_=>return Err(bad())};
        let mut out=self.call(&backing.frame,"get",Some(id),body_limit(kind)+2,stop)?;
        if out.get(..2)!=Some(&[b'+',want]) {return Err(bad());}
        Ok(out.split_off(2))
    }
}
