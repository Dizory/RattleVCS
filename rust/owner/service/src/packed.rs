// SPDX-License-Identifier: MIT
//! Capture anchored immutable PACK/IDX pairs and delegate Git integrity to the native kernel.
use crate::{gitread::{hex,oid},linux::{self,Witness}};
use std::{cell::Cell,collections::BTreeMap,fs::File,io,os::{fd::AsRawFd,unix::fs::MetadataExt},time::Instant};

use rv_kernel::{ordinary_limits::{
    body_limit, INCOMING_PACK as PACK_BYTES, PACK_INDEX as IDX_BYTES,
    PACK_AUX_BYTES as META_BYTES, PACK_PAIRS as MAX_PAIRS,
    PACK_PAIRS_BYTES as TOTAL_PAIR_BYTES, STORED_OBJECTS as MAX_NAMES,
    PACK_READ_WORK,
}, pack_reader::VerifiedPack};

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
pub struct Catalogue { pairs:Vec<VerifiedPack>, work:Cell<usize>, count:usize }
impl Catalogue {
    pub fn load(s:&Storage,stop:Instant)->io::Result<Self> {
        let mut cat=Self{pairs:Vec::new(),work:Cell::new(PACK_READ_WORK),count:0};
        for (key,parts) in &s.paths {
            let (idx,iw)=parts.idx.as_ref().ok_or_else(bad)?;
            let (pack,pw)=parts.pack.as_ref().ok_or_else(bad)?;
            let (idx,iw2)=linux::read_observed(idx,IDX_BYTES)?;
            let (pack,pw2)=linux::read_observed(pack,PACK_BYTES)?;
            if &iw2!=iw || &pw2!=pw {return Err(io::ErrorKind::WouldBlock.into());}
            if pack.len()<32 || hex(&pack[pack.len()-20..])!=*key {return Err(bad());}
            let pair=VerifiedPack::open(idx,pack).ok_or_else(bad)?;
            cat.count+=pair.count();
            if cat.count>MAX_NAMES || Instant::now()>=stop {return Err(bad());}
            cat.pairs.push(pair);
        }
        Ok(cat)
    }
    pub fn count(&self)->usize{self.count}
    pub fn contains(&self,id:&[u8;20])->bool{
        self.pairs.iter().any(|pair|pair.contains(id))
    }
    pub fn object(&self,id:&[u8;20],kind:&[u8],stop:Instant)->io::Result<Vec<u8>> {
        if Instant::now()>=stop{return Err(bad());}
        let pair=self.pairs.iter().find(|pair|pair.contains(id)).ok_or_else(bad)?;
        let want=match kind {b"commit"=>1,b"tree"=>2,b"blob"=>3,_=>return Err(bad())};
        let (actual,body)=pair.read(id,&self.work).ok_or_else(bad)?;
        if actual!=want || body.len()>body_limit(kind) || Instant::now()>=stop {return Err(bad());}
        Ok(body)
    }
}
