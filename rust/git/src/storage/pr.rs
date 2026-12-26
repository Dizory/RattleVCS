// SPDX-License-Identifier: MIT
//! Native bounded PR read/fast-forward proof from one registered repository.
//! No publication, auth, database, network, child process, or loose fallback
//! through invalid entries. The writer holds its exact exclusive gate.
use super::{anchored,dir_at,file_at,hex,owner,read,Catalogue,Repo,Rows};
use crate::{branch_policy,direct::{owned,ReadError},graph_links,hex_id,oid,zlib};
use std::{
    collections::{BTreeMap,BTreeSet}, fs::{self,File}, io,
    os::unix::{fs::{MetadataExt,OpenOptionsExt}}, time::{Duration,Instant},
};

const COUNT:usize=128;
use crate::ordinary_limits::{canonical_limit,LOOSE_BYTES as COMPRESSED};
const TREE_ROWS:usize=64;
const GRAPH:usize=1024*1024;
const STORED_COUNT:usize=512;
const STORED_BYTES:u64=8*1024*1024;
const MAX_PENDING:usize=COUNT*16;

type Id=[u8;20];

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub enum PrMode { Open, FastForward }

#[derive(Clone,Copy,Eq,PartialEq)]
enum Kind{Commit,Tree,Blob}
impl Kind{
    fn tag(self)->&'static [u8]{match self{Self::Commit=>b"commit",Self::Tree=>b"tree",Self::Blob=>b"blob"}}
}

#[derive(Clone,Copy,Eq,PartialEq)]
struct Stamp{device:u64,inode:u64,size:u64,mode:u32,ct:i64,ctn:i64,mt:i64,mtn:i64}
fn stamp(f:&File,mount:u64)->Option<Stamp>{
    let m=owner(f,mount)?;
    if !m.is_file(){return None}
    Some(Stamp{
        device:m.dev(),inode:m.ino(),size:m.len(),mode:m.mode(),
        ct:m.ctime(),ctn:m.ctime_nsec(),mt:m.mtime(),mtn:m.mtime_nsec(),
    })
}

struct Node{kind:Kind,loose:Option<Stamp>,parents:Vec<Id>}

pub struct PreparedPr{
    repo:Repo,
    refs:Rows,
    packs:Catalogue,
    loose:BTreeMap<Id,Option<Stamp>>,
    until:Instant,
}

fn io_failure(e:io::Error)->ReadError {
    if e.kind()==io::ErrorKind::Interrupted{ReadError::Unavailable}else{ReadError::Invalid}
}

fn io_invalid()->io::Error {io::Error::new(io::ErrorKind::InvalidData,"Invalid registered Git object layout")}

fn fmt_id(s:&str)->Option<Id>{
    if !hex_id(s.as_bytes()){return None}
    let mut out=[0u8;20];
    let n=|b:u8| if b.is_ascii_digit(){b-b'0'}else{b-b'a'+10};
    for (p,s) in out.iter_mut().zip(s.as_bytes().chunks_exact(2)){*p=n(s[0])<<4|n(s[1]);}
    Some(out)
}

fn hex_len(s:&str,n:usize)->bool{
    s.len()==n && s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
}

fn localized_name(raw:&[u8])->bool{
    if !graph_links::name_ok(raw){return false}
    let Ok(name)=std::str::from_utf8(raw)else{return false};
    let mut combining=false;
    for c in name.chars(){
        if c.is_alphanumeric(){combining=true;continue}
        if matches!(c,'\u{0300}'..='\u{036f}') {if !combining{return false}continue}
        if matches!(c,'_'|'-'|'.'|' '|'№'){combining=false;continue}
        return false
    }
    !name.starts_with(' ')&&!name.ends_with(' ')
}

fn loose(repo:&Repo,id:&Id)->io::Result<Option<File>>{
    let name=hex(id);
    // Open with native O_DIRECTORY and NOFOLLOW. ENOENT alone permits
    // a packed fallback; a malformed or replaced loose path fails closed.
    let f=match fs::OpenOptions::new().read(true).custom_flags(super::RD|super::DIR)
        .open(anchored(&repo.objects,&name[..2])){
        Ok(f)=>f,
        Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),
        Err(e)=>return Err(e),
    };
    let m=owner(&f,repo.mid).ok_or_else(io_invalid)?;
    if !m.is_dir() || m.mode()&0o7777!=0o700{return Err(io_invalid())}
    match file_at(&f,&name[2..]){
        Ok(fd)=>{stamp(&fd,repo.mid).ok_or_else(io_invalid)?;Ok(Some(fd))},
        Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(None),
        Err(e)=>Err(e),
    }
}

fn inventory(repo:&Repo,packs:&Catalogue,until:Instant)->Result<(),ReadError>{
    // Exact bounded ordinary writer profile, not Large Git.
    let mut n=0usize;
    let (mut count,bytes)=packs.stored();
    let mut bytes=bytes as u64;
    if count>STORED_COUNT || bytes>STORED_BYTES || !packs.still(repo,until){return Err(ReadError::Unavailable)}
    for entry in fs::read_dir(anchored(&repo.objects,".")).map_err(io_failure)?{
        n+=1;
        if n>258 || Instant::now()>=until{return Err(ReadError::Unavailable)}
        let prefix=entry.map_err(io_failure)?.file_name().into_string().map_err(|_|ReadError::Invalid)?;
        if prefix=="info"||prefix=="pack"{continue}
        if !hex_len(&prefix,2){return Err(ReadError::Invalid)}
        let dir=dir_at(&repo.objects,&prefix,repo.mid).ok_or(ReadError::Invalid)?;
        let m=owner(&dir,repo.mid).ok_or(ReadError::Invalid)?;
        if !m.is_dir() || m.mode()&0o7777!=0o700{return Err(ReadError::Invalid)}
        for leaf in fs::read_dir(anchored(&dir,".")).map_err(io_failure)?{
            count+=1;
            if count>STORED_COUNT || Instant::now()>=until{return Err(ReadError::Unavailable)}
            let name=leaf.map_err(io_failure)?.file_name().into_string().map_err(|_|ReadError::Invalid)?;
            if !hex_len(&name,38){return Err(ReadError::Invalid)}
            let f=file_at(&dir,&name).map_err(io_failure)?;
            let s=stamp(&f,repo.mid).ok_or(ReadError::Invalid)?;
            if s.size==0||s.size>COMPRESSED as u64{return Err(ReadError::Invalid)}
            bytes=bytes.checked_add(s.size).ok_or(ReadError::TooLarge)?;
            if bytes>STORED_BYTES{return Err(ReadError::TooLarge)}
        }
    }
    Ok(())
}

fn read_object(repo:&Repo,packs:&Catalogue,id:&Id,kind:Kind,until:Instant)
    ->Result<(Vec<u8>,Option<Stamp>,usize),ReadError>
{
    let tag=kind.tag();
    let (raw,witness)=if let Some(f)=loose(repo,id).map_err(io_failure)?{
        let before=stamp(&f,repo.mid).ok_or(ReadError::Invalid)?;
        let bytes=read(&f,COMPRESSED,repo.mid).ok_or(ReadError::Invalid)?;
        if bytes.is_empty() || stamp(&f,repo.mid)!=Some(before){return Err(ReadError::Stale)}
        (zlib::decode_bounded(&bytes,canonical_limit(tag)).ok_or(ReadError::Invalid)?,Some(before))
    }else{
        let body=packs.object(&hex(id),tag,until).ok_or(ReadError::Invalid)?;
        let mut frame=tag.to_vec();frame.push(b' ');frame.extend(body.len().to_string().bytes());frame.push(0);frame.extend(body);
        (frame,None)
    };
    if raw.len()>canonical_limit(tag) || oid::digest_bytes(&raw).ok_or(ReadError::Unavailable)?!=*id{
        return Err(ReadError::Invalid)
    }
    let cut=raw.iter().take(32).position(|&b|b==0).ok_or(ReadError::Invalid)?;
    if cut<=tag.len()+1||!raw.starts_with(tag)||raw[tag.len()]!=b' '{
        return Err(ReadError::Invalid)
    }
    let digits=&raw[tag.len()+1..cut];
    if digits.len()>8 || digits.len()>1&&digits[0]==b'0' || !digits.iter().all(u8::is_ascii_digit){
        return Err(ReadError::Invalid)
    }
    let size=std::str::from_utf8(digits).ok().and_then(|v|v.parse::<usize>().ok()).ok_or(ReadError::Invalid)?;
    if raw.len()-cut-1!=size{return Err(ReadError::Invalid)}
    Ok((raw,witness,cut+1))
}

fn links(body:&[u8],kind:Kind,pending:&mut Vec<(Id,Kind)>)->Result<Vec<Id>,ReadError>{
    let mut parents=Vec::new();
    if kind==Kind::Blob{return Ok(parents)}
    let mut input=vec![if kind==Kind::Commit{b'C'}else{b'T'}];input.extend(body);
    let links=graph_links::packet(&input).ok_or(ReadError::Invalid)?;
    if kind==Kind::Commit{
        if links.len()<26||links[5]>16||links.len()!=26+links[5] as usize*20{return Err(ReadError::Invalid)}
        let offset=u32::from_be_bytes(links[1..5].try_into().expect("fixed bounds")) as usize;
        let tree:Id=links[6..26].try_into().expect("fixed bounds");
        if offset<2||offset>body.len()||tree==[0;20]{return Err(ReadError::Invalid)}
        pending.push((tree,Kind::Tree));
        for row in links[26..].chunks_exact(20){
            let parent:Id=row.try_into().expect("fixed bounds");
            if parent==[0;20]{return Err(ReadError::Invalid)}
            parents.push(parent);pending.push((parent,Kind::Commit));
        }
    }else{
        let count=u32::from_be_bytes(links[1..5].try_into().expect("validated tree header")) as usize;
        if count>TREE_ROWS{return Err(ReadError::TooLarge)}
        let mut at=5;let mut names=BTreeSet::new();
        for _ in 0..count {
            let mode=links[at];let size=links[at+1] as usize;at+=2;
            let name=&links[at..at+size];at+=size;
            if !localized_name(name)||!names.insert(name){return Err(ReadError::Invalid)}
            let id:Id=links[at..at+20].try_into().expect("validated tree child");
            at+=20;
            if id==[0;20]||mode>2{return Err(ReadError::Invalid)}
            pending.push((id,if mode==0{Kind::Tree}else{Kind::Blob}))
        }
        if at!=links.len(){return Err(ReadError::Invalid)}
    }
    Ok(parents)
}

fn fast(nodes:&BTreeMap<Id,Node>,old:Id,new:Id,until:Instant)->Result<(),ReadError>{
    let (mut seen,mut path)=(BTreeSet::new(),BTreeSet::new());
    let mut stack=vec![(new,false)];
    while let Some((id,leave))=stack.pop(){
        if Instant::now()>=until || stack.len()>MAX_PENDING{return Err(ReadError::Unavailable)}
        if seen.contains(&id){continue}
        let node=nodes.get(&id).ok_or(ReadError::Invalid)?;
        if node.kind!=Kind::Commit{return Err(ReadError::Invalid)}
        if leave{
            path.remove(&id);seen.insert(id);
        }else{
            if !path.insert(id){return Err(ReadError::Invalid)}
            stack.push((id,true));
            stack.extend(node.parents.iter().rev().map(|&parent|(parent,false)));
        }
    }
    if seen.contains(&old){Ok(())}else{Err(ReadError::Invalid)}
}

/// Verify pinned source/target and every object reachable from advertised
/// branch tips, within the original ordinary-repository PR writer limits.
/// For merge additionally require a strict fast-forward. Caller must hold
/// the exact exclusive repository gate until recheck and publication.
pub fn prepare_pr(
    root:File,
    registration:&[u8],
    source:&str,
    target:&str,
    expected_source:&str,
    expected_target:&str,
    mode:PrMode,
    until:Instant,
)->Result<PreparedPr,ReadError>{
    let until=until.min(Instant::now()+Duration::from_secs(30));
    if Instant::now()>=until{return Err(ReadError::Unavailable)}
    let old=fmt_id(expected_target).ok_or(ReadError::Invalid)?;
    let new=fmt_id(expected_source).ok_or(ReadError::Invalid)?;
    if old==new||source==target||!branch_policy::good_short(source.as_bytes())||!branch_policy::good_short(target.as_bytes()){
        return Err(ReadError::Invalid)
    }
    let repo=owned(root,registration).ok_or(ReadError::Denied)?;
    let refs=repo.refs(until).ok_or(ReadError::Unavailable)?;
    let tip=|name:&str|refs.iter().find(|row|row.0==name).map(|row|row.1.as_str());
    if tip(source)!=Some(expected_source)||tip(target)!=Some(expected_target){return Err(ReadError::Stale)}
    let packs=Catalogue::load(&repo,until).ok_or(ReadError::Unavailable)?;
    inventory(&repo,&packs,until)?;
    let mut pending=Vec::new();
    for (_,oid) in &refs{pending.push((fmt_id(oid).ok_or(ReadError::Invalid)?,Kind::Commit));}
    if pending.len()>COUNT{return Err(ReadError::TooLarge)}
    let mut nodes=BTreeMap::<Id,Node>::new();
    let mut size=4usize;
    while let Some((id,kind))=pending.pop(){
        if Instant::now()>=until{return Err(ReadError::Unavailable)}
        if let Some(node)=nodes.get(&id) {
            if node.kind!=kind{return Err(ReadError::Invalid)}
            continue
        }
        if nodes.len()>=COUNT{return Err(ReadError::TooLarge)}
        let (raw,witness,offset)=read_object(&repo,&packs,&id,kind,until)?;
        size=size.checked_add(4+raw.len()).ok_or(ReadError::TooLarge)?;
        // This is a conservative bound on complete no-delta export too:
        // PACK header/trailer, bounded entry headers and stored blocks
        // fit under 2MiB for the verified <=1MiB canonical collection.
        if size>GRAPH{return Err(ReadError::TooLarge)}
        let parents=links(&raw[offset..],kind,&mut pending)?;
        if pending.len()>MAX_PENDING{return Err(ReadError::TooLarge)}
        nodes.insert(id,Node{kind,loose:witness,parents});
    }
    if mode==PrMode::FastForward{fast(&nodes,old,new,until)?;}
    if !packs.still(&repo,until)||repo.refs(until).ok_or(ReadError::Unavailable)?!=refs{
        return Err(ReadError::Stale)
    }
    let loose=nodes.into_iter().map(|(id,node)|(id,node.loose)).collect();
    Ok(PreparedPr{repo,refs,packs,loose,until})
}

impl PreparedPr{
    /// Fresh repo/refs/pack inode witness and every loose identity. Never call
    /// after writing the target ref. This does not authorize or perform CAS.
    pub fn recheck(&self,fresh_root:File,registration:&[u8],until:Instant)->Result<(),ReadError>{
        let until=until.min(self.until);
        if Instant::now()>=until{return Err(ReadError::Unavailable)}
        let root=owned(fresh_root,registration).ok_or(ReadError::Denied)?;
        self.repo.same_registered(&root).ok_or(ReadError::Denied)?;
        if root.refs(until).ok_or(ReadError::Unavailable)?!=self.refs || !self.packs.still(&root,until){
            return Err(ReadError::Stale)
        }
        for (id,expected) in &self.loose{
            if Instant::now()>=until{return Err(ReadError::Unavailable)}
            let actual=loose(&root,id).map_err(io_failure)?.map(|f|stamp(&f,root.mid).ok_or(ReadError::Invalid)).transpose()?;
            if actual!=*expected{return Err(ReadError::Stale)}
        }
        Ok(())
    }
}
