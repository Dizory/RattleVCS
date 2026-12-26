// SPDX-License-Identifier: MIT
use crate::fs::{invalid,read_file,safe_path,Dir,Lock};
use rv_kernel::{canonical,canonical_parts,graph_links,index,oid,pack_reader,packed_refs,refs,zlib};
use std::{
    collections::{BTreeMap,BTreeSet},env,
    ffi::{OsStr,OsString},fs::Metadata,io,
    os::unix::{ffi::OsStrExt,fs::MetadataExt},
    path::Path,time::{SystemTime,UNIX_EPOCH},
};

pub const CAP:usize=16*1024*1024;
type Oid=[u8;20];
pub type Flat=BTreeMap<Vec<u8>,(u32,Oid)>;
#[derive(Clone,Copy)]
struct Entry{fields:[u32;10],oid:Oid}
impl Entry {
    fn from_tree(mode: u32, oid: Oid) -> Self {
        // No worktree stat information is valid for a tree-derived entry.
        let mut fields = [0; 10];
        fields[6] = mode;
        Self { fields, oid }
    }
}
type Index=BTreeMap<Vec<u8>,Entry>;
pub type Commit=(Oid,Vec<Oid>,Vec<u8>);
pub type TreeRow=(u32,Vec<u8>,Oid);
type Config=BTreeMap<(String,String),String>;

fn os(s:&str)->&OsStr{OsStr::new(s)}
fn index_paths(paths: &[OsString]) -> io::Result<BTreeSet<&[u8]>> {
    if paths.is_empty() || paths.len() > 100_000 {
        return Err(invalid("Provide a bounded list of file paths"));
    }
    paths.iter().map(|p| safe_path(p)).collect()
}
fn some<T>(v:Option<T>,msg:&'static str)->io::Result<T>{v.ok_or_else(||invalid(msg))}
pub fn hex(oid:&Oid)->String{
    use std::fmt::Write;let mut s=String::with_capacity(40);
    for b in oid {write!(s,"{b:02x}").expect("String format");}s
}
pub fn parse_oid(s:&[u8])->io::Result<Oid>{
    if s.len()!=40 || !s.iter().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(b)) || s.iter().all(|&b|b==b'0'){
        return Err(invalid("Expected full lowercase Git SHA-1 object ID"))
    }
    let val=|b:u8| if b.is_ascii_digit(){b-b'0'}else{b-b'a'+10};
    let mut r=[0;20];
    for (out,bs) in r.iter_mut().zip(s.chunks_exact(2)){*out=val(bs[0])<<4|val(bs[1]);}
    Ok(r)
}

pub fn branch(s:&str)->io::Result<&str>{some(refs::local(s.as_bytes()),"Unsupported local branch name")?;Ok(s)}

fn cfg(data:&[u8])->io::Result<Config>{
    let s=std::str::from_utf8(data).map_err(|_|invalid("Unsupported config encoding"))?;
    let mut group=String::new();
    let mut out=Config::new();
    for row in s.lines(){
        let row=row.trim();
        if row.is_empty() || row.starts_with(['#',';']){continue}
        if let Some(head)=row.strip_prefix('[').and_then(|v|v.strip_suffix(']')){
            group=head.to_ascii_lowercase();
            if group.is_empty() || group=="extensions" || group.starts_with("include"){
                return Err(invalid("Repository extensions or includes unsupported"))
            }
            continue
        }
        let (key,val)=row.split_once('=').ok_or_else(||invalid("Unsupported config syntax"))?;
        let key=key.trim().to_ascii_lowercase();let val=val.trim();
        if group.is_empty() || key.is_empty() || val.contains('\0'){return Err(invalid("Malformed config"))}
        if out.insert((group.clone(),key),val.to_owned()).is_some(){return Err(invalid("Duplicate config option"))}
    }
    Ok(out)
}

fn opt<'a>(cfg:&'a Config,group:&str,name:&str)->Option<&'a str>{
    cfg.get(&(group.to_owned(),name.to_owned())).map(String::as_str)
}

fn core_bool(config: &Config, name: &str, default: bool) -> io::Result<bool> {
    match opt(config, "core", name).map(str::to_ascii_lowercase).as_deref() {
        None => Ok(default),
        Some("true" | "yes" | "on" | "1") => Ok(true),
        Some("false" | "no" | "off" | "0") => Ok(false),
        _ => Err(invalid("Invalid core boolean option")),
    }
}

pub fn init(parent:Dir,bare:bool,initial:&str)->io::Result<()>{
    branch(initial)?;
    let dir=if bare{parent}else{parent.new_dir(os(".git"))?};
    init_layout(&dir,bare,initial)
}

fn init_layout(dir:&Dir,bare:bool,initial:&str)->io::Result<()>{
    let objects=dir.new_dir(os("objects"))?;
    objects.new_dir(os("info"))?;
    objects.new_dir(os("pack"))?;
    let refs=dir.new_dir(os("refs"))?;
    refs.new_dir(os("heads"))?;
    refs.new_dir(os("tags"))?;
    dir.create(os("HEAD"),format!("ref: refs/heads/{initial}\n").as_bytes())?;
    // A newly created 0644 file can appear executable on Windows drives in WSL.
    let filemode = bare || dir.regular(os("HEAD"))?.metadata()?.mode() & 0o100 == 0;
    dir.create(os("config"),format!("[core]\n\trepositoryformatversion = 0\n\tfilemode = {filemode}\n\tbare = {bare}\n\tlogallrefupdates = false\n").as_bytes())?;
    Ok(())
}

pub fn create_named(parent:&Path,name:&OsStr,bare:bool,initial:&str)->io::Result<()>{
    branch(initial)?;
    let parent=Dir::from_path(parent)?;
    let folder=if bare {parent.new_dir(name)?} else {parent.ensure_dir(name)?};
    init(folder,bare,initial)
}

pub fn seed_bare(source:&Path,source_bare:bool,branch_name:&str,dest:&Path)->io::Result<Oid>{
    branch(branch_name)?;
    let source=Dir::from_path(source)?;
    let source_path=source.resolved()?;
    let name=dest.file_name().ok_or_else(||invalid("Invalid bare destination"))?;
    let parent=Dir::from_path(dest.parent().filter(|v|!v.as_os_str().is_empty()).unwrap_or(Path::new(".")))?;
    if parent.resolved()?.starts_with(source_path){
        return Err(invalid("Destination may not be inside the source"))
    }
    if parent.exists(name)?{return Err(invalid("Destination must not exist"))}
    let src=Repo::open(source,source_bare)?;
    let tip=some(src.ref_tip(branch_name)?,"Source branch not found")?;
    let reference=src.commit_object(&tip)?;
    let pack=src.export(branch_name)?;
    let idx=some(pack_reader::index_packet(&pack),"Seed pack exceeds bounded index profile")?;
    if src.ref_tip(branch_name)?!=Some(tip){return Err(invalid("Source branch changed during export"))}
    let dest=parent.new_dir_mode(name,0o700)?;
    init_layout(&dest,true,branch_name)?;
    let storage=dest.dir(os("objects"))?.dir(os("pack"))?;
    let trailer:Oid=pack[pack.len()-20..].try_into().expect("checked pack trailer");
    let prefix=format!("pack-{}",hex(&trailer));
    let pn=format!("{prefix}.pack");let ix=format!("{prefix}.idx");
    Lock::new(&storage,os(&pn))?.install_absent(&pack)?;
    Lock::new(&storage,os(&ix))?.install_absent(&idx)?;
    let result=Repo::open(dest,true)?;
    if result.commit_object(&tip)?!=reference || src.ref_tip(branch_name)?!=Some(tip){
        return Err(invalid("Seed readback mismatch or source branch changed"))
    }
    Lock::new(&result.heads,os(branch_name))?.install_absent(format!("{}\n",hex(&tip)).as_bytes())?;
    Ok(tip)
}

struct Pair{idx:Vec<u8>,pack:Vec<u8>}
struct PackStore{pairs:Vec<Pair>,by_id:BTreeMap<Oid,usize>}

impl PackStore {
    fn load(objects:&Dir)->io::Result<Self>{
        let mut result=Self{pairs:vec![],by_id:BTreeMap::new()};
        let Some(dir)=objects.maybe_dir(os("pack"))? else{return Ok(result)};
        type Parts=(Option<OsString>,Option<OsString>);
        let mut names=BTreeMap::<Oid,Parts>::new();
        for n in dir.names(128)?{
            let s=n.to_str().ok_or_else(||invalid("Unsupported pack name"))?;
            let (id,kind)=s.strip_prefix("pack-").and_then(|n|n.split_once('.')).ok_or_else(||invalid("Unsupported pack filename"))?;
            let id=parse_oid(id.as_bytes())?;
            if !matches!(kind,"idx"|"pack"|"rev"|"bitmap"|"keep"|"mtimes"){return Err(invalid("Unsupported auxiliary pack file"))}
            let existing=dir.regular(&n)?;
            if existing.metadata()?.len()>CAP as u64+20{return Err(invalid("Pack entry exceeds bounds"))}
            match kind {
                "idx"=>names.entry(id).or_default().0=Some(n),
                "pack"=>names.entry(id).or_default().1=Some(n),
                _=>{},
            }
        }
        if names.len()>8{return Err(invalid("At most eight pack pairs supported"))}
        let mut size=0usize;
        for (id,(idx,pack)) in names{
            let idx=dir.read(&some(idx,"Incomplete pack pair")?,CAP+20)?;
            let pack=dir.read(&some(pack,"Incomplete pack pair")?,CAP+20)?;
            size+=idx.len()+pack.len();
            if size>64*1024*1024 || pack.len()<32 || pack[pack.len()-20..]!=id{
                return Err(invalid("Pack storage exceeds bounds or trailer disagrees with name"))
            }
            let ids=some(pack_reader::names(&idx,&pack),"Malformed pack index")?;
            if ids.len()%20!=0{return Err(invalid("Invalid pack index rows"))}
            for raw in ids.chunks_exact(20){
                let id:Oid=raw.try_into().expect("fixed chunk");
                result.by_id.entry(id).or_insert(result.pairs.len());
                if result.by_id.len()>250_000{return Err(invalid("Too many indexed objects"))}
            }
            result.pairs.push(Pair{idx,pack});
        }
        Ok(result)
    }

    fn get(&self,oid:&Oid)->io::Result<Option<(u8,Vec<u8>)>>{
        let Some(&slot)=self.by_id.get(oid)else{return Ok(None)};
        let p=&self.pairs[slot];
        let (kind,data)=some(pack_reader::read(&p.idx,&p.pack,oid),"Packed object rejected")?;
        let kind=match kind {1=>b'C',2=>b'T',3=>b'B',_=>return Err(invalid("Unsupported packed object type"))};
        let raw=some(canonical(kind,&data),"Malformed packed object")?;
        if oid::digest_bytes(&raw)!=*oid{return Err(invalid("Packed object ID mismatch"))}
        Ok(Some((kind,data)))
    }
}

#[derive(Clone,Eq,PartialEq)]
struct Head{name:Option<String>,tip:Option<Oid>}
pub struct Repo {work:Dir,git:Dir,objects:Dir,heads:Dir,packed:PackStore,config:Config,bare:bool,filemode:bool}

impl Repo {
    pub fn open(work:Dir,bare:bool)->io::Result<Self>{
        let git=if bare{work.clone_fd()?}else{work.dir(os(".git"))?};
        for n in ["MERGE_HEAD","CHERRY_PICK_HEAD","rebase-merge","rebase-apply","commondir","shallow"]{
            if git.exists(os(n))?{return Err(invalid("Unsupported repository state"))}
        }
        let config=cfg(&git.read(os("config"),CAP)?)?;
        let mode=core_bool(&config,"bare",false)?;
        let filemode=core_bool(&config,"filemode",true)?;
        if opt(&config,"core","repositoryformatversion").unwrap_or("0")!="0"
            || opt(&config,"core","worktree").is_some() || bare!=mode {
            return Err(invalid("Expected explicit SHA-1 repository format 0 and matching bare mode"))
        }
        let objects=git.dir(os("objects"))?;
        let info=objects.dir(os("info"))?;
        if info.exists(os("alternates"))? || info.exists(os("http-alternates"))?{
            return Err(invalid("Alternate object directories unsupported"))
        }
        let heads=git.dir(os("refs"))?.dir(os("heads"))?;
        let packed=PackStore::load(&objects)?;
        let result=Self{work,git,objects,heads,packed,config,bare,filemode};
        result.packed_refs()?;
        Ok(result)
    }

    fn packed_refs(&self)->io::Result<BTreeMap<String,Oid>>{
        if self.git.exists(os("packed-refs.lock"))?{return Err(invalid("Packed refs update in progress"))}
        let Some(bytes)=self.git.read_opt(os("packed-refs"),CAP)? else{return Ok(BTreeMap::new())};
        let out=some(packed_refs::parse(&bytes),"Malformed or unsupported packed-refs")?;
        let mut rows=BTreeMap::new();
        for row in out[1..].split(|&b|b==b'\n').filter(|v|!v.is_empty()){
            let n=std::str::from_utf8(&row[41..]).map_err(|_|invalid("Malformed packed ref name"))?;
            rows.insert(branch(n)?.to_owned(),parse_oid(&row[..40])?);
        }
        Ok(rows)
    }

    fn ref_tip(&self,name:&str)->io::Result<Option<Oid>>{
        branch(name)?;
        match self.heads.read_opt(os(name),41)? {
            Some(data)=>Ok(Some(parse_oid(some(data.strip_suffix(b"\n"),"Malformed branch ref")?)?)),
            None=>Ok(self.packed_refs()?.get(name).copied()),
        }
    }

    fn head(&self)->io::Result<Head>{
        let data=self.git.read(os("HEAD"),128)?;
        let data=some(data.strip_suffix(b"\n"),"Malformed HEAD")?;
        if let Some(name)=data.strip_prefix(b"ref: refs/heads/"){
            let name=std::str::from_utf8(name).map_err(|_|invalid("Malformed HEAD"))?;
            Ok(Head{name:Some(branch(name)?.to_owned()),tip:self.ref_tip(name)?})
        }else{
            Ok(Head{name:None,tip:Some(parse_oid(data)?)})
        }
    }

    pub fn has_branch(&self,name:&str)->io::Result<bool>{Ok(self.ref_tip(name)?.is_some())}

    pub fn get(&self,id:&Oid)->io::Result<(u8,Vec<u8>)>{
        let text=hex(id);
        if let Some(fan)=self.objects.maybe_dir(os(&text[..2]))?{
            if let Some(bytes)=fan.read_opt(os(&text[2..]),zlib::MAX_ZLIB)?{
                let raw=some(zlib::decode(&bytes),"Loose object compression invalid")?;
                if oid::digest_bytes(&raw)!=*id{return Err(invalid("Loose object ID mismatch"))}
                let (kind,body)=some(canonical_parts(&raw),"Malformed loose object")?;
                return Ok((kind,body.to_vec()))
            }
        }
        some(self.packed.get(id)?,"Object does not exist")
    }

    pub fn put(&self,kind:u8,body:&[u8],write:bool)->io::Result<Oid>{
        let raw=some(canonical(kind,body),"Unsupported object size or format")?;
        let id=oid::digest_bytes(&raw);
        if !write{return Ok(id)}
        let text=hex(&id);
        let name=os(&text[2..]);
        let check_existing=||{
            let (a,b)=self.get(&id)?;
            if a!=kind || b!=body{return Err(invalid("Existing object differs"))}
            Ok(id)
        };
        if self.packed.by_id.contains_key(&id){return check_existing()}
        let fan=self.objects.ensure_dir(os(&text[..2]))?;
        if fan.exists(name)?{return check_existing()}
        let lock=Lock::new(&fan,name)?;
        match lock.install_absent(&some(zlib::encode(&raw),"Object encoding exceeds limit")?){
            Ok(())=>Ok(id),
            Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>check_existing(),
            Err(e)=>Err(e)
        }
    }

    fn parent(&self,raw:&[u8],missing_under_file:bool)->io::Result<(Dir,OsString)>{
        safe_path(OsStr::from_bytes(raw))?;
        let mut parts=raw.split(|&b|b==b'/').peekable();
        let mut d=self.work.clone_fd()?;
        while let Some(p)=parts.next(){
            let name=OsStr::from_bytes(p);
            if parts.peek().is_none(){return Ok((d,name.to_os_string()))}
            d=match d.dir(name) {
                Ok(dir) => dir,
                Err(e) if missing_under_file && e.kind() == io::ErrorKind::NotADirectory => {
                    // A regular file can replace the old parent directory. Reject
                    // symlinks and special files even if the kernel also reports ENOTDIR.
                    d.regular(name)?;
                    return Err(io::ErrorKind::NotFound.into());
                }
                Err(e) => return Err(e),
            };
        }
        Err(invalid("Empty repository path"))
    }

    fn work_mode(&self, observed: u32, indexed: Option<u32>) -> u32 {
        if self.filemode { observed } else { indexed.unwrap_or(0o100644) }
    }

    fn workdata(&self,p:&[u8],indexed:Option<u32>)->io::Result<([u32;10],Vec<u8>)> {
        if self.bare{return Err(invalid("Working tree not present for bare repository"))}
        let (dir,name)=self.parent(p,true)?;
        let f=dir.regular(&name)?;
        let initial=f.metadata()?;
        let body=read_file(&f,CAP)?;
        let m=f.metadata()?;
        if initial.len()!=m.len() || initial.mtime()!=m.mtime() || initial.mtime_nsec()!=m.mtime_nsec()
            || initial.ctime()!=m.ctime() || initial.ctime_nsec()!=m.ctime_nsec() {
            return Err(invalid("Working file changed during read"))
        }
        let mut meta=fields(&m,body.len());
        meta[6]=self.work_mode(meta[6],indexed);
        Ok((meta,body))
    }

    pub fn hash_file(&self,path:&OsStr,write:bool)->io::Result<Oid>{
        let (_,body)=self.workdata(safe_path(path)?,None)?;
        self.put(b'B',&body,write)
    }

    fn read_index(&self)->io::Result<Index>{
        let Some(b)=self.git.read_opt(os("index"),CAP)? else{return Ok(Index::new())};
        if b.len()<32 || oid::digest_bytes(&b[..b.len()-20])!=b[b.len()-20..]{
            return Err(invalid("Index checksum mismatch"))
        }
        let w=some(index::convert(&b[..b.len()-20],true),"Unsupported Git index (DIRC v2, stage 0)")?;
        let n=u32::from_be_bytes(w[1..5].try_into().expect("checked count")) as usize;
        let mut result=Index::new();
        let mut i=5;
        for _ in 0..n{
            let r=&w[i..i+62];i+=62;
            let mut fields=[0u32;10];
            for (dst,s) in fields.iter_mut().zip(r[..40].chunks_exact(4)){
                *dst=u32::from_be_bytes(s.try_into().expect("field size"));
            }
            let oid=r[40..60].try_into().expect("OID size");
            let len=u16::from_be_bytes(r[60..62].try_into().expect("path length")) as usize;
            result.insert(w[i..i+len].to_vec(),Entry{fields,oid});i+=len;
        }
        Ok(result)
    }

    fn encode_index(entries:&Index)->io::Result<Vec<u8>>{
        if entries.len()>100_000{return Err(invalid("Index count exceeds limit"))}
        let mut w=(entries.len() as u32).to_be_bytes().to_vec();
        for (path,e) in entries{
            safe_path(OsStr::from_bytes(path))?;
            if path.iter().enumerate().any(|(i,&b)|b==b'/' && entries.contains_key(&path[..i])){
                return Err(invalid("Index file/directory conflict"))
            }
            if w.len()+62+path.len()>CAP-20{return Err(invalid("Index exceeds size limit"))}
            for v in e.fields{w.extend(v.to_be_bytes())}
            w.extend(e.oid);w.extend((path.len() as u16).to_be_bytes());w.extend(path);
        }
        let mut b=some(index::convert(&w,false),"Index encoding refused")?.split_off(1);
        if b.len()+20>CAP{return Err(invalid("Index exceeds limit"))}
        b.extend(oid::digest_bytes(&b));
        Ok(b)
    }

    pub fn add(&self,paths:&[OsString])->io::Result<()>{
        let paths=index_paths(paths)?;
        let lock=Lock::new(&self.git,os("index"))?;
        let mut entries=self.read_index()?;
        for raw in paths {
            let (fields,data)=match self.workdata(raw,entries.get(raw).map(|e|e.fields[6])){
                Ok(file)=>file,
                // Only an exact, previously indexed path can stage a deletion.
                Err(e) if matches!(e.kind(),io::ErrorKind::NotFound|io::ErrorKind::IsADirectory)
                    && entries.contains_key(raw)=>{
                    entries.remove(raw);
                    continue
                }
                Err(e)=>return Err(e),
            };
            let oid=self.put(b'B',&data,true)?;
            entries.insert(raw.to_vec(),Entry{fields,oid});
        }
        lock.install(&Self::encode_index(&entries)?)
    }

    fn committed_files(&self, head: &Head) -> io::Result<Flat> {
        match head.tip {
            Some(id) => self.flat(&self.commit_object(&id)?.0),
            None => Ok(Flat::new()),
        }
    }

    /// Reset only the named index entries to HEAD, including on an unborn branch.
    /// Worktree paths are never opened, created, or removed.
    pub fn restore_staged(&self, paths: &[OsString]) -> io::Result<()> {
        if self.bare {
            return Err(invalid("No working tree for bare repository"));
        }
        let paths = index_paths(paths)?;
        let lock = Lock::new(&self.git, os("index"))?;
        let mut entries = self.read_index()?;
        let head = self.head()?;
        let committed = self.committed_files(&head)?;
        let mut changed = false;
        for path in paths {
            let staged = entries.get(path).map(|e| (e.fields[6], e.oid));
            match committed.get(path).copied() {
                None if staged.is_none() => return Err(invalid("Path absent from HEAD and index")),
                None => { entries.remove(path); }
                Some(row) if staged == Some(row) => continue,
                Some((mode, oid)) => { entries.insert(path.to_vec(), Entry::from_tree(mode, oid)); }
            }
            changed = true;
        }
        if !changed {
            return Ok(());
        }
        let index = Self::encode_index(&entries)?;
        // Use the same lock order as commit, and keep the ref stable at publication.
        let _head = Lock::new(&self.git, os("HEAD"))?;
        let _branch = head.name.as_deref().map(|n| Lock::new(&self.heads, os(n))).transpose()?;
        if self.head()? != head {
            return Err(invalid("HEAD changed before index update"));
        }
        lock.install(&index)
    }

    fn tree(&self,entries:&Index)->io::Result<Oid>{
        let mut root=BTreeMap::new();
        for (path,e) in entries{
            safe_path(OsStr::from_bytes(path))?;
            if self.get(&e.oid)?.0!=b'B'{return Err(invalid("Index entry is not a blob"))}
            insert_node(&mut root,path,e.fields[6],e.oid)?;
        }
        self.encode_tree(root)
    }

    fn encode_tree(&self,node:BTreeMap<Vec<u8>,Node>)->io::Result<Oid>{
        let mut rows=Vec::with_capacity(node.len());
        for (name,child) in node{
            let mut key=name.clone();
            let (mode,oid)=match child{
                Node::Dir(tree)=>{key.push(b'/');(0o40000,self.encode_tree(tree)?)},
                Node::Blob(mode,oid)=>(mode,oid),
            };
            rows.push((key,name,mode,oid));
        }
        rows.sort_unstable_by(|a,b|a.0.cmp(&b.0));
        let mut body=Vec::new();
        for (_,name,mode,oid) in rows{
            if body.len()+name.len()+32>CAP{return Err(invalid("Tree exceeds limit"))}
            body.extend(format!("{mode:o} ").as_bytes());body.extend(name);body.push(0);body.extend(oid);
        }
        self.put(b'T',&body,true)
    }

    pub fn commit_object(&self,id:&Oid)->io::Result<Commit>{
        let (kind,body)=self.get(id)?;
        if kind!=b'C'{return Err(invalid("Ref does not point to a commit"))}
        let mut packet=Vec::with_capacity(body.len()+1);packet.push(b'C');packet.extend(&body);
        let out=some(graph_links::packet(&packet),"Commit parser refused")?;
        let message=u32::from_be_bytes(out[1..5].try_into().expect("message offset")) as usize;
        let parents=out[26..].chunks_exact(20).map(|p|p.try_into().expect("parent OID")).collect();
        Ok((out[6..26].try_into().expect("tree OID"),parents,body[message..].to_vec()))
    }

    fn identity(&self,role:&str,now:u64)->io::Result<String>{
        let name=env::var(format!("GIT_{role}_NAME")).ok().or_else(||opt(&self.config,"user","name").map(String::from));
        let email=env::var(format!("GIT_{role}_EMAIL")).ok().or_else(||opt(&self.config,"user","email").map(String::from));
        let (name,email)=match (name,email){
            (Some(n),Some(e)) if !n.is_empty()&&!e.is_empty()&&!n.contains(['\n','\r','<','>','\0'])&&!e.contains(['\n','\r','<','>','\0'])=>(n,e),
            _=>return Err(invalid("Set GIT_AUTHOR_NAME and GIT_AUTHOR_EMAIL, or local user.name and user.email")),
        };
        Ok(format!("{name} <{email}> {now} +0000"))
    }

    pub fn commit(&self,message:&str)->io::Result<Oid>{
        if self.bare || message.is_empty() || message.contains('\0') || message.len()>CAP-1024{
            return Err(invalid("Commit message must be nonempty and bounded"))
        }
        let initial=self.head()?;
        let _index=Lock::new(&self.git,os("index"))?;
        let _head=if initial.name.is_some(){Some(Lock::new(&self.git,os("HEAD"))?)}else{None};
        let (dir,name)=match initial.name.as_deref(){Some(n)=>(&self.heads,os(n)),None=>(&self.git,os("HEAD"))};
        let target=Lock::new(dir,name)?;
        if self.head()?!=initial{return Err(invalid("HEAD changed"))}
        let tree=self.tree(&self.read_index()?)?;
        let mut body=format!("tree {}\n",hex(&tree));
        if let Some(prev)=initial.tip{
            if self.commit_object(&prev)?.0==tree{return Err(invalid("Nothing staged to commit"))}
            body.push_str(&format!("parent {}\n",hex(&prev)));
        }
        let now=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|invalid("Clock unavailable"))?.as_secs();
        let author=self.identity("AUTHOR",now)?;
        let committer=if env::var_os("GIT_COMMITTER_NAME").is_none() && env::var_os("GIT_COMMITTER_EMAIL").is_none()
            && opt(&self.config,"user","name").is_none(){author.clone()}else{self.identity("COMMITTER",now)?};
        body.push_str(&format!("author {author}\ncommitter {committer}\n\n{message}\n"));
        let id=self.put(b'C',body.as_bytes(),true)?;
        if self.head()?!=initial{return Err(invalid("HEAD changed before ref update"))}
        target.install(format!("{}\n",hex(&id)).as_bytes())?;
        Ok(id)
    }

    pub fn log(&self)->io::Result<Vec<(Oid,Vec<u8>)>>{
        let mut current=self.head()?.tip;
        let mut items=Vec::new();let mut seen=BTreeSet::new();let mut bytes=0usize;
        while let Some(id)=current{
            if seen.len()>=10_000 || !seen.insert(id){return Err(invalid("Cyclic or oversized history"))}
            let (_,parents,msg)=self.commit_object(&id)?;
            bytes=bytes.checked_add(msg.len()).ok_or_else(||invalid("History exceeds limit"))?;
            if bytes>64*1024*1024{return Err(invalid("History exceeds limit"))}
            items.push((id,msg));current=parents.first().copied();
        }
        Ok(items)
    }

    pub fn branches(&self)->io::Result<Vec<(bool,String)>>{
        let h=self.head()?;
        let mut names:BTreeSet<String>=self.packed_refs()?.into_keys().collect();
        for name in self.heads.names(100_000)?{
            let name=name.into_string().map_err(|_|invalid("Unsupported ref encoding"))?;
            branch(&name)?;self.ref_tip(&name)?;names.insert(name);
        }
        Ok(names.into_iter().map(|n|(h.name.as_ref()==Some(&n),n)).collect())
    }

    pub fn new_branch(&self,name:&str)->io::Result<()>{
        branch(name)?;
        let h=self.head()?;
        let id=some(h.tip,"Cannot branch before first commit")?;
        self.commit_object(&id)?;
        let lock=Lock::new(&self.heads,os(name))?;
        if self.ref_tip(name)?.is_some() || self.head()?!=h{
            return Err(invalid("Branch already exists or HEAD changed"))
        }
        lock.install_absent(format!("{}\n",hex(&id)).as_bytes())
    }

    fn flat(&self,tree:&Oid)->io::Result<Flat>{
        let mut result=Flat::new();
        self.visit(tree,&[],0,&mut result)?;
        Ok(result)
    }

    fn visit(&self,oid:&Oid,prefix:&[u8],depth:usize,out:&mut Flat)->io::Result<()>{
        if depth>64{return Err(invalid("Tree depth exceeds limit"))}
        let (kind,body)=self.get(oid)?;
        if kind!=b'T'{return Err(invalid("Tree points to non-tree object"))}
        for (mode,name,child) in tree_rows(&body)?{
            let mut path=prefix.to_vec();path.extend(name);safe_path(OsStr::from_bytes(&path))?;
            if mode==0o40000{
                path.push(b'/');self.visit(&child,&path,depth+1,out)?;
            }else{
                if self.get(&child)?.0!=b'B'{return Err(invalid("Tree file points to non-blob object"))}
                out.insert(path,(mode,child));
                if out.len()>100_000{return Err(invalid("Too many tree entries"))}
            }
        }
        Ok(())
    }

    fn work_names(dir:&Dir,prefix:&[u8],depth:usize,out:&mut Vec<Vec<u8>>)->io::Result<()>{
        if depth>64{return Err(invalid("Working tree depth exceeds limit"))}
        for name in dir.names(100_000)?{
            if prefix.is_empty() && name==os(".git"){continue}
            let mut p=prefix.to_vec();p.extend(name.as_bytes());safe_path(OsStr::from_bytes(&p))?;
            match dir.dir(&name){
                Ok(sub)=>{p.push(b'/');Self::work_names(&sub,&p,depth+1,out)?;}
                Err(e) if e.kind()==io::ErrorKind::NotADirectory=>{
                    dir.regular(&name)?;out.push(p);
                    if out.len()>100_000{return Err(invalid("Working tree exceeds limit"))}
                },
                Err(e)=>return Err(e),
            }
        }
        Ok(())
    }

    pub fn status(&self)->io::Result<Vec<([u8;2],Vec<u8>)>>{
        if self.bare{return Err(invalid("No working tree for bare repository"))}
        let committed=self.committed_files(&self.head()?)?;
        let entries=self.read_index()?;
        let names:BTreeSet<&Vec<u8>>=committed.keys().chain(entries.keys()).collect();
        let mut rows=Vec::new();
        for path in names{
            let prior=committed.get(path).copied();
            let staged=entries.get(path).map(|v|(v.fields[6],v.oid));
            let x=if prior==staged{b' '}else if prior.is_none(){b'A'}else if staged.is_none(){b'D'}else{b'M'};
            let mut y=b' ';
            if let Some((mode,id))=staged{
                match self.workdata(path,Some(mode)){
                    Ok((meta,body))=>if meta[6]!=mode || self.put(b'B',&body,false)?!=id{y=b'M'},
                    Err(e) if matches!(e.kind(),io::ErrorKind::NotFound|io::ErrorKind::IsADirectory)=>y=b'D',
                    Err(e)=>return Err(e),
                }
            }
            if [x,y]!=[b' ';2]{rows.push(([x,y],path.clone()));}
        }
        let mut files=Vec::new();Self::work_names(&self.work,&[],0,&mut files)?;
        for p in files{if !entries.contains_key(&p){rows.push((*b"??",p));}}
        Ok(rows)
    }

    pub fn export(&self,branch_name:&str)->io::Result<Vec<u8>>{
        let tip=some(self.ref_tip(branch_name)?,"Unknown branch")?;
        let mut seen=BTreeMap::<Oid,u8>::new();
        let mut pending=vec![(b'C',tip)];
        let mut out=vec![0;4];
        while let Some((expected,id))=pending.pop(){
            if let Some(prior)=seen.get(&id){
                if *prior!=expected{return Err(invalid("Pack graph has conflicting object kind"))}
                continue
            }
            if seen.len()>=100_000{return Err(invalid("Pack graph exceeds limit"))}
            let (kind,body)=self.get(&id)?;
            if kind!=expected{return Err(invalid("Pack graph object kind mismatch"))}
            seen.insert(id,kind);
            if kind==b'C'{
                let (tree,parents,_)=self.commit_object(&id)?;
                pending.push((b'T',tree));pending.extend(parents.into_iter().map(|p|(b'C',p)));
            }else if kind==b'T'{
                pending.extend(tree_rows(&body)?.into_iter().map(|(mode,_,p)|(if mode==0o40000{b'T'}else{b'B'},p)));
            }
            if pending.len()>100_000{return Err(invalid("Unbounded pending pack graph"))}
            let canonical=some(canonical(kind,&body),"Invalid object format")?;
            if out.len()+canonical.len()+4>rv_kernel::pack_writer::MAX_REQUEST{return Err(invalid("Pack graph too large"))}
            out.extend((canonical.len() as u32).to_be_bytes());out.extend(canonical);
        }
        out[..4].copy_from_slice(&(seen.len() as u32).to_be_bytes());
        some(rv_kernel::pack_writer::write(&out),"Pack export refused")
    }
}

fn fields(m:&Metadata,size:usize)->[u32;10]{
    [
        m.ctime() as u32,m.ctime_nsec() as u32,m.mtime() as u32,m.mtime_nsec() as u32,
        m.dev() as u32,m.ino() as u32,if m.mode()&0o100!=0{0o100755}else{0o100644},
        m.uid(),m.gid(),size as u32
    ]
}
enum Node{Dir(BTreeMap<Vec<u8>,Node>),Blob(u32,Oid)}
fn insert_node(node:&mut BTreeMap<Vec<u8>,Node>,path:&[u8],mode:u32,id:Oid)->io::Result<()>{
    if let Some(i)=path.iter().position(|&b|b==b'/'){
        let d=node.entry(path[..i].to_vec()).or_insert_with(||Node::Dir(BTreeMap::new()));
        match d{
            Node::Dir(children)=>insert_node(children,&path[i+1..],mode,id),
            _=>Err(invalid("Index file/directory conflict")),
        }
    }else if node.insert(path.to_vec(),Node::Blob(mode,id)).is_some(){Err(invalid("Index file/directory conflict"))}else{Ok(())}
}

pub fn tree_rows(body:&[u8])->io::Result<Vec<TreeRow>>{
    let mut packet=Vec::with_capacity(body.len()+1);packet.push(b'T');packet.extend(body);
    let out=some(graph_links::packet(&packet),"Tree parser refused")?;
    let count=u32::from_be_bytes(out[1..5].try_into().expect("tree count")) as usize;
    let mut rows=Vec::with_capacity(count);
    let mut i=5;
    for _ in 0..count {
        let mode=match out[i]{0=>0o40000,1=>0o100644,2=>0o100755,_=>return Err(invalid("Unexpected tree mode"))};
        let len=out[i+1] as usize;i+=2;
        rows.push((mode,out[i..i+len].to_vec(),out[i+len..i+len+20].try_into().expect("tree OID")));
        i+=len+20;
    }
    Ok(rows)
}

mod checkout;
mod diff;
