//! Fixture-bounded, loose-only receive. No user-controlled executable or
//! filename. Only current-main closure or members of this verified pack may
//! supply candidate objects.
use crate::{
    gitread::{self,hex,oid,commit_links,parse_tree,Kind,Source,COMPRESSED,OBJECT},
    guest::{run_exact,Guest},linux,
};
use std::{
    collections::{BTreeMap,BTreeSet},fs::{self,File,OpenOptions},io::{self,Read,Write},
    os::unix::fs::{DirBuilderExt,OpenOptionsExt},path::PathBuf,time::Instant,
};

type Id=[u8;20];
type Graph=BTreeMap<Id,Node>;
pub const MAX_PACK:usize=1024*1024;
pub const MAX_REQUEST:usize=MAX_PACK+2052;
const GRAPH:usize=1024*1024;
const COUNT:usize=128;
const EXPORT:usize=2*1024*1024;
const RETAINED_COUNT:usize=512;
const RETAINED_BYTES:u64=8*1024*1024;
const MIN:usize=32;

fn refused()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"verified fixture receive refused")}
fn bound(deadline:Instant)->io::Result<()> {
    if Instant::now()>=deadline {return Err(refused());}
    Ok(())
}
fn number(raw:&[u8],at:usize)->io::Result<usize>{
    Ok(u32::from_be_bytes(raw.get(at..at+4).ok_or_else(refused)?.try_into().map_err(|_|refused())?) as usize)
}

struct Clean(PathBuf);
impl Clean {
    fn new()->io::Result<Self> {
        let mut nonce=[0u8;16];
        let mut random=File::open("/dev/urandom")?;
        for _ in 0..4 {
            random.read_exact(&mut nonce)?;
            let path=PathBuf::from("/tmp").join(format!("rv-push-private-{}",hex(&nonce)));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(())=>return Ok(Self(path)),
                Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>continue,
                Err(e)=>return Err(e),
            }
        }
        Err(refused())
    }
    fn write(&self,name:&str,body:&[u8])->io::Result<PathBuf>{
        let path=self.0.join(name);
        let mut file=OpenOptions::new().mode(0o600).write(true).create_new(true).open(&path)?;
        file.write_all(body)?;
        file.sync_all()?;
        Ok(path)
    }
}
impl Drop for Clean {
    fn drop(&mut self) {
        // Fixed private paths only; never traverse a changed tree or delete
        // anything found in the real object directory.
        let _=fs::remove_file(self.0.join("candidate.pack"));
        let _=fs::remove_file(self.0.join("candidate.idx"));
        let _=fs::remove_dir(&self.0);
    }
}

struct NativePack {
    _temp:Clean,
    index:PathBuf,
    pack:PathBuf,
    names:BTreeSet<Id>,
}
fn names(raw:&[u8],count:usize)->io::Result<BTreeSet<Id>>{
    if count==0||count>COUNT||raw.len()!=1072+28*count||&raw[..8]!=b"\xfftOc\x00\x00\x00\x02"
        ||number(raw,1028)?!=count {return Err(refused());}
    let mut ids=BTreeSet::new();
    let mut last=[0;20];
    for part in raw[1032..1032+20*count].chunks_exact(20) {
        let id:Id=part.try_into().map_err(|_|refused())?;
        if id<=last || !ids.insert(id) {return Err(refused());}
        last=id;
    }
    let mut fan=[0usize;256];
    for id in &ids {fan[id[0] as usize]+=1;}
    let mut n=0;
    for (i,t) in fan.into_iter().enumerate() {
        n+=t;
        if n!=number(raw,8+i*4)? {return Err(refused());}
    }
    Ok(ids)
}
impl NativePack{
    fn decode(packed:&[u8],n:usize,index:&Guest,reader:&Guest,stop:Instant)->io::Result<Self>{
        if !(MIN..=MAX_PACK).contains(&packed.len())||!packed.starts_with(b"PACK\0\0\0\x02")
            ||number(packed,8)?!=n||n>COUNT {return Err(refused());}
        let mut cmd=index.command()?;
        cmd.env_clear();
        let raw=run_exact(cmd,packed,1073+28*COUNT,stop)?;
        let raw=raw.strip_prefix(b"+").ok_or_else(refused)?;
        let ids=names(raw,n)?;
        if raw[raw.len()-40..raw.len()-20]!=packed[packed.len()-20..] {return Err(refused());}
        let temp=Clean::new()?;
        let pack=temp.write("candidate.pack",packed)?;
        let index=temp.write("candidate.idx",raw)?;
        let mut cmd=reader.command()?;
        cmd.env_clear().arg("--list").arg(&index).arg(&pack);
        let result=run_exact(cmd,&[],2+20*COUNT,stop)?;
        if result.len()!=2+20*n||!result.starts_with(b"+\0")||
            !result[2..].chunks_exact(20).zip(&ids).all(|(raw,id)|raw==id) {return Err(refused());}
        Ok(Self{_temp:temp,index,pack,names:ids})
    }
    fn object(&self,id:Id,kind:Kind,reader:&Guest,core:&Guest,stop:Instant)->io::Result<Vec<u8>> {
        if !self.names.contains(&id){return Err(refused());}
        let mut cmd=reader.command()?;
        cmd.env_clear().arg(hex(&id)).arg(&self.index).arg(&self.pack);
        let result=run_exact(cmd,&[],OBJECT+2,stop)?;
        let tag=match kind {Kind::Commit=>1,Kind::Tree=>2,Kind::Blob=>3};
        if !result.starts_with(&[b'+',tag]){return Err(refused());}
        let body=result[2..].to_vec();
        let raw=canonical(kind,&body)?;
        if core.call(b"H",&raw,20,stop)?!=id{return Err(refused());}
        Ok(body)
    }
}
fn canonical(kind:Kind,body:&[u8])->io::Result<Vec<u8>>{
    let tag=std::str::from_utf8(kind.wire()).map_err(|_|refused())?;
    let mut raw=format!("{tag} {}\0",body.len()).into_bytes();
    if raw.len()+body.len()>OBJECT{return Err(refused());}
    raw.extend_from_slice(body);
    Ok(raw)
}
struct Node { kind:Kind, body:Vec<u8>, parents:Vec<Id> }
fn walk(tip:Id,core:&Guest,stop:Instant,
        mut load:impl FnMut(Id,Kind)->io::Result<Vec<u8>>)->io::Result<Graph> {
    let mut todo=vec![(tip,Kind::Commit)];
    let mut nodes=Graph::new();
    let mut bytes=4;
    while let Some((id,kind))=todo.pop() {
        bound(stop)?;
        if let Some(node)=nodes.get(&id) {
            if node.kind!=kind {return Err(refused());}
            continue;
        }
        if nodes.len()>=COUNT{return Err(refused());}
        let body=load(id,kind)?;
        bytes+=4+canonical(kind,&body)?.len();
        if bytes>GRAPH{return Err(refused());}
        let mut parents=vec![];
        match kind {
            Kind::Commit=>{
                let (tree,links)=commit_links(&body,core,stop)?;
                todo.push((tree,Kind::Tree));
                todo.extend(links.iter().copied().map(|id|(id,Kind::Commit)));
                parents=links;
            }
            Kind::Tree=>{
                for row in parse_tree(core.call(b"LT",&body,OBJECT,stop)?)? {
                    let mode=if row.mode=="40000"{Kind::Tree}else{Kind::Blob};
                    todo.push((row.oid,mode));
                }
            }
            Kind::Blob=>{},
        }
        if todo.len()>COUNT*16{return Err(refused());}
        nodes.insert(id,Node{kind,body,parents});
    }
    Ok(nodes)
}
fn verify_ancestry(old:Id,new:Id,verified:&Graph,core:&Guest,stop:Instant)->io::Result<()> {
    let mut visited=BTreeMap::<Id,u16>::new();
    let mut active=BTreeSet::new();
    let mut todo=vec![(new,false)];
    let mut rows=Vec::new();
    while let Some((id,complete))=todo.pop() {
        bound(stop)?;
        if visited.contains_key(&id){continue;}
        let node=verified.get(&id).ok_or_else(refused)?;
        if node.kind!=Kind::Commit {return Err(refused());}
        if !complete{
            if !active.insert(id){return Err(refused());}
            todo.push((id,true));
            todo.extend(node.parents.iter().rev().copied().map(|p|(p,false)));
        }else{
            active.remove(&id);
            visited.insert(id,visited.len() as u16);
            let mut sizes=node.parents.iter().map(|key|visited.get(key).copied().ok_or_else(refused))
                .collect::<io::Result<Vec<_>>>()?;
            sizes.sort_unstable();
            if sizes.windows(2).any(|s|s[0]==s[1]){return Err(refused());}
            rows.push(sizes.len() as u8);
            for p in sizes{rows.extend(p.to_be_bytes());}
        }
        if todo.len()>COUNT*16{return Err(refused());}
    }
    let mut graph=Vec::with_capacity(4+rows.len());
    graph.extend(visited.get(&old).ok_or_else(refused)?.to_be_bytes());
    graph.extend(visited.get(&new).ok_or_else(refused)?.to_be_bytes());
    graph.extend(rows);
    if core.call(b"G",&graph,1,stop)?!=[2]{return Err(refused());}
    Ok(())
}
fn verify_export(nodes:&Graph,core:&Guest,stop:Instant)->io::Result<()> {
    let mut input=Vec::with_capacity(GRAPH);
    input.extend((nodes.len() as u32).to_be_bytes());
    for node in nodes.values() {
        let raw=canonical(node.kind,&node.body)?;
        if input.len()+4+raw.len()>GRAPH{return Err(refused());}
        input.extend((raw.len() as u32).to_be_bytes());
        input.extend(raw);
    }
    let pack=core.call(b"W",&input,EXPORT,stop)?;
    if pack.len()<MIN||&pack[..8]!=b"PACK\0\0\0\x02"||number(&pack,8)?!=nodes.len(){return Err(refused());}
    Ok(())
}

pub struct ReceiveWire {
    pub wire:Guest, pub index:Guest,pub reader:Guest,
}
pub struct Plan<'a> {pub old:Id,pub new:Id,body:&'a [u8],count:usize}
impl ReceiveWire {
    pub fn advertisement(&self,tip:Id,stop:Instant)->io::Result<Vec<u8>>{
        let pin=hex(&tip);
        let mut cmd=self.wire.command()?;
        cmd.env_clear().arg("advertise").arg(&pin);
        let body=run_exact(cmd,&[],512,stop)?;
        if !body.starts_with(b"001f# service=git-receive-pack\n0000")||
            !body.ends_with(b"0000")||!body.windows(40).any(|s|s==pin.as_bytes()){return Err(refused());}
        Ok(body)
    }
    pub fn plan<'a>(&self,old:Id,body:&'a [u8],stop:Instant)->io::Result<Plan<'a>>{
        let mut cmd=self.wire.command()?;
        cmd.env_clear().arg("plan").arg(hex(&old));
        let plan=run_exact(cmd,body,97,stop)?;
        if plan.len()!=97||&plan[..4]!=b"RVP1"||!matches!(plan[4],1|3)||oid(&plan[5..45])?!=old {
            return Err(refused());
        }
        let new=oid(&plan[45..85])?;
        let (offset,len,count)=(number(&plan,85)?,number(&plan,89)?,number(&plan,93)?);
        if new==old||!(8..=2052).contains(&offset)||!(MIN..=MAX_PACK).contains(&len)
            ||!(1..=COUNT).contains(&count)||body.len()!=offset+len {return Err(refused());}
        Ok(Plan{old,new,body:&body[offset..],count})
    }
    pub fn prepare(&self,repo:&Source,core:&Guest,plan:&Plan,stop:Instant)->io::Result<Quarantine>{
        if repo.check_pin().map_err(|_|refused())?!=plan.old {return Err(refused());}
        let incoming=NativePack::decode(plan.body,plan.count,&self.index,&self.reader,stop)?;
        let old=walk(plan.old,core,stop,|id,kind|repo.object(&id,kind.wire(),core,stop))?;
        let new=walk(plan.new,core,stop,|id,kind|{
            if let Some(known)=old.get(&id){
                if known.kind!=kind{return Err(refused());}
                if incoming.names.contains(&id) &&
                    incoming.object(id,kind,&self.reader,core,stop)?!=known.body{return Err(refused());}
                Ok(known.body.clone())
            } else {
                incoming.object(id,kind,&self.reader,core,stop)
            }
        })?;
        if incoming.names.iter().any(|id|!new.contains_key(id)){return Err(refused());}
        verify_ancestry(plan.old,plan.new,&new,core,stop)?;
        verify_export(&new,core,stop)?;
        let mut stage=Vec::new();
        let mut total=0;
        for id in incoming.names.iter().filter(|id|!old.contains_key(*id)){
            let node=new.get(id).ok_or_else(refused)?;
            let raw=canonical(node.kind,&node.body)?;
            let bytes=core.call(b"E",&raw,COMPRESSED,stop)?;
            if bytes.is_empty()||core.call(b"D",&bytes,OBJECT,stop)?!=raw{return Err(refused());}
            total+=bytes.len();
            if total>EXPORT{return Err(refused());}
            stage.push(Loose{id:*id,raw,bytes});
        }
        if repo.check_pin().map_err(|_|refused())?!=plan.old{return Err(refused());}
        Ok(Quarantine{old:plan.old,objects:stage,total})
    }
}

struct Loose {id:Id,raw:Vec<u8>,bytes:Vec<u8>}
pub struct Quarantine {old:Id,objects:Vec<Loose>,total:usize}
fn hex_name(s:&str,n:usize)->bool {
    s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
}
fn inventory(dir:&File,dev:u64,stop:Instant)->io::Result<(usize,u64)> {
    let mut count=0;let mut bytes=0;
    let mid=linux::mount(dir)?;
    linux::private_directory(dir,mid)?;
    for name in linux::bounded_names(dir,258)? {
        bound(stop)?;
        if matches!(name.as_str(),"info"|"pack"){
            let sub=linux::child_dir(dir,&name,dev)?;
            linux::private_directory(&sub,mid)?;
            if !linux::bounded_names(&sub,1)?.is_empty(){return Err(refused());}
            continue;
        }
        if !hex_name(&name,2){return Err(refused());}
        let fan=linux::child_dir(dir,&name,dev)?;
        linux::private_directory(&fan,mid)?;
        for object in linux::bounded_names(&fan,RETAINED_COUNT)? {
            bound(stop)?;
            if !hex_name(&object,38){return Err(refused());}
            let size=linux::retained_size(&fan,&object,dev)?;
            if size==0||size>COMPRESSED as u64{return Err(refused());}
            count+=1;bytes+=size;
            if count>RETAINED_COUNT||bytes>RETAINED_BYTES{return Err(refused());}
        }
    }
    Ok((count,bytes))
}
impl Quarantine{
    pub fn install(self,repo:&Source,core:&Guest,stop:Instant)->io::Result<()> {
        if repo.check_pin().map_err(|_|refused())?!=self.old {return Err(refused());}
        let (objects,dev)=repo.objects()?;
        let (retained,used)=inventory(&objects,dev,stop)?;
        if retained+self.objects.len()>RETAINED_COUNT||used+self.total as u64>RETAINED_BYTES{return Err(refused());}
        // Caller exclusively owns the marked fixture's host lease and its
        // process-local install lock. This bounds cumulative competing HTTP
        // writers; independent stock/direct filesystem writes are unsupported.
        // Existing objects are never overwritten.
        for item in self.objects{
            bound(stop)?;
            let name=gitread::hex(&item.id);
            let fan=linux::ensure_dir(&objects,&name[..2],dev)?;
            linux::private_directory(&fan,linux::mount(&objects)?)?;
            if !linux::install_loose(&fan,&name[2..],dev,&item.bytes)? {
                let compressed=linux::read_file(&fan,&name[2..],dev,COMPRESSED)?;
                if core.call(b"D",&compressed,OBJECT,stop)?!=item.raw{return Err(refused());}
                linux::fsync_loose(&fan,&name[2..],dev,COMPRESSED)?;
            }
        }
        objects.sync_all()?;
        if repo.check_pin().map_err(|_|refused())?!=self.old{return Err(refused());}
        Ok(())
    }
}
