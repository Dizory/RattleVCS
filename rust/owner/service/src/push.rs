//! Ordinary receive verifies the candidate against the pre-push reachable
//! graph and the incoming pack before creating any loose objects.
use crate::{
    gitread::{self,commit_links,Kind,Source,COMPRESSED,OBJECT},
    guest::Guest,linux,refs::Snapshot,wire::Receive,packed::Catalogue,
};
use std::{
    collections::{BTreeMap,BTreeSet},fs::File,io,rc::Rc,time::Instant,
};

type Id=[u8;20];
type Graph=BTreeMap<Id,Node>;
pub use rv_kernel::ordinary_limits::INCOMING_PACK as MAX_PACK;
use rv_kernel::ordinary_limits::{
    GRAPH_BYTES as GRAPH, GRAPH_OBJECTS as COUNT, GRAPH_PENDING,
    STORED_OBJECTS as RETAINED_COUNT, STORED_BYTES as RETAINED_BYTES, EXPORT_PACK,
};
pub const MAX_REQUEST:usize=MAX_PACK+2052;

fn refused()->io::Error{io::Error::new(io::ErrorKind::InvalidData,"verified fixture receive refused")}
fn bound(deadline:Instant)->io::Result<()> {
    if Instant::now()>=deadline {return Err(refused());}
    Ok(())
}
fn canonical(kind:Kind,body:&[u8])->io::Result<Vec<u8>>{
    let tag=std::str::from_utf8(kind.wire()).map_err(|_|refused())?;
    let mut raw=format!("{tag} {}\0",body.len()).into_bytes();
    if raw.len()+body.len()>rv_kernel::ordinary_limits::canonical_limit(kind.wire()){return Err(refused());}
    raw.extend_from_slice(body);
    Ok(raw)
}
type Trees = BTreeMap<Id,BTreeMap<Vec<u8>,(u8,Id)>>;
struct Node { kind:Kind, body:Rc<[u8]>, parents:Vec<Id>, tree:Option<Id> }
fn walk(roots:impl Iterator<Item=Id>,core:&Guest,stop:Instant,
        trees:&mut Trees,mut load:impl FnMut(Id,Kind)->io::Result<Rc<[u8]>>)->io::Result<Graph> {
    let mut todo=roots.map(|tip|(tip,Kind::Commit)).collect::<Vec<_>>();
    if todo.is_empty()||todo.len()>COUNT{return Err(refused());}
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
        bytes+=4+gitread::canonical_size(kind,&body);
        if bytes>GRAPH{return Err(refused());}
        let mut parents=vec![];
        let mut root=None;
        match kind {
            Kind::Commit=>{
                let (tree,links)=commit_links(&body,core,stop)?;
                root=Some(tree);
                todo.push((tree,Kind::Tree));
                todo.extend(links.iter().copied().map(|id|(id,Kind::Commit)));
                parents=links;
            }
            Kind::Tree=>{
                let raw=core.call(b"LT",&body,OBJECT,stop)?;
                let rows=rv_kernel::ordinary_tree::decode_named(&raw,|name,mode,id|(name.to_vec(),(mode,id)))
                    .ok_or_else(refused)?;
                todo.extend(rows.iter().map(|(_, (mode,id))|(*id,if *mode==0{Kind::Tree}else{Kind::Blob})));
                trees.insert(id,rows.into_iter().collect());
            }
            Kind::Blob=>{},
        }
        if todo.len()>GRAPH_PENDING{return Err(refused());}
        nodes.insert(id,Node{kind,body,parents,tree:root});
    }
    Ok(nodes)
}
// An explicit update supplies its old tip. A branch creation carrying new
// objects must instead select a distinct commit from the independently
// verified *previous* reachable graph, never from the incoming pack alone.
fn ancestry_frame(expected:Option<Id>,prior:Option<&Graph>,new:Id,verified:&Graph,stop:Instant)->io::Result<Vec<u8>> {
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
        if todo.len()>GRAPH_PENDING{return Err(refused());}
    }
    let mut graph=Vec::with_capacity(4+rows.len());
    let old=if let Some(id)=expected{id}else{
        let previous=prior.ok_or_else(refused)?;
        visited.keys().copied().find(|id|*id!=new&&previous.get(id).is_some_and(|n|n.kind==Kind::Commit)).ok_or_else(refused)?
    };
    graph.extend(visited.get(&old).ok_or_else(refused)?.to_be_bytes());
    graph.extend(visited.get(&new).ok_or_else(refused)?.to_be_bytes());
    graph.extend(rows);
    Ok(graph)
}
fn verify_ancestry(old:Id,new:Id,verified:&Graph,core:&Guest,stop:Instant)->io::Result<()> {
    let graph=ancestry_frame(Some(old),None,new,verified,stop)?;
    if core.call(b"G",&graph,1,stop)?!=[2]{return Err(refused());}
    Ok(())
}
fn verify_new_branch(prior:&Graph,new:Id,verified:&Graph,core:&Guest,stop:Instant)->io::Result<()> {
    let graph=ancestry_frame(None,Some(prior),new,verified,stop)?;
    if core.call(b"G",&graph,1,stop)?!=[2]{return Err(refused());}
    Ok(())
}
pub struct Incoming;
impl Incoming {
    pub fn prepare(&self,repo:&Source,snapshot:&Snapshot,core:&Guest,cat:&Catalogue,plan:&Receive<'_>,stop:Instant,inaugural:bool)->io::Result<Quarantine>{
        repo.anchored()?;
        if snapshot.effective.get(&plan.branch).copied()!=plan.old || (inaugural&&(!snapshot.effective.is_empty()||plan.branch!="main"||plan.old.is_some()||plan.count==0)) {return Err(refused());}
        let mut trees=Trees::new();
        let old=if inaugural {Graph::new()}else{
            walk(snapshot.tips.iter().copied(),core,stop,&mut trees,|id,kind|
                repo.object(&id,kind.wire(),core,cat,stop).map(Rc::from))?
        };
        let incoming = if plan.count>0 {
            let decoded=rv_kernel::pack_reader::receive(plan.pack,stop,|id|
                old.get(id).map(|node|(node.kind.tag(),node.body.as_ref()))
            ).ok_or_else(refused)?;
            if decoded.len()!=plan.count{return Err(refused());}
            decoded.into_iter().map(|(id,(kind,body))|(id,(kind,Rc::<[u8]>::from(body)))).collect()
        } else {
            if !plan.pack.is_empty() {
                let empty=b"PACK\0\0\0\x02\0\0\0\0";
                if plan.pack.len()!=32||&plan.pack[..12]!=empty||
                    core.call(b"H",empty,20,stop)?!=plan.pack[12..]{return Err(refused());}
            }
            BTreeMap::new()
        };
        let new_named_branch=!inaugural&&plan.old.is_none()&&match old.get(&plan.new){
            Some(n) if n.kind==Kind::Commit&&incoming.is_empty()=>false,
            None if !incoming.is_empty()&&snapshot.effective.contains_key("main")=>true,
            _=>return Err(refused()),
        };
        let mut projected=snapshot.effective.clone();
        projected.insert(plan.branch.clone(),plan.new);
        let heads=projected.values().copied().collect::<BTreeSet<_>>();
        let new=walk(heads.into_iter(),core,stop,&mut trees,|id,kind|{
            if let Some(known)=old.get(&id){
                if known.kind!=kind || incoming.get(&id).is_some_and(|(tag,body)|
                    *tag!=kind.tag() || **body!=*known.body){return Err(refused());}
                return Ok(known.body.clone());
            }
            let (tag,body)=incoming.get(&id).ok_or_else(refused)?;
            if *tag!=kind.tag() || gitread::canonical_size(kind,body)>
                rv_kernel::ordinary_limits::canonical_limit(kind.wire()){return Err(refused());}
            Ok(body.clone())
        })?;
        if incoming.keys().any(|id|!new.contains_key(id)){return Err(refused());}
        if let Some(expected)=plan.old{verify_ancestry(expected,plan.new,&new,core,stop)?;}
        if new_named_branch{verify_new_branch(&old,plan.new,&new,core,stop)?;}
        let mut stage=Vec::new();
        let mut total=0;
        for id in incoming.keys().filter(|id|!old.contains_key(*id)){
            bound(stop)?;
            let node=new.get(id).ok_or_else(refused)?;
            if cat.contains(id){
                // Compare an explicitly received object before accepting an
                // existing pack entry. Never materialize a loose shadow.
                if *cat.object(id,node.kind.wire(),stop)?!=*node.body{return Err(refused());}
                continue;
            }
            let raw=canonical(node.kind,&node.body)?;
            let bytes=rv_kernel::zlib::encode(&raw).ok_or_else(refused)?;
            if bytes.len()>COMPRESSED{return Err(refused());}
            total+=bytes.len();
            if total>EXPORT_PACK{return Err(refused());}
            stage.push(Loose{id:*id,raw,bytes});
        }
        let tree=|id:&Id|new.get(id).and_then(|node|node.tree).ok_or_else(refused);
        let mut changed=BTreeSet::new();
        if let Some(old)=plan.old {
            changed.insert((Some(tree(&old)?),tree(&plan.new)?));
        }
        for (id,node) in new.iter().filter(|(id,node)|node.kind==Kind::Commit&&!old.contains_key(*id)){
            let parent=node.parents.first().map(tree).transpose()?;
            changed.insert((parent,tree(id)?));
        }
        changed.retain(|(before,after)|*before!=Some(*after));
        Ok(Quarantine{objects:stage,total,trees,changed})
    }
}
struct Loose{id:Id,raw:Vec<u8>,bytes:Vec<u8>}
pub struct Quarantine{objects:Vec<Loose>,total:usize,trees:Trees,changed:BTreeSet<(Option<Id>,Id)>}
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
            // Packed capsule was validated and physically pinned by the
            // caller immediately before this complete loose accounting.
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
    pub fn respects_lfs_locks<'a>(&self,paths:impl Iterator<Item=&'a str>,stop:Instant)->io::Result<bool>{
        for path in paths{
            for &(before,after) in &self.changed{
                bound(stop)?;
                if self.lock_path(before,path)?!=self.lock_path(Some(after),path)?{return Ok(false)}
            }
        }
        Ok(true)
    }
    fn lock_path(&self,mut root:Option<Id>,path:&str)->io::Result<Option<(u8,Id)>>{
        let mut parts=path.as_bytes().split(|&b|b==b'/').peekable();
        while let (Some(tree),Some(part))=(root,parts.next()){
            let entries=self.trees.get(&tree).ok_or_else(refused)?;
            let Some(&(mode,id))=entries.get(part)else{return Ok(None)};
            if parts.peek().is_none(){return Ok(Some((mode,id)))}
            root=(mode==0).then_some(id);
        }
        Ok(None)
    }
    pub fn install(self,repo:&Source,core:&Guest,packed_names:usize,packed_bytes:u64,stop:Instant)->io::Result<()> {
        repo.anchored()?;
        let (objects,dev)=repo.objects()?;
        let (retained,used)=inventory(&objects,dev,stop)?;
        if retained+packed_names+self.objects.len()>RETAINED_COUNT||
            used+packed_bytes+self.total as u64>RETAINED_BYTES{return Err(refused());}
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
                if core.call(b"D",&compressed,item.raw.len(),stop)?!=item.raw{return Err(refused());}
                linux::fsync_loose(&fan,&name[2..],dev,COMPRESSED)?;
            }
        }
        objects.sync_all()?;
        repo.anchored()?;
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn blob_limit_counts_file_bytes_separately_from_git_and_zlib_framing() {
    let stop = Instant::now() + std::time::Duration::from_secs(3);
    use rv_kernel::ordinary_limits::{BLOB_BYTES, METADATA_BYTES};
    let data = vec![b'x'; BLOB_BYTES + 1];
    let raw = canonical(Kind::Blob, &data[..BLOB_BYTES]).unwrap();
    assert!(raw.starts_with(format!("blob {BLOB_BYTES}\0").as_bytes()));
    let encoded = Guest.call(b"E", &raw, COMPRESSED, stop).unwrap();
    assert!(encoded.len() > raw.len());
    assert_eq!(Guest.call(b"D", &encoded, raw.len(), stop).unwrap(), raw);
    assert!(canonical(Kind::Blob, &data).is_err());
    for kind in [Kind::Tree, Kind::Commit] {
        assert!(canonical(kind, &data[..METADATA_BYTES]).is_err());
        assert!(canonical(kind, &data[..METADATA_BYTES - 16]).is_ok());
    }
}

#[cfg(test)]mod new_branch_tests{
 use super::*;
 fn commit(parents:Vec<Id>)->Node{Node{kind:Kind::Commit,body:Rc::from([]),parents,tree:Some([9;20])}}
 fn verify(prior:&Graph,new:Id,all:&Graph)->io::Result<Vec<u8>>{
  ancestry_frame(None,Some(prior),new,all,Instant::now()+std::time::Duration::from_secs(2))
 }
 #[test]fn creation_attaches_to_verified_history(){
  let historic=[1;20];let tip=[2;20];let next=[3;20];let orphan=[4;20];
  let prior=Graph::from([(historic,commit(vec![])),(tip,commit(vec![historic]))]);
  for parent in [tip,historic]{
   let all=Graph::from([(historic,commit(vec![])),(tip,commit(vec![historic])),(next,commit(vec![parent]))]);
   assert!(verify(&prior,next,&all).is_ok());
  }
  let all=Graph::from([(orphan,commit(vec![])),(next,commit(vec![orphan]))]);
  assert!(verify(&prior,next,&all).is_err());
  let all=Graph::from([(next,commit(vec![historic,orphan])),(historic,commit(vec![])),(orphan,commit(vec![next]))]);
  assert!(verify(&prior,next,&all).is_err());
  let all=Graph::from([(next,commit(vec![historic])),(historic,Node{kind:Kind::Blob,body:Rc::from([]),parents:vec![],tree:None})]);
  assert!(verify(&prior,next,&all).is_err());
  let all=Graph::from([(next,commit(vec![historic]))]);
  assert!(verify(&prior,next,&all).is_err());
  let all=Graph::from([(next,commit(vec![historic,historic])),(historic,commit(vec![]))]);
  assert!(verify(&prior,next,&all).is_err());
  // Identical old commit is not a new-object creation relation.
  let all=Graph::from([(historic,commit(vec![]))]);
  assert!(verify(&prior,historic,&all).is_err());
 }
}
