// SPDX-License-Identifier: MIT
//! Conservative local checkout and file-level merge; no worktree filters.
//! Git lock files protect cooperating clients. If an external writer changes
//! worktree entries during the operation, abort or leave a recovery journal.
use super::{branch,hex,parse_oid,some,Entry,Flat,Head,Index,Oid,Repo,CAP};
use super::local_refs::{PackedRefs,RefDirectories};
use crate::fs::{invalid,read_file,safe_path,Dir,Lock};
use std::{
    collections::{BTreeMap,BTreeSet},env,
    ffi::{OsStr,OsString},fs,io,
    os::unix::{ffi::{OsStrExt,OsStringExt},fs::MetadataExt},
    process,time::{SystemTime,UNIX_EPOCH},
};

fn os(v:&str)->&OsStr{OsStr::new(v)}

type Identity=(u64,u64);
type FileRow=(u32,Oid);
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
struct Disk{entry:FileRow,identity:Identity,perm:u32}

fn push(out:&mut Vec<u8>,entry:Option<FileRow>){
    if let Some((mode,id))=entry{
        out.push(if mode==0o100644{1}else{2});out.extend(id);
    }else{out.extend([0;21]);}
}

fn display(raw:&[u8])->String{String::from_utf8_lossy(raw).to_string()}

fn regular_id(dir:&Dir,name:&OsStr)->io::Result<Identity>{
    let f=dir.regular(name)?;let m=f.metadata()?;Ok((m.dev(),m.ino()))
}

fn check_and_remove(dir:&Dir,name:&OsStr,expected:Identity)->io::Result<()>{
    if regular_id(dir,name)?!=expected{return Err(invalid("Rollback found replaced file"))}
    fs::remove_file(dir.path(name)?)?;
    dir.sync()
}

struct Prepared {name:OsString,id:Identity}
struct Change{
    path:Vec<u8>,before:Option<Disk>,after:Option<Prepared>,installed:bool,backed:bool,
    index:usize,
}

impl Change {
    fn backup(&self)->OsString{OsString::from(format!("old-{}",self.index))}
}

impl Repo {
    pub(super) fn check_checkout_state(&self)->io::Result<()> {
        if self.bare{return Err(invalid("No working tree for bare repository"))}
        for n in ["worktrees","REVERT_HEAD","BISECT_LOG","sequencer"]{
            if self.git.exists(os(n))?{return Err(invalid("Unsupported repository state for checkout"))}
        }
        if self.git.names(256)?.iter().any(|n|n.as_bytes().starts_with(b"rv-switch-")){
            return Err(invalid("Unfinished checkout; preserve journal before continuing"))
        }
        Ok(())
    }

    fn check_checkout(&self)->io::Result<()> {
        self.check_checkout_state()?;
        if let Some(info)=self.git.maybe_dir(os("info"))?{
            if info.exists(os("attributes"))?||info.exists(os("sparse-checkout"))?{
                return Err(invalid("Checkout attributes or sparse paths unsupported"))
            }
        }
        for option in ["sparsecheckout","autocrlf","ignorecase"] {
            if super::opt(&self.config,"core",option).is_some_and(|v|!matches!(v.to_ascii_lowercase().as_str(),"no"|"false"|"0"|"off")){
                return Err(invalid("Unsupported checkout option"))
            }
        }
        Ok(())
    }

    fn attrs(&self,raw:&[u8])->io::Result<()> {
        let mut dir=self.work.clone_fd()?;
        let mut parts=raw.split(|&v|v==b'/').peekable();
        while let Some(p)=parts.next(){
            if dir.exists(os(".gitattributes"))? || p==b".gitattributes"{
                return Err(invalid("Local attribute filters unsupported for checkout"))
            }
            if parts.peek().is_none(){break}
            let Some(d)=dir.maybe_dir(OsStr::from_bytes(p))?else{break};dir=d;
        }
        Ok(())
    }

    fn disk(&self,raw:&[u8])->io::Result<Option<Disk>>{
        let (dir,name)=match self.parent(raw,false){
            Ok(p)=>p,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e)
        };
        let f=match dir.regular(&name){
            Ok(v)=>v,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e)
        };
        let before=f.metadata()?;
        let data=read_file(&f,CAP)?;
        let after=f.metadata()?;
        if before.ctime()!=after.ctime()||before.ctime_nsec()!=after.ctime_nsec()||before.len()!=after.len(){
            return Err(invalid("Checkout file changed during capture"))
        }
        let mode=if before.mode()&0o100==0{0o100644}else{0o100755};
        Ok(Some(Disk{entry:(mode,self.put(b'B',&data,false)?),identity:(before.dev(),before.ino()),perm:before.mode()&0o777}))
    }

    fn ancestry(&self,old:Oid,new:Oid,merge_base:bool)->io::Result<(u8,Option<Oid>)>{
        let mut done=BTreeMap::<Oid,u16>::new();let mut active=BTreeSet::<Oid>::new();
        let mut names=Vec::new();let mut rows=Vec::new();
        for tip in [old,new]{
            let mut visit=vec![(tip,None::<Vec<Oid>>)];
            while let Some((id,parents))=visit.pop(){
                if done.contains_key(&id){continue}
                if let Some(parents)=parents{
                    active.remove(&id);
                    let mut ordered=Vec::new();
                    for p in parents{ordered.push(*some(done.get(&p),"Parent not admitted")?)}
                    ordered.sort_unstable();
                    rows.push(ordered.len() as u8);
                    for p in ordered{rows.extend(p.to_be_bytes())}
                    done.insert(id,names.len() as u16);names.push(id);
                }else{
                    if done.len()+active.len()>=10_000 || !active.insert(id){return Err(invalid("Cyclic or oversized ancestry"))}
                    let (_,parents,_)=self.commit_object(&id)?;
                    visit.push((id,Some(parents.clone())));
                    visit.extend(parents.into_iter().rev().map(|p|(p,None)));
                }
            }
        }
        let mut packet=vec![if merge_base{b'B'}else{b'G'}];
        packet.extend(done[&old].to_be_bytes());packet.extend(done[&new].to_be_bytes());packet.extend(rows);
        let answer=some(rv_kernel::dispatch(&packet),"No unique merge base or invalid history")?;
        if merge_base{
            if answer.len()!=3{return Err(invalid("Unexpected merge base result"))}
            let at=u16::from_be_bytes([answer[1],answer[2]]) as usize;
            Ok((0,Some(*some(names.get(at),"Unexpected merge base index")?)))
        }else if answer.len()==2&&answer[1]<=2{Ok((answer[1],None))}
        else{Err(invalid("Unexpected ancestry result"))}
    }

    fn merge_files(&self,base:&Flat,ours:&Flat,theirs:&Flat)->io::Result<Flat>{
        let paths:BTreeSet<_>=base.keys().chain(ours.keys()).chain(theirs.keys()).collect();
        if paths.len()>100_000{return Err(invalid("Merge path bound exceeded"))}
        let mut packet=vec![b'Y'];
        for path in &paths{for value in [base.get(*path),ours.get(*path),theirs.get(*path)]{push(&mut packet,value.copied());}}
        let plan=some(rv_kernel::dispatch(&packet),"Merge plan refused")?;
        if plan.len()!=paths.len()+1{return Err(invalid("Invalid merge plan"))}
        let mut merged=Flat::new();let mut rejected=Vec::new();
        for (path,action) in paths.into_iter().zip(&plan[1..]){
            let row=match action{
                1=>ours.get(path),2=>theirs.get(path),
                _=>{if rejected.len()<20{rejected.push(display(path))}None}
            };
            if let Some(row)=row{merged.insert(path.clone(),*row);}
        }
        if !rejected.is_empty(){
            return Err(io::Error::new(io::ErrorKind::InvalidData,format!("Conflicting paths (no changes made): {}",rejected.join(", "))))
        }
        Ok(merged)
    }

    fn merge_object(&self,files:&Flat,old:Oid,new:Oid,branch_name:&str)->io::Result<Oid>{
        let entries:Index=files.iter().map(|(path,(mode,oid))|{
            (path.clone(),Entry::from_tree(*mode,*oid))
        }).collect();
        let tree=self.tree(&entries)?;
        let now=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|invalid("Clock unavailable"))?.as_secs();
        let author=self.identity("AUTHOR",now)?;
        let committer=if env::var_os("GIT_COMMITTER_NAME").is_none()&&env::var_os("GIT_COMMITTER_EMAIL").is_none()
            &&super::opt(&self.config,"user","name").is_none(){author.clone()}else{self.identity("COMMITTER",now)?};
        self.put(b'C',format!("tree {}\nparent {}\nparent {}\nauthor {author}\ncommitter {committer}\n\nMerge branch '{branch_name}'\n",
            hex(&tree),hex(&old),hex(&new)).as_bytes(),true)
    }

    fn change_parent(&self,raw:&[u8],made:&mut Vec<(Dir,OsString)>)->io::Result<(Dir,OsString)>{
        safe_path(OsStr::from_bytes(raw))?;
        let mut parts=raw.split(|&b|b==b'/').peekable();
        let mut dir=self.work.clone_fd()?;
        while let Some(p)=parts.next(){
            let name=OsString::from_vec(p.to_vec());
            if parts.peek().is_none(){return Ok((dir,name))}
            dir=match dir.maybe_dir(&name)?{
                Some(d)=>d,
                None=>{
                    let child=dir.new_dir(&name)?;
                    made.push((dir,name));child
                }
            };
        }
        Err(invalid("Empty checkout path"))
    }

    #[allow(clippy::too_many_arguments)]
    fn checkout_install(&self,txn:&Dir,changes:&mut [Change],index:Lock<'_>,ix:&[u8],dest:Lock<'_>,target:&[u8],
        initial:&Head,initial_target:Option<(&str,Oid)>,packed:&PackedRefs,
        made:&mut Vec<(Dir,OsString)>,index_changed:&mut bool
    )->io::Result<()> {
        for p in changes {
            let capture=self.disk(&p.path)?;
            if capture!=p.before{return Err(invalid("Working tree changed after checkout preflight"))}
            let (d,n)=self.change_parent(&p.path,made)?;
            if let Some(old)=p.before{
                if regular_id(&d,&n)?!=old.identity{return Err(invalid("Working file custody changed"))}
                fs::rename(d.path(&n)?,txn.path(&p.backup())?)?;
                p.backed=true;
                if regular_id(txn,&p.backup())?!=old.identity{return Err(invalid("Checkout backup custody changed"))}
            }
            if let Some(after)=&p.after{
                if regular_id(txn,&after.name)?!=after.id{return Err(invalid("Staged file custody changed"))}
                fs::hard_link(txn.path(&after.name)?,d.path(&n)?)?;
                p.installed=true;
            }
            d.sync()?;txn.sync()?;
        }
        if self.head_at(packed)?!=*initial || initial_target.map(|(branch,oid)|self.ref_tip_at(branch,packed).map(|p|p!=Some(oid))).transpose()?.unwrap_or(false){
            return Err(invalid("HEAD or target changed before checkout commit"))
        }
        index.replace(ix)?;
        *index_changed=true;
        self.git.sync()?;
        // Last irreversible operation; callers must not roll back after Ok.
        dest.replace(target)
    }

    fn rollback(&self,txn:&Dir,changes:&[Change],made:&[(Dir,OsString)],index_changed:bool,expected_index:&[u8],old_index:Option<Identity>)->io::Result<()>{
        if index_changed{
            // The caller's updater owns a cooperative checkout transaction.
            // Reacquire instead of unlinking a lock opened by a different writer.
            let lock=Lock::new(&self.git,os("index"))?;
            if self.git.read(os("index"),CAP)?!=expected_index{return Err(invalid("Index changed before rollback"))}
            if let Some(id)=old_index {
                if regular_id(txn,os("index.before"))?!=id{return Err(invalid("Index backup custody changed"))}
                let bytes=txn.read(os("index.before"),CAP)?;
                lock.install(&bytes)?;
            }else{
                fs::remove_file(self.git.path(os("index"))?)?;
                self.git.sync()?;
            }
        }
        for p in changes.iter().rev(){
            if !p.installed && !p.backed{continue}
            let (d,n)=self.parent(&p.path,false)?;
            if p.installed{
                check_and_remove(&d,&n,p.after.as_ref().expect("installed staged file").id)?;
            }
            if p.backed{
                let id=p.before.expect("backed file").identity;
                let backup=p.backup();
                if regular_id(txn,&backup)?!=id{return Err(invalid("Worktree backup custody changed"))}
                fs::hard_link(txn.path(&backup)?,d.path(&n)?)?;
                d.sync()?;
            }
        }
        for (dir,name) in made.iter().rev(){fs::remove_dir(dir.path(name)?)?;dir.sync()?;}
        Ok(())
    }

    fn cleanup(&self,txn:&Dir,name:&OsStr,changes:&[Change],before:Option<Identity>)->io::Result<()>{
        for p in changes {
            if p.backed{check_and_remove(txn,&p.backup(),p.before.expect("original file").identity)?;}
            if let Some(after)=&p.after{check_and_remove(txn,&after.name,after.id)?;}
        }
        if let Some(id)=before {check_and_remove(txn,os("index.before"),id)?;}
        fs::remove_file(txn.path(os("manifest"))?)?;
        fs::remove_dir(self.git.path(name)?)?;
        self.git.sync()
    }

    /// Scoped local checkout or merge. No arbitrary hooks, filters, or subprocesses.
    pub fn switch(&self,target:&str,detach:bool,merge:bool,ff_only:bool)->io::Result<String>{
        self.check_checkout()?;
        if !detach{branch(target)?;}
        let index_lock=Lock::new(&self.git,os("index"))?;
        let mut head_lock=Some(Lock::new(&self.git,os("HEAD"))?);
        let (_packed_lock,packed)=self.lock_packed_refs()?;
        let initial=self.head_at(&packed)?;
        let old_id=some(initial.tip,"Commit before switching")?;
        if merge && (detach || initial.name.is_none()){return Err(invalid("Check out a branch before merging"))}
        let new_id=if detach{parse_oid(target.as_bytes())?}else{some(self.ref_tip_at(target,&packed)?,"Unknown branch")?};
        let mut names=BTreeSet::new();
        if let Some(n)=initial.name.as_deref(){names.insert(n);}
        if !detach{names.insert(target);}
        let mut created=RefDirectories::default();
        let mut ref_paths=BTreeMap::new();
        for n in names{ref_paths.insert(n,self.writable_branch(n,&mut created)?);}
        let mut locks=BTreeMap::new();
        for (&n,path) in &ref_paths{locks.insert(n,path.lock()?);}
        if self.head_at(&packed)?!=initial || (!detach && self.ref_tip_at(target,&packed)?!=Some(new_id)){
            return Err(invalid("HEAD or target changed"))
        }
        let three=if merge{
            match self.ancestry(old_id,new_id,false)?.0{
                1=>return Ok("Already up to date".to_owned()),
                0 if ff_only=>return Err(invalid("Cannot fast-forward: histories diverge or are unrelated")),
                0=>true,
                _=>false,
            }
        }else{false};
        let old=self.flat(&self.commit_object(&old_id)?.0)?;
        let mut wanted=self.flat(&self.commit_object(&new_id)?.0)?;
        if three{
            let base=self.ancestry(old_id,new_id,true)?.1.expect("merge-base query returned Some");
            wanted=self.merge_files(&self.flat(&self.commit_object(&base)?.0)?,&old,&wanted)?;
        }
        let entries=self.read_index()?;
        let paths:BTreeSet<_>=old.keys().chain(wanted.keys()).chain(entries.keys()).collect();
        if paths.len()>100_000{return Err(invalid("Too many checkout paths"))}
        let mut plan=vec![b'Q'];let mut disk_rows=Vec::with_capacity(paths.len());
        for path in &paths{
            let safe=safe_path(OsStr::from_bytes(path))?;
            if safe.iter().enumerate().any(|(i,&b)|b==b'/'&&paths.contains(&safe[..i].to_vec())){
                return Err(invalid("File/directory transition unsupported"))
            }
            self.attrs(path)?;
            let disk=self.disk(path)?;
            let tracked=entries.get(*path).map(|v|(v.fields[6],v.oid));
            // Only normalize the comparison. Keep the actual inode and mode for custody checks.
            let observed=disk.map(|v|(self.work_mode(v.entry.0,tracked.map(|r|r.0)),v.entry.1));
            for row in [old.get(*path).copied(),tracked,observed,wanted.get(*path).copied()]{push(&mut plan,row);}
            disk_rows.push(disk);
        }
        let decisions=some(rv_kernel::dispatch(&plan),"Staged, modified, missing or untracked file would be overwritten")?;
        if decisions.len()!=paths.len()+1{return Err(invalid("Invalid checkout plan"))}
        let mut total=0usize;
        let mut staged=Vec::new();
        let mut final_index=Index::new();
        for (slot,((path,act),disk)) in paths.into_iter().zip(&decisions[1..]).zip(disk_rows).enumerate(){
            match act{
                1=>{
                    if let Some(e)=entries.get(path){final_index.insert(path.clone(),*e);}
                },
                2=>{
                    let (mode,id)=*some(wanted.get(path),"Missing target file")?;
                    let (kind,data)=self.get(&id)?;
                    total=total.checked_add(data.len()).ok_or_else(||invalid("Checkout staging limit exceeded"))?;
                    if kind!=b'B' || total>64*1024*1024{return Err(invalid("64 MiB staging limit exceeded or expected blob unavailable"))}
                    let mut fields=[0;10];fields[6]=mode;fields[9]=data.len() as u32;
                    final_index.insert(path.clone(),Entry{fields,oid:id});
                    staged.push((path.clone(),slot,disk,Some((mode,data))));
                },
                3=>staged.push((path.clone(),slot,disk,None)),
                _=>return Err(invalid("Invalid checkout operation")),
            }
        }
        let ix=Self::encode_index(&final_index)?;
        let advance=if three{self.merge_object(&wanted,old_id,new_id,target)?}else{new_id};
        let (dest,ref_bytes)=if merge{
            let name=initial.name.as_deref().expect("merge on named branch");
            (locks.remove(name).expect("current branch locked"),format!("{}\n",hex(&advance)).into_bytes())
        }else if detach{(head_lock.take().expect("HEAD held"),format!("{}\n",hex(&advance)).into_bytes())}
        else{(head_lock.take().expect("HEAD held"),format!("ref: refs/heads/{target}\n").into_bytes())};
        let current_lock=head_lock;
        let stamp=SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_|invalid("Clock unavailable"))?.as_nanos();
        let tname=OsString::from(format!("rv-switch-{}-{stamp}",process::id()));
        let mut manifest=Vec::new();
        manifest.extend(format!("old={} target={} merge={} detach={}\n",hex(&old_id),hex(&advance),merge,detach).as_bytes());
        for (path,i,disk,new) in &staged{
            if manifest.len()+2*path.len()+64>32*1024*1024{return Err(invalid("Checkout journal exceeds bounds"))}
            manifest.extend(format!("{i} {} {} ",disk.is_some(),new.is_some()).as_bytes());
            for b in path{manifest.extend(format!("{b:02x}").as_bytes());}
            manifest.push(b'\n');
        }
        let txn=self.git.new_dir_mode(&tname,0o700)?;
        txn.create(os("manifest"),&manifest)?;
        let mut changes=Vec::new();
        let mut before=None;
        // A failure while preparing changes is before any tracked file write.
        let prepared=(||{
            if let Some(prior)=self.git.read_opt(os("index"),CAP)?{
                txn.create(os("index.before"),&prior)?;
                before=Some(regular_id(&txn,os("index.before"))?);
            }
            for (path,index,before,payload) in staged{
                let after=if let Some((mode,data))=payload{
                    let n=OsString::from(format!("new-{index}"));
                    let mut permissions=before.map_or(0o666,|v|v.perm&0o666);
                    if mode==0o100755 {permissions|=(permissions&0o444)>>2;permissions|=0o100;}
                    txn.create_mode(&n,&data,permissions)?;
                    let id=regular_id(&txn,&n)?;
                    Some(Prepared{name:n,id})
                }else{None};
                changes.push(Change{path,before,after,installed:false,backed:false,index});
            }
            self.git.sync()
        })();
        if let Err(e)=prepared {
            if self.cleanup(&txn,&tname,&changes,before).is_err(){return Err(invalid("Checkout staging incomplete; preserve journal"))}
            return Err(e)
        }
        let mut made=Vec::new();
        let mut index_changed=false;
        if let Err(e)=self.checkout_install(&txn,&mut changes,index_lock,&ix,dest,&ref_bytes,&initial,
            if detach{None}else{Some((target,new_id))},&packed,&mut made,&mut index_changed)
        {
            if self.rollback(&txn,&changes,&made,index_changed,&ix,before).is_err(){
                return Err(invalid("Checkout rollback incomplete; preserve journal and stop"))
            }
            if self.cleanup(&txn,&tname,&changes,before).is_err(){return Err(invalid("Checkout rolled back; preserve journal"))}
            return Err(e)
        }
        // Ref was already advanced successfully; never rollback after this point.
        let sync=self.git.sync().and_then(|_| {
            if merge {
                let name=initial.name.as_deref().expect("merge on named branch");
                ref_paths[name].sync()?;
            }
            Ok(())
        });
        if sync.is_err(){
            return Err(invalid("Checkout applied, but reference sync failed; preserve journal"))
        }
        drop(current_lock);
        self.cleanup(&txn,&tname,&changes,before)?;
        let change=if merge{
            if three{format!("Merged {target} into {} at {}",initial.name.as_deref().unwrap_or("branch"),hex(&advance))}
            else{format!("Fast-forwarded {} to {}",initial.name.as_deref().unwrap_or("branch"),hex(&advance))}
        }else if detach{format!("Detached at {}",hex(&advance))}
        else{format!("Switched to {target}")};
        Ok(change)
    }
}
