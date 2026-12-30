// SPDX-License-Identifier: MIT
//! Read-only exact .29 catalogue for a separately enrolled set. This
//! subset grants no extra repository access and selects no extra writer.
use super::{Volume,census,exact,hex64,id,registration};
use crate::{auth_witness::AuthWitness,core,files::{self,bad,Id},safe_slug,sha256,
            Db,READONLY,ROW,DONE,TEXT,sqlite3_db_readonly,verify_schema};
use std::{collections::BTreeSet,ffi::CString,fs::File,io,os::unix::{ffi::OsStrExt,fs::MetadataExt},time::Instant};

pub(super) const FILE:&str="catalogue-v1";
const HEADER:&str="RattleVCS Registered isolated catalogue v1";
use crate::repository_limits::{LEGACY_MAX_REPOSITORIES,MAX_REPOSITORIES};
const MAX_WIRE:usize=4096;
fn read(side:&File,mid:u64)->io::Result<(Vec<u8>,Id)>{
    let f=files::at(side,FILE,files::RD)?;
    let m=files::owned(&f,false,mid)?;
    if m.mode()&0o7777!=0o600||m.gid()!=side.metadata()?.gid(){return Err(bad());}
    let ident=Id::of(&m);
    let (bytes,stamp)=files::content(&f,MAX_WIRE,mid)?;
    if stamp.0!=ident{return Err(bad());}
    Ok((bytes,ident))
}
pub(super) fn rows(witness:&AuthWitness,want:&[&str],until:Instant)->io::Result<()>{
    if !(1..=MAX_REPOSITORIES).contains(&want.len()){return Err(bad());}
    core::time(until)?;
    let check=|| -> Option<()> {
        let file=witness.path().ok()?;
        let db=Db::open(&CString::new(file.as_os_str().as_bytes()).ok()?,READONLY)?;
        if unsafe{sqlite3_db_readonly(db.0,c"main".as_ptr().cast())}!=1{return None;}
        db.exec("PRAGMA query_only=ON; BEGIN DEFERRED;")?;
        verify_schema(&db)?;
        let stmt=db.query(b"SELECT slug FROM main.repositories ORDER BY slug COLLATE BINARY\0")?;
        for slug in want {
            core::time(until).ok()?;
            if stmt.step()!=ROW||stmt.field(0,TEXT,63)?!=slug.as_bytes(){return None;}
        }
        if stmt.step()!=DONE{return None;}
        stmt.finish()?;
        db.exec("COMMIT;")?;
        db.finalize()?;
        witness.path().ok().map(|_|())
    };
    check().ok_or_else(bad)?;
    core::time(until)
}
struct Member { slug:String, reg:Vec<u8>, ids:[Id;2] }
pub(super) struct Catalogue {
    raw:Vec<u8>, pin:Id, parents:[Id;2], members:Vec<Member>,
}
fn child(parent:&File,name:&str,mid:u64)->io::Result<File>{
    let f=files::directory(parent,name,mid)?;
    if f.metadata()?.gid()!=parent.metadata()?.gid(){return Err(bad());}
    Ok(f)
}
fn pair(s:Id,c:Id)->String{format!("{} {} {} {}",s.0,s.1,c.0,c.1)}
fn unique(ids:&mut Vec<Id>,claims:&[Id])->io::Result<()>{
    for &x in claims{if x.1==0||ids.contains(&x){return Err(bad());}ids.push(x);}
    Ok(())
}
impl Catalogue {
    pub(super) fn admit(
        old:&Volume,copy:&Volume,old_db:&AuthWitness,new_db:&AuthWitness,
        side:&File,side_mid:u64,binding:&[u8],active:&str,pristine:bool,until:Instant
    )->io::Result<Self>{
        let (raw,pin)=read(side,side_mid)?;
        let text=std::str::from_utf8(&raw).map_err(|_|bad())?;
        let mut lines=text.strip_suffix('\n').ok_or_else(bad)?.split('\n');
        if lines.next()!=Some(HEADER){return Err(bad());}
        let digest=core::hex(&sha256(binding).ok_or_else(bad)?.0);
        if lines.next()!=Some(&digest){return Err(bad());}
        let old_parent=old.repo_parent()?;
        let new_parent=copy.repo_parent()?;
        let parents=[id(&old_parent)?,id(&new_parent)?];
        let dbs=[Id::of(&old_db.metadata()?),Id::of(&new_db.metadata()?)];
        let mut seen=vec![old.id,copy.id,id(side)?];
        unique(&mut seen,&parents)?;
        unique(&mut seen,&dbs)?;
        if lines.next()!=Some(&pair(parents[0],parents[1]))||lines.next()!=Some(&pair(dbs[0],dbs[1])){
            return Err(bad());
        }
        // Bound and obtain the complete explicit declaration before opening
        // any repo that was not already the single selected active slug.
        let declared=lines.collect::<Vec<_>>();
        if !(1..=LEGACY_MAX_REPOSITORIES).contains(&declared.len()){return Err(bad());}
        let slugs=declared.iter().map(|line|{
            line.split_once(' ').map(|(k,_)|k).filter(|s|safe_slug(s.as_bytes())).ok_or_else(bad)
        }).collect::<io::Result<Vec<_>>>()?;
        if !slugs.contains(&active)||slugs.windows(2).any(|x|x[0]>=x[1]){return Err(bad());}
        let names=slugs.iter().map(|s|format!("{s}.git")).collect::<Vec<_>>();
        let leaves=names.iter().map(String::as_str).collect::<Vec<_>>();
        exact(&old_parent,leaves.clone())?;
        exact(&new_parent,leaves)?;
        rows(old_db,&slugs,until)?;
        rows(new_db,&slugs,until)?;
        let mut members=Vec::new();
        let mut nonces=BTreeSet::new();
        for ((slug,line),name) in slugs.into_iter().zip(declared).zip(names) {
            core::time(until)?;
            let s=child(&old_parent,&name,old.mid)?;
            let c=child(&new_parent,&name,copy.mid)?;
            let ids=[id(&s)?,id(&c)?];
            unique(&mut seen,&ids)?;
            let reg=registration(&s,slug,old.mid)?;
            if registration(&c,slug,copy.mid)?!=reg{return Err(bad());}
            let nonce=reg.splitn(2,|x|*x==b':').nth(1).filter(|x|hex64(x)).ok_or_else(bad)?;
            let nonce=std::str::from_utf8(nonce).map_err(|_|bad())?;
            if !nonces.insert(nonce.to_owned()){return Err(bad());}
            let digest=census(&s,old.mid,until)?;
            if (pristine||slug!=active)&&census(&c,copy.mid,until)?!=digest{return Err(bad());}
            if line!=format!("{slug} {nonce} {} {digest}",pair(ids[0],ids[1])){return Err(bad());}
            members.push(Member{slug:slug.to_owned(),reg,ids});
        }
        Ok(Self{raw,pin,parents,members})
    }
    pub(super) fn active(&self,slug:&str)->io::Result<([Id;2],Vec<u8>)>{
        self.members.iter().find(|m|m.slug==slug).map(|m|(m.ids,m.reg.clone())).ok_or_else(bad)
    }
    pub(super) fn read_members(&self)->impl Iterator<Item=(&str,&[u8],Id)> {
        self.members.iter().map(|m|(m.slug.as_str(),m.reg.as_slice(),m.ids[1]))
    }
    pub(super) fn verify(&self,old:&Volume,copy:&Volume,side:&File,mid:u64)->io::Result<()>{
        let (raw,pin)=read(side,mid)?;
        if pin!=self.pin||raw!=self.raw{return Err(bad());}
        let names=self.members.iter().map(|m|format!("{}.git",m.slug)).collect::<Vec<_>>();
        let expected=names.iter().map(String::as_str).collect::<Vec<_>>();
        for (i,v) in [old,copy].into_iter().enumerate(){
            let parent=v.repo_parent()?;
            if id(&parent)?!=self.parents[i]{return Err(bad());}
            exact(&parent,expected.clone())?;
            for (m,n) in self.members.iter().zip(&names){
                let f=child(&parent,n,v.mid)?;
                if id(&f)?!=m.ids[i]||registration(&f,&m.slug,v.mid)?!=m.reg{return Err(bad());}
            }
        }
        Ok(())
    }
}
