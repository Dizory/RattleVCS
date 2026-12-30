// SPDX-License-Identifier: MIT
use crate::{push,gitread::oid, guest::Guest, refs::{ADVERT_LIMIT,Snapshot}};
use crate::wire_rules::{MAX_WANTS,MAX_HAVES};
use rv_owner_custody::PublishedRelease;
use std::{collections::BTreeSet,io,time::Instant};

pub enum Plan {
    Continue,
    FindCommon { wants:Vec<[u8;20]>, haves:Vec<[u8;20]> },
    Final { wants:Vec<[u8;20]>, haves:Vec<[u8;20]> },
}
pub enum PlanError { Unpublished,Malformed,Unavailable }
pub struct Receive<'a>{
    pub branch:String,pub old:Option<[u8;20]>,pub new:[u8;20],pub pack:&'a [u8],pub count:usize,pub delete:bool,
}
pub struct NamedWire(Guest);

fn invalid()->io::Error {io::Error::new(io::ErrorKind::InvalidData,"native named wire verifier refused")}
impl NamedWire {
    pub fn new(guest:Guest)->Self { Self(guest) }
    fn call(&self,verb:&str,frame:&[u8],tags:&[PublishedRelease],limit:usize,stop:Instant)->io::Result<(i32,Vec<u8>)> {
        if Instant::now()>=stop{return Err(invalid())}
        match crate::wire_rules::run(verb,frame,tags){
         Ok(out) if out.len()<=limit&&Instant::now()<stop=>Ok((0,out)),
         Err(code)=>Ok((code as i32,Vec::new())),
         _=>Err(invalid())
        }
    }
    pub fn advertise(&self,snapshot:&Snapshot,v1:bool,stop:Instant)->io::Result<Vec<u8>> {
        self.advertise_tags(snapshot,&[],v1,stop)
    }
    pub fn advertise_tags(&self,snapshot:&Snapshot,tags:&[PublishedRelease],v1:bool,stop:Instant)->io::Result<Vec<u8>> {
        let verb=if v1 {"advertise-upload-v1"} else {"advertise-upload-v0"};
        let (exit,bytes)=self.call(verb,&snapshot.frame,tags,ADVERT_LIMIT,stop)?;
        let prefix=b"001e# service=git-upload-pack\n0000";
        if exit!=0 || !bytes.starts_with(prefix) || !bytes.ends_with(b"0000")
           || bytes.len()<=prefix.len()+4
           || (v1!=bytes[prefix.len()..].starts_with(b"000eversion 1\n"))
        { return Err(invalid()); }
        Ok(bytes)
    }
    pub fn plan(&self,snap:&Snapshot,tags:&[PublishedRelease],body:&[u8],stop:Instant)->Result<Plan,PlanError> {
        let mut input=snap.frame.clone();
        input.extend_from_slice(body);
        let (status,result)=self.call("plan-upload",&input,tags,9+40*(MAX_WANTS+MAX_HAVES),stop)
            .map_err(|_|PlanError::Unavailable)?;
        match status {
            3=>return Err(PlanError::Unpublished),
            2=>{
                // Exit 2 covers an invalid *snapshot* as well as an invalid
                // request. Independently validate the same exact snapshot.
                self.advertise(snap,false,stop).map_err(|_|PlanError::Unavailable)?;
                return Err(PlanError::Malformed);
            },
            0=>{},
            _=>return Err(PlanError::Unavailable),
        }
        if result.len()<9 || result.get(..4)!=Some(b"RNU2") { return Err(PlanError::Unavailable); }
        let count=u16::from_be_bytes([result[5],result[6]]) as usize;
        let known=u16::from_be_bytes([result[7],result[8]]) as usize;
        if !(1..=MAX_WANTS).contains(&count) || known>MAX_HAVES ||
           result.len()!=9+40*(count+known) { return Err(PlanError::Unavailable); }
        let mut verified=Vec::with_capacity(count);
        let mut unique=BTreeSet::new();
        let (wants,haves)=result[9..].split_at(40*count);
        for row in wants.chunks_exact(40) {
            let id=oid(row).map_err(|_|PlanError::Unavailable)?;
            let visible=snap.tips.contains(&id)||tags.iter().any(|tag|tag.pin==id);
            if !visible || !unique.insert(id) { return Err(PlanError::Unavailable); }
            verified.push(id);
        }
        match result[4] {
            b'R'=>Ok(Plan::Continue),
            b'F'=>Ok(Plan::Final{wants:verified,haves:Vec::new()}),
            b'C'|b'D'=>{
                let haves=haves.chunks_exact(40).map(oid).collect::<io::Result<Vec<_>>>()
                    .map_err(|_|PlanError::Unavailable)?;
                if result[4]==b'C'{Ok(Plan::FindCommon{wants:verified,haves})}
                else{Ok(Plan::Final{wants:verified,haves})}
            },
            _=>Err(PlanError::Unavailable),
        }
    }
}

impl NamedWire {
    pub fn advertise_receive(&self,snapshot:&Snapshot,stop:Instant,deletion:bool)->io::Result<Vec<u8>>{
        let verb=if deletion{"advertise-receive-delete"}else{"advertise-receive"};
        let (code,bytes)=self.call(verb,&snapshot.frame,&[],ADVERT_LIMIT,stop)?;
        let prefix=b"001f# service=git-receive-pack\n0000";
        if code!=0||!bytes.starts_with(prefix)||!bytes.ends_with(b"0000")||bytes.len()<=prefix.len()+4 {
            return Err(invalid());
        }
        Ok(bytes)
    }
    pub fn receive<'a>(&self,snap:&Snapshot,body:&'a [u8],stop:Instant,inaugural:bool,deletion:bool)->Result<Receive<'a>,PlanError>{
        let mut input=snap.frame.clone();
        input.extend_from_slice(body);
        let verb=if deletion{"plan-receive-delete"}else{"plan-receive"};
        let (code,out)=self.call(verb,&input,&[],100+192,stop).map_err(|_|PlanError::Unavailable)?;
        match code{
            0=>{},
            3=>return Err(PlanError::Unpublished),
            2|4=>return Err(PlanError::Malformed),
            _=>return Err(PlanError::Unavailable),
        }
        if out.len()<101||!out.starts_with(b"RNW1")||
            out[5]&1==0||out[5]&!7!=0{return Err(PlanError::Unavailable);}
        let n=u16::from_be_bytes([out[6],out[7]]) as usize;
        if !(1..=192).contains(&n)||out.len()!=100+n{return Err(PlanError::Unavailable);}
        let name=&out[8..8+n];
        // Rattle's grammar is authoritative; this independent check bounds
        // the branch before displaying it in fixed Git report-status bytes.
        if !name.split(|x|*x==b'/').all(|part|!part.is_empty()&&part.len()<=64&&part[0].is_ascii_alphanumeric()&&
                part.iter().all(|c|c.is_ascii_alphanumeric()||matches!(*c,b'-'|b'_'))){
            return Err(PlanError::Unavailable);
        }
        let branch=std::str::from_utf8(name).map_err(|_|PlanError::Unavailable)?.to_owned();
        if branch=="HEAD"{return Err(PlanError::Malformed);}
        let at=8+n;
        let delete=out[4]==b'D';
        let old=if out[4]==b'C'&&out[at..at+40]==[b'0';40] {None}
                else if out[4]==b'U'||(deletion&&delete){Some(oid(&out[at..at+40]).map_err(|_|PlanError::Unavailable)?)}
                else{return Err(PlanError::Unavailable)};
        if snap.effective.get(&branch).copied()!=old{return Err(PlanError::Unpublished);}
        let new=if delete&&out[at+40..at+80]==[b'0';40]{[0;20]}
                else{oid(&out[at+40..at+80]).map_err(|_|PlanError::Unavailable)?};
        if Some(new)==old{return Err(PlanError::Malformed);}
        let val=|i:usize|->usize{u32::from_be_bytes(out[i..i+4].try_into().expect("fixed RNR1 envelope")) as usize};
        let (offset,len,count)=(val(at+80),val(at+84),val(at+88));
        if !(8..=2052).contains(&offset)||len>push::MAX_PACK||body.len()!=offset+len||count>rv_kernel::ordinary_limits::GRAPH_OBJECTS||
            (delete&&(new!=[0;20]||old.is_none()||len!=0))||
            (old.is_none()&&count>0&&!inaugural&&!snap.effective.contains_key("main"))||(inaugural&&(!snap.effective.is_empty()||branch!="main"||old.is_some()||count==0))||(count==0&&!matches!(len,0|32))||(count>0&&len<32) {
            return Err(PlanError::Malformed);
        }
        Ok(Receive{branch,old,new,pack:&body[offset..],count,delete})
    }
}
