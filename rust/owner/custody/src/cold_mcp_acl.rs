// SPDX-License-Identifier: MIT
//! Explicit independent read grants under a typed paired/COPY-born roster receipt.
use crate::{Admission,Anchor,Db,PublishGate,ReadGate,RosterMember,RosterSelector,core,files::{self,bad,Id,Stamp},finish,now,open_guard,sha256,ROW,DONE};
use crate::pr_sql::{self as sql,PrAudience,PrPrincipal};
use std::{fs::{File,Permissions},io::{self,Write},ffi::{c_char,CString},
          os::{fd::{AsRawFd,FromRawFd},unix::fs::{MetadataExt,PermissionsExt}},path::{Path,PathBuf},
          sync::Arc,time::Instant};

const ENROLL:&str="enrollment";
const ACTIVE:&str="bound";
const MAGIC:&str="RATTLE-COPY-BORN-MCP-READ-V1";
const ROSTER:&str="RATTLE-COLD-REGISTRY-MCP-READ-V2";
const CATALOGUE:&str="RATTLE-COLD-SERVICE-READ-CATALOGUE-V1";
const REST:&str="RATTLE-OWNER-SCOPED-DUAL-AUDIENCE-V3";
pub const API_SUPPORTED:i64=1|2|4|16|32|64|128|256;
pub const API_WRITE:i64=4|16|64|256;
const SCOPED:&str="RATTLE-OWNER-SCOPED-MCP-V2";
pub const OWNER_WRITE:i64=4|16|64|256;
const OWNER_READ:i64=1|2|32|128;
const MANIFEST:usize=256;
const AUTH:&[u8]=b"SELECT c.expires_at FROM main.agent_credentials c
 JOIN main.repositories r ON r.slug=c.slug JOIN main.users u ON u.username=c.issuer
 AND u.session_revision=c.issuer_revision AND u.role='owner'
 WHERE c.slug=?1 AND c.id=?2 AND c.audience='forge-mcp' AND c.scope_mask=?5
 AND c.generation=?3 AND c.issued_at<=?4 AND c.expires_at>?4\0";

extern "C"{
 fn openat(dir:i32,path:*const c_char,flags:i32,...)->i32;
 fn linkat(src:i32,source:*const c_char,out:i32,leaf:*const c_char,flags:i32)->i32;
 fn sqlite3_bind_int64(stmt:crate::St,i:i32,value:i64)->i32;
}
fn leaf(d:&File,name:&str,mid:u64,cap:usize)->io::Result<(Vec<u8>,Stamp)>{
 let f=files::at(d,name,files::RD)?;
 let m=files::owned(&f,false,mid)?;
 if m.mode()&0o7777!=0o400||m.gid()!=d.metadata()?.gid(){return Err(bad());}
 files::content(&f,cap,mid)
}
fn remember(d:&File,mid:u64,marker:&[u8])->io::Result<()>{
 let fd=unsafe{openat(d.as_raw_fd(),b".\0".as_ptr().cast(),0o20000000|files::DIRECTORY|files::WR|files::CLOEXEC,0o600)};
 if fd<0{return Err(io::Error::last_os_error());}
 let mut f=unsafe{File::from_raw_fd(fd)};
 let m=f.metadata()?;
 if files::mount(&f)?!=mid||!m.is_file()||m.nlink()!=0||m.mode()&0o7777!=0o600
    ||m.uid()!=d.metadata()?.uid()||m.gid()!=d.metadata()?.gid(){return Err(bad());}
 f.write_all(marker)?;
 f.set_permissions(Permissions::from_mode(0o400))?;
 f.sync_all()?;
 let refname=CString::new(format!("/proc/self/fd/{}",f.as_raw_fd())).map_err(|_|bad())?;
 if unsafe{linkat(-100,refname.as_ptr(),d.as_raw_fd(),b"bound\0".as_ptr().cast(),0x400)}!=0{
  return Err(io::Error::last_os_error());
 }
 let (actual,stamp)=leaf(d,ACTIVE,mid,marker.len())?;
 if actual!=marker||stamp.0!=Id::of(&f.metadata()?){return Err(bad());}
 d.sync_all()
}
pub struct ColdMcpTrust{anchor:File,path:PathBuf,root:Id,mid:u64,names:Vec<String>,catalogue:u8}
impl ColdMcpTrust{
 pub fn open(path:&Path,registry:&Path,allowed:&[String])->io::Result<Self>{
  Self::open_for(path,registry,allowed,0)
 }
 pub fn open_catalogue(path:&Path,registry:&Path,allowed:&[String])->io::Result<Self>{
  Self::open_for(path,registry,allowed,1)
 }
 pub fn open_scoped(path:&Path,registry:&Path,allowed:&[String])->io::Result<Self>{
  Self::open_for(path,registry,allowed,2)
 }
 pub fn open_rest(path:&Path,registry:&Path,allowed:&[String])->io::Result<Self>{
  Self::open_for(path,registry,allowed,3)
 }
 fn open_for(path:&Path,registry:&Path,allowed:&[String],catalogue:u8)->io::Result<Self>{
  if path.parent()!=registry.parent()||path==registry||path.starts_with(registry){return Err(bad());}
  let anchor=files::bare_dir(path)?;
  let mid=files::mount(&anchor)?;
  let root=files::inode(&anchor,true,mid)?;
  let names=files::list(&anchor,8)?;
  if names.is_empty()||names.iter().any(|s|!allowed.contains(s)){return Err(bad());}
  Ok(Self{anchor,path:path.to_owned(),root,mid,names,catalogue})
 }
 pub fn enrolled_path(&self,slug:&str)->io::Result<Option<PathBuf>>{
  self.verify()?;
  if !self.names.iter().any(|n|n==slug){return Ok(None);}
  files::directory(&self.anchor,slug,self.mid)?;
  Ok(Some(self.path.join(slug)))
 }
 fn verify(&self)->io::Result<()>{
  let dir=files::bare_dir(&self.path)?;
  if files::inode(&dir,true,self.mid)?!=self.root||files::list(&self.anchor,8)?!=self.names{return Err(bad());}
  Ok(())
 }
}

#[derive(Debug)]
pub enum ColdError{Denied,Unavailable}
struct Grant{mask:i64,credential:String,generation:i64}
fn grant(scope:&str,id:&str,generation:&str)->io::Result<Grant>{
 let mask=match scope{"repo.read"=>1,"issue.read"=>32,"discussion.read"=>2,_=>return Err(bad())};
 if id.len()!=22||!id.bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b)){return Err(bad());}
 let v=generation.parse::<i64>().ok().filter(|g|(0..=i64::from(i32::MAX)).contains(g)&&g.to_string()==generation).ok_or_else(bad)?;
 Ok(Grant{mask,credential:id.to_owned(),generation:v})
}
fn grants(data:&[u8],reg:&[u8],selector:RosterSelector)->io::Result<(bool,Vec<Grant>)>{
 let text=std::str::from_utf8(data).map_err(|_|bad())?.strip_suffix('\n').ok_or_else(bad)?;
 let fields=text.split('\n').collect::<Vec<_>>();
 if fields.len()==4&&fields[0]==MAGIC&&fields[1].as_bytes()==reg&&selector.member==RosterMember::CopyBorn{
  return Ok((false,vec![grant("repo.read",fields[2],fields[3])?]));
 }
 if !(4..=6).contains(&fields.len())||fields[0]!=ROSTER||fields[1]!=selector.member.tag()||fields[2].as_bytes()!=reg{return Err(bad());}
 let mut out:Vec<Grant>=Vec::new();
 for row in &fields[3..]{
  let [scope,id,generation]=row.split(' ').collect::<Vec<_>>().as_slice().try_into().map_err(|_|bad())?;
  let g=grant(scope,id,generation)?;
  if out.iter().any(|x|x.mask==g.mask||x.credential==g.credential){return Err(bad());}
  out.push(g);
 }
 Ok((true,out))
}
pub struct ColdRead{
 trust:Arc<ColdMcpTrust>,dir:File,id:Id,en:Stamp,marker:Stamp,binding:Vec<u8>,
 selection:RosterSelector,grants:Vec<Grant>,owner_scopes:i64,api_scopes:i64,
}
impl ColdRead{
 pub fn open(claim:&Admission,gate:&PublishGate<'_>,trust:Arc<ColdMcpTrust>,until:Instant)->io::Result<Option<Self>>{
  trust.verify()?;
  if !trust.names.iter().any(|s|s==claim.slug()){return Ok(None);}
  let selection=claim.roster_boot_selector(gate)?;
  let dir=files::directory(&trust.anchor,claim.slug(),trust.mid)?;
  let id=files::inode(&dir,true,trust.mid)?;
  let (data,en)=leaf(&dir,ENROLL,trust.mid,MANIFEST)?;
  let (v2,grants,owner_scopes,api_scopes)=if trust.catalogue!=0{
   let settings=std::str::from_utf8(&data).map_err(|_|bad())?.strip_suffix('\n').ok_or_else(bad)?.split('\n').collect::<Vec<_>>();
      if settings.len()!=if trust.catalogue==3{5}else{4}{return Err(bad());}
   if settings[1]!=selection.member.tag()||settings[2].as_bytes()!=claim.registration(){return Err(bad());}
   let scope_bits=|line:&str,prefix:&str,max:i64|->io::Result<i64>{
    let number=line.strip_prefix(prefix).ok_or_else(bad)?;
    number.parse::<i64>().ok().filter(|v|*v>=0&&v&!max==0&&v.to_string()==number).ok_or_else(bad)
   };
   let policy=match trust.catalogue{
    1 if settings[0]==CATALOGUE&&settings[3]=="forge-mcp repo.read"=>1,
    2 if settings[0]==SCOPED=>scope_bits(settings[3],"forge-mcp ",OWNER_READ|OWNER_WRITE)?,
    3 if settings[0]==REST=>scope_bits(settings[3],"forge-mcp ",OWNER_READ|OWNER_WRITE)?,
    _=>return Err(bad()),
   };
   let api=if trust.catalogue==3{scope_bits(settings[4],"forge-api ",API_SUPPORTED)?}else{0};
   if policy|api==0{return Err(bad());}
   (false,Vec::new(),policy,api)
  }else{
   let (v,g)=grants(&data,claim.registration(),selection)?;
   (v,g,0,0)
  };
  let mut binding=if trust.catalogue==3{b"RCC3".to_vec()}else if trust.catalogue==2{b"RCC2".to_vec()}else if owner_scopes==1{b"RCC1".to_vec()}else if v2{b"RCB2".to_vec()}else{b"RCB1".to_vec()};
  binding.extend_from_slice(&selection.digest);
  binding.extend_from_slice(&sha256(&data).ok_or_else(bad)?.0);
  binding.extend_from_slice(&trust.root.0.to_be_bytes());binding.extend_from_slice(&trust.root.1.to_be_bytes());
  binding.extend_from_slice(&id.0.to_be_bytes());binding.extend_from_slice(&id.1.to_be_bytes());
  if files::optional(&dir,ACTIVE)?.is_none(){
   if files::list(&dir,1)?!=[ENROLL]{return Err(bad());}
   let anchor=Anchor::open(claim.auth_path()?.to_owned()).ok_or_else(bad)?;
   let db=open_guard(&anchor,false).ok_or_else(bad)?;
   db.signed_id().ok_or_else(bad)?;
   let clock=now().ok_or_else(bad)?;
   for grant in &grants{
    let q=db.query(AUTH).ok_or_else(bad)?;
    q.bind_text(1,claim.slug().as_bytes()).ok_or_else(bad)?;
    q.bind_text(2,grant.credential.as_bytes()).ok_or_else(bad)?;
    for (i,val) in [(3,grant.generation),(4,clock),(5,grant.mask)]{
     crate::ok(unsafe{sqlite3_bind_int64(q.p,i,val)}).ok_or_else(bad)?;
    }
    if q.step()!=ROW||q.integer(0).filter(|&expiry|expiry>clock).is_none()||q.step()!=DONE{return Err(bad());}
    q.finish().ok_or_else(bad)?;
   }
   db.signed_id().ok_or_else(bad)?;
   core::time(until)?;gate.verify(claim)?;
   remember(&dir,trust.mid,&binding)?;
   finish(&anchor,db).ok_or_else(bad)?;
  }
  let (bytes,marker)=leaf(&dir,ACTIVE,trust.mid,100)?;
  if bytes!=binding||files::list(&dir,2)?!=[ACTIVE,ENROLL]{return Err(bad());}
  dir.sync_all()?;
  gate.verify(claim)?;
  Ok(Some(Self{trust,dir,id,en,marker,binding,selection,grants,owner_scopes,api_scopes}))
 }
 pub fn owner_scopes(&self)->i64{self.owner_scopes}
 pub fn api_scopes(&self)->i64{self.api_scopes}
 pub fn member(&self)->RosterMember{self.selection.member}
 pub fn check(&self,claim:&Admission,gate:&ReadGate<'_>,token:&[u8],until:Instant)->Result<PrPrincipal,ColdError>{
  self.guard(claim,gate,token,until,|_,_|Ok(())).map(|x|x.0)
 }
 pub(super) fn guard<T>(&self,claim:&Admission,gate:&ReadGate<'_>,token:&[u8],until:Instant,run:impl FnOnce(&Db,&PrPrincipal)->Result<T,ColdError>)
 ->Result<(PrPrincipal,T),ColdError>{
  self.guard_for(claim,gate,token,until,PrAudience::Mcp,run)
 }
 pub fn check_api(&self,claim:&Admission,gate:&ReadGate<'_>,token:&[u8],until:Instant)->Result<PrPrincipal,ColdError>{
  self.guard_for(claim,gate,token,until,PrAudience::Api,|_,_|Ok(())).map(|x|x.0)
 }
 pub(super) fn guard_for<T>(&self,claim:&Admission,gate:&ReadGate<'_>,token:&[u8],until:Instant,audience:PrAudience,
                  run:impl FnOnce(&Db,&PrPrincipal)->Result<T,ColdError>)->Result<(PrPrincipal,T),ColdError>{
  use ColdError::*;
  let error=|_:io::Error|Unavailable;
  self.trust.verify().map_err(error)?;
  let selected=files::directory(&self.trust.anchor,claim.slug(),self.trust.mid).map_err(error)?;
  if files::inode(&selected,true,self.trust.mid).map_err(error)?!=self.id||
     files::list(&self.dir,2).map_err(error)?!=[ACTIVE,ENROLL]||
     leaf(&self.dir,ENROLL,self.trust.mid,MANIFEST).map_err(error)?.1!=self.en||
     leaf(&self.dir,ACTIVE,self.trust.mid,100).map_err(error)?!=(self.binding.clone(),self.marker)||
     claim.roster_read_selector(gate).map_err(error)?!=self.selection{return Err(Unavailable);}
  let anchor=Anchor::open(claim.auth_path().map_err(error)?.to_owned()).ok_or(Unavailable)?;
  let db=open_guard(&anchor,false).ok_or(Unavailable)?;
  db.signed_id().ok_or(Unavailable)?;
  let api=audience==PrAudience::Api;
  let mask=if api{self.api_scopes}else if self.owner_scopes!=0{self.owner_scopes&OWNER_READ}else{1|2|32};
  if mask==0{return Err(Denied);}
  let p=sql::agent(&db,claim.slug(),token,audience,mask).ok_or(Unavailable)?
     .filter(|p|if api||self.owner_scopes!=0{p.mask>0&&p.mask.count_ones()==1&&mask&p.mask==p.mask}
              else{self.grants.iter().any(|g|p.mask==g.mask&&p.id==g.credential&&p.generation==g.generation)}).ok_or(Denied)?;
  core::time(until).map_err(error)?;
  let value=run(&db,&p)?;
  db.signed_id().ok_or(Unavailable)?;
  finish(&anchor,db).ok_or(Unavailable)?;
  core::time(until).map_err(error)?;
  if claim.roster_read_selector(gate).map_err(error)?!=self.selection{return Err(Unavailable);}
  Ok((p,value))
 }
}
