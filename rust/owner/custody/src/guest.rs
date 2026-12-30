use std::time::Instant;
const ACL:&[u8]=b"SELECT u.role,g.level FROM main.repositories r JOIN main.users u ON u.username=?1 LEFT JOIN main.repo_grants g ON g.slug=r.slug AND g.username=u.username WHERE r.slug=?2 LIMIT 2\0";
const PAT:&[u8]=b"SELECT digest,scope,created_at,expires_at FROM main.personal_tokens WHERE digest=?1 AND username=?2 AND slug=?3 LIMIT 2\0";

#[derive(Default)]
pub struct PolicyInput {
    pub role:Vec<u8>,
    pub grant:Vec<u8>,
    pub scope:Vec<u8>,
    pub matched:bool,
    pub now:i64,
    pub created:i64,
    pub expires:i64,
}


pub struct Worker{pub statements:[Vec<u8>;2],until:Instant}
impl Worker{
 pub fn connect(until:Instant)->Option<Self>{(Instant::now()<until).then(||Self{statements:[ACL.to_vec(),PAT.to_vec()],until})}
 pub fn decide(self,fields:&PolicyInput)->Option<bool>{self.permission(fields,true)}
 pub fn repository_permission(&self,f:&PolicyInput,write:bool)->Option<bool> {
  if Instant::now()>=self.until||f.now<0||!matches!(f.grant.as_slice(),b""|b"viewer"|b"contributor"){return None}
  Some(match f.role.as_slice(){
   b"owner"=>true,b"writer"=>if write{f.grant==b"contributor"}else{!f.grant.is_empty()},
   b"reader"=>!write&&!f.grant.is_empty(),b"" if f.grant.is_empty()=>false,_=>return None,
  })
 }
 pub fn permission(self,f:&PolicyInput,write:bool)->Option<bool> {
  let authorized=self.repository_permission(f,write)?;
  if f.scope.is_empty(){return (!f.matched&&f.created==0&&f.expires==0).then_some(false)}
  if !matches!(f.scope.as_slice(),b"read"|b"write"){return None}
  Some(authorized&&(!write||f.scope==b"write")&&f.matched&&f.created<=f.now&&f.expires>f.now)
 }
}
