// SPDX-License-Identifier: MIT
// Rattle Rust dialect. Exact frozen public Forge .29 PAT-write domain policy.
// This process receives only typed ACL fields; no PAT, digest, path, or SQL input.
use std::io::{self,Read,Write};
use std::process::ExitCode;

const ACL:&[u8]=b"SELECT u.role,g.level FROM main.repositories r JOIN main.users u ON u.username=?1 LEFT JOIN main.repo_grants g ON g.slug=r.slug AND g.username=u.username WHERE r.slug=?2 LIMIT 2\0";
const PAT:&[u8]=b"SELECT digest,scope,created_at,expires_at FROM main.personal_tokens WHERE digest=?1 AND username=?2 AND slug=?3 LIMIT 2\0";

fn i64be(data:&[u8])->i64{
    let mut raw=[0u8;8];
    raw.copy_from_slice(data);
    i64::from_be_bytes(raw)
}

fn packet(input:&[u8])->Option<bool>{
    if input.len()<32 || &input[..4]!=b"RAP1"{return None;}
    let equal=input[4];
    let a=input[5] as usize;
    let b=input[6] as usize;
    let c=input[7] as usize;
    let end=8+a+b+c;
    if equal>1||a>16||b>16||c>8||end+24!=input.len(){return None;}
    let role=&input[8..8+a];
    let grant=&input[8+a..8+a+b];
    let scope=&input[8+a+b..end];
    let now=i64be(&input[end..end+8]);
    let created=i64be(&input[end+8..end+16]);
    let expires=i64be(&input[end+16..end+24]);
    if now<0{return None;}
    if !(grant.is_empty()||grant==b"viewer"||grant==b"contributor"){return None;}
    let authorized=if role==b"owner"{true}
        else if role==b"writer"{grant==b"contributor"}
        else if role==b"reader"{false}
        else if role.is_empty()&&grant.is_empty(){false}
        else{return None;};
    if scope.is_empty() {
        return if equal==0&&created==0&&expires==0{Some(false)}else{None};
    }
    if scope!=b"read"&&scope!=b"write"{return None;}
    Some(authorized&&scope==b"write"&&equal==1&&created<=now&&expires>now)
}

fn run()->io::Result<Option<bool>>{
    if std::env::args().nth(1).is_some(){return Ok(None);}
    let mut out=io::stdout();
    out.write_all(b"RAPQ1")?;
    out.write_all(&(ACL.len() as u16).to_be_bytes())?;
    out.write_all(&(PAT.len() as u16).to_be_bytes())?;
    out.write_all(ACL)?;
    out.write_all(PAT)?;
    out.flush()?;
    let mut raw=Vec::new();
    io::stdin().take(73).read_to_end(&mut raw)?;
    let result=packet(&raw);
    if let Some(ok)=result{
        out.write_all(b"RAPA1")?;
        out.write_all(&[if ok{1}else{0}])?;
        out.flush()?;
    }
    Ok(result)
}

fn main()->ExitCode{
    match run(){
        Ok(Some(_))=>ExitCode::SUCCESS,
        _=>ExitCode::from(2),
    }
}
