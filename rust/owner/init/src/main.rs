// SPDX-License-Identifier: MIT
//! Create a NEW, private, schema-6 Forge and Git LFS pair atomically under one
//! private parent. Never adopt a nonempty directory. No subprocess/network.
mod seed;
use std::{ffi::{c_char,c_int,c_void,CString},fs::{self,File,OpenOptions,DirBuilder},io::{self,Read,Write,IsTerminal},os::fd::AsRawFd,os::unix::fs::{MetadataExt,OpenOptionsExt,DirBuilderExt},path::{Path,PathBuf},process::ExitCode,ptr};
type DbPtr=*mut c_void;
unsafe extern "C"{
 fn geteuid()->u32;fn getegid()->u32;fn umask(mask:u32)->u32;fn renameat2(old:i32,a:*const c_char,new:i32,b:*const c_char,flags:u32)->i32;
 fn RAND_bytes(buf:*mut u8,len:c_int)->c_int;fn SHA256(data:*const u8,len:usize,out:*mut u8)->*mut u8;
 fn PKCS5_PBKDF2_HMAC(pass:*const u8,len:i32,salt:*const u8,n:i32,it:i32,md:*const c_void,len_out:i32,out:*mut u8)->i32;fn EVP_sha256()->*const c_void;fn OPENSSL_cleanse(ptr:*mut c_void,n:usize);
 fn sqlite3_open_v2(path:*const c_char,out:*mut DbPtr,flags:i32,vfs:*const c_char)->i32;fn sqlite3_exec(db:DbPtr,q:*const c_char,cb:*mut c_void,arg:*mut c_void,err:*mut *mut c_char)->i32;fn sqlite3_close(db:DbPtr)->i32;fn sqlite3_prepare_v2(db:DbPtr,q:*const c_char,n:i32,out:*mut DbPtr,tail:*mut *const c_char)->i32;
 fn sqlite3_bind_text(s:DbPtr,idx:i32,v:*const c_char,n:i32,d:Option<extern "C" fn(*mut c_void)>)->i32;fn sqlite3_bind_blob(s:DbPtr,idx:i32,v:*const c_void,n:i32,d:Option<extern "C" fn(*mut c_void)>)->i32;fn sqlite3_step(s:DbPtr)->i32;fn sqlite3_finalize(s:DbPtr)->i32;
}
fn bad()->io::Error{io::Error::other("initialization refused")}
fn valid(v:bool)->io::Result<()>{if v{Ok(())}else{Err(bad())}}
fn hex(x:&[u8])->String{x.iter().map(|v|format!("{v:02x}")).collect()}
fn random<const N:usize>()->io::Result<[u8;N]>{let mut a=[0;N];valid(unsafe{RAND_bytes(a.as_mut_ptr(),N as i32)}==1)?;Ok(a)}
fn sha(b:&[u8])->io::Result<[u8;32]>{let mut h=[0;32];valid(!unsafe{SHA256(b.as_ptr(),b.len(),h.as_mut_ptr())}.is_null())?;Ok(h)}
struct Secret(Vec<u8>);impl Drop for Secret{fn drop(&mut self){unsafe{OPENSSL_cleanse(self.0.as_mut_ptr().cast(),self.0.len())}}}
fn password()->io::Result<Secret>{valid(!io::stdin().is_terminal())?;let mut s=Secret(Vec::with_capacity(514));io::stdin().lock().take(515).read_to_end(&mut s.0)?;
 if s.0.last()==Some(&b'\n'){s.0.pop();}valid(s.0.len()<=512)?;let v=std::str::from_utf8(&s.0).map_err(|_|bad())?;
 valid(v.chars().count()>=12&&!v.bytes().any(|b|b<32||b==127)&&!(v.len()==47&&v.starts_with("rvp_")&&v[4..].bytes().all(|b|b.is_ascii_alphanumeric()||b"_-".contains(&b))))?;Ok(s)}
fn dir(p:&Path)->io::Result<()>{DirBuilder::new().mode(0o700).create(p)}
fn sync(p:&Path)->io::Result<()>{File::open(p)?.sync_all()}
fn put(p:&Path,b:&[u8],mode:u32)->io::Result<()>{let mut f=OpenOptions::new().create_new(true).write(true).mode(mode).open(p)?;f.write_all(b)?;f.sync_all()}
fn slug(v:&str)->bool{let s=v.as_bytes();!s.is_empty()&&s.len()<=63&&!v.starts_with('-')&&!v.ends_with('-')&&s.iter().all(|&b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')}
fn username(v:&str)->bool{let s=v.as_bytes();!s.is_empty()&&s.len()<=32&&s[0].is_ascii_lowercase()&&s.iter().all(|&b|b.is_ascii_lowercase()||b.is_ascii_digit()||b"._-".contains(&b))}
struct Db(DbPtr);impl Drop for Db{fn drop(&mut self){if !self.0.is_null(){unsafe{sqlite3_close(self.0)};}}}
struct St(DbPtr);impl Drop for St{fn drop(&mut self){if !self.0.is_null(){unsafe{sqlite3_finalize(self.0)};}}}
impl Db{fn sql(&self,q:&str)->io::Result<()>{let c=CString::new(q).map_err(|_|bad())?;valid(unsafe{sqlite3_exec(self.0,c.as_ptr(),ptr::null_mut(),ptr::null_mut(),ptr::null_mut())}==0)}
fn insert(&self,q:&str,txt:&str,vals:&[&[u8]])->io::Result<()>{let c=CString::new(q).map_err(|_|bad())?;let mut st=St(ptr::null_mut());valid(unsafe{sqlite3_prepare_v2(self.0,c.as_ptr(),-1,&mut st.0,ptr::null_mut())}==0)?;
 valid(unsafe{sqlite3_bind_text(st.0,1,txt.as_ptr().cast(),txt.len() as i32,None)}==0)?;
 for(i,v)in vals.iter().enumerate(){valid(unsafe{sqlite3_bind_blob(st.0,i as i32+2,v.as_ptr().cast(),v.len() as i32,None)}==0)?}
 valid(unsafe{sqlite3_step(st.0)}==101)?;let code=unsafe{sqlite3_finalize(st.0)};st.0=ptr::null_mut();valid(code==0)}}
fn database(path:&Path,user:&str,repo:&str,salt:&[u8;16],digest:&[u8;32])->io::Result<()>{
 put(path,&[],0o600)?;let p=CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_|bad())?;let mut db=Db(ptr::null_mut());
 valid(unsafe{sqlite3_open_v2(p.as_ptr(),&mut db.0,2|0x01000000,ptr::null())}==0)?;
 db.sql("PRAGMA foreign_keys=ON;PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;PRAGMA trusted_schema=OFF;")?;
 db.sql(include_str!("../../custody/src/schema6-public029.sql"))?;
 db.sql("BEGIN IMMEDIATE")?;db.insert("INSERT INTO users(username,role,salt,password_digest) VALUES(?1,'owner',?2,?3)",user,&[salt,digest])?;
 db.insert("INSERT INTO repositories(slug) VALUES(?1)",repo,&[])?;db.sql("COMMIT")?;
 let code=unsafe{sqlite3_close(db.0)};valid(code==0)?;db.0=ptr::null_mut();sync(path)
}
fn run()->io::Result<()>{
 let mut a:Vec<_>=std::env::args().skip(1).collect();let readme=a.first().is_some_and(|x|x=="--with-readme");if readme{a.remove(0);}if a.as_slice()==["--help"]{println!("rv-instance-init [--with-readme] NEW_ABSOLUTE_DIRECTORY INSTANCE_ID OWNER FIRST_REPOSITORY\nRead the new owner's UTF-8 password from a private file or pipe on stdin. Creates forge/ and lfs/ only if the destination does not exist.");return Ok(())}
 valid(a.len()==4&&a[1].len()<=128&&!a[1].is_empty()&&a[1].bytes().all(|x|x.is_ascii_graphic()||x==b' ')&&username(&a[2])&&slug(&a[3]))?;
 let p=PathBuf::from(&a[0]);let parent=p.parent().ok_or_else(bad)?;let name=p.file_name().and_then(|n|n.to_str()).ok_or_else(bad)?;
 valid(p.is_absolute()&&slug(name)&&parent.canonicalize()?==parent&&parent.join(name).as_os_str()==p.as_os_str())?;
 let par=File::open(parent)?;let pre=par.metadata()?;valid(pre.is_dir()&&pre.mode()&0o7777==0o700&&pre.uid()==unsafe{geteuid()}&&pre.gid()==unsafe{getegid()}&&pre.uid()!=0)?;
 valid(fs::symlink_metadata(&p).is_err_and(|e|e.kind()==io::ErrorKind::NotFound))?;
 let pass=password()?;let salt=random::<16>()?;let mut digest=Secret(vec![0;32]);let md=unsafe{EVP_sha256()};valid(!md.is_null())?;valid(unsafe{PKCS5_PBKDF2_HMAC(pass.0.as_ptr(),pass.0.len() as i32,salt.as_ptr(),16,600_000,md,32,digest.0.as_mut_ptr())}==1)?;drop(pass);
 unsafe{umask(0o077)};let tmp_name=format!(".rv-new-{}",hex(&random::<16>()?));let staged=parent.join(&tmp_name);dir(&staged)?;
 let f=staged.join("forge");let aroot=f.join("auth");let repos=f.join("repos");let r=repos.join(format!("{}.git",a[3]));let l=staged.join("lfs");let store=l.join("store");
 for q in [&f,&aroot,&repos,&r,&l,&store]{dir(q)?}
 let sub=["objects","objects/info","objects/pack","refs","refs/heads","refs/tags"];for n in sub{dir(&r.join(n))?}
 let mark=format!("RattleVCS Forge v1\n{}\n",hex(&sha(a[1].as_bytes())?));let origin=b"fresh-v027\n";let nonce=format!("{}\n",hex(&random::<32>()?));
 put(&r.join("HEAD"),b"ref: refs/heads/main\n",0o600)?;put(&r.join("config"),b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n",0o600)?;
 put(&r.join(".rv-forge-registration"),format!("{}:{}",a[3],hex(&random::<32>()?)).as_bytes(),0o600)?;
 for(k,v)in [(".rv-forge.lock",&b""[..]),(".rv-forge-v1",mark.as_bytes()),(".rv-v011-source",&origin[..]),(".rv-forge-schema6",b"RattleVCS Forge: witnessed PR merge outbox v6\n"),(".rv-v027-copy-receipt",b"RattleVCS Forge 0.27 fresh; no rollback source\n")]{put(&f.join(k),v,0o600)?}
 if readme{seed::create(&r,&a[3])?}
 put(&aroot.join(".rv-lfs-instance-v1"),nonce.as_bytes(),0o600)?;
 database(&aroot.join("auth.sqlite3"),&a[2],&a[3],&salt,digest.0.as_slice().try_into().map_err(|_|bad())?)?;
 let mut bind=Vec::new();for b in [mark.as_bytes(),b"\0",origin,b"\0",nonce.as_bytes()]{bind.extend_from_slice(b)}
 put(&l.join(".rv-lfs-binding-v1"),format!("RattleVCS Forge LFS binding v1\n{}\n",hex(&sha(&bind)?)).as_bytes(),0o600)?;
 dir(&store.join("staging"))?;dir(&store.join("repos"))?;put(&store.join(".rv-lfs-writer.lock"),b"",0o600)?;
 put(&store.join(".rv-lfs-object-store-v1"),b"RattleVCS Forge: private per-repository LFS objects v1\n",0o400)?;
 for n in sub.into_iter().rev(){sync(&r.join(n))?};for q in [&r,&repos,&aroot,&f,&store.join("staging"),&store.join("repos"),&store,&l,&staged]{sync(q)?}
 let pm=fs::symlink_metadata(parent)?;valid((pre.dev(),pre.ino())==(pm.dev(),pm.ino()))?;
 let t=CString::new(tmp_name).unwrap();let n=CString::new(name).unwrap();if unsafe{renameat2(par.as_raw_fd(),t.as_ptr(),par.as_raw_fd(),n.as_ptr(),1)}!=0{return Err(bad())}par.sync_all()?;
 println!("Created new private Forge + LFS (schema 6). No server has been started.");Ok(())
}
fn main()->ExitCode{match run(){Ok(())=>ExitCode::SUCCESS,Err(_)=>{eprintln!("Initialization refused. Existing destinations are never adopted or overwritten. A private staging directory may remain after an interrupted new initialization.");ExitCode::FAILURE}}}
