// SPDX-License-Identifier: MIT
//! Real stock Git as a test-only oracle on an isolated synthetic .29 layout.
#[path = "stock/commit.rs"]
mod commit;
#[path = "stock/compare.rs"]
mod compare;
#[path = "stock/file_history.rs"]
mod file_history;
#[path = "../../test_scratch.rs"]
mod dirs;
use rv_git::{json::{self,Field,Params},prepare_pr,prepare_read,PrMode,ReadError,ReadOp};
use std::{
    fs::{self,File,Permissions},
    os::unix::fs::{symlink,PermissionsExt},
    path::{Path,PathBuf},
    process::Command,
    time::{Duration,Instant},
};

const MARKER:&[u8]=b"rv-pure-rust-git-qa\n";
const CFG:&[u8]=b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n";
const SYMPTOM:&str="Передача Кам";
fn arg(k:&str,v:&str)->(String,Field){(k.to_owned(),Field::Text(v.to_owned()))}

fn git(path:&Path,args:&[&str])->String {
    // The test holds the repository stable between prepare and finish.
    // Avoid background maintenance racing the catalogue witnesses after push.
    // Explicit gc, repack and deliberate mutation tests still run unchanged.
    let output=Command::new("git").arg("-C").arg(path)
        .args(["-c","maintenance.auto=false","-c","receive.autogc=false","-c","gc.auto=0"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM","1").env("GIT_CONFIG_GLOBAL","/dev/null")
        .env("LC_ALL","C.UTF-8").output().expect("stock Git oracle available");
    assert!(output.status.success(),"{:?}: {}",args,String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

fn run(root:&Path, op:ReadOp, args:&Params)->String {
    let stop=Instant::now()+Duration::from_secs(8);
    let request=prepare_read(File::open(root).unwrap(),MARKER,op,args,stop).unwrap();
    request.finish(File::open(root).unwrap(),MARKER,stop,||true).unwrap()
}

fn value<'a>(rows:&'a Params,name:&str)->&'a str {
    match rows.iter().find(|row|row.0==name).map(|row|&row.1) {
        Some(Field::Text(value))=>value,
        _=>panic!("missing string {}",name),
    }
}

fn ordinary_fixture(root:&Path) -> (PathBuf,String,String) {
    let work=root.join("source");
    let bare=root.join("repo.git");
    fs::create_dir(&work).unwrap();
    fs::create_dir(&bare).unwrap();
    fs::set_permissions(&bare,Permissions::from_mode(0o700)).unwrap();
    git(&bare,&["init","--bare","--initial-branch=main","--object-format=sha1"]);
    fs::write(bare.join("config"),CFG).unwrap();
    fs::write(bare.join(".rv-forge-registration"),MARKER).unwrap();
    git(&work,&["init","--initial-branch=main","--object-format=sha1"]);
    git(&work,&["config","user.name","Git QA"]);
    git(&work,&["config","user.email","fixture@example.invalid"]);
    fs::create_dir(work.join("док")).unwrap();
    let relative="док/фреза.txt";
    fs::write(work.join(relative),format!("первая\n{}\n",SYMPTOM)).unwrap();
    fs::write(work.join("bin"),[0,1,2,3]).unwrap();
    fs::write(work.join("mixed.txt"),"alpha\r\nряд\rmark 1\rmark 2\r\n").unwrap();
    fs::write(work.join("packed-edge.txt"),edge_file('p')).unwrap();
    git(&work,&["add","-A"]);
    git(&work,&["commit","-qm","История Git"]);
    let first=git(&work,&["rev-parse","HEAD"]).trim().to_owned();
    fs::write(work.join(relative),format!("вторая\n{}\n",SYMPTOM)).unwrap();
    git(&work,&["commit","-qam","Новые данные"]);
    let remote=bare.to_str().unwrap();
    git(&work,&["push","-q",remote,"main",&format!("{first}:refs/heads/archive")]);
    git(&bare,&["gc","--aggressive","--prune=now"]);
    let packed=fs::read_to_string(bare.join("packed-refs")).unwrap();
    assert!(packed.contains("refs/heads/archive"));
    assert!(fs::read_dir(bare.join("objects/pack")).unwrap().any(|e|e.unwrap().path().extension().is_some_and(|s|s=="pack")));
    fs::write(work.join("loose.txt"),"loose object\n").unwrap();
    fs::write(work.join("loose-edge.txt"),edge_file('l')).unwrap();
    git(&work,&["add","loose.txt","loose-edge.txt"]);
    git(&work,&["commit","-qm","Loose addition"]);
    git(&work,&["push","-q",remote,"main",&format!("{first}:refs/heads/feature/cam")]);
    assert!(bare.join("refs/heads/feature/cam").is_file());
    let tip=git(&bare,&["rev-parse","main"]).trim().to_owned();
    assert_ne!(tip,first);
    git(&bare,&["fsck","--strict","--full"]);
    (bare,tip,first)
}

fn edge_file(ch:char)->String {
    let tail="\npreview-edge\n";
    ch.to_string().repeat(128 * 1024 - tail.len()) + tail
}

#[test]
fn legacy_029_git_oracle_and_custody() {
    // Runner allocates its own uniquely-named scratch root before starting;
    // no live or externally supplied repository is inspected/written.
    let parent=std::env::var("RV_GIT_QA_EMPTY_ROOT").expect("fresh synthetic root required");
    let root=Path::new(&parent);
    assert!(root.file_name().unwrap().to_string_lossy().starts_with("rv-pure-git-qa."));
    assert!(root.is_absolute()&&root.read_dir().unwrap().next().is_none());
    let (repo,tip,first)=ordinary_fixture(root);
    let literal="док/фреза.txt";
    let p=run(&repo,ReadOp::Branches,&vec![]);
    for (name,id) in [("main",&tip),("archive",&first),("feature/cam",&first)] {
        assert!(p.contains(&format!("\"{name}\":\"{id}\"")));
    }
    for (branch,id) in [("main",&tip),("archive",&first)] {
        let args=vec![arg("branch",branch),arg("section","file"),arg("path",literal),arg("expected_tip",id)];
        let actual=run(&repo,ReadOp::Browse,&args);
        let parsed=json::params(actual.as_bytes()).unwrap();
        assert_eq!(value(&parsed,"text"),git(&repo,&["show",&format!("{branch}:{literal}")]));
        assert_eq!(value(&parsed,"tip"),id);
    }
    let p=run(&repo,ReadOp::Browse,&vec![arg("section","history")]);
    for oid in git(&repo,&["rev-list","--first-parent","main"]).lines() {
        assert!(p.contains(oid));
    }
    assert!(p.contains("История Git"));
    let p=run(&repo,ReadOp::Browse,&vec![arg("section","file"),arg("path","loose.txt")]);
    assert_eq!(value(&json::params(p.as_bytes()).unwrap(),"text"),"loose object\n");
    let p=run(&repo,ReadOp::Search,&vec![arg("query",SYMPTOM),arg("branch","main"),arg("expected_tip",&tip)]);
    assert!(p.contains(literal)&&p.contains(SYMPTOM)&&p.contains("\"line\":2"));
    let stop=Instant::now()+Duration::from_secs(4);
    let search=|mode:&str,query:&str,oid:&str|{
        let args=vec![arg("query",query),arg("branch","main"),arg("expected_tip",oid),arg("mode",mode)];
        prepare_read(File::open(&repo).unwrap(),MARKER,ReadOp::Search,&args,stop)
    };
    let opened=||File::open(&repo).unwrap();
    for (name,ch) in [("packed-edge.txt",'p'),("loose-edge.txt",'l')] {
        let body=run(&repo,ReadOp::Browse,&vec![arg("section","file"),arg("path",name)]);
        let expected=git(&repo,&["show",&format!("main:{name}")]);
        assert!(expected==edge_file(ch));
        let mut quoted=String::new();
        json::escape(&mut quoted,&expected);
        assert!(body.contains(&format!("\"text\":{quoted},\"binary\":false,\"preview_limited\":false")));
    }
    let near_limit=search("content","preview-edge",&tip).unwrap()
        .finish_search(opened(),MARKER,stop,||true).unwrap();
    assert_eq!(near_limit.hits.len(),2);
    assert_eq!(near_limit.oversized,0);
    assert!(near_limit.hits.iter().all(|h|h.location.as_ref().unwrap().line==2));
    let mixed=vec![arg("query","mark"),arg("branch","main"),arg("expected_tip",&tip)];
    let wire=run(&repo,ReadOp::Search,&mixed);
    assert!(wire.contains("\"line\":2") && wire.matches("\"snippet\":").count()==1);
    let page=prepare_read(opened(),MARKER,ReadOp::SearchPage,&mixed,stop).unwrap()
        .finish_search(opened(),MARKER,stop,||true).unwrap();
    let hits:Vec<_>=page.hits.iter().map(|h|{
        let m=h.location.as_ref().unwrap();
        (m.line,m.snippet.as_str(),m.start,m.end)
    }).collect();
    assert_eq!(hits,[(3,"mark 1",0,4),(4,"mark 2",0,4)]);
    let report=search("content","Кам",&tip).unwrap().finish_search(opened(),MARKER,stop,||true).unwrap();
    assert_eq!(report.binary,1);
    assert_eq!(report.stop,None);
    assert_eq!(report.hits.len(),1);
    assert_eq!(report.hits[0].path,literal);
    let loc=report.hits[0].location.as_ref().unwrap();
    assert_eq!((loc.line,loc.start,loc.end),(2,9,12));
    assert_eq!(loc.snippet,SYMPTOM);
    let by_name=search("path","фреза",&tip).unwrap().finish_search(opened(),MARKER,stop,||true).unwrap();
    assert_eq!(by_name.text_files,0);
    assert_eq!(by_name.hits[0].path,literal);
    assert!(by_name.hits[0].location.is_none());
    assert!(matches!(search("content",SYMPTOM,&first),Err(ReadError::Stale)));
    let private=||search("content",SYMPTOM,&tip).unwrap();
    assert!(matches!(private().finish_search(opened(),MARKER,stop,||false),Err(ReadError::Denied)));
    assert!(matches!(private().finish_search(opened(),b"other-registration",stop,||true),Err(ReadError::Denied)));
    let refs=prepare_read(opened(),MARKER,ReadOp::Branches,&vec![],stop).unwrap();
    assert!(matches!(refs.finish_search(opened(),MARKER,stop,||true),Err(ReadError::Invalid)));
    // Writer profile additionally requires private fan-out dirs. The same
    // stock-created fixture now uses those exact .29 owner-only modes.
    for entry in fs::read_dir(repo.join("objects")).unwrap(){
        let path=entry.unwrap().path();
        if path.file_name().unwrap().len()==2 && path.is_dir(){
            fs::set_permissions(path,Permissions::from_mode(0o700)).unwrap();
        }
    }
    let fresh=||File::open(&repo).unwrap();
    let proof=prepare_pr(fresh(),MARKER,"main","archive",&tip,&first,PrMode::FastForward,stop).unwrap();
    assert_eq!(proof.recheck(fresh(),MARKER,stop),Ok(()));
    assert_eq!(proof.recheck(fresh(),b"other-registration",stop),Err(ReadError::Denied));
    assert!(matches!(prepare_pr(fresh(),MARKER,"archive","main",&first,&tip,PrMode::FastForward,stop),Err(ReadError::Invalid)));
    assert!(prepare_pr(fresh(),MARKER,"archive","main",&first,&tip,PrMode::Open,stop).is_ok());
    assert!(matches!(prepare_pr(fresh(),MARKER,"main","archive",&first,&tip,PrMode::Open,stop),Err(ReadError::Stale)));
    let oid=git(&repo,&["rev-parse","main:loose.txt"]).trim().to_owned();
    let loose=repo.join("objects").join(&oid[..2]).join(&oid[2..]);
    let bytes=fs::read(&loose).unwrap();
    fs::remove_file(&loose).unwrap();
    fs::write(&loose,&bytes).unwrap();
    assert_eq!(proof.recheck(fresh(),MARKER,stop),Err(ReadError::Stale));
    let proof=prepare_pr(fresh(),MARKER,"main","archive",&tip,&first,PrMode::Open,stop).unwrap();
    git(&repo,&["update-ref","refs/heads/main",&first,&tip]);
    assert_eq!(proof.recheck(fresh(),MARKER,stop),Err(ReadError::Stale));
    git(&repo,&["update-ref","refs/heads/main",&tip,&first]);
    let start=||prepare_read(File::open(&repo).unwrap(),MARKER,ReadOp::Branches,&vec![],stop).unwrap();
    assert_eq!(start().finish(File::open(&repo).unwrap(),MARKER,stop,||false),Err(ReadError::Denied));
    assert_eq!(start().finish(File::open(&repo).unwrap(),b"wrong-registration",stop,||true),Err(ReadError::Denied));
    let old=start();
    git(&repo,&["update-ref","refs/heads/main",&first,&tip]);
    assert_eq!(old.finish(File::open(&repo).unwrap(),MARKER,stop,||true),Err(ReadError::Stale));
    git(&repo,&["update-ref","refs/heads/main",&tip,&first]);
    let target=repo.join("refs/heads/symlink");
    symlink("main",&target).unwrap();
    assert!(prepare_read(File::open(&repo).unwrap(),MARKER,ReadOp::Branches,&vec![],stop).is_err());
    fs::remove_file(target).unwrap();
    git(&repo,&["fsck","--strict","--full"]);
}
