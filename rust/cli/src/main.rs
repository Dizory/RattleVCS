// SPDX-License-Identifier: MIT
mod fs;
mod forge;
mod repo;
// Use only the compiled version. The CLI never reads the sidecar's status file.
#[allow(dead_code)]
#[path="../../release-check/status.rs"]
mod release_status;
use std::{env,ffi::{OsStr,OsString},io::{self,Read,Write},os::unix::ffi::OsStrExt,path::{Path,PathBuf},process::ExitCode};
use fs::{invalid,Dir};
use repo::{hex,parse_oid,Repo};

fn type_name(kind:u8)->io::Result<&'static str>{
    match kind{b'B'=>Ok("blob"),b'T'=>Ok("tree"),b'C'=>Ok("commit"),_=>Err(invalid("Unsupported type"))}
}
fn as_str(s:&OsStr)->io::Result<&str>{s.to_str().ok_or_else(||invalid("Invalid UTF-8 argument"))}

fn file_args(args: &[OsString]) -> io::Result<&[OsString]> {
    match args.strip_prefix(&[OsString::from("--")]) {
        Some(paths) => Ok(paths),
        None if args.iter().any(|a| a.as_bytes().starts_with(b"-")) =>
            Err(invalid("Use -- before paths beginning with '-'")),
        None => Ok(args),
    }
}

fn log(r: &Repo, args: &[OsString]) -> io::Result<()> {
    let mut args = args.iter();
    let mut oneline = false;
    let mut limit = None;
    let mut revision = None;
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        let arg = as_str(arg)?;
        match arg {
            "--oneline" => oneline = true,
            "-n" | "--max-count" => {
                let count = args.next().ok_or_else(|| invalid("Missing history count"))?;
                limit = Some(repo::history_count(as_str(count)?)?);
            }
            _ if arg.starts_with("--max-count=") => {
                limit = Some(repo::history_count(&arg["--max-count=".len()..])?);
            }
            _ if arg.starts_with('-') => return Err(invalid("Unknown log option")),
            _ => {
                if revision.replace(arg).is_some() {
                    return Err(invalid("Expected at most one start revision"));
                }
            }
        }
    }

    let items = r.log(revision, limit, args.as_slice())?;
    let mut out = io::stdout().lock();
    for (id, message) in items {
        let id = hex(&id);
        let message = String::from_utf8_lossy(&message);
        if oneline {
            let lines = message
                .lines()
                .map(|line| line.trim_end_matches(|c: char| c.is_ascii_whitespace()))
                .skip_while(|line| line.is_empty())
                .take_while(|line| !line.is_empty());
            let mut subject = String::new();
            for line in lines {
                if !subject.is_empty() {
                    subject.push(' ');
                }
                subject.push_str(line);
            }
            writeln!(out, "{} {subject}", &id[..7])?;
        } else {
            writeln!(out, "commit {id}\n{}", message.trim_end_matches('\n'))?;
        }
    }
    Ok(())
}

fn init_at(base:&Path,cmd:&str,args:&[OsString],bare_global:bool)->io::Result<()>{
    let mut at=0;let mut initial="main";let mut target=None;let mut end_flags=false;
    while let Some(a)=args.get(at){
        at+=1;
        if !end_flags && a=="--"{end_flags=true;continue}
        if !end_flags && (a=="-b" || a=="--initial-branch"){
            initial=as_str(args.get(at).ok_or_else(||invalid("Expected branch after option"))?)?;
            at+=1;continue
        }
        if !end_flags && a.as_bytes().starts_with(b"-"){return Err(invalid("Unknown init option"))}
        if target.replace(PathBuf::from(a)).is_some(){return Err(invalid("Only one init path is supported"))}
    }
    let bare=cmd=="init-bare"||bare_global;
    if let Some(target)=target{
        let full=if target.is_absolute(){target}else{base.join(target)};
        let name=full.file_name().ok_or_else(||invalid("Expected repository directory name"))?;
        let parent=full.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        repo::create_named(parent,name,bare,initial)?;
    }else if bare{
        return Err(invalid("An explicit new directory is required for a bare repository"))
    }else{repo::init(Dir::from_path(base)?,false,initial)?;}
    println!("Initialized empty RattleVCS repository");
    Ok(())
}

fn run()->io::Result<ExitCode>{
    let all:Vec<OsString>=env::args_os().skip(1).collect();
    let mut pos=0;let mut base=PathBuf::from(".");let mut bare=false;
    loop{
        match all.get(pos).and_then(|v|v.to_str()){
            Some("-C")=>{
                let p=PathBuf::from(all.get(pos+1).ok_or_else(||invalid("Missing directory after -C"))?);
                base=if p.is_absolute(){p}else{base.join(p)};pos+=2;
            },
            Some("--bare")=>{bare=true;pos+=1;},
            _=>break
        }
    }
    let cmd=all.get(pos).and_then(|s|s.to_str()).ok_or_else(||invalid("Usage: rv [-C DIR] [--bare] COMMAND"))?;
    let args=&all[pos+1..];
    if args.is_empty() {
        if cmd=="--version" {
            println!("rv {} (RattleVCS, native Rust)",release_status::installed().unwrap_or("dev"));
            return Ok(ExitCode::SUCCESS)
        }
        if matches!(cmd,"--help"|"-h"|"help") {
            println!("Usage: rv [-C DIR] [--bare] COMMAND

Commands:
  forge --help                  Use the authenticated remote Forge
  init [-b BRANCH] [DIR]          Initialize a local repository
  init-bare [-b BRANCH] DIR       Create a new bare repository
  seed-bare SRC BRANCH DEST       Seed a new private bare repo
  hash-object [-w] FILE           Get or write a Git blob ID
  cat-file (-p|-t|-s) OID         Inspect a Git object
  add [-f|--force] [--] PATH...    Stage files and directories recursively
  add (-A|--all) [-f|--force] [--] [PATH...]
                                  Stage additions, modifications and deletions
  add (-u|--update) [--] [PATH...] Stage tracked modifications and deletions
  check-ignore [-q|--quiet] [-z] [--no-index] [--] PATH...
                                  Check exact paths against local ignore rules
  grep [--cached] [-F] [-n] [-l|-c|-q] [-z] [-I] [-e] PATTERN [REV] [-- PATH...]
                                  Search case-sensitive fixed text
                                  Searches tracked worktree files by default
                                  Skips files with a NUL in their first 8000 bytes (-I)
                                  Exits 0 for matches, 1 for none, or 2 for errors
  ls-files [-s|--stage] [-z] [--] [PATH...]
                                  List cached files or their index entries
  ls-tree [-r] [-d] [-t] [-z] [-l|--long] [--name-only|--name-status] REV [--] [PATH...]
                                  List a commit or tree by exact paths
  restore --staged PATH...        Unstage files without changing the working tree
  diff [OPTIONS] [REV [REV]] [--] [PATH...]
                                  Compare the worktree, index or two commits
  commit -m MESSAGE               Commit the current index
  status [--short|-s|--porcelain[=v1]] [-z]
         [-uno|--untracked-files=no|normal|all]
                                  Show staged and worktree changes
  log [--oneline] [-n N] [REV] [-- PATH...]
                                  Show first-parent history
  show [OPTIONS] [REV] [--] [PATH...]
                                  Show a commit and its changes (default HEAD)
  show REV:PATH                   Print a file from a revision
  blame [-L START,END] [--line-porcelain] [REV] -- PATH
                                  Attribute committed lines along first-parent history
  blame PATH                      Attribute lines from HEAD
  rev-parse --verify REV          Print a verified commit ID
  branch [NAME|--show-current]    List or create a branch, or show the current one
  switch [--detach] TARGET        Switch a clean working tree
  switch -c NAME                  Create a branch at HEAD and switch to it
  checkout [--detach] TARGET      Alias for switch
  checkout -b NAME                Create a branch at HEAD and switch to it
  merge [--ff-only] BRANCH        Merge a branch conservatively
  pack-objects BRANCH             Write a complete pack to stdout
  index-pack                      Validate a pack from stdin and write IDX

Log accepts --max-count=N as an alias for -n N. Counts range from 0 to 10000.
Use -- before literal repository-relative files or directories to filter log.
The filter compares each commit with its first parent. The count limits matches.
REV accepts HEAD, a local branch, or a full lowercase commit ID, with optional ~N (first parents).

ls-tree also accepts a full tree ID, REV^{{tree}}, or REV:DIR.
Select exact paths or use DIR/ to list a directory's contents.
Use -r to recurse, -d for trees only, -t to include trees while descending,
-z for raw paths, and -l for blob sizes.

Diff options
  --staged, --cached              Compare the index with one revision (default HEAD)
  --name-only, --name-status, --numstat
                                  Select a summary format. Add -z for raw paths.
  --exit-code                     Exit 1 when there are changes
  --quiet                         Suppress output and exit 1 when there are changes
  --no-renames                    Show additions and deletions separately (default)

Diff compares the index with the worktree by default. One revision compares
that commit with tracked worktree files. Two revisions also work with --bare.
Use HEAD, a local branch, a full commit ID or a first-parent suffix such as HEAD~1.
Use REV -- to select a revision and -- PATH to select a literal path.
Diff errors exit 2.

Show options
  --name-only, --name-status, --numstat
                                  Select a summary format
  -s, --no-patch                  Show commit details only

Show compares a commit with its first parent. A root commit adds its files.
Use -- before exact paths.");
            return Ok(ExitCode::SUCCESS)
        }
    }
    if cmd=="forge"{return forge::run(args)}
    if cmd=="init"||cmd=="init-bare"{return init_at(&base,cmd,args,bare).map(|()| ExitCode::SUCCESS)}
    if cmd=="seed-bare" && (args.len()==3 || (args.len()==4 && args[3]=="--source-bare")){
        let branch=as_str(&args[1])?;
        let source=base.join(&args[0]);let destination=base.join(&args[2]);
        let id=repo::seed_bare(&source,args.len()==4,branch,&destination)?;
        println!("Seeded {branch} at {}; source unchanged",hex(&id));
        return Ok(ExitCode::SUCCESS)
    }
    if cmd=="index-pack" && args.is_empty(){
        let mut bytes=Vec::new();io::stdin().take((repo::CAP+21) as u64).read_to_end(&mut bytes)?;
        let idx=rv_kernel::pack_reader::index_packet(&bytes).ok_or_else(||invalid("Complete pack refused"))?;
        io::stdout().write_all(&idx)?;return Ok(ExitCode::SUCCESS)
    }
    if cmd == "diff" {
        return Ok(match run_diff(&base, bare, args) {
            Ok(false) => ExitCode::SUCCESS,
            Ok(true) => ExitCode::FAILURE,
            Err(e) => {
                eprintln!("rv: {e}");
                ExitCode::from(2)
            }
        });
    }
    let repo = Dir::from_path(&base).and_then(|dir| Repo::open(dir, bare));
    if cmd == "check-ignore" {
        let code = match repo.and_then(|r| r.check_ignore(args, io::stdout().lock())) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(e) => {
                eprintln!("rv: {e}");
                ExitCode::from(2)
            }
        };
        return Ok(code);
    }
    if cmd == "grep" {
        return Ok(match repo.and_then(|r| r.grep(args, io::stdout().lock())) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(e) => {
                eprintln!("rv: {e}");
                ExitCode::from(2)
            }
        });
    }
    let r=repo?;
    match cmd {
        "hash-object"=>{
            let mut write=false;let mut end_flags=false;let mut path=None;
            for a in args {
                if !end_flags && a=="--"{end_flags=true;continue}
                if !end_flags && a=="-w" && !write{write=true;continue}
                if !end_flags && a.as_bytes().starts_with(b"-"){return Err(invalid("Unknown hash-object option"))}
                if path.replace(a.as_os_str()).is_some(){return Err(invalid("Expected exactly one file to hash"))}
            }
            println!("{}",hex(&r.hash_file(path.ok_or_else(||invalid("Expected a file to hash"))?,write)?));
        },
        "cat-file" if args.len()==2=>{
            let (kind,body)=r.get(&parse_oid(args[1].as_bytes())?)?;
            let ty=type_name(kind)?;
            match as_str(&args[0])?{
                "type"|"-t"=>println!("{ty}"),
                "size"|"-s"=>println!("{}",body.len()),
                "pretty"|"-p"=>{
                    let mut out=io::stdout().lock();
                    if kind==b'T'{
                        for (mode,name,oid) in repo::tree_rows(&body)?{
                            let ty=if mode==0o40000{"tree"}else{"blob"};
                            write!(out,"{mode:o} {ty} {}\t",hex(&oid))?;
                            out.write_all(&name)?;out.write_all(b"\n")?;
                        }
                    }else{out.write_all(&body)?;}
                },
                _=>return Err(invalid("Expected cat-file type, pretty or size"))
            }
        },
        "add"=>r.add(args)?,
        "ls-files"=>r.ls_files(args,io::stdout().lock())?,
        "ls-tree" => io::stdout().lock().write_all(&r.ls_tree(args)?)?,
        "restore" => {
            let args = args.strip_prefix(&[OsString::from("--staged")])
                .ok_or_else(||invalid("Usage: rv restore --staged [--] PATH..."))?;
            r.restore_staged(file_args(args)?)?;
        }
        "commit" if args.len()==2 && (args[0]=="-m"||args[0]=="--message")=>{
            println!("{}",hex(&r.commit(as_str(&args[1])?)?));
        },
        "log" => log(&r, args)?,
        "show" => io::stdout().lock().write_all(&r.show(args)?)?,
        "blame" => io::stdout().lock().write_all(&r.blame(args)?)?,
        "rev-parse" if args.len() == 2 && args[0] == "--verify" => {
            println!("{}", hex(&r.verify_revision(as_str(&args[1])?)?));
        }
        "status"=>r.status(args,io::stdout().lock())?,
        "branch" if args.is_empty()=>{
            for (current,name) in r.branches()?{println!("{}{}",if current{"* "}else{"  "},name);}
        },
        "branch" if args.len()==1 && args[0]=="--show-current"=>{
            if let Some(name)=r.current_branch()?{println!("{name}");}
        },
        "branch" if args.len()==1=>r.new_branch(as_str(&args[0])?)?,
        "switch"|"checkout" if args.len()==2 && ((cmd=="switch" && args[0]=="-c") || (cmd=="checkout" && args[0]=="-b"))=>{
            let name=as_str(&args[1])?;
            r.create_and_switch(name)?;
            println!("Switched to a new branch '{name}'");
        },
        "switch"|"checkout" if args.len()==1 || (args.len()==2 && args[0]=="--detach")=>{
            let target=as_str(&args[args.len()-1])?;
            let detach=args.len()==2 || (cmd=="checkout" && parse_oid(target.as_bytes()).is_ok() && !r.has_branch(target)?);
            println!("{}",r.switch(target,detach,false,false)?);
        },
        "merge" if args.len()==1 || (args.len()==2 && args[0]=="--ff-only")=>{
            println!("{}",r.switch(as_str(&args[args.len()-1])?,false,true,args.len()==2)?);
        },
        "pack-objects" if args.len()==1=>io::stdout().write_all(&r.export(as_str(&args[0])?)?)?,
        _=>return Err(invalid("Unsupported command or arguments")),
    }
    Ok(ExitCode::SUCCESS)
}

fn main()->ExitCode{
    match run(){Ok(code)=>code,Err(e)=>{eprintln!("rv: {e}");ExitCode::FAILURE}}
}

fn run_diff(base: &Path, bare: bool, args: &[OsString]) -> io::Result<bool> {
    let repo = Repo::open(Dir::from_path(base)?, bare)?;
    let (output, differs_with_exit_code) = repo.diff(args)?;
    let mut stdout = io::stdout().lock();
    stdout.write_all(&output)?;
    stdout.flush()?;
    Ok(differs_with_exit_code)
}
