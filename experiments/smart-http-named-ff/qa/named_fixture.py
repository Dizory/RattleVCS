"""Independent stock .29 vector and supplemental packed/nested scope on localhost."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import base64,contextlib,json,os,secrets,selectors,shutil,signal,subprocess,sys,tempfile

from push_cases import generate,seed,git,BINARY
from named_stock_cases import run as named_run

SLUG="push-demo"
EXPECT_STORE="18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283"
AUTH_MARK="Rattle Rust Smart Git synthetic auth v1 push-demo\n"
REPO_MARK="Rattle Rust Smart Git synthetic named fixture v2 push-demo\n"
WRITER_MARK="Rattle reusable named Git writer fixture v1\npush-demo\n"

def leaf(path,text):
    with path.open("x") as f:f.write(text)
    path.chmod(0o600)

def state(root,work,initial,Store,*,packed=False):
    dir=root/"auth"
    st=Store(dir)
    pw=secrets.token_urlsafe(28)+" fixture only"
    st.bootstrap("owner",pw)
    st.add_user("reader",pw,"reader")
    st.add_user("writer",pw,"writer")
    st.register_repo(SLUG)
    st.register_repo("unrelated")
    st.grant(SLUG,"reader","viewer")
    st.grant(SLUG,"writer","contributor")
    st.grant("unrelated","writer","contributor")
    _,a=st.issue_pat("reader",SLUG,"read",1,"Temporary fixture user")
    wid,b=st.issue_pat("writer",SLUG,"write",1,"Temporary fixture writer")
    _,wrong=st.issue_pat("writer","unrelated","write",1,"Second fixture deny")
    db=dir/"auth.sqlite3";m=db.stat()
    leaf(dir/".rv-smart-auth-fixture",AUTH_MARK)
    leaf(dir/".rv-reusable-branches-auth",WRITER_MARK)
    repo=root/(SLUG+".git")
    repo.mkdir(mode=0o700)
    git(repo,"init","--bare","-q","-b","main")
    for d in (repo,repo/"refs",repo/"refs/heads",repo/"refs/tags",repo/"objects",repo/"objects/info",repo/"objects/pack"):
        d.chmod(0o700)
    (repo/"config").write_bytes(b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n")
    for n,data in {".rv-rust-host-fixture":REPO_MARK,".rv-reusable-branches":WRITER_MARK,
                   ".rv-reusable-branches-bind":f"{SLUG}\n{m.st_dev}\n{m.st_ino}\n",
                   ".rv-write-repo-lock":"",".rv-host-run-lock":""}.items():
        leaf(repo/n,data)
    (repo/".rv-named-writer-ledger").mkdir(mode=0o700)
    seed(work,repo,initial)
    if packed:
        git(repo,"update-ref","refs/heads/packed-side",initial)
        git(repo,"pack-refs","--all","--prune")
        assert (repo/"packed-refs").is_file() and not (repo/"refs/heads/packed-side").exists()
    return st,repo,db,("reader",a),("writer",b),("writer",wrong),wid

def write_bin(src,dst):
    shutil.copyfile(src,dst)
    dst.chmod(0o500)
    return dst

def install(o,root):
    dest=root/"programs";dest.mkdir(mode=0o700)
    arch="aarch64" if o.outer or o.emulator else "x86_64"
    artifacts={"guest":("rv-core.x86_64","rv-core"),
               "named-wire":("rv-named-refs.x86_64","rv-named-refs"),
               "branch-policy":("rv-branch-policy.x86_64","branch-policy"),
               "indexpack":("rv-indexpack.x86_64","rv-indexpack"),
               "packed-read":("rv-pack.x86_64","rv-pack"),
               "acl-adapter":("rv-forge-check-pat."+arch,"acl-adapter"),
               "pat-policy":("rv-forge-pat-policy.x86_64","pat-policy"),
               "write-policy":("rv-forge-write-policy.x86_64","write-policy")}
    result=[]
    for option,(artifact,leafname) in artifacts.items():
        result.extend(["--"+option,str(write_bin(o.vendor/(artifact+".verified"),dest/leafname))])
    if o.emulator:
        result.extend(["--x86-emulator",str(write_bin(o.emulator,dest/"qemu-x86_64"))])
    if o.outer:
        result.extend(["--qa-aarch64-wrapper",str(write_bin(o.outer,dest/"qemu-aarch64")),
                       "--qa-policy-emulator",str(write_bin(o.wrapper,dest/"qa-emulator")),"--qa-sysroot",str(o.sysroot)])
    return result

def launch(o,args,repo,db):
    cmd=[]
    if o.outer:
        libs=o.sysroot/"usr/lib/aarch64-linux-gnu"
        cmd=[str(o.outer),str(libs/"ld-linux-aarch64.so.1"),"--library-path",str(libs)]
    cmd.extend([str(o.host),"--fixture",str(repo),"--auth-db",str(db),"--port","0","--slug",SLUG,"--requests","90",*args])
    return subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
      env={"PATH":os.environ["PATH"],"LC_ALL":"C"},start_new_session=True)

@contextlib.contextmanager
def ready(o,args,repo,db,*,hard_stop=False):
    p=launch(o,args,repo,db);started=False
    try:
        with selectors.DefaultSelector() as wait:
            wait.register(p.stdout,selectors.EVENT_READ)
            assert wait.select(25),"stage readiness deadline"
        line=p.stdout.readline()
        assert line.startswith(b"LISTEN 127.0.0.1:"),"not a supported named fixture startup"
        port=int(line.rsplit(b":",1)[1])
        started=True
        yield f"http://127.0.0.1:{port}/git/{SLUG}.git"
    finally:
        if p.poll() is None:os.killpg(p.pid,signal.SIGKILL if hard_stop else signal.SIGTERM)
        stdout,stderr=p.communicate(timeout=8)
        if started: assert not stdout and not stderr,"unexpected named host diagnostics"

def no_start(o,args,repo,db):
    child=launch(o,args,repo,db)
    try:
        out,err=child.communicate(timeout=25)
        assert child.returncode==1 and not out and err==b"Smart Git fixture refused or became unavailable.\n"
    finally:
        if child.poll() is None:os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=8)

def auth(pair):
    h=base64.b64encode((":".join(pair)).encode()).decode()
    return {"GIT_CONFIG_COUNT":"1","GIT_CONFIG_KEY_0":"http.extraHeader","GIT_CONFIG_VALUE_0":"Authorization: Basic "+h}

def snap(repo):
    return dict(line.split(" ",1) for line in git(repo,"for-each-ref","--format=%(refname:strip=2) %(objectname)","refs/heads").stdout.decode().splitlines())

def ledger(repo):
    return {p.name:(p.stat().st_ino,sha256(p.read_bytes()).hexdigest()) for p in
            (repo/".rv-named-writer-ledger").iterdir() if p.is_file()}

def main():
    p=ArgumentParser(description=__doc__)
    for name in ("base","host","vendor"):p.add_argument(name,type=Path)
    for name in ("outer","emulator","sysroot","wrapper","baseline"):p.add_argument("--"+name,type=Path)
    o=p.parse_args()
    for k,v in vars(o).items():
        if isinstance(v,Path):setattr(o,k,v.resolve(strict=True))
    assert not o.outer or all([o.emulator,o.sysroot,o.wrapper])
    assert sha256((o.base/"forge_auth.py").read_bytes()).hexdigest()==EXPECT_STORE
    sys.path.insert(0,str(o.base))
    from forge_auth import Store
    extras={}
    with tempfile.TemporaryDirectory(prefix="rv-stock-named-http-") as temp:
        top=Path(temp).resolve()
        root=top/"named";root.mkdir(mode=0o700)
        w,tips=generate(root);old,new,div,last=tips
        st,repo,db,read,write,wrong,wid=state(root,w,old,Store)
        args=install(o,root)
        with ready(o,args,repo,db,hard_stop=True) as url:
            no_start(o,args,repo,db)
            assert git(w,"push",url,new+":refs/heads/unpublished/create",env=auth(write),ok=False).returncode!=0
            assert snap(repo)=={"main":old} and not ledger(repo)
            assert git(repo,"cat-file","-e",new,ok=False).returncode!=0
            extras["new_named_branch_cannot_create_from_unpublished_oid_or_stage_pack"]=True
            assert git(w,"push",url,new+":refs/heads/main",env=auth(write),ok=False).returncode!=0
            assert snap(repo)=={"main":old}
            extras["ordinary_main_remains_read_only_even_for_write_PAT"]=True
            seen=named_run(w,repo,url,tips,read,write,wrong,lambda:st.revoke_pat("writer",wid))
        previous=snap(repo);receipts=ledger(repo)
        assert len(receipts)==8
        with ready(o,args,repo,db) as url:
            out=git(w,"ls-remote","--heads",url,env=auth(read)).stdout.decode()
            assert all(f"{v}\trefs/heads/{k}\n" in out for k,v in previous.items())
        assert ledger(repo)==receipts and snap(repo)==previous
        extras["killed_server_restarts_without_losing_named_witnesses"]=True

        root=top/"packed";root.mkdir(mode=0o700)
        w,tips=generate(root);old,new,div,last=tips
        st,repo,db,read,write,wrong,wid=state(root,w,old,Store,packed=True)
        args=install(o,root)
        packed=(repo/"packed-refs").read_bytes(); stamp=(repo/"packed-refs").stat()
        with ready(o,args,repo,db) as url:
            assert git(w,"push",url,new+":refs/heads/packed-side",env=auth(write),ok=False).returncode==0
            assert snap(repo)=={"main":old,"packed-side":new} and (repo/"refs/heads/packed-side").is_file()
            assert (repo/"packed-refs").read_bytes()==packed and (repo/"packed-refs").stat().st_ino==stamp.st_ino
            git(w,"clone","-q","--branch","packed-side",url,str(root/"packed-consumer"),env=auth(read))
            assert (root/"packed-consumer"/"model.bin").read_bytes()==BINARY
            git(root/"packed-consumer","fsck","--strict","--full")
        with ready(o,args,repo,db) as url:
            assert new.encode() in git(w,"ls-remote","--heads",url,env=auth(read)).stdout
        extras["packed_flat_update_creates_verified_loose_shadow_old_packed_inode_unchanged"]=True

        root=top/"reachable";root.mkdir(mode=0o700)
        w,tips=generate(root);old,new,div,last=tips
        st,repo,db,read,write,wrong,wid=state(root,w,new,Store)
        args=install(o,root)
        with ready(o,args,repo,db) as url:
            assert snap(repo)=={"main":new}
            git(w,"push",url,old+":refs/heads/reachable/ancestor",env=auth(write))
            assert snap(repo)=={"main":new,"reachable/ancestor":old}
        extras["create_from_verified_ancestor_that_was_not_advertised_as_a_tip"]=True
    if o.baseline:
        baseline=json.loads(o.baseline.read_text())
        assert all(baseline[k]==seen[k] for k in seen)
    print(json.dumps({"stock_reference":seen,"checks":len(seen["passed"]),"baseline_matched":bool(o.baseline),
                      **extras,"topology":"nested GNU ARM64" if o.outer else "native Linux"}))

if __name__=="__main__":main()
