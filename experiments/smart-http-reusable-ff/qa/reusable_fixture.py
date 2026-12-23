"""Real stock Git lifecycle for the sealed reusable master fixture and .29 ACL."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import base64
import contextlib
import http.client
import json
import os
import re
import secrets
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile

from reusable_stock import Stock,exercise,initial_fixture,comparable
from push_cases import seed

SLUG="push-demo"
EXPECT_STORE="18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283"
AUTH_MARK="Rattle Rust Smart Git synthetic auth v1 push-demo\n"
REPO_MARK="Rattle Rust Smart Git synthetic fixture v1 push-demo\n"
WRITER_MARK="Rattle reusable Git writer fixture v1\npush-demo\n"
CAS_MARK="Rattle synthetic branch publication v1\n"

def leaf(path,text):
    with path.open("x") as f:f.write(text)
    path.chmod(0o600)

def tmp_state(opts,root,Store):
    work,initial=initial_fixture(root)
    paths=root/"auth"
    st=Store(paths)
    passphrase=secrets.token_urlsafe(27)+" synthetic fixture"
    st.bootstrap("owner",passphrase)
    st.add_user("reader",passphrase,"reader")
    st.add_user("author-a",passphrase,"writer")
    st.add_user("author-b",passphrase,"writer")
    st.register_repo(SLUG)
    st.grant(SLUG,"reader","viewer")
    st.grant(SLUG,"author-a","contributor")
    st.grant(SLUG,"author-b","contributor")
    read_id,read=st.issue_pat("reader",SLUG,"read",1,"Temporary synthetic viewer")
    aid,a=st.issue_pat("author-a",SLUG,"write",1,"Temporary synthetic writer A")
    bid,b=st.issue_pat("author-b",SLUG,"write",1,"Temporary synthetic writer B")
    path=paths/"auth.sqlite3"
    meta=path.stat()
    leaf(paths/".rv-smart-auth-fixture",AUTH_MARK)
    leaf(paths/".rv-reusable-writer-auth",WRITER_MARK)
    repo=root/"fixture.git"
    repo.mkdir(mode=0o700)
    seedgit=Stock(root/"seed-git-home")
    seedgit.git(repo,"init","--bare","-q","-b","main")
    for d in (repo,repo/"refs",repo/"refs/heads",repo/"objects",repo/"objects/info",repo/"objects/pack"):
        d.chmod(0o700)
    (repo/"config").write_bytes(b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n")
    for name,content in {".rv-rust-host-fixture":REPO_MARK,".rv-ref-cas-fixture":CAS_MARK,
                         ".rv-reusable-writer":WRITER_MARK,".rv-reusable-bind-v1":f"{SLUG}\n{meta.st_dev}\n{meta.st_ino}\n",
                         ".rv-write-repo-lock":"",".rv-host-run-lock":""}.items():
        leaf(repo/name,content)
    (repo/".rv-writer-ledger").mkdir(mode=0o700)
    seed(work,repo,initial)
    assert not (repo/".rv-write-plan-v1").exists()
    return st,work,initial,repo,path,("reader",read),("author-a",a),("author-b",b),aid,bid

def bin_install(src,dst):
    shutil.copyfile(src,dst)
    dst.chmod(0o500)
    return dst

def artifacts(opts,root):
    stage=root/"programs";stage.mkdir(mode=0o700)
    arch="aarch64" if opts.outer or opts.emulator else "x86_64"
    spec={"guest":"rv-core.x86_64","upload-wire":"rv-upload-read.x86_64",
          "receive-wire":"rv-receive-plan.x86_64","indexpack":"rv-indexpack.x86_64",
          "packed-read":"rv-pack.x86_64","acl-adapter":"rv-forge-check-pat."+arch,
          "pat-policy":"rv-forge-pat-policy.x86_64","write-policy":"rv-forge-write-policy.x86_64"}
    result=[]
    for arg,source in spec.items():
        # The QA inner emulation stub checks these canonical names.
        final={"guest":"rv-core"}.get(arg,arg)
        result += ["--"+arg,str(bin_install(opts.vendor/(source+".verified"),stage/final))]
    if opts.emulator:
        result += ["--x86-emulator",str(bin_install(opts.emulator,stage/"qemu-x86_64"))]
    if opts.outer:
        result += ["--qa-aarch64-wrapper",str(bin_install(opts.outer,stage/"qemu-aarch64")),
                   "--qa-sysroot",str(opts.sysroot),
                   "--qa-policy-emulator",str(bin_install(opts.wrapper,stage/"qa-emulator"))]
    return result

def launch(opts,args,repo,db):
    command=[]
    if opts.outer:
        libs=opts.sysroot/"usr/lib/aarch64-linux-gnu"
        command=[str(opts.outer),str(libs/"ld-linux-aarch64.so.1"),"--library-path",str(libs)]
    command += [str(opts.host),"--fixture",str(repo),"--auth-db",str(db),"--slug",SLUG,
                "--port","0","--requests","128",*args]
    return subprocess.Popen(command,env={"PATH":os.environ["PATH"],"LC_ALL":"C"},
           stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)

@contextlib.contextmanager
def ready(opts,args,repo,db,*,killed=False):
    proc=launch(opts,args,repo,db)
    sent=False
    try:
        with selectors.DefaultSelector() as wait:
            wait.register(proc.stdout,selectors.EVENT_READ)
            assert wait.select(20),"no startup verdict"
        msg=proc.stdout.readline()
        assert msg.startswith(b"LISTEN 127.0.0.1:"),"ready failed (one reason in protected child diagnostics)"
        port=int(msg.decode().strip().rsplit(":",1)[1])
        sent=True
        yield port,f"http://127.0.0.1:{port}/git/{SLUG}.git"
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid,signal.SIGKILL if killed else signal.SIGTERM)
        stdout,stderr=proc.communicate(timeout=10)
        if sent:
            assert not stdout and not stderr,"unexpected output from passing fixture"

def must_fail_start(opts,args,repo,db):
    p=launch(opts,args,repo,db)
    try:
        stdout,stderr=p.communicate(timeout=20)
        assert p.returncode==1 and not stdout and stderr==b"Smart Git fixture refused or became unavailable.\n"
    finally:
        if p.poll() is None:
            os.killpg(p.pid,signal.SIGKILL)
            p.wait(timeout=10)

def proof_advert(port,pair,expected):
    c=http.client.HTTPConnection("127.0.0.1",port,timeout=20)
    try:
        h="Basic "+base64.b64encode((":".join(pair)).encode()).decode()
        c.request("GET",f"/git/{SLUG}.git/info/refs?service=git-upload-pack",headers={"Authorization":h})
        r=c.getresponse()
        b=r.read()
        assert r.status==200 and expected.encode() in b
    finally:
        c.close()

def main():
    ap=ArgumentParser(description=__doc__)
    for k in ("base","host","vendor"):
        ap.add_argument(k,type=Path)
    for k in ("outer","emulator","sysroot","wrapper","baseline"):
        ap.add_argument("--"+k,type=Path)
    o=ap.parse_args()
    for k,v in vars(o).items():
        if isinstance(v,Path):setattr(o,k,v.resolve(strict=True))
    assert not o.outer or all([o.emulator,o.sysroot,o.wrapper])
    assert sha256((o.base/"forge_auth.py").read_bytes()).hexdigest()==EXPECT_STORE
    sys.path.insert(0,str(o.base))
    from forge_auth import Store
    with tempfile.TemporaryDirectory(prefix="rv-reusable-smart-synthetic-") as temp:
        root=Path(temp).resolve()
        st,work,original,repo,db,r,a,b,aid,bid=tmp_state(o,root,Store)
        args=artifacts(o,root)
        with ready(o,args,repo,db,killed=True) as (port,url):
            # Independent competing listener cannot bind the same fixture.
            must_fail_start(o,args,repo,db)
            result=exercise(root,work,repo,url,r,a,b,lambda:st.revoke_pat("author-a",aid))
            latest=(repo/"refs/heads/main").read_text().strip()
        initial_ledger={x.name:sha256(x.read_bytes()).hexdigest() for x in (repo/".rv-writer-ledger").iterdir() if x.is_file()}
        assert initial_ledger and latest!=original
        with ready(o,args,repo,db) as (port,url):
            proof_advert(port,r,latest)
            git=Stock(root/"post-restart-client",secrets_to_hide=(r,a,b))
            assert git.git(root,"ls-remote","--refs",url,account=a,ok=False).returncode!=0
            assert git.git(root,"ls-remote","--refs",url,account=b).returncode==0
            assert git.rev(repo,"refs/heads/main")==latest
        assert initial_ledger=={x.name:sha256(x.read_bytes()).hexdigest() for x in (repo/".rv-writer-ledger").iterdir() if x.is_file()}
        # Even unrelated local modification to a valid existing object may
        # not be declared a writer publication. Never restore a foreign move.
        foreign=Stock(root/"external-operator")
        foreign.git(repo,"update-ref","refs/heads/main",original,latest)
        must_fail_start(o,args,repo,db)
        assert foreign.rev(repo,"refs/heads/main")==original
        comparison=comparable(result)
        if o.baseline:
            normal=json.loads(o.baseline.read_text())
            if "result" in normal: normal=normal["result"]
            assert comparison==comparable(normal)
        print(json.dumps({"stock":result,"compared_to_029":bool(o.baseline),
                          "host_killed_after_success_then_reconciled":True,
                          "untracked_external_ref_move_refuses_start":True,
                          "competing_listener_refused":True,"parallel_request_workers":4,
                          "preenrolled_new_oid":False,"distinct_ledger_files":len(initial_ledger),
                          "topology":"nested actual ARM64 QEMU" if o.outer else "local native"}))

if __name__=="__main__":main()
