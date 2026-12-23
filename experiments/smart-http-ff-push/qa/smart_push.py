"""Stock push verification; no network other than an ephemeral localhost port."""
import argparse
import base64
import contextlib
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import hashlib
import json
import os
import platform
from pathlib import Path
import secrets
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile

from common import PASSWORD_HASH,bin_install,fetch,pkt
from push_cases import BINARY,git,generate,seed,run_cases

TAG="push-demo"
ADVERT=f"/git/{TAG}.git/info/refs?service=git-receive-pack"
RECEIVE=f"/git/{TAG}.git/git-receive-pack"
TYPE="application/x-git-receive-pack-request"

def temp_store(root,Store):
    directory=root/"auth"
    store=Store(directory)
    (directory/".rv-smart-auth-fixture").write_text(f"Rattle Rust Smart Git synthetic auth v1 {TAG}\n")
    (directory/".rv-smart-auth-fixture").chmod(0o600)
    password=secrets.token_urlsafe(27)+" local password"
    store.bootstrap("owner",password)
    store.add_user("reader",password,"reader")
    store.add_user("writer",password,"writer")
    store.register_repo(TAG)
    store.register_repo("unrelated")
    store.grant(TAG,"reader","viewer")
    store.grant(TAG,"writer","contributor")
    _,read=store.issue_pat("reader",TAG,"read",1,"Disposable read")
    write_id,write=store.issue_pat("writer",TAG,"write",1,"Disposable write")
    _,other=store.issue_pat("owner","unrelated","write",1,"Disposable second repo")
    return store,("reader",read),("writer",write),write_id,("owner",other)

def make_repo(root,w,old,new):
    repo=root/"fixture.git"
    repo.mkdir(mode=0o700)
    git(repo,"init","--bare","--initial-branch=main")
    for d in [repo,repo/"refs",repo/"refs/heads"]:d.chmod(0o700)
    (repo/"config").write_bytes(b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n")
    (repo/".rv-rust-host-fixture").write_text(f"Rattle Rust Smart Git synthetic fixture v1 {TAG}\n")
    (repo/".rv-ref-cas-fixture").write_text("Rattle synthetic branch publication v1\n")
    (repo/".rv-write-fence-fixture").write_text("Rattle synthetic single-repo write fence v1\n")
    (repo/".rv-write-plan-v1").write_text(f"{old}\n{new}\n")
    (repo/".rv-write-repo-lock").touch(mode=0o600)
    seed(w,repo,old)
    return repo

def paths(vendor,outer):
    arch="aarch64" if outer or platform.machine()=="aarch64" else "x86_64"
    names={
        "guest":"rv-core.x86_64",
        "upload-wire":"rv-upload-read.x86_64",
        "receive-wire":"rv-receive-plan.x86_64",
        "indexpack":"rv-indexpack.x86_64",
        "packed-read":"rv-pack.x86_64",
        "acl-adapter":"rv-forge-check-pat."+arch,
        "pat-policy":"rv-forge-pat-policy.x86_64",
        "write-policy":"rv-forge-write-policy.x86_64",
    }
    return {k:vendor/(v+".verified") for k,v in names.items()}

def tok(pair):
    return "Basic "+base64.b64encode((":".join(pair)).encode()).decode("ascii")

def env(pair):
    return {"GIT_CONFIG_COUNT":"1","GIT_CONFIG_KEY_0":"http.extraHeader","GIT_CONFIG_VALUE_0":"Authorization: "+tok(pair)}

@contextlib.contextmanager
def ready(opts,root,repo,old):
    argv=[]
    if opts.outer:
        # Explicit GNU loader and library search root for this *outer* ARM
        # host. qemu -L itself maps a literal open("/") to SDK root, which is
        # incorrect for the real dirfd anchor exercised in this test.
        libs=opts.sysroot/"usr/lib/aarch64-linux-gnu"
        argv += [str(opts.outer),str(libs/"ld-linux-aarch64.so.1"),"--library-path",str(libs)]
    argv += [str(opts.host),"--fixture",str(repo),"--auth-db",str(root/"auth/auth.sqlite3"),
             "--slug",TAG,"--expected-tip",old,"--port","0","--requests","64"]
    for arg,source in paths(opts.vendor,opts.outer).items():
        p=bin_install(source,root,arg)
        # The QA shell-free outer policy shim whitelists these exact leaves.
        argv += ["--"+arg,str(p)]
    if opts.emulator:
        argv += ["--x86-emulator",str(bin_install(opts.emulator,root,"qemu-x86_64"))]
    if opts.outer:
        argv += ["--qa-aarch64-wrapper",str(bin_install(opts.outer,root,"qemu-aarch64")),
                 "--qa-sysroot",str(opts.sysroot)]
    if opts.policy_emulator:
        argv += ["--qa-policy-emulator",str(bin_install(opts.policy_emulator,root,"qa-policy-emulator"))]
    secure={"PATH":os.environ["PATH"],"LC_ALL":"C"}
    proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          start_new_session=True,env=secure)
    try:
        with selectors.DefaultSelector() as wait:
            wait.register(proc.stdout,selectors.EVENT_READ)
            assert wait.select(10),"listener unavailable"
        msg=proc.stdout.readline()
        assert msg.startswith(b"LISTEN 127.0.0.1:"),"invalid fixture startup"
        port=int(msg.decode().strip().rsplit(":",1)[1])
        yield port,f"http://127.0.0.1:{port}/git/{TAG}.git"
        assert proc.poll() is None
    finally:
        if proc.poll() is None:os.killpg(proc.pid,signal.SIGTERM)
        stdout,stderr=proc.communicate(timeout=8)
        assert not stdout and not stderr,"unexpected output was suppressed by test"

def objects(repo,ids):
    return {oid:(repo/"objects"/oid[:2]/oid[2:]).is_file() for oid in ids}

def packet(old,new,pack,ref="refs/heads/main"):
    return pkt(f"{old} {new} {ref}\0 report-status object-format=sha1".encode())+b"0000"+pack

def one_pack(w,old,new,*,extra=None):
    source=f"{new}\n^{old}\n"
    if extra:source+=extra+"\n"
    return git(w,"pack-objects","--stdout","--revs",b=source.encode()).stdout

def ref(repo):
    return git(repo,"rev-parse","refs/heads/main").stdout.decode().strip()

def auth_status(port,pair,body=None):
    if body is None:
        return fetch(port,credentials=tok(pair),route=ADVERT)
    return fetch(port,credentials=tok(pair),route=RECEIVE,method="POST",ctype=TYPE,body=body)

def in_root(top,which):
    p=top/which;p.mkdir(mode=0o700);return p

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for field in ("base","host","vendor"):
        p.add_argument(field,type=Path)
    for field in ("outer","emulator","sysroot","policy-emulator"):
        p.add_argument("--"+field,type=Path)
    opts=p.parse_args()
    for k,v in vars(opts).items():
        if isinstance(v,Path):setattr(opts,k,v.resolve(strict=True))
    assert hashlib.sha256((opts.base/"forge_auth.py").read_bytes()).hexdigest()==PASSWORD_HASH
    sys.path.insert(0,str(opts.base))
    from forge_auth import Store
    with tempfile.TemporaryDirectory(prefix="rv-smart-stock-push-") as directory:
        top=Path(directory).resolve()
        w,tips=generate(top)
        old,new,divergent,third=tips
        root=in_root(top,"golden")
        repo=make_repo(root,w,old,new)
        st,reader,writer,write_id,foreign=temp_store(root,Store)
        with ready(opts,root,repo,old) as (port,url):
            assert auth_status(port,foreign)[0]==401
            clone=top/"stock-before-update"
            git(w,"clone","-q",url,str(clone),env=env(reader))
            assert git(clone,"rev-parse","HEAD").stdout.decode().strip()==old
            assert not (clone/"model.bin").exists()
            golden=run_cases(w,repo,url,tips,reader,writer,lambda:st.revoke_pat("writer",write_id))
            git(clone,"fetch","origin",env=env(reader))
            git(clone,"checkout","--detach","origin/main")
            assert (clone/"model.bin").read_bytes()==BINARY
            git(clone,"fsck","--strict","--full")
        assert (repo/".rv-write-intent-v1").is_file() and not (repo/"refs/heads/main.lock").exists()
        assert ref(repo)==new

        # Pre-enroll a divergent positive framing on purpose: then denial
        # cannot be only caused by one-shot plan mismatch.
        root=in_root(top,"divergent")
        repo=make_repo(root,w,new,divergent)
        st,reader,writer,write_id,foreign=temp_store(root,Store)
        with ready(opts,root,repo,new) as (port,url):
            assert not git(w,"push",url,"+"+divergent+":refs/heads/main",env=env(writer),ok=False).returncode==0
            assert ref(repo)==new and not objects(repo,[divergent])[divergent]
            assert not (repo/".rv-write-intent-v1").exists()

        # Full objects from stock Git only, including an ordinary unrelated
        # commit for the exact closure test. No crafted decompression input.
        root=in_root(top,"explicit")
        repo=make_repo(root,w,old,new)
        st,reader,writer,write_id,foreign=temp_store(root,Store)
        pack=one_pack(w,old,new)
        with ready(opts,root,repo,old) as (port,url):
            assert auth_status(port,writer)[0]==200
            for args in [(old,"0"*40,pack),(old,new,pack,"refs/heads/side"),
                         (divergent,new,pack),(old,new,one_pack(w,old,new,extra=divergent))]:
                status,header,data=auth_status(port,writer,packet(*args))
                assert status==200 and b"ng refs/heads/main update refused" in data and b"ok refs/heads/main" not in data
                assert ref(repo)==old and not objects(repo,[new,divergent])[new]
            assert not (repo/".rv-write-intent-v1").exists()
            st.grant(TAG,"writer","none")
            assert auth_status(port,writer,packet(old,new,pack))[0]==401
            assert ref(repo)==old and not objects(repo,[new])[new]

        # Stale actual ref after advertisement: write the externally moved
        # good objects with stock Git, then use the previously advertised pin.
        root=in_root(top,"stale")
        repo=make_repo(root,w,old,new)
        st,reader,writer,write_id,foreign=temp_store(root,Store)
        with ready(opts,root,repo,old) as (port,url):
            assert auth_status(port,writer)[0]==200
            for line in git(w,"rev-list","--objects",divergent).stdout.decode().splitlines():
                oid=line.split(" ",1)[0]
                path=Path("objects")/oid[:2]/oid[2:]
                (repo/path).parent.mkdir(mode=0o700,exist_ok=True)
                if not (repo/path).exists():shutil.copyfile(w/".git"/path,repo/path)
            git(repo,"update-ref","refs/heads/main",divergent,old)
            assert auth_status(port,writer,packet(old,new,pack))[0]==409
            assert ref(repo)==divergent and not (repo/".rv-write-intent-v1").exists()

        root=in_root(top,"concurrent")
        repo=make_repo(root,w,old,new)
        st,reader,writer,write_id,foreign=temp_store(root,Store)
        _,owner_pat=st.issue_pat("owner",TAG,"write",1,"Disposable independent writer")
        assert not (repo/".rv-write-intent-v1").exists()
        with ready(opts,root,repo,old) as (port,url):
            barrier=Barrier(2)
            def client(pair):
                barrier.wait(timeout=3)
                result=git(w,"push","--porcelain",url,new+":refs/heads/main",env=env(pair),ok=False)
                if result.returncode:return "stale_or_refused"
                rows=[row for row in result.stdout.splitlines() if b"\t" in row]
                assert len(rows)==1
                return "up_to_date" if rows[0].startswith(b"=\t") else "published"
            with ThreadPoolExecutor(max_workers=2) as pool:
                done=[pool.submit(client,p) for p in [writer,("owner",owner_pat)]]
                outcomes=sorted(f.result(timeout=30) for f in done)
            assert outcomes.count("published")==1 and ref(repo)==new and not (repo/"refs/heads/main.lock").exists()
            receipt=repo/".rv-write-intent-v1"
            initial=receipt.stat()
            contents=receipt.read_bytes()
            git(w,"push","--porcelain",url,new+":refs/heads/main",env=env(writer))
            assert (receipt.stat().st_dev,receipt.stat().st_ino)==(initial.st_dev,initial.st_ino)
            assert receipt.read_bytes()==contents
            git(repo,"fsck","--strict","--full")

        print(json.dumps({**golden,"stock_fetch_advances_existing_clone":True,
                          "concurrent_stock_same_pair":outcomes,
                          "attributed_receipt_inode_remains_after_duplicate":True,
                          "wrong_repo_write_PAT_refused":True,"preapproved_nonFF_refused":True,
                          "delete_ref_stale_expected_tip_extra_object_denied":True,
                          "grant_removed_between_get_post":True,"external_ref_change_stale_conflict":True,
                          "one_shot_attributed_receipt":True,"topology":"nested QEMU" if opts.outer else "native "+platform.machine()},
                         sort_keys=True))

if __name__=="__main__":main()
