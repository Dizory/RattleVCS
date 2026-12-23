"""Deterministic old/landed writer interruptions consumed by unhooked HTTP boot."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from contextlib import contextmanager
import os,selectors,signal,subprocess,sys,tempfile,shutil,json
from named_fixture import SLUG,EXPECT_STORE,state,install,ready,no_start,snap,ledger,auth
from push_cases import generate,git,BINARY

def frame(actor):
    fields=[SLUG.encode(),*(s.encode() for s in actor)]
    return b"RVACL1\0"+bytes(map(len,fields))+b"".join(fields)

def conf(args):
    slots=dict(zip(args[::2],args[1::2]))
    return {"LC_ALL":"C","RV_WRITE_POLICY":slots["--write-policy"],"RV_REUSABLE_CORE":slots["--guest"],
            "RV_BRANCH_POLICY":slots["--branch-policy"]}

@contextmanager
def killed_cli(o,args,db,repo,name,old,new,actor,phase):
    cmd=[str(o.cli),"publish-fixture",str(db),str(repo),name,old,new]
    env={**conf(args),"RV_REUSABLE_QA_PAUSE":phase}
    p=subprocess.Popen(cmd,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    try:
        p.stdin.write(frame(actor))
        p.stdin.flush()
        with selectors.DefaultSelector() as wait:
            wait.register(p.stdout,selectors.EVENT_READ)
            assert wait.select(8),"named fault injection readiness deadline"
        assert p.stdout.readline()==b"RWR1 READY\n"
        yield
    finally:
        if p.poll() is None:os.killpg(p.pid,signal.SIGKILL)
        stdout,stderr=p.communicate(timeout=8)
        assert p.returncode==-signal.SIGKILL and not stdout and not stderr

def stock_stage(repo,work,old,new):
    for row in git(work,"rev-list","--objects",new,"^"+old).stdout.decode().splitlines():
        oid=row.split(" ",1)[0]
        assert len(oid)==40 and all(x in "abcdef0123456789" for x in oid)
        rel=Path("objects")/oid[:2]/oid[2:]
        dst=repo/rel
        dst.parent.mkdir(mode=0o700,exist_ok=True)
        assert not dst.exists()
        shutil.copyfile(work/".git"/rel,dst)
        dst.chmod(0o600)

def main():
    p=ArgumentParser(description=__doc__)
    for k in ("base","host","vendor","cli"):p.add_argument(k,type=Path)
    o=p.parse_args()
    for k,v in vars(o).items():setattr(o,k,v.resolve(strict=True))
    o.outer=o.emulator=o.sysroot=o.wrapper=None
    assert sha256((o.base/"forge_auth.py").read_bytes()).hexdigest()==EXPECT_STORE
    sys.path.insert(0,str(o.base))
    from forge_auth import Store
    result={}
    for phase in ("prepared","renamed"):
        with tempfile.TemporaryDirectory(prefix="rv-named-bridge-fault-") as tmp:
            root=Path(tmp).resolve()
            phase_packed=phase=="renamed"
            w,tips=generate(root);old,new,div,last=tips
            st,repo,db,read,write,wrong,wid=state(root,w,old,Store,packed=phase_packed)
            args=install(o,root)
            if phase_packed:
                branch="packed-side";from_oid=old;to_oid=new;stock_stage(repo,w,old,new)
                packed=(repo/"packed-refs").stat().st_ino
            else:
                branch="feature/cancelled";from_oid="0"*40;to_oid=old
            with killed_cli(o,args,db,repo,branch,from_oid,to_oid,write,phase):
                assert "0001.i" in ledger(repo) and "0001.p" not in ledger(repo)
                if phase_packed:
                    assert snap(repo)=={"main":old,branch:new}
                    landed=(repo/"refs/heads"/branch).stat().st_ino
                else:
                    assert snap(repo)=={"main":old}
                    assert (repo/"refs/heads"/(branch+".lock")).is_file()
            if phase_packed:
                with ready(o,args,repo,db) as url:
                    assert "0001.p" in ledger(repo)
                    assert (repo/"refs/heads"/branch).stat().st_ino==landed
                    assert (repo/"packed-refs").stat().st_ino==packed
                    git(w,"clone","-q","--branch",branch,url,str(root/"client"),env=auth(read))
                    assert (root/"client"/"model.bin").read_bytes()==BINARY
                    git(root/"client","fsck","--strict","--full")
                result["post_rename_packed_shadow_recovered_exact_same_inode_on_http_start"]=True
            else:
                no_start(o,args,repo,db)
                abort=subprocess.run([str(o.cli),"abort-prepared-fixture",str(db),str(repo)],
                                     env=conf(args),capture_output=True,timeout=10,check=True)
                assert abort.stdout==f"READY\n{old} main\n".encode() and not abort.stderr
                assert "0001.a" in ledger(repo)
                with ready(o,args,repo,db) as url:
                    assert git(w,"push",url,old+":refs/heads/"+branch,env=auth(write),ok=False).returncode==0
                    assert snap(repo)=={"main":old,branch:old}
                    assert "0002.p" in ledger(repo)
                result["prepared_nested_creation_blocks_http_until_exact_offline_abort_then_real_stock_retry"]=True
            git(repo,"fsck","--strict","--full","--no-dangling")
    print(json.dumps(result))

if __name__=="__main__":main()
