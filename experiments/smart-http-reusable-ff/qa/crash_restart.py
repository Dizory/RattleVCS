"""Two deterministic killed CLI boundaries, verified at the unhooked HTTP boot.

The CLI shares the exact private publish transaction with the Rust host, but
is built separately with qa-hooks. Only fresh temporary fixture data is used.
No hook exists in deployed/normal HTTP runtime.
"""
import contextlib
import json
import os
from argparse import ArgumentParser
from pathlib import Path
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile

from reusable_fixture import SLUG,EXPECT_STORE,artifacts,proof_advert,ready,must_fail_start,tmp_state
from reusable_stock import Stock
from hashlib import sha256


def frame(actor):
    fields=[SLUG.encode(),*(x.encode() for x in actor)]
    return b"RVACL1\0"+bytes(map(len,fields))+b"".join(fields)


@contextlib.contextmanager
def park(cli,args,db,repo,actor,old,new,where):
    arg=dict(zip(args[::2],args[1::2]))
    env={"RV_REUSABLE_CORE":arg["--guest"],"RV_WRITE_POLICY":arg["--write-policy"],
         "RV_REUSABLE_QA_PAUSE":where,"LC_ALL":"C"}
    helper=subprocess.Popen([str(cli),"publish-fixture",str(db),str(repo),old,new],env=env,
           stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    try:
        helper.stdin.write(frame(actor))
        helper.stdin.flush()
        with selectors.DefaultSelector() as wait:
            wait.register(helper.stdout,selectors.EVENT_READ)
            assert wait.select(12), "writer did not reach approved fault injection boundary"
        marker=helper.stdout.readline()
        assert marker==b"RWR1 READY\n", "writer did not acquire durable fault injection checkpoint"
        yield
    finally:
        if helper.poll() is None:
            os.killpg(helper.pid,signal.SIGKILL)
        stdout,stderr=helper.communicate(timeout=12)
        assert helper.returncode==-signal.SIGKILL and not stdout and not stderr


def make_candidate(work,repo,old,git):
    (work/"crash-proof.bin").write_bytes(bytes(range(256))*4+b"\0durable restart\xff")
    git.git(work,"add","crash-proof.bin")
    git.git(work,"commit","-qm","fresh synthetic crash candidate")
    new=git.rev(work,"HEAD")
    assert git.rev(work,new+"^")==old
    # QA-only pre-stage exactly the closure pieces normally verified and
    # immutably installed by the endpoint. The writer verifies these with
    # the real Rattle graph gates before each fault-injection checkpoint.
    names=git.git(work,"rev-list","--objects",new,"^"+old).stdout.decode("ascii").splitlines()
    for row in names:
        oid=row.split(" ",1)[0]
        assert len(oid)==40 and all(c in "abcdef0123456789" for c in oid)
        relative=Path("objects")/oid[:2]/oid[2:]
        dst=repo/relative
        dst.parent.mkdir(mode=0o700,exist_ok=True)
        assert not dst.exists()
        shutil.copyfile(work/".git"/relative,dst)
        dst.chmod(0o600)
    return new


def main():
    p=ArgumentParser(description=__doc__)
    for key in ("base","host","vendor","cli"):
        p.add_argument(key,type=Path)
    o=p.parse_args()
    for key,value in vars(o).items():setattr(o,key,value.resolve(strict=True))
    o.outer=o.emulator=o.sysroot=o.wrapper=None
    assert sha256((o.base/"forge_auth.py").read_bytes()).hexdigest()==EXPECT_STORE
    sys.path.insert(0,str(o.base))
    from forge_auth import Store
    report={}
    for phase in ("prepared","renamed"):
        with tempfile.TemporaryDirectory(prefix="rv-reusable-crash-"+phase+"-") as tmp:
            root=Path(tmp).resolve()
            _,work,old,repo,db,reader,a,b,_,_=tmp_state(o,root,Store)
            args=artifacts(o,root)
            git=Stock(root/"crash-stock-home",secrets_to_hide=(reader,a,b))
            new=make_candidate(work,repo,old,git)
            lock=repo/"refs/heads/main.lock"
            journal=repo/".rv-writer-ledger"
            ref=repo/"refs/heads/main"
            ref_before=ref.stat()
            intent=journal/"0001.i"
            with park(o.cli,args,db,repo,a,old,new,phase):
                assert intent.is_file() and not (journal/"0001.p").exists()
                assert lock.exists()==(phase=="prepared")
                assert git.rev(repo,"refs/heads/main")== (old if phase=="prepared" else new)
            witnessed=ref.stat()
            if phase=="prepared":
                must_fail_start(o,args,repo,db)
                assert lock.exists() and witnessed.st_ino==ref_before.st_ino
                proof=subprocess.run([str(o.cli),"abort-prepared-fixture",str(db),str(repo)],
                    env={"LC_ALL":"C"},capture_output=True,timeout=10,check=True)
                assert proof.stdout==f"CLEAR {old}\n".encode() and not proof.stderr
                assert not lock.exists() and (journal/"0001.a").is_file()
                with ready(o,args,repo,db) as (port,url):
                    proof_advert(port,reader,old)
                    git.git(work,"push","--porcelain",url,new+":refs/heads/main",account=b)
                    proof_advert(port,reader,new)
                    assert (journal/"0002.p").is_file()
                report["prepared_crash_boot_refused_until_explicit_offline_abort_then_real_stock_retry"]=True
            else:
                assert not lock.exists() and witnessed.st_ino!=ref_before.st_ino
                with ready(o,args,repo,db) as (port,url):
                    proof_advert(port,reader,new)
                    assert (journal/"0001.p").is_file() and ref.stat().st_ino==witnessed.st_ino
                    git.git(root,"clone","--quiet",url,"recovered-client",account=reader)
                    client=root/"recovered-client"
                    assert git.rev(client,"HEAD")==new
                    assert (client/"crash-proof.bin").read_bytes()==(work/"crash-proof.bin").read_bytes()
                    git.git(client,"fsck","--strict","--full")
                    reference=sorted(x.name for x in journal.iterdir())
                    result=git.git(work,"push","--porcelain",url,new+":refs/heads/main",account=b)
                    assert b"[up to date]" in result.stdout and sorted(x.name for x in journal.iterdir())==reference
                report["renamed_crash_unhooked_http_boot_finalized_exact_landed_inode_without_replay"]=True
            git.git(repo,"fsck","--strict","--full","--no-dangling")
    print(json.dumps(report))

if __name__=="__main__":main()
