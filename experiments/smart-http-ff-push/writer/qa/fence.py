"""Local verification only: real stock Git refs, synthetic accounts, exact .29 oracle."""
from argparse import ArgumentParser
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import os
import secrets
import selectors
import sqlite3
import subprocess
import sys
import tempfile
import time

SLUG="push-demo"
INTENT=".rv-write-intent-v1"
GIT_ENV={**os.environ,"GIT_AUTHOR_NAME":"Fixture","GIT_AUTHOR_EMAIL":"fixture@example.invalid",
         "GIT_COMMITTER_NAME":"Fixture","GIT_COMMITTER_EMAIL":"fixture@example.invalid",
         "GIT_AUTHOR_DATE":"2026-01-01T00:00:00Z","GIT_COMMITTER_DATE":"2026-01-01T00:00:00Z",
         "GIT_NO_REPLACE_OBJECTS":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_CONFIG_NOSYSTEM":"1"}


def git(cwd,*args,body=b""):
    return subprocess.run(["git","-C",str(cwd),*args],env=GIT_ENV,input=body,check=True,capture_output=True).stdout.decode().strip()


def fixture(root,name):
    path=root/name
    path.mkdir(mode=0o700)
    git(path,"init","-q","--bare","--initial-branch=main")
    for d in (path/"refs",path/"refs/heads"):
        d.chmod(0o700)
    tree=git(path,"mktree")
    old=git(path,"commit-tree",tree,"-m","Before")
    new=git(path,"commit-tree",tree,"-p",old,"-m","Approved update")
    alt=git(path,"commit-tree",tree,"-p",old,"-m","Other")
    git(path,"update-ref","refs/heads/main",old)
    git(path,"merge-base","--is-ancestor",old,new)
    (path/".rv-ref-cas-fixture").write_text("Rattle synthetic branch publication v1\n")
    (path/".rv-write-fence-fixture").write_text("Rattle synthetic single-repo write fence v1\n")
    (path/".rv-write-plan-v1").write_text(old+"\n"+new+"\n")
    (path/".rv-write-repo-lock").touch(mode=0o600)
    return path,old,new,alt


def frame(slug,user,token):
    data=[x.encode("ascii") for x in (slug,user,token)]
    return b"RVACL1\0"+bytes(map(len,data))+b"".join(data)


class Host:
    def __init__(self,worker,policy,emulator=None,ld=None,policy_qemu=None):
        libs=ld/"usr/lib/aarch64-linux-gnu" if emulator else None
        self.worker=[str(emulator),str(libs/"ld-linux-aarch64.so.1"),"--library-path",str(libs),str(worker)] if emulator else [str(worker)]
        self.env={"RV_WRITE_POLICY":str(policy)}
        if policy_qemu: self.env["RV_WRITE_POLICY_QEMU"]=str(policy_qemu)

    def run(self,args,request=b""):
        p=subprocess.run([*self.worker,*map(str,args)],input=request,env=self.env,
                         capture_output=True,timeout=10)
        assert not p.stderr
        return p.returncode,p.stdout

    def park(self,args,request,phase):
        p=subprocess.Popen([*self.worker,*map(str,args)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
             stderr=subprocess.PIPE,env={**self.env,"RV_WRITE_FENCE_PAUSE":phase})
        try:
            p.stdin.write(request);p.stdin.flush()
            with selectors.DefaultSelector() as events:
                events.register(p.stdout,selectors.EVENT_READ)
                assert events.select(timeout=7),"no QA barrier from fixture"
            assert p.stdout.readline()==b"RWF1 READY\n"
            return p
        except BaseException:
            p.kill();p.wait()
            raise


def release(p):
    p.stdin.write(b"G");p.stdin.close();p.stdin=None
    out,err=p.communicate(timeout=8)
    assert not err
    return p.returncode,out


def crash(p):
    p.kill()
    out,err=p.communicate(timeout=8)
    assert p.returncode<0 and not out and not err


def run(args):
    base=args.base.resolve(strict=True)
    sys.path.insert(0,str(base))
    from forge_auth import Store,_schema_sql
    assert sha256((base/"forge_auth.py").read_bytes()).hexdigest()=="18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283"
    assert _schema_sql().encode()==(Path(__file__).resolve().parents[1]/"src/schema6-public029.sql").read_bytes()
    resolved={key:getattr(args,key).resolve(strict=True) if getattr(args,key) else None
              for key in ("worker","policy","emulator","ld","policy_qemu")}
    host=Host(**resolved)
    with tempfile.TemporaryDirectory(prefix="rv-write-fence-synthetic-") as tmp:
        root=Path(tmp)
        path=root/"auth"
        db=path/"auth.sqlite3"
        forge=Store(path)
        password=secrets.token_urlsafe(29)+" fixture"
        forge.bootstrap("owner",password)
        for user,role in (("contrib","writer"),("viewer","writer"),("former","writer"),("unrelated","reader")):
            forge.add_user(user,password,role)
        for slug in (SLUG,"other-demo"):forge.register_repo(slug)
        for user,level in (("contrib","contributor"),("viewer","viewer"),("former","contributor")):
            forge.grant(SLUG,user,level)
        def token(user,scope="write",slug=SLUG):
            return forge.issue_pat(user,slug,scope,1,"Synthetic fixture")
        pats=[
            ("owner",token("owner")),("contrib",token("contrib")),("contrib",token("contrib","read")),
            ("viewer",token("viewer","read")),("former",token("former")),("owner",token("owner","write","other-demo")),
        ]
        # SQLite fixture retains an old write PAT after role downgrade;
        # grant-by-itself is intentionally insufficient for a global reader.
        with sqlite3.connect(db) as c:
            c.execute("UPDATE users SET role='reader' WHERE username='former'")
        def oracle(slug,user,credential):
            i=forge.authenticate_git(user,credential,slug)
            return i is not None and forge.git_access(user,i,slug,True)
        comparisons=0
        def compare(slug,user,credential):
            nonlocal comparisons
            expect=b"+allow\n" if oracle(slug,user,credential) else b"+deny\n"
            assert host.run(("check-write-pat",db),frame(slug,user,credential))==(0,expect)
            comparisons+=1
        for _,(_,credential) in pats:
            for user in ("owner","contrib","viewer","former","unrelated"):
                for slug in (SLUG,"other-demo","missing"):
                    compare(slug,user,credential)
        for delta in (-1,140):
            id,credential=token("contrib")
            with sqlite3.connect(db) as c:
                now=int(time.time())
                created=now-200 if delta<0 else now+delta
                expires=now-100 if delta<0 else created+200
                c.execute("UPDATE personal_tokens SET created_at=?,expires_at=? WHERE id=?",(created,expires,id))
            compare(SLUG,"contrib",credential)
        oldtoken,credential=token("contrib")
        assert forge.revoke_pat("contrib",oldtoken)
        compare(SLUG,"contrib",credential)
        assert host.run(("check-write-pat",db),frame(SLUG,"owner",password))==(0,b"+deny\n")

        def pub(repo):return ("publish-fixture",db,repo)
        def inspect(repo):return host.run(("inspect-fixture",repo))
        def head(repo):return git(repo,"rev-parse","refs/heads/main")
        def fsck(repo):git(repo,"fsck","--strict","--full","--no-dangling")

        # Proper contributor and owner reach an actual durable stock Git ref.
        for user in ("owner","contrib"):
            repo,old,new,_=fixture(root,"normal-"+user)
            wire=frame(SLUG,user,token(user)[1])
            before=sha256(db.read_bytes()).digest()
            assert host.run(pub(repo),wire)==(0,b"PUBLISHED_DURABLE\n")
            assert head(repo)==new and inspect(repo)==(0,b"PUBLISHED_RECEIPT_SYNCED\n")
            assert sha256(db.read_bytes()).digest()==before
            assert host.run(pub(repo),wire)[0]==14 # no replay
            fsck(repo)

        repo,old,new,_=fixture(root,"revoked-before-begin")
        id,credential=token("contrib");wire=frame(SLUG,"contrib",credential)
        p=host.park(pub(repo),wire,"before-db")
        try:
            assert forge.revoke_pat("contrib",id)
            assert release(p)==(0,b"+deny\n")
            assert head(repo)==old and not (repo/INTENT).exists()
        finally:
            if p.poll() is None:p.kill();p.wait()

        repo,old,new,_=fixture(root,"blocked-revocation")
        id,credential=token("contrib");wire=frame(SLUG,"contrib",credential)
        p=host.park(pub(repo),wire,"intent")
        try:
            with sqlite3.connect(db,timeout=.08,isolation_level=None) as try_writer:
                try:try_writer.execute("BEGIN IMMEDIATE")
                except sqlite3.OperationalError as e:assert e.sqlite_errorcode==sqlite3.SQLITE_BUSY
                else:raise AssertionError("a competing writer acquired SQLite before CAS")
            with ThreadPoolExecutor(max_workers=1) as pool:
                revocation=pool.submit(forge.revoke_pat,"contrib",id)
                assert head(repo)==old and (repo/INTENT).is_file()
                assert release(p)==(0,b"PUBLISHED_DURABLE\n")
                assert revocation.result(timeout=6)
            assert head(repo)==new and inspect(repo)==(0,b"PUBLISHED_RECEIPT_SYNCED\n")
            compare(SLUG,"contrib",credential)
            fsck(repo)
        finally:
            if p.poll() is None:p.kill();p.wait()

        repo,old,new,_=fixture(root,"expires-before-rename")
        id,credential=token("contrib");wire=frame(SLUG,"contrib",credential)
        expires=int(time.time())+3
        with sqlite3.connect(db) as c:
            c.execute("UPDATE personal_tokens SET expires_at=? WHERE id=?",(expires,id))
        p=host.park(pub(repo),wire,"intent")
        try:
            while int(time.time())<expires:
                time.sleep(.03)
            assert release(p)==(0,b"+deny\n")
            assert head(repo)==old and inspect(repo)==(10,b"NO_RECEIPT\n")
            assert not (repo/"refs/heads/main.lock").exists()
            compare(SLUG,"contrib",credential)
        finally:
            if p.poll() is None:p.kill();p.wait()
        if args.library_sample:
            repo,old,new,alt=fixture(root,"explicit-library-pins")
            credential=token("owner")[1]
            host_call=Host(**{**resolved,"worker":args.library_sample.resolve(strict=True)})
            assert host_call.run((db,repo,old,alt),frame(SLUG,"owner",credential))==(0,b"Refused\n")
            assert head(repo)==old and not (repo/INTENT).exists()
            assert host_call.run((db,repo,old,new),frame(SLUG,"owner",credential))==(0,b"Durable\n")
            assert head(repo)==new and inspect(repo)==(0,b"PUBLISHED_RECEIPT_SYNCED\n")
            fsck(repo)

        # Intents actively fence, including during a killed request. Being
        # at the desired commit alone cannot stand in for an actual receipt.
        for point in ("intent","renamed"):
            repo,old,new,_=fixture(root,"crash-"+point)
            id,credential=token("contrib");wire=frame(SLUG,"contrib",credential)
            process=host.park(pub(repo),wire,point)
            try:
                assert (repo/INTENT).is_file()
                with sqlite3.connect(db,timeout=.08,isolation_level=None) as other:
                    try:other.execute("BEGIN IMMEDIATE")
                    except sqlite3.OperationalError as e:assert e.sqlite_errorcode==sqlite3.SQLITE_BUSY
                    else:raise AssertionError("no SQLite fence while owner is alive")
                assert head(repo)==(old if point=="intent" else new)
                crash(process)
                assert forge.revoke_pat("contrib",id)  # killed writer's guard has released
                if point=="intent":
                    assert inspect(repo)==(12,b"PREPARED_NOT_PUBLISHED_NEEDS_OFFLINE_CLEANUP\n")
                    assert (repo/"refs/heads/main.lock").exists()
                    assert head(repo)==old
                else:
                    assert inspect(repo)==(0,b"PUBLISHED_RECEIPT_SYNCED\n")
                    assert head(repo)==new and not (repo/"refs/heads/main.lock").exists()
                    # Same desired bytes on a replacement inode are not the
                    # receipt's physical proof.
                    src=repo/"refs/heads/main"
                    sibling=src.with_name("offline-foreign-inode")
                    sibling.write_bytes(src.read_bytes())
                    sibling.replace(src)
                    assert inspect(repo)==(13,b"DURABILITY_UNKNOWN_RECONCILE\n")
                fsck(repo)
            finally:
                if process.poll() is None:process.kill();process.wait()

        repo,old,new,alt=fixture(root,"stale")
        git(repo,"update-ref","refs/heads/main",alt)
        credential=token("owner")[1]
        assert host.run(pub(repo),frame(SLUG,"owner",credential))[0]==14
        assert head(repo)==alt and not (repo/"refs/heads/main.lock").exists()
        repo,old,new,alt=fixture(root,"foreign-lock")
        lock=repo/"refs/heads/main.lock"
        lock.write_bytes(b"another cooperating writer")
        assert host.run(pub(repo),frame(SLUG,"owner",credential))[0]==14
        assert lock.read_bytes()==b"another cooperating writer" and head(repo)==old
        repo,old,new,alt=fixture(root,"desired-is-not-receipt")
        git(repo,"update-ref","refs/heads/main",new)
        assert inspect(repo)==(13,b"DURABILITY_UNKNOWN_RECONCILE\n")
        repo,old,new,alt=fixture(root,"wrong-root")
        (repo/".rv-write-fence-fixture").unlink()
        assert host.run(pub(repo),frame(SLUG,"owner",credential))[0]==14
        assert head(repo)==old
        print(f"PASS exact .29 write authorization cases: {comparisons}; actual stock Git CAS/fsck, SQLite blocking of revocations before and after rename, strict stale/scope/receipt cases and two killed writers")


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for name in ("base","worker","policy"):p.add_argument(name,type=Path)
    for name in ("emulator","ld","policy-qemu","library-sample"):p.add_argument("--"+name,type=Path)
    run(p.parse_args())
