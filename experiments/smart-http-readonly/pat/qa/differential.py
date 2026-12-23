"""QA only: compare candidate with the unchanged .29 Store on disposable state."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time

HEADER=b"RVACL1\0"


def frame(slug,user,secret):
    parts=[x.encode("utf-8") if isinstance(x,str) else x for x in (slug,user,secret)]
    return HEADER+bytes(map(len,parts))+b"".join(parts)


def checked(checker,worker,qemu,path,body,*,fixtures=True):
    config={}
    if fixtures: config["RV_PAT_POLICY"]=str(worker)
    if qemu: config["RV_PAT_POLICY_QEMU"]=str(qemu)
    result=subprocess.run([*map(str,checker),"check-pat",str(path)],input=body,capture_output=True,
                          env=config,timeout=6)
    assert result.stderr==b""
    return result.returncode,result.stdout


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("base",type=Path)
    p.add_argument("checker",type=Path)
    p.add_argument("policy",type=Path)
    p.add_argument("--qemu-for-policy",type=Path)
    p.add_argument("--arm-checker-emulator",type=Path)
    p.add_argument("--arm-checker-sysroot",type=Path)
    o=p.parse_args()
    base=o.base.resolve(strict=True)
    sys.path.insert(0,str(base))
    from forge_auth import Store, _schema_sql
    pinned=Path(__file__).resolve().parents[1]/"src/schema6-public029.sql"
    assert sha256((base/"forge_auth.py").read_bytes()).hexdigest()=="18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283"
    assert _schema_sql().encode()==pinned.read_bytes(), "Schema changed"
    checker=[o.checker.resolve(strict=True)]
    if o.arm_checker_emulator:
        assert o.arm_checker_sysroot
        libs=o.arm_checker_sysroot.resolve(strict=True)/"usr/lib/aarch64-linux-gnu"
        checker=[o.arm_checker_emulator.resolve(strict=True),libs/"ld-linux-aarch64.so.1","--library-path",libs,*checker]
    bins=[checker,o.policy.resolve(strict=True),
          o.qemu_for_policy.resolve(strict=True) if o.qemu_for_policy else None]
    with tempfile.TemporaryDirectory(prefix="rv-pat-fixture-only-") as tmp:
        path=Path(tmp)/"auth"
        store=Store(path)
        authdb=path/"auth.sqlite3"
        pwd=secrets.token_urlsafe(27)+" password"
        store.bootstrap("owner",pwd)
        for u,role in (("writer","writer"),("reader","reader"),("ungranted","reader")):
            store.add_user(u,pwd,role)
        for repo in ("forge-test","elsewhere"): store.register_repo(repo)
        store.grant("forge-test","writer","contributor")
        store.grant("forge-test","reader","viewer")
        ids={}
        for username,slug,scope in (
            ("writer","forge-test","read"),("writer","forge-test","write"),
            ("reader","forge-test","read"),("owner","forge-test","read"),
            ("owner","elsewhere","write"),
        ):
            ids[username,slug,scope]=store.issue_pat(username,slug,scope,1,"Synthetic fixture")
        def oracle(slug,username,secret):
            item=store.authenticate_git(username,secret,slug)
            return item is not None and store.git_access(username,item,slug,False)
        def candidate(slug,user,pat):
            return checked(*bins,authdb,frame(slug,user,pat))
        cases=0
        def compare(slug,user,pat):
            want=b"+allow\n" if oracle(slug,user,pat) else b"+deny\n"
            assert candidate(slug,user,pat)==(0,want)
            nonlocal cases
            cases+=1
        before=authdb.read_bytes()
        for (_,_,_),(_,token) in ids.items():
            for user in ("writer","reader","owner","ungranted"):
                for slug in ("forge-test","elsewhere","missing"):
                    compare(slug,user,token)
        compare("forge-test","owner","rvp_"+"a"*43)
        assert authdb.read_bytes()==before
        root_pat=ids["owner","forge-test","read"][1]
        # Protected PAT mode never accepts the user's existing password; the
        # unchanged production oracle still allows it on the existing path.
        assert oracle("forge-test","owner",pwd)
        assert candidate("forge-test","owner",pwd)==(0,b"+deny\n")
        readid,readpat=ids["reader","forge-test","read"]
        # A residual PAT alone must never confer access, even if a frozen
        # fixture administratively removes only the grant.
        with sqlite3.connect(authdb) as db:
            db.execute("DELETE FROM repo_grants WHERE username='reader' AND slug='forge-test'")
        compare("forge-test","reader",readpat)
        store.grant("forge-test","reader","viewer")
        compare("forge-test","reader",readpat)
        assert store.revoke_pat("reader",readid)
        compare("forge-test","reader",readpat)
        _,readpat=store.issue_pat("reader","forge-test","read",1,"Removal fixture")
        compare("forge-test","reader",readpat)
        store.grant("forge-test","reader","none")
        compare("forge-test","reader",readpat)
        store.grant("forge-test","reader","viewer")
        compare("forge-test","reader",readpat) # restoring a grant does not restore a revoked token
        (_,writepat)=ids["writer","forge-test","write"]
        writeid=ids["writer","forge-test","write"][0]
        with sqlite3.connect(authdb) as db:
            now=int(time.time())
            db.execute("UPDATE personal_tokens SET created_at=?,expires_at=? WHERE id=?",(now+120,now+240,writeid))
        compare("forge-test","writer",writepat)
        with sqlite3.connect(authdb) as db:
            now=int(time.time())
            db.execute("UPDATE personal_tokens SET created_at=?,expires_at=? WHERE id=?",(now-120,now-1,writeid))
        compare("forge-test","writer",writepat)
        assert checked(*bins,authdb,b"",fixtures=True)==(0,b"+deny\n")
        request=frame("forge-test","owner",root_pat)
        for bad in (request+b"x",request[:-1],frame("FORGE-TEST","owner",root_pat),frame("forge-test","owner",b"invalid\xff")):
            assert checked(*bins,authdb,bad)==(0,b"+deny\n")
        # Real credential + missing guest cannot fall back or report allow.
        assert checked(*bins,authdb,request,fixtures=False)==(2,b"")
        alias=path/"shadow"
        alias.symlink_to(authdb.name)
        assert checked(*bins,alias,request)==(2,b"")
        authdb.chmod(0o644)
        assert checked(*bins,authdb,request)==(2,b"")
        authdb.chmod(0o600)
        with sqlite3.connect(authdb) as db:
            db.execute("CREATE TABLE wrong_structure(id INTEGER)")
        assert checked(*bins,authdb,request)==(2,b"")
        missing=Path(tmp)/"missing"
        missing.mkdir(mode=0o700)
        target=missing/"auth.sqlite3"
        assert checked(*bins,target,request)==(2,b"") and not target.exists()
    print(f"PASS {cases} exact .29 PAT/ACL deconfliction cases, valid Basic password intentionally denied, protected storage fail-closed")


if __name__=="__main__":
    main()
