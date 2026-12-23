#!/usr/bin/env python3
"""Offline test harness only: all objects/state/credentials are disposable."""
import argparse
import base64
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import selectors
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

TAG = "forge-test"
GET = f"/git/{TAG}.git/info/refs?service=git-upload-pack"
POST = f"/git/{TAG}.git/git-upload-pack"
PASSWORD_HASH = "18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283"
CLEAN = {"PATH": os.environ["PATH"], "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
         "GIT_TERMINAL_PROMPT": "0", "GIT_AUTHOR_NAME": "Synthetic Fixture",
         "GIT_AUTHOR_EMAIL": "fixture@example.invalid", "GIT_COMMITTER_NAME": "Synthetic Fixture",
         "GIT_COMMITTER_EMAIL": "fixture@example.invalid", "GIT_AUTHOR_DATE": "2025-01-01T00:00:00+0000",
         "GIT_COMMITTER_DATE": "2025-01-01T00:00:00+0000"}
HTTP_TYPE = "application/x-git-upload-pack-request"
URL_FORMAT = "http://127.0.0.1:{port}/git/{slug}.git"
ADVERT = "application/x-git-upload-pack-advertisement"
RESULT = "application/x-git-upload-pack-result"


def git(*args, pwd=None, env=None):
    result = subprocess.run(["git", *map(str,args)], cwd=pwd, env={**CLEAN, **(env or {})},
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=75)
    assert result.returncode == 0, f"stock Git step failed: {args[0]} (exit {result.returncode})"
    return result.stdout


def auth(user, pat):
    return "Basic " + base64.b64encode((user + ":" + pat).encode()).decode("ascii")


def fetch(port, *, credentials=None, method="GET", route=GET, body=None, ctype=None, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=40)
    hdr = {} if credentials is None else {"Authorization": credentials}
    if ctype:
        hdr["Content-Type"] = ctype
    if headers:
        hdr.update(headers)
    try:
        connection.request(method, route, body=body, headers=hdr)
        res=connection.getresponse()
        return res.status, dict(res.getheaders()), res.read()
    finally:
        connection.close()


def pkt(body):
    return f"{len(body)+4:04x}".encode()+body


def want(tip, final=True):
    return pkt(b"want "+tip+b"\n")+b"0000"+(pkt(b"done\n") if final else pkt(b"have "+tip+b"\n")+b"0000")


def bin_install(path, directory, name):
    target = directory / name
    shutil.copyfile(path, target)
    target.chmod(0o500)
    return target


@contextlib.contextmanager
def start(opts, root, repo, tip, *, port=0):
    argv = []
    if opts.outer:
        argv += [str(opts.outer)]
    argv += [str(opts.host), "--fixture", str(repo), "--guest", str(root/"rv-core"),
             "--upload-wire", str(root/"rv-upload-read"), "--pat-policy", str(root/"pat-policy"),
             "--acl-adapter", str(root/"acl-adapter"), "--auth-db", str(root/"auth/auth.sqlite3"),
             "--slug", TAG, "--expected-tip", tip.decode(), "--port", str(port), "--requests", "64"]
    if opts.emulator:
        argv += ["--x86-emulator", str(root/"qemu-x86_64")]
    if opts.outer:
        argv += ["--qa-aarch64-wrapper", str(root/"qemu-aarch64")]
    if opts.sysroot:
        argv += ["--qa-sysroot", str(opts.sysroot)]
    if opts.policy_emulator:
        argv += ["--qa-policy-emulator", str(root/"qa-policy-emulator")]
    child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=CLEAN, start_new_session=True)
    try:
        with selectors.DefaultSelector() as wait:
            wait.register(child.stdout, selectors.EVENT_READ)
            assert wait.select(12), "loopback host did not become ready"
        ready = child.stdout.readline().decode()
        assert ready.startswith("LISTEN 127.0.0.1:"), "loopback host refused private fixture (no HTTP)"
        addr = int(ready.strip().rsplit(":",1)[1])
        assert not port or addr == port
        yield addr
        assert child.poll() is None
    finally:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGTERM)
        stdout, stderr = child.communicate(timeout=8)
        assert not stdout and not stderr, "unexpected process output"


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for item in ("base", "host", "core", "wire", "adapter", "policy"):
        p.add_argument(item,type=Path)
    for item in ("outer", "emulator", "sysroot", "policy-emulator"):
        p.add_argument("--"+item,type=Path)
    opts=p.parse_args()
    for name,val in vars(opts).items():
        if isinstance(val,Path): setattr(opts,name,val.resolve(strict=True))
    assert hashlib.sha256((opts.base/"forge_auth.py").read_bytes()).hexdigest()==PASSWORD_HASH
    sys.path.insert(0,str(opts.base))
    from forge_auth import Store
    with tempfile.TemporaryDirectory(prefix="rv-smart-real-fixture-") as td:
        root=Path(td).resolve()
        # Explicit fixture-only root markers, not copied from an installation.
        authdir=root/"auth"
        st=Store(authdir)
        (authdir/".rv-smart-auth-fixture").write_text(f"Rattle Rust Smart Git synthetic auth v1 {TAG}\n")
        (authdir/".rv-smart-auth-fixture").chmod(0o600)
        password=secrets.token_urlsafe(27)+" local password"
        st.bootstrap("owner",password)
        for name, role in (("reader","reader"),("writer","writer"),("ungranted","reader")):
            st.add_user(name,password,role)
        st.register_repo(TAG)
        st.register_repo("separate")
        st.grant(TAG,"reader","viewer")
        st.grant(TAG,"writer","contributor")
        readid, reader_pat=st.issue_pat("reader",TAG,"read",1,"Disposable viewer")
        _, owner_pat=st.issue_pat("owner",TAG,"read",1,"Disposable owner")
        _, write_pat=st.issue_pat("writer",TAG,"write",1,"Disposable writer")
        _, foreign_pat=st.issue_pat("owner","separate","write",1,"Disposable second repo")
        expired_id, expired_pat=st.issue_pat("owner",TAG,"read",1,"Disposable expiration")
        with sqlite3.connect(authdir/"auth.sqlite3") as db:
            now=int(time.time())
            db.execute("UPDATE personal_tokens SET created_at=?,expires_at=? WHERE id=?",
                       (now-120,now-1,expired_id))
        for source,name in [(opts.core,"rv-core"),(opts.wire,"rv-upload-read"),
                            (opts.adapter,"acl-adapter"),(opts.policy,"pat-policy"),
                            (opts.emulator,"qemu-x86_64"),(opts.outer,"qemu-aarch64"),(opts.policy_emulator,"qa-policy-emulator")]:
            if source:
                bin_install(source,root,name)
        work=root/"source"
        repo=root/"fixture.git"
        git("init","-qb","main",work)
        git("init","--bare","-qb","main",repo)
        repo.chmod(0o700)
        (repo/"config").write_bytes(b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n")
        (repo/".rv-rust-host-fixture").write_text(f"Rattle Rust Smart Git synthetic fixture v1 {TAG}\n")
        (work/"README.md").write_bytes(b"first revision\n")
        (work/"src").mkdir()
        (work/"src"/"data.bin").write_bytes(bytes(range(256))*4)
        git("add",".",pwd=work)
        git("commit","-qm","first",pwd=work)

        def update():
            # Deliberately create a conventional loose-only fixture with stock Git.
            # Snapshot updates happen only in this harness, never via Smart host.
            for obj in (work/".git"/"objects").glob("??/*"):
                if obj.is_file():
                    target=repo/"objects"/obj.parent.name/obj.name
                    target.parent.mkdir(exist_ok=True)
                    if not target.exists(): shutil.copyfile(obj,target)
            tip=git("rev-parse","HEAD",pwd=work).strip()
            git("--git-dir",repo,"update-ref","refs/heads/main",tip.decode())
            return tip

        tip=update()
        # k=v fixture helper; the token only exists in the child's synthetic
        # environment, not URL, argv, terminal output, source, or Git config.
        ask=root/"askpass"
        ask.write_text("#!/bin/sh\ncase \"$1\" in Username*) printf '%s\\n' \"$FIXTURE_USER\";; *) printf '%s\\n' \"$FIXTURE_PAT\";; esac\n")
        ask.chmod(0o500)
        env={"GIT_ASKPASS":str(ask),"FIXTURE_USER":"reader","FIXTURE_PAT":reader_pat}
        owner_auth=auth("owner",owner_pat)
        checks=0

        def verify(port,status,**kw):
            nonlocal checks
            got,h,b=fetch(port,**kw)
            assert got==status, f"HTTPS-independent loopback HTTP assertion: expected {status}, got {got}"
            assert h["Cache-Control"]=="no-store" and h["X-Content-Type-Options"]=="nosniff"
            assert all(secret not in str(h).encode()+b for secret in
                       (reader_pat.encode(),owner_pat.encode(),foreign_pat.encode(),write_pat.encode()))
            checks+=1
            return h,b

        def repo_digest():
            return {f.relative_to(repo):hashlib.sha256(f.read_bytes()).digest() for f in repo.rglob("*") if f.is_file()}

        before=repo_digest()
        db_before=(authdir/"auth.sqlite3").read_bytes()
        with start(opts,root,repo,tip) as port:
            url=URL_FORMAT.format(port=port,slug=TAG)
            h,_=verify(port,401)
            assert h["WWW-Authenticate"].startswith("Basic ")
            for user,value in [("owner",password),("owner",foreign_pat),("owner",expired_pat),
                               ("ungranted",reader_pat),("writer",reader_pat),("owner","rvp_"+"z"*43)]:
                verify(port,401,credentials=auth(user,value))
            verify(port,404,route=GET.replace(TAG,"separate"),credentials=owner_auth)
            verify(port,404,route=POST.replace("git-upload-pack","git-receive-pack"),method="POST",credentials=owner_auth)
            h,b=verify(port,200,credentials=auth("writer",write_pat))
            assert h["Content-Type"]==ADVERT and tip in b
            v2,b2=verify(port,200,credentials=auth("writer",write_pat),headers={"Git-Protocol":"version=2"})
            assert v2["Content-Type"]==ADVERT and b2==b
            h,b=verify(port,200,credentials=owner_auth,method="POST",route=POST,body=want(tip,False),ctype=HTTP_TYPE)
            assert h["Content-Type"]==RESULT and b==b"0008NAK\n"
            verify(port,400,credentials=owner_auth,method="POST",route=POST,body=want(b"1"*40),ctype=HTTP_TYPE)
            verify(port,401,method="POST",route=POST,body=want(tip),ctype=HTTP_TYPE)
            for proto in ("0","1","2"):
                name=root/("clone-"+proto)
                git("-c","protocol.version="+proto,"clone","--quiet",url,name,env=env)
                assert git("rev-parse","HEAD",pwd=name).strip()==tip
                assert (name/"src"/"data.bin").read_bytes()==(work/"src"/"data.bin").read_bytes()
                git("fsck","--strict","--full",pwd=name)
            assert repo_digest()==before
            assert (authdir/"auth.sqlite3").read_bytes()==db_before
            (work/"README.md").write_text("second revision\n")
            git("commit","-qam","second",pwd=work)
            second_tip=update()
            verify(port,409,credentials=owner_auth,method="POST",route=POST,body=want(tip),ctype=HTTP_TYPE)

        after=repo_digest()
        with start(opts,root,repo,second_tip,port=port) as again:
            consumer=root/"clone-0"
            git("-c","protocol.version=0","fetch","--quiet","origin",pwd=consumer,env=env)
            assert git("rev-parse","origin/main",pwd=consumer).strip()==second_tip
            git("checkout","--quiet","--detach","origin/main",pwd=consumer)
            assert (consumer/"README.md").read_bytes()==b"second revision\n"
            assert (consumer/"src"/"data.bin").read_bytes()==(work/"src"/"data.bin").read_bytes()
            assert git("rev-list","--objects","HEAD",pwd=consumer)==git("rev-list","--objects","HEAD",pwd=work)
            git("fsck","--strict","--full",pwd=consumer)
            assert repo_digest()==after
            verify(again,200,credentials=auth("reader",reader_pat))
            st.grant(TAG,"reader","none")
            verify(again,401,credentials=auth("reader",reader_pat),method="POST",
                   route=POST,body=want(second_tip),ctype=HTTP_TYPE)
            st.grant(TAG,"reader","viewer")
            verify(again,401,credentials=auth("reader",reader_pat))
            token_id, token=st.issue_pat("reader",TAG,"read",1,"Disposable live revoke")
            verify(again,200,credentials=auth("reader",token))
            assert st.revoke_pat("reader",token_id)
            verify(again,401,credentials=auth("reader",token),method="POST",
                   route=POST,body=want(second_tip),ctype=HTTP_TYPE)
            verify(again,200,credentials=owner_auth)
        print(json.dumps({"asserted_http_outcomes":checks,"clone_requested_versions":[0,1,2],
                          "real_fetch_advances_tip":True,"stock_fsck_strict":True,"fixture_repo_unchanged":True,
                          "topology":"nested QEMU" if opts.outer else "local native host"}))


if __name__=="__main__":
    main()
