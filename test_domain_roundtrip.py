"""Disposable local end-to-end migration/rollback test; no public DNS or network."""
import base64
import http.client
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

import domain_boot
import persist_probe
import pilot
import private_boot

APP = Path(__file__).resolve().parent
HOST = pilot.DOMAIN


def child(work, nginx):
    pilot.DATA = work / "data"
    pilot.TLS = work / "tls"
    pilot.exact_mount = lambda *a: True  # Real mountpoint gate separately unit tested.
    signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
    pilot.main(nginx)


def env(domain):
    base = {k: v for k, v in os.environ.items() if not k.startswith("RV_")}
    return dict(base, RV_PILOT_BOOTSTRAP="1", RV_DOKPLOY_DOMAIN=str(domain), RV_PUBLIC_HOST=HOST, PYTHONUNBUFFERED="1")


def conn(path, *, port=8081, method="GET", headers=(), data=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
    try:
        c.request(method,path,headers=dict(headers),body=data)
        with c.getresponse() as r:
            return r.status,r.read(4096)
    finally:
        c.close()


def test():
    pilot.exact_mount = lambda *a: True  # Temp directories model the persistent volume.
    nginx = os.environ.get("RV_TEST_NGINX") or shutil.which("nginx")
    assert nginx, "Set RV_TEST_NGINX to a local hybrid-capable NGINX"
    with tempfile.TemporaryDirectory(prefix="rv-test-domain-") as directory:
        work = Path(directory)
        data = work / "data"
        data.mkdir(mode=0o700)
        root = data / private_boot.DIR
        external = data / domain_boot.DIR
        cmd = [sys.executable, "-B", __file__, "--child", str(work), nginx]
        log = work / "service.log"
        fail = subprocess.run(cmd,env=env(1),capture_output=True,timeout=10)
        assert fail.returncode != 0 and not list(data.iterdir()), "New volume was adopted by domain mode"

        def start(domain):
            marker = "RATTLE_PRIVATE_PILOT_READY"
            previous = log.read_text().count(marker) if log.exists() else 0
            with log.open("ab",buffering=0) as out:
                p = subprocess.Popen(cmd,env=env(domain),stdout=out,stderr=out)
            for _ in range(150):
                if log.read_text().count(marker) > previous:
                    return p
                if p.poll() is not None:
                    raise RuntimeError("Local app exited during test startup; inspect isolated logs")
                time.sleep(.1)
            stop(p)
            raise RuntimeError("Local app did not become ready")

        def stop(p):
            p.terminate()
            assert p.wait(timeout=12) == 0

        p = start(0)
        try:
            first = persist_probe.probe("seed",data=data,app=APP)
            baseline = {x.name:x.read_bytes() for x in root.iterdir()}
            assert not external.exists(), "Default mode created origin credentials"
            try:conn("/")
            except ConnectionRefusedError:pass
            else:raise AssertionError("Default mode serves on port 8081")
        finally:
            stop(p)

        def git(cwd,*args,role=None,fail=False):
            e={k:v for k,v in os.environ.items() if not k.startswith(("GIT_","CURL_"))
               and k.upper() not in ("HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY")}
            e.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT="0")
            options=["http.extraHeader=X-Forwarded-Proto: https","http.extraHeader=Host: "+HOST]
            if role:
                options.append("http.extraHeader=Authorization: Basic "+base64.b64encode(b"rattle:"+role).decode("ascii"))
            e["GIT_CONFIG_COUNT"]=str(len(options))
            for i, option in enumerate(options):
                e[f"GIT_CONFIG_KEY_{i}"],e[f"GIT_CONFIG_VALUE_{i}"]=option.split("=",1)
            result=subprocess.run(["git",*args],cwd=cwd,env=e,timeout=40,capture_output=True)
            assert bool(result.returncode)==fail, "Local Git status mismatch: "+args[0]
            return result.stdout.strip()

        p = start(1)
        try:
            assert baseline == {x.name:x.read_bytes() for x in root.iterdir()}
            persist_probe.probe("verify",first,data=data,app=APP)
            tokens = domain_boot.validate(external,baseline)
            origin = {x.name:x.read_bytes() for x in external.iterdir()}
            rd,wr = tokens
            hdrs = {"Host":HOST,"X-Forwarded-Proto":"https"}
            assert conn("/",headers=hdrs)==(200,b"RattleVCS test service\n")
            assert conn("/",method="HEAD",headers=hdrs)==(200,b"")
            assert conn("/",method="POST",headers=hdrs,data=b"test")[0]==405
            assert conn("/",headers={"Host":"alternate.example.invalid","X-Forwarded-Proto":"https"})[0]==404
            assert conn("/",headers={"Host":HOST,"X-Forwarded-Proto":"http"})[0]==403
            for service,right,wrong in (("git-upload-pack",rd,wr),("git-receive-pack",wr,rd)):
                for bad in (None,wrong,baseline["read.token"][:-1],baseline["write.token"][:-1]):
                    headers=hdrs.copy()
                    if bad:
                        headers["Authorization"]="Basic "+base64.b64encode(b"rattle:"+bad).decode("ascii")
                    assert conn("/repo.git/"+service,method="POST",headers=headers,data=b"0000")[0]==401
            assert pilot.probe_http(root/"pilot-ca.pem","git-upload-pack",rd)==[b"401"]
            assert pilot.probe_http(root/"pilot-ca.pem","git-receive-pack",wr)==[b"401"]
            url="http://127.0.0.1:8081/repo.git"
            git(work,"clone",url,"check",role=rd)
            check=work/"check"
            assert (check/persist_probe.FILE).read_bytes() == persist_probe.PAYLOAD
            (check/"last.txt").write_text("origin persistence\n")
            git(check,"add","last.txt")
            git(check,"-c","user.name=Local Test","-c","user.email=local@example.invalid","commit","-qm","origin write")
            git(check,"push",url,"main",role=rd,fail=True)
            git(check,"push",url,"main",role=wr)
            tip=git(check,"rev-parse","HEAD")
        finally:
            stop(p)

        p = start(1)
        try:
            assert baseline == {x.name:x.read_bytes() for x in root.iterdir()}
            assert origin == {x.name:x.read_bytes() for x in external.iterdir()}
            git(work,"clone",url,"again",role=rd)
            again=work/"again"
            assert git(again,"rev-parse","HEAD")==tip
            assert (again/"last.txt").read_bytes()==b"origin persistence\n"
            git(again,"fsck","--strict")
        finally:
            stop(p)

        p = start(0)
        try:
            assert origin == {x.name:x.read_bytes() for x in external.iterdir()}
            assert (data/"repo.git/refs/heads/main").read_bytes()==tip+b"\n"
            try:conn("/")
            except ConnectionRefusedError:pass
            else:raise AssertionError("Disabling origin left port 8081 open")
        finally:
            stop(p)

        info=log.read_bytes()
        for token in (*tokens,baseline["read.token"][:-1],baseline["write.token"][:-1]):
            assert token not in info and base64.b64encode(b"rattle:"+token) not in info
        assert info.count(b"RATTLE_DOKPLOY_ORIGIN_READY")==2
        print("PASS: existing private app -> Dokploy origin -> restart -> disable; real HTTP/roles/clone/push/fsck; state unchanged; no secret logging")


if __name__=="__main__":
    if len(sys.argv)==4 and sys.argv[1]=="--child":
        child(Path(sys.argv[2]),sys.argv[3])
    else:
        test()
