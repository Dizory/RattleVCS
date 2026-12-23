"""Old executable -> new Forge -> reboot -> old executable, on disposable storage."""
import base64
import hashlib
import http.client
import os
from pathlib import Path
import secrets
import signal
import subprocess as sp
import sys
import tempfile
import time
from urllib.parse import urlencode

HOST="forge.example.invalid"
HERE=Path(__file__).resolve().parent

def child(app,work,nginx):
    sys.path.insert(0,str(app))
    import pilot
    signal.signal(signal.SIGTERM,lambda *a:sys.exit(0))
    pilot.DATA=work/"data"; pilot.FORGE=work/"forge";pilot.TLS=work/"tls"
    pilot.exact_mount=lambda path,table=None,readonly=False:not readonly  # only disposable volumes are modeled here
    pilot.main(nginx)

def test():
    import persist_probe
    persist_probe.pilot.exact_mount=lambda *a:True  # temporary equivalent of the named volume in this harness
    old=Path(os.environ["RV_TEST_OLD_APP"]).resolve()
    new=Path(os.environ.get("RV_TEST_NEW_APP",HERE)).resolve()
    nginx=os.environ["RV_TEST_NGINX"]
    with tempfile.TemporaryDirectory(prefix="rv-forge-upgrade-") as tmp:
        work=Path(tmp);data=work/"data";root=work/"forge";data.mkdir(0o700);root.mkdir(0o700)
        log=work/"private.log"
        def start(app,domain,feature):
            prev=log.read_bytes().count(b"RATTLE_PRIVATE_PILOT_READY") if log.exists() else 0
            env={k:v for k,v in os.environ.items() if not k.startswith("RV_")}
            env.update(RV_PILOT_BOOTSTRAP="1", RV_DOKPLOY_DOMAIN=str(domain), RV_FORGE=str(feature),RV_FORGE011_INIT="fresh",PYTHONUNBUFFERED="1",PYTHONDONTWRITEBYTECODE="1")
            with log.open("ab",buffering=0) as f:
                p=sp.Popen([sys.executable,"-B",__file__,"--child",str(app),tmp,nginx],env=env,stdout=f,stderr=f)
            for _ in range(250):
                if p.poll() is not None:
                    # Log contains no actual credentials; don't reveal arbitrary request details.
                    raise RuntimeError("Service startup failed: "+str(log.read_text().splitlines()[-1:])[:230])
                if log.read_bytes().count(b"RATTLE_PRIVATE_PILOT_READY")>prev: return p
                time.sleep(.1)
            p.terminate();p.wait(10);raise RuntimeError("Startup timeout")
        def stop(p):
            p.terminate();assert p.wait(12)==0
        def req(path,method="GET",fields=None,extra=()):
            h={"Host":HOST,"X-Forwarded-Proto":"https"}|dict(extra)
            if fields is not None:h.update({"Origin":"https://"+HOST,"Content-Type":"application/x-www-form-urlencoded"})
            c=http.client.HTTPConnection("127.0.0.1",8081,timeout=20)
            try:
                c.request(method,path,headers=h,body=urlencode(fields) if fields is not None else None)
                with c.getresponse() as r:return r.status,r.read(1_000_000),dict(r.getheaders())
            finally:c.close()
        def contents_digests():
            return {str(p.relative_to(data)):hashlib.sha256(p.read_bytes()).digest() for p in data.rglob("*") if p.is_file()}
        p=start(old,0,0)
        try: persist_probe.probe("seed",data=data,app=old)
        finally:stop(p)
        p=start(old,1,0)
        try:assert req("/")[1]==b"RattleVCS test service\n";before=contents_digests()
        finally:stop(p)
        p=start(new,1,1)
        try:
            assert req("/")[0:1]==(200,) and b"RattleVCS Forge" in req("/")[1]
            assert req("/assets/forge.css")[0]==200
            assert req("/",extra=[("X-Forwarded-Proto","http")])[0]==403
            assert req("/",extra=[("Host","alternate.example.invalid")])[0]==404
            import forge_auth
            passwd=secrets.token_urlsafe(27);store=forge_auth.Store(root/"auth")
            store.bootstrap("smokeowner",passwd)
            code,_,hdr=req("/login","POST",{"username":"smokeowner","password":passwd})
            assert code==303
            cookie=hdr["Set-Cookie"].split(";",1)[0];csrf=store.session(cookie.split("=",1)[1])[2]
            assert req("/repos","POST",{"slug":"roundtrip","csrf":csrf},[("Cookie",cookie)])[0]==303
            assert req("/r/roundtrip",extra=[("Cookie",cookie)])[0]==200
            cred=base64.b64encode(("smokeowner:"+passwd).encode()).decode()
            git_url="/git/roundtrip.git/info/refs?service=git-upload-pack"
            assert req(git_url)[0]==401 and req(git_url,extra=[("Authorization","Basic "+cred)])[0]==200
            assert contents_digests()==before
        finally:stop(p)
        p=start(new,1,1)
        try:
            assert req("/r/roundtrip",extra=[("Cookie",cookie)])[0]==200
            assert req(git_url,extra=[("Authorization","Basic "+cred)])[0]==200
        finally:stop(p)
        p=start(old,1,0)
        try:
            assert req("/")[1]==b"RattleVCS test service\n"
            assert req(git_url)[0]==404
            rd=(data/".rv-dokploy-domain-v1/read.token").read_bytes().strip()
            auth="Basic "+base64.b64encode(b"rattle:"+rd).decode()
            assert req("/repo.git/info/refs?service=git-upload-pack",extra=[("Authorization",auth)])[0]==200
            assert contents_digests()==before and (root/"repos/roundtrip.git/HEAD").exists()
        finally:stop(p)
        assert b"RATTLE_FORGE_READY" in log.read_bytes()
        for secret in (passwd.encode(),cred.encode(),cookie.split("=",1)[1].encode(),csrf.encode(),rd,auth.encode()):assert secret not in log.read_bytes()
        print("PASS original pilot -> Forge ingress, session + repository -> Forge restart -> original pilot; all legacy files byte-identical")
if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="--child":child(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4])
    else:test()
