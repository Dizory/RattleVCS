# Local regression harness. Never resolves the target name publicly or changes /etc/hosts.
import base64, shutil, os, secrets, signal, socket, ssl, subprocess as sp, sys, tempfile, time
from pathlib import Path
import pilot
def run(a,**kw):
    return sp.run(a,check=True,capture_output=True,timeout=60,**kw)
def child(t,n):
    pilot.DATA=t/"data"; pilot.TLS=t/"tls"
    pilot.exact_mount=lambda *a:True # only branch substituted; tested separately with synthetic mountinfo
    signal.signal(signal.SIGTERM,lambda *a:sys.exit(0))
    pilot.main(n)
def main():
 with tempfile.TemporaryDirectory() as td:
    t=Path(td);data=t/"data";data.mkdir(mode=0o700);g=t/"tls";g.mkdir()
    d=pilot.DOMAIN; port=8443
    for p in (8080,8443):
        with socket.socket() as s:
            s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(("127.0.0.1",p))
    for fn in ["server-chain.pem","server.key"]:assert not (g/fn).exists()
    run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-noenc","-days","2","-subj","/CN=localtest","-addext","basicConstraints=critical,CA:TRUE","-keyout",str(t/"ca.key"),"-out",str(g/"pilot-ca.pem")])
    run(["openssl","req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-noenc","-subj","/CN="+d,"-keyout",str(g/"server.key"),"-out",str(t/"r.csr")])
    ex=t/"ext";ex.write_text("basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:"+d+"\nextendedKeyUsage=serverAuth\n")
    run(["openssl","x509","-req","-days","1","-in",str(t/"r.csr"),"-CA",str(g/"pilot-ca.pem"),"-CAkey",str(t/"ca.key"),"-CAcreateserial","-extfile",str(ex),"-out",str(g/"server-chain.pem")])
    read=secrets.token_urlsafe(36);write=secrets.token_urlsafe(36)
    env={**os.environ,"RV_READ_TOKEN":read,"RV_WRITE_TOKEN":write}
    cwd=Path(__file__).resolve().parent
    url=f"https://{d}:{port}/repo.git"
    def git(w,*args,role=None,fail=False):
        e={k:v for k,v in os.environ.items() if not k.startswith(("GIT_","CURL_")) and k.upper() not in ("HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY")}
        e.update(GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT="0")
        if role:
            val=base64.b64encode(("rattle:"+role).encode()).decode();e.update(GIT_CONFIG_COUNT="1",GIT_CONFIG_KEY_0="http.extraHeader",GIT_CONFIG_VALUE_0="Authorization: Basic "+val)
        p=sp.run(["git","-c","http.sslBackend=openssl","-c","http.sslVerify=true","-c","http.sslCAInfo="+str(g/"pilot-ca.pem"),"-c",f"http.curloptResolve={d}:{port}:127.0.0.1",*args],cwd=w,env=e,capture_output=True,timeout=40)
        assert bool(p.returncode)==fail,(args[0],p.returncode)
        return p.stdout
    def connect(group,name=d,tls="-tls1_3",ok=True):
        p=sp.run(["openssl","s_client","-connect","127.0.0.1:8443","-servername",name,"-CAfile",str(g/"pilot-ca.pem"),"-verify_hostname",name,"-verify_return_error","-brief",tls,"-groups",group],input=b"",capture_output=True,timeout=5)
        assert (p.returncode==0)==ok,(group,name,tls,p.returncode)
        if ok: assert "X25519MLKEM768" in p.stderr.decode()
    def start():
        log=t/"service.log"; before=log.read_text().count("RATTLE_PRIVATE_PILOT_READY") if log.exists() else 0; out=log.open("ab",buffering=0);p=sp.Popen([sys.executable,"-B",str(Path(__file__).resolve()),"child",td,os.environ.get("RV_TEST_NGINX") or shutil.which("nginx") or "/usr/sbin/nginx"],cwd=cwd,env={**env,"PYTHONUNBUFFERED":"1"},stdout=out,stderr=out);out.close()
        for _ in range(120):
            try:
                pilot.check_edge(g/"pilot-ca.pem")
                if log.read_text().count("RATTLE_PRIVATE_PILOT_READY")>before:break
                time.sleep(.1)
            except (OSError,ValueError):
                if p.poll() is not None:raise RuntimeError("local pilot exited: "+log.read_text()[-850:])
                time.sleep(.1)
        else:p.terminate();p.wait();raise RuntimeError("not ready")
        return p
    src=t/"source";src.mkdir();git(src,"init","-b","main","-q");git(src,"config","user.email","pilot@example.invalid");git(src,"config","user.name","Test")
    (src/"hello").write_bytes(b"persist");git(src,"add","hello");git(src,"commit","-qm","first");oid=git(src,"rev-parse","HEAD")
    p=start()
    try:
        connect("X25519MLKEM768");connect("X25519",ok=False);connect("X25519",tls="-tls1_2",ok=False)
        connect("X25519MLKEM768","alternate.example.invalid",ok=False)
        git(src,"push",url,"main",role=read,fail=True);git(src,"push",url,"main",role=write)
    finally:p.terminate();p.wait(timeout=10)
    p=start()
    try:
        git(t,"clone",url,"cloned",role=read);assert git(t/"cloned","rev-parse","HEAD")==oid;assert (t/"cloned/hello").read_bytes()==b"persist"
        git(t/"cloned","fsck","--strict")
    finally:p.terminate();p.wait(timeout=10)
    log=(t/"service.log").read_text();assert all(v not in log and base64.b64encode(("rattle:"+v).encode()).decode() not in log for v in (read,write)), "Credential in isolated test log"
    assert log.count("RATTLE_PRIVATE_PILOT_READY")==2, "Missing explicit READY marker"
    print("ok: strict hybrid handshake, classical/TLS1.2/other SNI refused; read-token push refused, write push, restarted with SAME data, stock verified clone and fsck; no tokens in output")
if __name__=="__main__":
    if len(sys.argv)==4:
        child(Path(sys.argv[2]),sys.argv[3])
    else:
        main()
else:
    import unittest

    class LegacyLocalRoundtrip(unittest.TestCase):
        def test_current_legacy_ingress_roundtrip(self):
            if not (os.environ.get("RV_TEST_NGINX") or shutil.which("nginx") or Path("/usr/sbin/nginx").is_file()):
                self.skipTest("local nginx not available; set RV_TEST_NGINX")
            main()
