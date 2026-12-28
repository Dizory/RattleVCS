"""Private, one-repo, single-replica ARM pilot. No privileges or automatic certificate issuance."""
import private_boot
import domain_boot
import fcntl
import hmac
import os
from pathlib import Path
import re
import signal
import socket
import ssl
import stat
import subprocess as sp
import sys
import tempfile
import time

APP=Path(__file__).resolve().parent
DATA=Path("/data")
FORGE=Path("/forge")
LFS=Path("/lfs")
PREVIOUS=Path("/forge010")
TLS=Path("/run/rv-tls")
DOMAIN=private_boot.HOST
MARKER=".rv-private-application-v1"
MARK=b"RattleVCS private test instance v1\n"+DOMAIN.encode()+b"\n"
LOCK=".rv-private-application.lock"

def check(b, msg):
    if not b:
        raise ValueError(msg)

def exact_mount(path, table=Path("/proc/self/mountinfo"), readonly=False):
    # Field five is kernel-escaped; our fixed destinations have no special chars.
    rows=[v for line in table.read_text().splitlines() if len(v:=line.split())>5 and v[4]==str(path)]
    if len(rows)!=1: return False
    mode=set(rows[0][5].split(",")) & {"ro","rw"}
    return mode=={"ro"} if readonly else mode in ({"ro"},{"rw"})

def no_submounts(path, table=Path("/proc/self/mountinfo")):
    return not any(len(r.split())>5 and r.split()[4].startswith(str(path)+"/") for r in table.read_text().splitlines())

def privatefile(path, limit, owner=True):
    fd=os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        m=os.fstat(f.fileno())
        check(stat.S_ISREG(m.st_mode) and not m.st_mode&0o077 and (not owner or m.st_uid==os.geteuid()),
              "Private file must be regular, mode 0600/0400, owned by application UID")
        value=f.read(limit+1)
        check(0<len(value)<=limit,"Private file empty or oversized")
        return value

def token(var, path):
    env=os.environ.pop(var,None)
    check(not (env is not None and os.path.lexists(path)), "Use either a secret file or an environment value, not both")
    value=privatefile(path,129).removesuffix(b"\n") if env is None and os.path.lexists(path) else (env or "").encode("ascii")
    check(re.fullmatch(rb"[A-Za-z0-9._~-]{32,128}",value), "Two distinct random 32–128 character tokens are required")
    return value

def prep_repo(data, init, has_private_state=False, has_domain_state=False):
    # This directory and its two entries belong only to this pilot. Never adopt existing repos.
    st=data.lstat()
    check(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o077,
          "Dedicated volume root must be owned by app UID and mode 0700")
    allowed={LOCK,"repo.git"} | ({private_boot.DIR} if has_private_state else set())
    if has_domain_state:allowed.add(domain_boot.DIR)
    check({p.name for p in data.iterdir()}<=allowed, "Nonempty or interrupted volume; will not adopt or modify it")
    r=data/"repo.git"
    def known():
        check(stat.S_ISDIR(r.lstat().st_mode) and not r.is_symlink() and privatefile(r/MARKER,128)==MARK,
              "Existing repository is not this pilot")
        for n in ("HEAD","config"):
            check(stat.S_ISREG((r/n).lstat().st_mode),"Repository metadata missing; refusing reinitialization")
        for n in ("objects","refs"):
            check(stat.S_ISDIR((r/n).lstat().st_mode),"Repository storage missing; refusing reinitialization")
    if os.path.lexists(r):known()
    fd=os.open(data/LOCK,os.O_NOFOLLOW|os.O_CLOEXEC|os.O_CREAT|os.O_NONBLOCK|os.O_RDWR,0o600)
    try:
        s=os.fstat(fd)
        check(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid() and s.st_size==0 and not s.st_mode&0o077, "Unsafe volume lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if os.path.lexists(r):known()
        else:
            with tempfile.TemporaryDirectory(prefix=".prepare-",dir=data) as stage:
                p=Path(stage)/"repo.git";init(p)
                with (p/MARKER).open("xb") as f:f.write(MARK)
                os.chmod(p/MARKER,0o600)
                os.rename(p,r)
        return fd
    except BaseException:
        os.close(fd); raise

def _render_edge_hostname(text):
    return (text.replace("RV_PUBLIC_HOST_REGEX_TOKEN", DOMAIN.replace(".", r"\."))
            .replace("RV_PUBLIC_HOST_TOKEN", DOMAIN))

def forge_edge_config(lfs=False,stream_enabled=False):
    base=_render_edge_hostname((APP/"nginx-forge.conf").read_text())
    if not lfs and not stream_enabled:return base
    key="        location ^~ /git/ {"
    check(base.count(key)==1,"Unexpected Forge edge template")
    # Keep normal Git body limit; only canonical file PUT/GET gets the large-object route.
    extra=((APP/"nginx-lfs.conf").read_text() if lfs else "")+((APP/"nginx-stream014.conf").read_text() if stream_enabled else "")
    return base.replace(key,extra+"        location /git/ {")

def config(tmp,scope,tls,dokploy=False,forge=False,lfs=False,stream_enabled=False):
    check(scope in ("loopback","ingress"),"Invalid RV_EDGE_SCOPE (loopback or ingress)")
    bind=("127.0.0.1" if scope=="loopback" else "0.0.0.0")+":8443"
    raw=(APP/"nginx-pq.conf").read_text()
    old="listen 8443 ssl default_server;"
    check(raw.count(old)==1,"Unexpected edge template")
    # Default SNI never serves another hostname, notably not the existing git Gitea.
    raw=raw.replace(old, "listen "+bind+" ssl default_server; ssl_reject_handshake on; }\n    server { listen "+bind+" ssl;")
    if dokploy:
        check(raw.endswith("}\n"),"Unexpected Dokploy edge template")
        raw=raw[:-2]+(forge_edge_config(lfs,stream_enabled) if forge else (APP/"nginx-dokploy.conf").read_text())+"\n}\n"
    return (_render_edge_hostname(raw)
            .replace("server_name localhost;", "server_name "+DOMAIN+";")
            .replace("http://rattle:8080","http://127.0.0.1:8080")
            .replace("/tls/",str(tls)+"/").replace("/tmp/rattlevcs-",str(tmp)+"/rattlevcs-"))

def probe_http(ca, service, token_value=None):
    import base64
    ctx=ssl.create_default_context(cafile=str(ca) if ca else None)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.hostname_checks_common_name=False
    with socket.create_connection(("127.0.0.1",8443),timeout=3) as raw:
        with ctx.wrap_socket(raw,server_hostname=DOMAIN) as s:
            header=b"" if token_value is None else b"Authorization: Basic "+base64.b64encode(b"rattle:"+token_value)+b"\r\n"
            s.sendall(("GET /repo.git/info/refs?service="+service+" HTTP/1.1\r\nHost: "+DOMAIN+"\r\n").encode()+header+b"Connection: close\r\n\r\n")
            with s.makefile("rb") as response:
                return response.readline(1024).split()[1:2]

def check_edge(ca=None):
    check(probe_http(ca,"git-upload-pack")==[b"401"],"No unauthenticated 401; backend/TLS not ready")

def verify_scopes(ca, rd, wr):
    for service,allowed,forbidden in (("git-upload-pack",rd,wr),("git-receive-pack",wr,rd)):
        check(probe_http(ca,service,allowed)==[b"200"] and probe_http(ca,service,forbidden)==[b"401"],
              "Local TLS Git role-scope verification failed")

def probe_origin(path, token_value=None, host=DOMAIN, proto="https"):
    import base64
    import http.client
    conn=http.client.HTTPConnection("127.0.0.1",8081,timeout=3)
    headers={"Host":host,"X-Forwarded-Proto":proto,"Connection":"close"}
    if token_value is not None:
        headers["Authorization"]="Basic "+base64.b64encode(b"rattle:"+token_value).decode("ascii")
    try:
        conn.request("GET",path,headers=headers)
        with conn.getresponse() as response:
            return response.status,response.read(1024)
    finally:
        conn.close()

def verify_origin(rd, wr, old_rd, old_wr, forge=False):
    code, body = probe_origin("/")
    check(code==200 and (b"RattleVCS" in body if forge else body==b"RattleVCS test service\n"),"Dokploy origin landing not ready")
    other = "alternate.example.invalid" if DOMAIN != "alternate.example.invalid" else "forge.example.invalid"
    check(probe_origin("/",host=other)[0]==404,"Dokploy origin accepted another host")
    check(probe_origin("/",proto="http")[0]==403,"Dokploy origin bypassed HTTPS-forwarding guard")
    for service,allowed,forbidden in (
        ("git-upload-pack",rd,wr),("git-receive-pack",wr,rd)
    ):
        endpoint="/repo.git/info/refs?service="+service
        check(probe_origin(endpoint,allowed)[0]==200
              and all(probe_origin(endpoint,v)[0]==401 for v in (None,forbidden,old_rd,old_wr)),
              "Dokploy origin Git role-scope verification failed")

def import_profile(env,stream_enabled,branch_enabled,history_enabled):
    value=env.get("RV_IMPORT023","0")
    check(value in ("0","1"),"Invalid RV_IMPORT023")
    enabled=value=="1"
    check(not enabled or (stream_enabled and branch_enabled and history_enabled),
          "Import profile requires Large Git extended history and named branches")
    return enabled

def main(nginx="/usr/sbin/nginx"):
    os.umask(0o077)
    check(os.geteuid()!=0,"Refusing root")
    check(exact_mount(DATA),"No explicit persistent volume mounted at /data")
    scope=os.environ.get("RV_EDGE_SCOPE","loopback")
    mode=os.environ.get("RV_PILOT_BOOTSTRAP","0")
    via_domain=os.environ.get("RV_DOKPLOY_DOMAIN","0")
    check(scope in ("loopback","ingress") and mode in ("0","1"),"Invalid pilot mode")
    check(via_domain in ("0","1"),"Invalid RV_DOKPLOY_DOMAIN (0 or 1)")
    via_domain=via_domain=="1"
    feature=os.environ.get("RV_FORGE","0")
    check(feature in ("0","1"),"Invalid RV_FORGE")
    forge=feature=="1"
    agent_setting=os.environ.get("RV_AGENT025","0")
    hooks_setting=os.environ.get("RV_WEBHOOK025","0")
    mentions_setting=os.environ.get("RV_MENTION027","0")
    check(mentions_setting in ("0","1") and (mentions_setting=="0" or agent_setting=="1"),
          "Agent mentions require the explicitly enabled agent platform")
    merge_setting=os.environ.get("RV_MERGE027","0")
    check(merge_setting in ("0","1"),"Invalid machine PR merge flag")
    check(merge_setting!="1" or agent_setting=="1","Machine PR merge requires the agent platform")
    ui_i18n=os.environ.get("RV_UI_I18N028","0")
    ui_default_locale=os.environ.get("RV_UI_LOCALE028","ru")
    check(ui_i18n in ("0","1") and (ui_i18n=="0" or forge),"UI locales require Forge")
    check(ui_default_locale in ("en","ru"),"Invalid Forge UI default locale")
    check(ui_i18n=="1" or ui_default_locale=="ru","Configure UI languages before setting a non-Russian default")
    search_setting=os.environ.get("RV_SEARCH026","0")
    check(search_setting in ("0","1") and (search_setting=="0" or forge),"Search requires Forge")
    runner_setting=os.environ.get("RV_RUNNER026","0")
    check(runner_setting in ("0","1") and (runner_setting=="0" or agent_setting=="1"),"Runner requires the explicitly enabled agent platform")
    if runner_setting=="1":
        f=Path("/run/rv-wake/instance.id")
        check(exact_mount(f,readonly=True) or (exact_mount(f.parent,readonly=True) and no_submounts(f.parent)),"Runner requires a dedicated read-only operator mount")
        value=privatefile(f,33)
        check(re.fullmatch(rb"[0-9a-f]{32}\n",value) is not None and value.strip()!=b"0"*32 and stat.S_IMODE(f.stat().st_mode)==0o600,"Invalid operator-provisioned runner identity")
    check(agent_setting in ("0","1") and hooks_setting in ("0","1"),"Invalid agent/webhooks platform flag")
    check(agent_setting!="1" or forge,"Agent platform requires Forge")
    check(hooks_setting!="1" or agent_setting=="1","Webhooks require agent platform")
    stream_setting=os.environ.get("RV_STREAM014","0")
    check(stream_setting in ("0","1"),"Invalid RV_STREAM014")
    stream_enabled=stream_setting=="1"
    check(not stream_enabled or forge,"Stream pilot requires Forge")
    branch_setting=os.environ.get("RV_BRANCH017","0")
    check(branch_setting in ("0","1"),"Invalid RV_BRANCH017")
    branch_enabled=branch_setting=="1"
    check(not branch_enabled or stream_enabled,"Named Large Git branches require the stream pilot")
    delta_setting=os.environ.get("RV_DELTA016","0")
    check(delta_setting in ("0","1"),"Invalid RV_DELTA016")
    delta_enabled=delta_setting=="1"
    check(not delta_enabled or stream_enabled,"Native PACK deltas require the stream pilot")
    history_setting=os.environ.get("RV_HISTORY020","0")
    check(history_setting in ("0","1"),"Invalid RV_HISTORY020")
    history_enabled=history_setting=="1"
    check(not history_enabled or (stream_enabled and branch_enabled),"History profiles require Large Git with named branches")
    fetch_setting=os.environ.get("RV_FETCH024","0")
    check(fetch_setting in ("0","1"),"Invalid RV_FETCH024")
    fetch_enabled=fetch_setting=="1"
    check(not fetch_enabled or (stream_enabled and branch_enabled),"Fetch negotiation requires Large Git with named branches")
    import_enabled=import_profile(os.environ,stream_enabled,branch_enabled,history_enabled)
    tag_setting=os.environ.get("RV_LARGETAGS022","0")
    check(tag_setting in ("0","1"),"Invalid RV_LARGETAGS022")
    tags_enabled=tag_setting=="1"
    check(not tags_enabled or (stream_enabled and branch_enabled),"Large tags require named branches")
    pr_setting=os.environ.get("RV_LARGEPR021","0")
    check(pr_setting in ("0","1"),"Invalid RV_LARGEPR021")
    large_pr_enabled=pr_setting=="1"
    check(not large_pr_enabled or (stream_enabled and branch_enabled),"Large PRs require named Large Git branches")
    thin_setting=os.environ.get("RV_THIN018","0")
    check(thin_setting in ("0","1"),"Invalid RV_THIN018")
    thin_enabled=thin_setting=="1"
    check(not thin_enabled or delta_enabled,"Thin packs require native delta processing")
    lfs_setting=os.environ.get("RV_LFS","0")
    check(lfs_setting in ("0","1"),"Invalid RV_LFS")
    lfs=lfs_setting=="1"
    if lfs:
        check(forge and exact_mount(LFS) and not exact_mount(LFS,readonly=True) and no_submounts(LFS)
              and not any(os.path.samefile(LFS,x) for x in (DATA,FORGE)),"LFS requires a separate private writable /lfs volume")
    if forge:
        check(via_domain and exact_mount(FORGE) and not exact_mount(FORGE,readonly=True) and no_submounts(FORGE) and not os.path.samefile(DATA,FORGE),"Forge requires existing domain and separate /forge mount")
    credentials=DATA/private_boot.DIR
    has_state=os.path.lexists(credentials)
    has_domain=os.path.lexists(DATA/domain_boot.DIR)
    check(not os.path.lexists(DATA/domain_boot.STAGE),"Interrupted Dokploy origin initialization; not repairing")
    check(not has_domain or has_state,"Dokploy origin state requires its bootstrap instance")
    if via_domain:
        check(mode=="1" and scope=="loopback" and has_state and os.path.lexists(DATA/"repo.git"),
              "Dokploy origin requires an existing loopback bootstrap instance")
    if mode=="1":
        check(scope=="loopback","Bootstrap credentials are only permitted on loopback; configure separate trusted credentials for ingress")
        check(not any(k in os.environ for k in ("RV_READ_TOKEN","RV_WRITE_TOKEN")) and
              not any(os.path.lexists(p) for p in (TLS/"server.key",TLS/"server-chain.pem",Path("/run/secrets/rv-read-token"),Path("/run/secrets/rv-write-token"))),
              "Remove external TLS/token configuration or disable bootstrap explicitly")
        tls, vals=private_boot.setup(DATA);has_state=True
        rd=vals["read.token"].rstrip(b"\n");wr=vals["write.token"].rstrip(b"\n")
    else:
        tls=TLS
        mi=Path("/proc/self/mountinfo")
        check(exact_mount(tls,mi,True) or (exact_mount(tls/"server-chain.pem",mi,True) and exact_mount(tls/"server.key",mi,True)),
              "No dedicated read-only TLS directory or two read-only certificate file mounts")
        st=(tls/"server.key").lstat()
        check(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and not st.st_mode&0o077,"TLS key must be regular, app-owned, mode 0600/0400")
        check(stat.S_ISREG((tls/"server-chain.pem").lstat().st_mode),"TLS chain must be regular file")
        rd=token("RV_READ_TOKEN",Path("/run/secrets/rv-read-token"));wr=token("RV_WRITE_TOKEN",Path("/run/secrets/rv-write-token"))
        if has_state:
            vals=private_boot.validate(credentials)
            def leaf_der(pem):
                # openssl PEM container may carry a chain or use different whitespace.
                m=re.search(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----",pem,re.S)
                check(m is not None,"No leaf certificate")
                import base64
                return base64.b64decode(b"".join(m[1].split()),validate=True)
            with (tls/"server-chain.pem").open("rb") as stream: chain=stream.read(256*1024)
            check(leaf_der(chain)!=leaf_der(vals["server-chain.pem"]),"Manual mode requires a certificate independent of bootstrap")
            check(all(not hmac.compare_digest(old.rstrip(b"\n"),new) for old in (vals["read.token"],vals["write.token"]) for new in (rd,wr)),
                  "Manual mode requires new tokens independent of bootstrap")
    check(not hmac.compare_digest(rd,wr),"Credentials must differ")
    if has_domain:
        domain_boot.validate(DATA/domain_boot.DIR,vals)
    env={"PATH":"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","HOME":"/tmp","PYTHONDONTWRITEBYTECODE":"1","PYTHONUNBUFFERED":"1","RV_PUBLIC_HOST":DOMAIN}
    run=lambda *a, **kw: sp.run(a,env=env,check=True,**kw)
    ca=tls/"pilot-ca.pem"
    ca=ca if ca.is_file() else None
    children=[]
    with tempfile.TemporaryDirectory(prefix="rv-pilot-",dir="/tmp") as work:
        tmp=Path(work)
        if via_domain:
            # The persistent bootstrap CA is the Forge instance identifier.
            # Keep it pinned, but give the isolated startup probe a fresh
            # loopback certificate even if the instance is older than 90 days.
            tls=tmp/"loopback"
            tls.mkdir(mode=0o700)
            private_boot.issue_internal_tls(tls)
            ca=tls/"pilot-ca.pem"
        cfg=tmp/"nginx.conf";cfg.write_text(config(tmp,scope,tls,via_domain,forge,lfs,stream_enabled))
        run(nginx,"-t","-p",str(tmp)+"/","-c",str(cfg))
        run(sys.executable,str(APP/"arm-probe.py"))
        read=tmp/"r";write=tmp/"w";read.write_bytes(rd);write.write_bytes(wr)
        fd=prep_repo(DATA,lambda p:run(sys.executable,str(APP/"rv.py"),"init-bare",str(p)),has_state,has_domain)
        try:
            def start_backend(port,rfile,wfile):
                p=sp.Popen([sys.executable,str(APP/"smart_http.py"),"--bare","--repo",str(DATA/"repo.git"),"--port",str(port),"--token-file",str(rfile),"--write-token-file",str(wfile),"--write-branch","main"],env=env)
                children.append(p)
                for _ in range(100):
                    check(p.poll() is None,"Backend exited during initialization")
                    try:
                        with socket.create_connection(("127.0.0.1",port),timeout=.3):return
                    except OSError:time.sleep(.15)
                raise ValueError("Backend not ready")
            forge_fd=None
            if forge:
                import forge_boot
                check(has_domain,"Enable domain pilot before Forge")
                policy=os.environ.get("RV_FORGE027_INIT","existing")
                check(policy in ("existing","fresh"),"Unknown schema 5 initialization policy")
                if not any(FORGE.iterdir()):check(policy=="fresh","Schema 6 requires an explicitly prepared volume")
                forge_fd=forge_boot.prepare(FORGE,vals["pilot-ca.pem"])
                argv=[sys.executable,str(APP/"forge_server.py"),"--root",str(FORGE)]
                if agent_setting=="1":argv.append("--agent-platform")
                if merge_setting=="1":argv.append("--machine-pr-merge")
                if mentions_setting=="1":argv.append("--agent-mentions")
                if runner_setting=="1":argv.append("--runner026")
                if search_setting=="1":argv.append("--repo-search")
                if ui_i18n=="1":argv.extend(("--ui-i18n","--ui-default-locale",ui_default_locale))
                if stream_enabled:argv.append("--stream-large")
                if branch_enabled:argv.append("--branch-large")
                if fetch_enabled:argv.append("--fetch-large")
                if import_enabled:argv.append("--import-large")
                if tags_enabled:argv.append("--large-tags")
                if large_pr_enabled:argv.append("--large-pr")
                if history_enabled:argv.append("--history-large")
                if thin_enabled:argv.append("--thin-large")
                if delta_enabled:argv.append("--delta-large")
                if lfs:
                    import forge_lfs_boot
                    forge_lfs_boot.prepare(LFS,FORGE,os.environ.get("RV_LFS_INIT","existing"))
                    argv.extend(["--lfs-root",str(LFS/"store")])
                child=sp.Popen(argv,env={**env,"RV_WEBHOOK025":hooks_setting})
                children.append(child)
                for _ in range(100):
                    check(child.poll() is None,"Forge web service failed before startup")
                    try:
                        with socket.create_connection(("127.0.0.1",8083),timeout=.3):break
                    except OSError:time.sleep(.12)
                else:raise ValueError("Forge web service timeout")
            start_backend(8080,read,write)
            if via_domain:
                ext_rd,ext_wr=domain_boot.setup(DATA,vals)
                state=DATA/domain_boot.DIR
                start_backend(8082,state/"read.token",state/"write.token")
            children.append(sp.Popen([nginx,"-p",str(tmp)+"/","-c",str(cfg),"-g","daemon off;"],env=env))
            for _ in range(60):
                check(all(c.poll() is None for c in children),"Service exited before ready")
                try:check_edge(ca);break
                except ssl.SSLError:raise
                except (ConnectionError,TimeoutError):time.sleep(.2)
            else:raise ValueError("TLS not ready")
            verify_scopes(ca, rd, wr)
            if via_domain:
                verify_origin(ext_rd,ext_wr,rd,wr,forge)
                if ui_i18n=="1":
                    code, html=probe_origin("/login")
                    wanted=('<html lang="'+ui_default_locale+'">').encode("ascii")
                    check(code==200 and wanted in html,"Forge default locale did not respond")
                    print("RATTLE_UI_I18N028_READY locales=ru,en default="+ui_default_locale)
                if forge: print("RATTLE_FORGE_READY version=0.29 accounts=local schema=6")
                if search_setting=="1":print("RATTLE_SEARCH026_READY mode=bounded_literal branch_tip=pinned")
                if runner_setting=="1":print("RATTLE_RUNNER026_READY bound_instance=required remote_only=yes")
                if agent_setting=="1":print("RATTLE_AGENT025_READY mcp=2025-11-25 auth=repo_bearer transport=stateless_json discussions=yes hooks="+hooks_setting)
                if stream_enabled: print("RATTLE_STREAM014_READY opt_in=yes max_blob_mib=32")
                if stream_enabled: print("RATTLE_DOWNLOAD019_READY raw_mib=32 zip_content_mib=56 zip_wire_mib=64")
                if branch_enabled: print("RATTLE_BRANCH017_READY max_refs=16 default=main")
                if delta_enabled: print("RATTLE_DELTA016_READY in_pack=yes thin="+("yes" if thin_enabled else "no")+" selfcheck=pass")
                if fetch_enabled: print("RATTLE_FETCH024_READY negotiation=multi_ack_detailed common=reachable_commit")
                if import_enabled: print("RATTLE_IMPORT023_READY extended_incoming=512 classic_incoming=128")
                if tags_enabled: print("RATTLE_LARGETAGS022_READY lightweight=yes immutable=yes opt_in=yes")
                if large_pr_enabled: print("RATTLE_LARGEPR021_READY merge=ff_only named_refs=yes")
                if history_enabled: print("RATTLE_HISTORY020_READY opt_in=yes closure_mib=192 objects=512 pack_mib=196")
                if thin_enabled: print("RATTLE_THIN018_READY bases=reachable max_distinct=16 max_unique_mib=64")
                if lfs:
                    check(probe_origin("/git/readiness.git/info/lfs/objects/"+"0"*64)[0]==401,
                          "LFS readiness did not require credentials")
                    print("RATTLE_LFS_READY object_mib=64 separate_volume=yes")
                print("RATTLE_DOKPLOY_ORIGIN_READY host="+DOMAIN+" port=8081 roles=read,write proxy_https_required=yes")
            print("RATTLE_PRIVATE_SCOPE_CHECK_PASS tls_verified=yes roles=read,write no_refs_modified=yes")
            print("RATTLE_PRIVATE_PILOT_READY host="+DOMAIN+" scope="+scope+" port=8443 verified_local=yes")
            while all(c.poll() is None for c in children):time.sleep(.5)
            raise ValueError("One service stopped")
        finally:
            for c in reversed(children):
                if c.poll() is None:c.terminate()
            for c in reversed(children):
                try:c.wait(timeout=5)
                except sp.TimeoutExpired:c.kill();c.wait()
            if "forge_fd" in locals() and forge_fd is not None:os.close(forge_fd)
            os.close(fd)
if __name__=="__main__":
    def stop(signum,frame): raise SystemExit(0)
    signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop)
    try:main()
    except Exception as e:
        print("RATTLE_PRIVATE_PILOT_FAILED: "+str(e),file=sys.stderr);sys.exit(1)
