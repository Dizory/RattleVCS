#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Future operator preflight + real scratch owner test, local image ID only, rootful Docker CI.
No registries, external providers, host ports or existing volumes. Do not execute
on production Docker. Native image/test architecture must match host.
The OCI PID1 is an idle native initializer; actual supervisor is docker exec.
This intentionally does not claim production entrypoint or Dokploy validation.
"""
import base64, contextlib, hashlib, json, os, platform, re, secrets, sqlite3
import stat, subprocess, sys, tempfile, time
from pathlib import Path

BIN = "/usr/local/bin/"
BASE = "/srv/rattlevcs/"
PINS = ("rv-owner-service", "rv-owner-supervisor", "rv-mcp-reader", "rv-instance-init", "rv-enroll")
SOCKET = "unix:///var/run/docker.sock"
UID = 65532
SLUG = "oci-fixture"
HOST = "oci-fixture.invalid"
PORT = 18080
# All network operations local-only; environment constructed without proxies.
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8",
       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
       "GIT_TERMINAL_PROMPT": "0"}
PHASE = "preflight"
def need(ok):
    if not ok: raise RuntimeError("gate refused")
def cmd(*a, data=None, env=None, timeout=30):
    r = subprocess.run(list(map(str,a)), input=data, capture_output=True,
                       timeout=timeout, env=ENV if env is None else env)
    need(r.returncode == 0)
    return r.stdout
def docker(*a, **k):
    return cmd("docker", "--host", SOCKET, *a, **k)
def sha(p):
    with p.open("rb") as f: return hashlib.file_digest(f, "sha256").hexdigest()
def tree(p):
    # No symlinks, no links/shared inodes, no foreign UID/GID.
    o = {}
    for q in sorted([p,*p.rglob("*")]):
        m = q.lstat()
        need(m.st_uid == UID and m.st_gid == UID and
             (stat.S_ISDIR(m.st_mode) or (stat.S_ISREG(m.st_mode) and m.st_nlink == 1)))
        o[str(q.relative_to(p))] = (m.st_mode, sha(q) if q.is_file() else "")
    return o
def bind(p, dest, ro=False):
    return ["--mount", f"type=bind,src={p},dst={dest}" + (",readonly" if ro else "")]
def flags():
    return ["--pull","never","--network","none","--user",f"{UID}:{UID}",
            "--read-only","--cap-drop","ALL","--security-opt","no-new-privileges",
            "--pids-limit","64","--restart","no","--tmpfs",
            "/state:size=16m,uid=65532,gid=65532,mode=0700,nosuid,nodev,noexec"]
def read_until(p, fragment, after=0, deadline=45):
    end = time.monotonic()+deadline
    while time.monotonic()<end:
        s = p.read_text(errors="replace").splitlines()
        for i,line in enumerate(s[after:],after+1):
            if line.startswith(fragment): return i,line
        time.sleep(.05)
    raise RuntimeError("missing readiness receipt")
def main():
    global PHASE
    need(os.geteuid()==0 and len(sys.argv)==3)
    image = sys.argv[1]
    expected_manifest = sys.argv[2]
    need(re.fullmatch(r"sha256:[a-f0-9]{64}", image) and
         re.fullmatch(r"[a-f0-9]{64}",expected_manifest))
    # Must be deliberately selected local image ID and native runner.
    info = json.loads(docker("image","inspect",image))[0]
    arch = {"aarch64":"arm64","x86_64":"amd64"}[platform.machine()]
    need(info["Id"] == image and info["Architecture"]==arch and info["Os"]=="linux")
    need(info["Config"]["User"]=="65532:65532")
    need(info["Config"]["Entrypoint"]==[BIN+"rv"])
    need(not info["Config"].get("Volumes") and not info["Config"].get("ExposedPorts"))
    need(not any("rootless" in x for x in json.loads(docker("info", "--format", "{{json .SecurityOptions}}"))))
    with tempfile.TemporaryDirectory(prefix="rv-owner-oci-lab.",dir="/tmp") as t:
        root=Path(t)
        # Bind dirs must be visible to rootful daemon on same host.
        for n in ("birth","journal","control","trust"):
            p=root/n;p.mkdir(mode=0o700);os.chown(p,UID,UID)
        cid=None; job=None; inspection=None
        try:
            PHASE="image_manifest"
            inspection=docker("create","--pull","never","--network","none",
                              image,"--help").decode().strip()
            runtime=root/"runtime.sha256"
            docker("cp",inspection+":/usr/share/doc/rattlevcs/NATIVE-RUNTIME-FILES.sha256",runtime)
            need(sha(runtime)==expected_manifest)
            listed={}
            for line in runtime.read_text().splitlines():
                h,sep,path=line.partition("  ")
                need(sep and re.fullmatch("[a-f0-9]{64}",h) and path not in listed)
                listed[path]=h
            pins={}
            for name in PINS:
                out=root/name
                docker("cp",inspection+":"+BIN+name,out)
                need(sha(out)==listed["."+BIN+name])
                pins[name]=sha(out)
            docker("rm",inspection);inspection=None

            PHASE="fresh_init"
            secret=secrets.token_urlsafe(32)
            docker("run","--rm","-i",*flags(),*bind(root/"birth","/birth"),
                   "--entrypoint",BIN+"rv-instance-init",image,"--with-readme",
                   "/birth/instance","oci-fixture","fixtureowner",SLUG,
                   data=(secret+"\n").encode())
            legacy=root/"legacy"
            os.rename(root/"birth/instance/forge",legacy)
            # Seed ONLY generated DB before freeze, matching schema6 personal_token
            # digest. No actual user account, existing credential or live data.
            pat="rvp_"+secrets.token_urlsafe(32)
            need(len(pat)==47)
            db=legacy/"auth/auth.sqlite3"
            now=int(time.time())
            with contextlib.closing(sqlite3.connect(db)) as c:
                need(c.execute("PRAGMA journal_mode=DELETE").fetchone()==("delete",))
                c.execute("PRAGMA foreign_keys=ON")
                c.execute("INSERT INTO personal_tokens VALUES(?,?,?,?,?,?,?,?)",
                          (secrets.token_urlsafe(16),"fixtureowner",SLUG,
                           hashlib.sha256(pat.encode("ascii")).digest(),"read",
                           "local-fixture",now,now+3600))
                c.commit()
                need(c.execute("PRAGMA integrity_check").fetchone()==("ok",))
            active=root/"active"
            # GNU cp -a preserves all data modes, UID/GID; source has one link/file.
            cmd("cp","-a",legacy,active)
            before=tree(legacy)
            need(tree(active)==before and legacy.stat().st_ino!=active.stat().st_ino)
            expected=cmd("git","-c","safe.directory="+str(active/"repos"/(SLUG+".git")),
                         "--git-dir",active/"repos"/(SLUG+".git"),"rev-parse","HEAD").decode().strip()
            need(re.fullmatch("[0-9a-f]{40}",expected))
            grant=root/"paired"
            grant.write_text("RATTLEVCS-RUST-PAIRED-VOLUMES-V1\nuid 65532\n"+
                "".join(f"{n} {(root/n).stat().st_dev} {(root/n).stat().st_ino}\n"
                        for n in ("legacy","active","journal","control")))
            grant.chmod(0o444)

            PHASE="isolated_bootstrap"
            args=[*flags(),*bind(legacy,BASE+"legacy",True),
                  *bind(active,BASE+"active"),*bind(active,BASE+"active-ro",True),
                  *bind(root/"journal",BASE+"journal"),*bind(root/"control",BASE+"control"),
                  *bind(root/"trust",BASE+"trust-setup"),
                  *bind(root/"trust",BASE+"reader-trust",True),
                  *bind(grant,"/etc/rattlevcs/paired-volumes.v1",True)]
            # Keep stdin open but never provide input. Pure production native
            # initializer blocks before generating/writing state; no extra ELF.
            cid=docker("create","-i",*args,"--entrypoint",BIN+"rv-instance-init",
                       image,"/state/idle","idle-instance","fixtureowner","idle-repo").decode().strip()
            docker("start",cid)
            c=json.loads(docker("inspect",cid))[0]
            need(c["State"]["Running"] and c["HostConfig"]["NetworkMode"]=="none"
                 and c["HostConfig"]["ReadonlyRootfs"] and not c["HostConfig"]["Privileged"]
                 and not c["HostConfig"]["PortBindings"] and c["Config"]["OpenStdin"]
                 and c["Config"]["User"]=="65532:65532"
                 and "ALL" in c["HostConfig"]["CapDrop"]
                 and any(x in ("no-new-privileges","no-new-privileges=true","no-new-privileges:true")
                         for x in c["HostConfig"]["SecurityOpt"]))
            expected_mounts={BASE+"legacy":(legacy,False),BASE+"active":(active,True),
                             BASE+"active-ro":(active,False),
                             BASE+"journal":(root/"journal",True),BASE+"control":(root/"control",True),
                             BASE+"trust-setup":(root/"trust",True),
                             BASE+"reader-trust":(root/"trust",False),
                             "/etc/rattlevcs/paired-volumes.v1":(grant,False)}
            reported={m["Destination"]:(Path(m["Source"]),m["RW"]) for m in c["Mounts"]
                      if m["Type"]=="bind"}
            need(reported==expected_mounts)
            need(all(m["Type"]=="bind" or (m["Type"]=="tmpfs" and m["Destination"]=="/state")
                     for m in c["Mounts"]))
            pid=str(c["State"]["Pid"]);need(pid.isdigit() and int(pid)>1)
            need(set(line.split(":")[0].strip() for line in
                     cmd("nsenter","--target",pid,"--net","--","cat","/proc/net/dev").decode().splitlines()
                     if ":" in line)=={"lo"})
            # Host /proc observations are additionally checked in the exact
            # running mount namespace, before the product's own admission.
            process=Path("/proc")/pid
            internal=process/"root"
            mount_ids={}
            for line in (process/"mountinfo").read_text().splitlines():
                f=line.split()
                if f[4] in expected_mounts:
                    need(f[4] not in mount_ids)
                    mount_ids[f[4]]=int(f[0])
                    source,writable=expected_mounts[f[4]]
                    st=source.stat()
                    observed=(internal/f[4].lstrip("/")).stat()
                    need((st.st_dev,st.st_ino)==(observed.st_dev,observed.st_ino))
                    need(("rw" in f[5].split(","))==writable)
                    need(("ro" in f[5].split(","))!=writable)
            need(set(mount_ids)==set(expected_mounts) and
                 len(set(mount_ids.values()))==len(expected_mounts))
            execargs=["exec","--user","65532:65532",cid]
            PHASE="same_namespace_readonly_preflight_negative"
            preflight=[*execargs,BIN+"rv-enroll","preflight-pair",BASE+"legacy",BASE+"active",BASE+"journal",BASE+"control",SLUG]
            # This is the newly created synthetic destination only; no owner
            # has started and the immutable source remains unchanged. Prove a
            # differing valid file cannot be admitted, nor leave side records.
            config=active/"repos"/(SLUG+".git")/"config"
            original_config=config.read_bytes();mode=stat.S_IMODE(config.stat().st_mode)
            ident=(config.stat().st_dev,config.stat().st_ino)
            with config.open("ab") as f:f.write(b"# synthetic mismatch\n");f.flush();os.fsync(f.fileno())
            mismatch=tree(active)
            bad=subprocess.run(["docker","--host",SOCKET,*preflight],env=ENV,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45)
            need(bad.returncode!=0 and tree(active)==mismatch and tree(legacy)==before and not any((root/"journal").iterdir()) and not any((root/"control").iterdir()))
            with config.open("wb") as f:f.write(original_config);f.flush();os.fsync(f.fileno())
            need((config.stat().st_dev,config.stat().st_ino)==ident and stat.S_IMODE(config.stat().st_mode)==mode and tree(active)==before)
            PHASE="same_namespace_readonly_preflight_positive"
            result=docker(*preflight,timeout=45)
            need(result==b"Cold pair preflight passed. No persistent records written; enrollment must independently repeat all checks.\n")
            need(tree(active)==before and tree(legacy)==before and not any((root/"journal").iterdir()) and not any((root/"control").iterdir()))
            # A second preflight must not consume a grant or leave a receipt.
            need(docker(*preflight,timeout=45)==result and not any((root/"journal").iterdir()) and not any((root/"control").iterdir()))
            PHASE="same_namespace_pair"
            docker(*execargs,BIN+"rv-enroll","pair",BASE+"legacy",BASE+"active",
                   BASE+"journal",BASE+"control",SLUG)
            PHASE="same_namespace_ro"
            docker(*execargs,BIN+"rv-enroll","ro",BASE+"active-ro",BASE+"trust-setup",SLUG)
            PHASE="same_namespace_edge_key"
            docker(*execargs,BIN+"rv-enroll","edge-key",BASE+"trust-setup",SLUG)
            enrol=(root/"trust/.rv-cutover-enrollment").read_text().splitlines()
            need(enrol[:4]==["RATTLE-FORGE029-RO-ENROLLMENT-V1",SLUG,BASE+"active-ro",str(mount_ids[BASE+"active-ro"])])
            need(not (internal/"state/idle").exists())
            # No manual edits to receipts, gates or trust. The native code has
            # checked actual mount identities and permissions itself.
            PHASE="native_supervisor"
            log=root/"supervisor.log"
            opts=[BIN+"rv-owner-supervisor","--service",BIN+"rv-owner-service",
                  "--service-sha",pins["rv-owner-service"],"--port",str(PORT),
                  "--max-epochs","2","--","--source-forge",BASE+"legacy",
                  "--forge-copy",BASE+"active","--enrollment",BASE+"journal",
                  "--registry",BASE+"control","--slug",SLUG,
                  "--reader-trust",BASE+"reader-trust","--reader-program",BIN+"rv-mcp-reader",
                  "--reader-sha",pins["rv-mcp-reader"],"--worker-authority",HOST,
                  "--mcp-authority",HOST,"--requests","1"]
            # Git relies only on exact private loopback. PAT stays in temporary
            # env config of host test process, never in argv/log/archive.
            auth=base64.b64encode(("fixtureowner:"+pat).encode()).decode()
            client=dict(ENV, GIT_CONFIG_COUNT="2",
                        GIT_CONFIG_KEY_0="protocol.version",GIT_CONFIG_VALUE_0="0",
                        GIT_CONFIG_KEY_1="http.extraHeader",
                        GIT_CONFIG_VALUE_1="Authorization: Basic "+auth)
            with log.open("w") as out:
                job=subprocess.Popen(["docker","--host",SOCKET,*execargs,*opts],stdout=out,
                                     stderr=subprocess.DEVNULL,env=ENV)
                cursor,listen=read_until(log,f"LISTEN 127.0.0.1:{PORT}")
                need(listen==f"LISTEN 127.0.0.1:{PORT}")
                pids=[]
                for epoch in (1,2):
                    PHASE=f"owner_epoch_{epoch}_ready"
                    cursor,line=read_until(log,f"EPOCH READY {epoch} ",cursor)
                    need(re.fullmatch(rf"EPOCH READY {epoch} [0-9]+",line))
                    pids.append(line.split()[-1])
                    # v0 ls-remote uses one GET advertisement.
                    PHASE=f"owner_epoch_{epoch}_stock_git"
                    got=cmd("nsenter","--target",pid,"--net","--","git","ls-remote",
                            f"http://127.0.0.1:{PORT}/git/{SLUG}.git","refs/heads/main",
                            env=client).decode().strip()
                    need(got==expected+"\trefs/heads/main")
                    PHASE=f"owner_epoch_{epoch}_done"
                    cursor,done=read_until(log,f"EPOCH DONE {epoch}",cursor)
                    need(done==f"EPOCH DONE {epoch}")
                need(job.wait(timeout=15)==0 and len(set(pids))==2)
            PHASE="unchanged_data"
            need(tree(legacy)==before and tree(active)==before)
            need(not (internal/"state/idle").exists())
            result={"status":"PASS","native_arch":arch,"source_image_id":image,
                    "manifest_sha256":expected_manifest,"component_sha256":pins,
                    "real_scratch_owner":True,"readonly_preflight_positive_twice":True,"readonly_preflight_mismatch_refused_without_writes":True,"supervisor_oci_pid1":False,
                    "clean_read_epochs":2,"git_ls_remote_exact_tip":True,
                    "forge_pair_unchanged":True,"verified_same_namespace_mounts":len(mount_ids),"no_network_ingress":True,
                    "mcp_lfs_browser_tls_physical_phone":False}
            print(json.dumps(result,sort_keys=True))
        finally:
            if cid:
                subprocess.run(["docker","--host",SOCKET,"rm","-f",cid],env=ENV,stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL,timeout=15,check=False)
            if job is not None and job.poll() is None:
                job.kill();job.wait(timeout=5)
            if inspection:
                subprocess.run(["docker","--host",SOCKET,"rm","-f",inspection],env=ENV,stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL,timeout=15,check=False)
if __name__=="__main__":
    try: main()
    except Exception as e:
        # Redact command lines, environment, temporary secrets and child logs.
        print(json.dumps({"status":"FAIL","phase":PHASE,"reason":type(e).__name__}))
        raise SystemExit(1)
