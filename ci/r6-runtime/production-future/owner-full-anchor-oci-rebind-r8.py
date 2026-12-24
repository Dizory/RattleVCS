#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Manual fresh-namespace rebind after witnessed native V2 clean stop, synthetic CI.
No registries, external providers, host ports or existing volumes. Do not execute
on production Docker. Native image/test architecture must match host.
Actual native supervisor is PID1; all trust mounts RO from creation.
Native emit reads in serving namespace; detached operator installer writes.
Only synthetic full anchor; not durable production rebind authorization.
"""
import base64, contextlib, hashlib, json, os, platform, re, secrets, shutil, sqlite3
import signal, stat, subprocess, sys, tempfile, time
from pathlib import Path

BIN = "/usr/local/bin/"
BASE = "/srv/rattlevcs/"
PINS = ("rv-owner-service", "rv-owner-supervisor", "rv-mcp-reader", "rv-instance-init", "rv-enroll","rv-rust-collab","rv-browser","rv-edge")
SOCKET = "unix:///var/run/docker.sock"
UID = 65532
SLUG = "oci-fixture"
HOST = "git.example.org"
EDGE=18081
PORT = 18080
# All network operations local-only; environment constructed without proxies.
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8",
       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
       "GIT_TERMINAL_PROMPT": "0"}
PHASE = "preflight"
RESULT = {}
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
    need(os.geteuid()==0 and len(sys.argv)==6)
    client_python=Path(sys.argv[3]).absolute();lfs_client=Path(sys.argv[4]).resolve(strict=True);lfs_pin=sys.argv[5]
    need(client_python.is_file() and os.access(client_python,os.X_OK) and lfs_client.name=="git-lfs" and sha(lfs_client)==lfs_pin and re.fullmatch(r"[a-f0-9]{64}",lfs_pin))
    client_script=Path(__file__).with_name("anchor-full-rebind-client-r3.py").resolve(strict=True)
    need(sha(client_script)=="941053bc0a72e1a4f107e15cf8257efd8e02b940463165be719f8e7fc674ca8c")
    image = sys.argv[1]
    expected_manifest = sys.argv[2]
    need(re.fullmatch(r"sha256:[a-f0-9]{64}", image) and
         re.fullmatch(r"[a-f0-9]{64}",expected_manifest))
    # Must be deliberately selected local image ID and native runner.
    info = json.loads(docker("image","inspect",image))[0]
    host=platform.machine();arch={"aarch64":"arm64","x86_64":"amd64"}[host]
    expected_machine={"x86_64":62,"aarch64":183}[host]
    def native_elf(path):
        with Path(path).open("rb") as f:raw=f.read(20)
        need(len(raw)==20 and raw[:6]==b"\x7fELF\x02\x01" and int.from_bytes(raw[18:20],"little")==expected_machine)
    for tool in (client_python,lfs_client,Path(shutil.which("git",path=ENV["PATH"])),Path("/usr/sbin/nginx")):
        native_elf(tool)
    need(info["Id"]==image and info["Architecture"]==arch and info["Os"]=="linux")
    need(info["Config"]["User"]=="65532:65532")
    need(info["Config"]["Entrypoint"]==[BIN+"rv-owner-supervisor"] and info["Config"]["Cmd"]==["--operator-launch-full-v2"])
    need(not info["Config"].get("Volumes") and not info["Config"].get("ExposedPorts"))
    need(not any("rootless" in x for x in json.loads(docker("info", "--format", "{{json .SecurityOptions}}"))))
    with tempfile.TemporaryDirectory(prefix="rv-owner-oci-lab.",dir="/tmp") as t:
        root=Path(t)
        # Bind dirs must be visible to rootful daemon on same host.
        for n in ("birth","active","journal","control","trust","writer","browser","pr","lfs-enrollment","edge-spool"):
            p=root/n;p.mkdir(mode=0o700);os.chown(p,UID,UID)
        cid=None; job=None; inspection=None; namespace_fds=[]
        try:
            PHASE="image_manifest"
            inspection=docker("create","--pull","never","--network","none",
                              "--entrypoint",BIN+"rv",image,"--help").decode().strip()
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
            # Fresh source has only owner and seeded README; do not insert
            # credentials into SQLite. Native copy-fresh refuses nonfresh auth.
            active=root/"active"
            old_lfs=root/"lfs-original";new_lfs=root/"lfs-copy"
            os.rename(root/"birth/instance/lfs",old_lfs)
            # The full product must initialize its independent empty LFS
            # copy natively after the actual paired Forge is admitted.
            new_lfs.mkdir(mode=0o700);os.chown(new_lfs,UID,UID);lfs_before=tree(old_lfs)
            need(not any(new_lfs.iterdir()) and not any((old_lfs/"store/repos").iterdir()))
            before=tree(legacy)
            config=root/"operator-config";config.mkdir(mode=0o755)
            grant=config/"paired-volumes.v1"
            grant.write_text("RATTLEVCS-RUST-PAIRED-VOLUMES-V1\nuid 65532\n"+
                "".join(f"{n} {(root/n).stat().st_dev} {(root/n).stat().st_ino}\n"
                        for n in ("legacy","active","journal","control")))
            grant.chmod(0o444)
            PHASE="native_copy_fresh"
            docker("run","--rm",*flags(),*bind(legacy,BASE+"legacy",True),
                   *bind(active,BASE+"active"),*bind(root/"journal",BASE+"journal"),
                   *bind(root/"control",BASE+"control"),*bind(config,"/etc/rattlevcs",True),
                   "--entrypoint",BIN+"rv-enroll",image,"copy-fresh",BASE+"legacy",BASE+"active",
                   BASE+"journal",BASE+"control",SLUG,timeout=60)
            need(tree(active)==before and tree(legacy)==before)
            for rel in before:
                a=(legacy/rel).stat();b=(active/rel).stat()
                need((a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino))
            expected=cmd("git","-c","safe.directory="+str(active/"repos"/(SLUG+".git")),
                         "--git-dir",active/"repos"/(SLUG+".git"),"rev-parse","HEAD").decode().strip()
            need(re.fullmatch("[0-9a-f]{40}",expected))

            PHASE="isolated_bootstrap"
            mount_specs={
                BASE+"legacy":(legacy,False),BASE+"active":(active,True),
                BASE+"active-ro":(active,False),BASE+"journal":(root/"journal",True),
                BASE+"control":(root/"control",True),
                BASE+"reader-trust":(root/"trust",False),BASE+"active-auth-rw":(active/"auth",True),
                BASE+"writer-trust":(root/"writer",False),BASE+"browser-trust":(root/"browser",False),
                BASE+"pr-trust":(root/"pr",False),
                BASE+"lfs-original":(old_lfs,False),BASE+"lfs-copy":(new_lfs,True),
                BASE+"lfs-enrollment":(root/"lfs-enrollment",True),BASE+"edge-spool":(root/"edge-spool",True),
                "/etc/rattlevcs":(config,False)}
            def docker_args(specs):
                args=flags()
                for target,(source,writable) in specs.items():args.extend(bind(source,target,not writable))
                return args
            cid=docker("create",*docker_args(mount_specs),image).decode().strip()
            docker("start",cid)
            c=json.loads(docker("inspect",cid))[0]
            need(c["State"]["Running"] and c["HostConfig"]["NetworkMode"]=="none"
                 and c["HostConfig"]["ReadonlyRootfs"] and not c["HostConfig"]["Privileged"]
                 and not c["HostConfig"]["PortBindings"] and not c["Config"]["OpenStdin"]
                 and c["Config"]["User"]=="65532:65532"
                 and c["Config"]["Entrypoint"]==[BIN+"rv-owner-supervisor"] and c["Config"]["Cmd"]==["--operator-launch-full-v2"]
                 and "ALL" in c["HostConfig"]["CapDrop"]
                 and any(x in ("no-new-privileges","no-new-privileges=true","no-new-privileges:true")
                         for x in c["HostConfig"]["SecurityOpt"]))
            expected_mounts=mount_specs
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
            def observed_mounts():
                lines=[line.split() for line in (process/"mountinfo").read_text().splitlines()]
                ids={}; exact={}
                for f in lines:
                    if f[4] in expected_mounts:
                        need(f[4] not in ids)
                        ids[f[4]]=int(f[0]);exact[f[4]]=f
                        source,writable=expected_mounts[f[4]]
                        st=source.stat();observed=(internal/f[4].lstrip("/")).stat()
                        need((st.st_dev,st.st_ino)==(observed.st_dev,observed.st_ino))
                        need(("rw" in f[5].split(","))==writable and ("ro" in f[5].split(","))!=writable)
                need(set(ids)==set(expected_mounts) and len(set(ids.values()))==len(expected_mounts))
                for target in (BASE+"reader-trust",BASE+"writer-trust",BASE+"browser-trust",BASE+"pr-trust"):
                    f=exact[target];back=Path(f[3]);need(back.is_absolute() and "\\" not in f[3])
                    for r in lines:
                        need(not (r[4].startswith(target+"/")))
                        if r[2]==f[2] and "rw" in r[5].split(","):
                            x=Path(r[3]);need(x.is_absolute() and "\\" not in r[3] and not x.is_relative_to(back) and not back.is_relative_to(x))
                    need("ro" in f[5].split(","))
                need(not any(x[4].endswith("-setup") for x in lines))
                return ids
            mount_ids=observed_mounts()
            RESULT["all_trust_ro_at_create"]=True
            need((internal/"proc/1/exe").readlink().name=="rv-owner-supervisor")
            def logs():
                r=subprocess.run(["docker","--host",SOCKET,"logs",cid],capture_output=True,env=ENV,timeout=10)
                need(r.returncode==0)
                return (r.stdout+r.stderr).decode(errors="replace").splitlines()
            need(not any(x.startswith(("LISTEN ","EPOCH READY ")) for x in logs()))
            execargs=["exec","--user","65532:65532",cid]
            PHASE="same_namespace_pair"
            docker(*execargs,BIN+"rv-enroll","pair",BASE+"legacy",BASE+"active",
                   BASE+"journal",BASE+"control",SLUG)
            # A native pair must initialize both bounded roster roots. No
            # hand-written registry or writer records are allowed.
            for name in ("native-enrolled-v2","native-journals-v2"):
                q=root/"control"/name
                need(q.is_dir() and not any(q.iterdir()))
            PHASE="same_namespace_native_copy_fresh_lfs"
            docker(*execargs,BIN+"rv-enroll","copy-fresh-lfs",BASE+"legacy",BASE+"active",BASE+"journal",BASE+"control",
                   BASE+"lfs-original",BASE+"lfs-copy",SLUG,timeout=60)
            need(tree(old_lfs)==lfs_before and tree(new_lfs)==lfs_before)
            for rel in lfs_before:
                a=(old_lfs/rel).stat();b=(new_lfs/rel).stat()
                need((a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino))
            need(not any((root/"lfs-enrollment").iterdir()))
            PHASE="emit_and_install_ro_trust"
            ro=BASE+"active-ro";rw=BASE+"active-auth-rw";ctl=BASE+"control"
            base_args=[BASE+"legacy",BASE+"active",BASE+"journal",ctl]
            roles={"reader":root/"trust","writer":root/"writer","browser":root/"browser","pr":root/"pr"}
            def devino(p):
                m=p.stat();return f"{m.st_dev}:{m.st_ino}"
            def assert_private_record(p,raw=None):
                m=p.lstat();need(stat.S_ISREG(m.st_mode) and m.st_uid==UID and m.st_gid==UID and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o600)
                if raw is not None:need(p.read_bytes()==raw)
            def install(role,raw,kind,wrong=False):
                nonlocal mount_ids
                backing=roles[role];target=BASE+role+"-trust"
                # Exact emitted bytes only: independent operator namespace
                # contains this one writable backing, root-owned RO permit,
                # and no original/copy/DB/running serving volume alias.
                before=tree(backing)
                approval=root/("install-"+role+"-"+kind+("-wrong" if wrong else ""))
                approval.mkdir(mode=0o755)
                digest=hashlib.sha256(raw).hexdigest()
                if wrong:digest="0"*64 if digest!="0"*64 else "1"*64
                name="install-emitted.v1"
                if kind=="enrollment":
                    permit=("RATTLEVCS-RUST-INSTALL-EMITTED-V1\nuid 65532\ngid 65532\n"
                        f"role {role}\npath {target}\nidentity {devino(backing)}\nslug {SLUG}\nrecord-sha256 {digest}\nedge-key create\n")
                    operation=["install-emitted",target,SLUG]
                    success=b"Installed approved private enrollment and generated an internal edge credential. Its value is not displayed.\n"
                else:
                    k={"roster":"roster-writer","pr":"pr","merge-issue":"browser-pr-merge-issue"}[kind]
                    need((role,k) in (("writer","roster-writer"),("pr","pr"),("browser","browser-pr-merge-issue")))
                    prior=sha(backing/".rv-collab-rw-enrollment") if role!="pr" else "none"
                    edge="preserve" if role!="pr" else "absent"
                    permit=("RATTLEVCS-RUST-INSTALL-GRANT-V1\nuid 65532\ngid 65532\n"
                        f"role {role}\nkind {k}\npath {target}\nidentity {devino(backing)}\nslug {SLUG}\n"
                        f"record-sha256 {digest}\nprior-record-sha256 {prior}\nedge-key {edge}\n")
                    operation=["install-emitted-grant",k,target,SLUG]
                    success=b"Installed approved private grant. No edge credential was generated or changed.\n"
                permit_path=approval/name
                fd=os.open(permit_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444)
                with os.fdopen(fd,"wb") as f:f.write(permit.encode());f.flush();os.fsync(f.fileno())
                need(stat.S_IMODE(permit_path.stat().st_mode)==0o444 and permit_path.stat().st_uid==0)
                def invoke(expect_success,case):
                    c2=docker("create","-i",*flags(),*bind(backing,target),*bind(approval,"/etc/rattlevcs",True),
                              "--entrypoint",BIN+"rv-enroll",image,*operation).decode().strip()
                    try:
                        v=json.loads(docker("inspect",c2))[0];h=v["HostConfig"]
                        need(v["Image"]==image and v["Config"]["User"]=="65532:65532" and v["Config"]["OpenStdin"]
                             and h["NetworkMode"]=="none" and h["ReadonlyRootfs"] and not h["Privileged"] and not h["PortBindings"] and "ALL" in h["CapDrop"]
                             and not h.get("CapAdd") and any(x in ("no-new-privileges","no-new-privileges=true","no-new-privileges:true") for x in h["SecurityOpt"]))
                        binds={x["Destination"]:(Path(x["Source"]),x["RW"]) for x in v["Mounts"] if x["Type"]=="bind"}
                        need(binds=={target:(backing,True),"/etc/rattlevcs":(approval,False)})
                        need(all(x["Type"]=="bind" or (x["Type"]=="tmpfs" and x["Destination"]=="/state") for x in v["Mounts"]))
                        r=subprocess.run(["docker","--host",SOCKET,"start","-a","-i",c2],input=raw,capture_output=True,env=ENV,timeout=30)
                        state=json.loads(docker("inspect",c2))[0]["State"]
                        RESULT.setdefault("installer",[]).append({"role":role,"record":kind,"case":case,"exit":r.returncode,"container_exit":state["ExitCode"]})
                        need(not state["Running"] and not state["OOMKilled"])
                        if expect_success:
                            need(r.returncode==0 and state["ExitCode"]==0 and r.stdout==success and not r.stderr)
                        else:
                            need(r.returncode!=0 and state["ExitCode"]!=0 and not r.stdout)
                    finally:docker("rm","-f",c2)
                    need(observed_mounts()==mount_ids)
                invoke(not wrong,"wrong_permit" if wrong else "approved")
                if wrong:need(tree(backing)==before)
                else:
                    # Same permit and exact stdin in a NEW disposable
                    # installer must refuse existing records, no overwrite.
                    sealed=tree(backing)
                    invoke(False,"stale_permit_reuse")
                    need(tree(backing)==sealed)
            active_dir=internal/(BASE+"active-ro").lstrip("/")
            auth_dir=active_dir/"auth";repos_dir=active_dir/"repos";repo_dir=repos_dir/(SLUG+".git")
            reg=(repo_dir/".rv-forge-registration").read_text()
            need(re.fullmatch(r"[a-z0-9-]+:[0-9a-f]{64}",reg) is not None)
            for role in ("reader","writer","browser"):
                target=BASE+role+"-trust";before_trust=tree(roles[role]);need(len(before_trust)==1)
                if role=="reader":
                    raw=docker(*execargs,BIN+"rv-enroll","emit-ro",ro,target,SLUG)
                    expected_raw="\n".join(["RATTLE-FORGE029-RO-ENROLLMENT-V1",SLUG,ro,str(mount_ids[ro]),
                        *[devino(x) for x in (active_dir,auth_dir,auth_dir/"auth.sqlite3",repos_dir,repo_dir)],reg,""]).encode()
                    leaf=".rv-cutover-enrollment"
                else:
                    raw=docker(*execargs,BIN+"rv-enroll","emit-rw",ro,rw,target,SLUG)
                    expected_raw="\n".join(["RATTLE-FORGE029-COLLAB-RW-ENROLLMENT-V1",SLUG,ro,rw,str(mount_ids[ro]),str(mount_ids[rw]),
                        *[devino(x) for x in (active_dir,auth_dir,repos_dir,repo_dir,auth_dir/"auth.sqlite3",repo_dir/".rv-forge-registration")],reg,""]).encode()
                    leaf=".rv-collab-rw-enrollment"
                need(raw==expected_raw and tree(roles[role])==before_trust)
                if role=="reader":install(role,raw,"enrollment",wrong=True)
                install(role,raw,"enrollment")
                assert_private_record(roles[role]/leaf,raw);assert_private_record(roles[role]/".rv-edge-key")
                need((internal/target.lstrip("/")/leaf).read_bytes()==raw)
            keys=[(roles[n]/".rv-edge-key").read_bytes() for n in ("reader","writer","browser")]
            need(len(set(keys))==3 and all(re.fullmatch(rb"[0-9a-f]{64}\n",k) for k in keys));keys.clear()
            PHASE="emit_secondary_grants"
            writer_raw=docker(*execargs,BIN+"rv-enroll","emit-roster-writer",*base_args,ro,rw,BASE+"writer-trust",SLUG,"340","340")
            need(writer_raw==f"RATTLE-RUST-COLLAB-WRITER-V1\npaired-anchor\n{reg}\n340\n340\n".encode())
            install("writer",writer_raw,"roster")
            assert_private_record(root/"writer"/".rv-roster-write-v1",writer_raw)
            pr_raw=docker(*execargs,BIN+"rv-enroll","emit-pr",*base_args,BASE+"pr-trust",SLUG,"open-and-ff-merge")
            parts=pr_raw.decode().splitlines();need(len(parts)==6 and parts[:3]==["RV-RUST-REGISTERED-PR-V1",SLUG,reg] and re.fullmatch(r"[0-9a-f]{64}",parts[3]) and parts[4:]==["1","1"])
            install("pr",pr_raw,"pr")
            assert_private_record(root/"pr"/".rv-rust-pr-lane-v1",pr_raw)
            marker=docker(*execargs,BIN+"rv-enroll","emit-browser-pr-merge-issue",*base_args,ro,rw,BASE+"browser-trust",BASE+"pr-trust",SLUG,"allow-mcp-pr-merge-issuance")
            need(marker==f"RATTLE-RUST-BROWSER-PR-MERGE-ISSUE-V1\n{SLUG}\n{reg}\n".encode())
            install("browser",marker,"merge-issue")
            assert_private_record(root/"browser"/".rv-browser-pr-merge-issue-v1",marker)
            PHASE="native_lfs_binding"
            docker(*execargs,BIN+"rv-enroll","lfs",*base_args,BASE+"lfs-original",BASE+"lfs-copy",BASE+"lfs-enrollment",SLUG)
            need(sorted(x.name for x in (root/"lfs-enrollment").iterdir())==["binding"])
            need(tree(legacy)==before and tree(active)==before and tree(old_lfs)==lfs_before and tree(new_lfs)==lfs_before)
            need((root/"control"/".rv-native-catalogue-plan").is_file() and not (root/"control"/".rv-edge-key").exists() and not (root/"control"/".rv-collab-rw-enrollment").exists())
            need(observed_mounts()==mount_ids)
            need(not any(x.startswith(("LISTEN ","EPOCH READY ")) for x in logs()))
            PHASE="explicit_fresh_pid1_permit"
            names=("legacy","active","journal","control","active-ro","reader-trust")
            volumes=(legacy,active,root/"journal",root/"control",active,root/"trust")
            def identity(p):
                m=p.stat()
                return f"{m.st_dev} {m.st_ino}"
            plan=("RATTLEVCS-RUST-LAUNCH-PLAN-V1\nprofile anchor-minimal-native\n"
                  f"slug {SLUG}\n"+
                  "".join(f"{n} {identity(v)}\n" for n,v in zip(names,volumes))+
                  f"owner-sha256 {pins['rv-owner-service']}\nreader-sha256 {pins['rv-mcp-reader']}\n"+
                  f"binding-sha256 {sha(root/'journal'/'binding')}\nauthority {HOST}\nlisten-port {PORT}\n")
            boot=(internal/"proc/sys/kernel/random/boot_id").read_text().strip()
            ticks=(internal/"proc/1/stat").read_text().rsplit(") ",1)[1].split()[19]
            permit=("RATTLEVCS-RUST-LAUNCH-PERMIT-V1\n"+
                     f"plan-sha256 {hashlib.sha256(plan.encode()).hexdigest()}\nboot-id {boot}\n"+
                     f"mount-namespace {identity(process/'ns/mnt')}\npid1-start-ticks {ticks}\n"+
                     "".join(f"mount-{n} {mount_ids[BASE+n]}\n" for n in names)+
                     f"reader-enrollment-sha256 {sha(root/'trust'/'.rv-cutover-enrollment')}\n")
            def publish(name,body):
                q=config/(name+".new")
                fd=os.open(q,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o444)
                with os.fdopen(fd,"wb") as f:
                    f.write(body.encode()); f.flush(); os.fsync(f.fileno())
                os.chmod(q,0o444); q.rename(config/name)
                d=os.open(config,os.O_RDONLY|os.O_DIRECTORY)
                try: os.fsync(d)
                finally: os.close(d)
            extra=("active-auth-rw","writer-trust","lfs-original","lfs-copy","lfs-enrollment","pr-trust","edge-spool","browser-trust")
            extra_volumes=(active/"auth",root/"writer",old_lfs,new_lfs,root/"lfs-enrollment",root/"pr",root/"edge-spool",root/"browser")
            full_plan=("RATTLEVCS-RUST-FULL-LAUNCH-PLAN-V2\nprofile anchor-full-native\n"
                f"base-plan-sha256 {hashlib.sha256(plan.encode()).hexdigest()}\n"+
                "".join(f"{n} {identity(v)}\n" for n,v in zip(extra,extra_volumes))+
                f"writer-sha256 {pins['rv-rust-collab']}\nbrowser-sha256 {pins['rv-browser']}\nedge-sha256 {pins['rv-edge']}\n"+
                "mcp-write-mask 340\napi-write-mask 340\npr-mode open-and-ff-merge\nbrowser-pr-merge-issue 1\nlfs-uploads 1\n"+
                f"edge-bind-ip 127.0.0.1\nedge-peer-ip 127.0.0.1\nedge-port {EDGE}\n")
            records=(root/"trust"/".rv-edge-key",root/"writer"/".rv-collab-rw-enrollment",
                root/"writer"/".rv-edge-key",root/"writer"/".rv-roster-write-v1",
                root/"browser"/".rv-collab-rw-enrollment",root/"browser"/".rv-edge-key",
                root/"control"/".rv-native-catalogue-plan",root/"lfs-enrollment"/"binding",
                root/"pr"/".rv-rust-pr-lane-v1",root/"trust"/".rv-cutover-enrollment",root/"browser"/".rv-browser-pr-merge-issue-v1")
            for p in records:
                m=p.stat();need(m.st_uid==UID and m.st_gid==UID and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o600)
            full_permit=("RATTLEVCS-RUST-FULL-LAUNCH-PERMIT-V2\n"+
                f"base-permit-sha256 {hashlib.sha256(permit.encode()).hexdigest()}\n"+
                f"full-plan-sha256 {hashlib.sha256(full_plan.encode()).hexdigest()}\n"+
                f"network-namespace {identity(process/'ns/net')}\n"+
                "".join(f"mount-{n} {mount_ids[BASE+n]}\n" for n in extra)+
                "".join(f"record-{i}-sha256 {sha(p)}\n" for i,p in enumerate(records)))
            publish("launcher-plan.v1",plan)
            publish("launcher-permit.v1",permit)
            publish("full-launch-plan.v2",full_plan)
            need(not any(x.startswith(("LISTEN ","EPOCH READY ")) for x in logs()))
            publish("full-launch-permit.v2",full_permit)
            PHASE="native_pid1_listen_ready"
            deadline=time.monotonic()+120
            while time.monotonic()<deadline:
                records=logs()
                if any(re.fullmatch(r"EPOCH READY 1 [0-9]+",x) for x in records):
                    break
                need(json.loads(docker("inspect",cid))[0]["State"]["Running"])
                time.sleep(.2)
            else: raise RuntimeError("missing PID1 owner ready")
            need(f"LISTEN 127.0.0.1:{PORT}" in records)
            need(any(x.startswith("EDGE ") for x in records))
            need(observed_mounts()==mount_ids)
            first_mount_namespace=identity(process/"ns/mnt");first_network_namespace=identity(process/"ns/net");first_ticks=ticks
            namespace_fds=[os.open(process/"ns/mnt",os.O_RDONLY),os.open(process/"ns/net",os.O_RDONLY)]
            PHASE="actual_private_tls_full_client"
            # Child shares only the disposable container network namespace.
            # Its DNS override is confined to a distinct unshared host mount
            # namespace. Host /etc/hosts is independently fingerprinted.
            host_hosts=sha(Path("/etc/hosts"))
            client_proc=subprocess.Popen(["nsenter","--target",pid,"--net","--","unshare",
                "--mount","--propagation","private","--",str(client_python),"-B",str(client_script),
                str(root),identity(process/"ns/net"),identity(Path("/proc/self/ns/mnt")),
                str(lfs_client),lfs_pin],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                env=ENV,start_new_session=True)
            try:
                client_stdout,_=client_proc.communicate(json.dumps({"password":secret,"initial":expected}).encode(),timeout=200)
            except subprocess.TimeoutExpired:
                os.killpg(client_proc.pid,signal.SIGTERM)
                try:client_proc.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    os.killpg(client_proc.pid,signal.SIGKILL);client_proc.wait(timeout=5)
                raise
            finally:
                # Kill only the still-live fixture process group. On success
                # the child has already reaped its own proxy; avoid touching
                # a process group number after that process has exited.
                if client_proc.poll() is None:
                    try:os.killpg(client_proc.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    client_proc.wait(timeout=5)
                secret=None
                need(sha(Path("/etc/hosts"))==host_hosts)
            client_details=json.loads(client_stdout)
            # Pinned client emits only narrow structured diagnostics; never
            # output raw stderr, command strings or credentials.
            RESULT["client"]=client_details
            need(client_proc.returncode==0 and client_details.get("status")=="PASS")
            verified=client_details["checks"]
            need(verified["actual_browser_login"] is True and verified["actual_mcp_read_write_pr_merge"] is True and verified["stock_lfs_bytes"]==65536)
            need(verified["native_browser_issued_scoped_credentials"] is True and verified["canonical_tls_and_ingress_denials"] is True)
            need(verified["read_pat_write_denied"] is True and verified["portless_lfs_action"] is True)
            need(verified["stock_git_one_step_review_and_read_pat_denial"] is True and verified["stock_git_local_main_merged"] is True)
            need(verified["stock_git_review_exact_clone_fsck"] is True and verified["stock_git_unrelated_malformed_stale_collision_deletion_denied"] is True)
            for acl_label in ("stock_git_direct_acl","stock_lfs_direct_acl"):
                need(verified[acl_label+"_proof"] is True)
                need(verified[acl_label+"_statuses"]=={"read_upload":200,"read_receive":401,"write_receive":200})
            for denied_label in ("stock_git_read_pat_new_branch","stock_lfs_reader_push_denied"):
                need(verified[denied_label+"_denial"]["direct_acl_proven"] is True)
            final=verified["final_tip"];oid=verified["stock_lfs_sha256"];merged=verified["merged_tip"]
            need(re.fullmatch("[a-f0-9]{40}",final) and re.fullmatch("[a-f0-9]{40}",merged) and re.fullmatch("[a-f0-9]{64}",oid))
            PHASE="actual_docker_sigterm_clean_handback"
            docker("stop","--time","240",cid,timeout=250)
            state=json.loads(docker("inspect",cid))[0]["State"]
            records=logs()
            need(not state["Running"] and state["ExitCode"]==0 and not state["OOMKilled"])
            need(records.count("EPOCH VERIFIED STOP 1")==1 and not any(x.startswith("EPOCH READY 2 ") for x in records))
            PHASE="cold_exact_full_readback"
            need(tree(legacy)==before and tree(old_lfs)==lfs_before)
            repo=active/"repos"/(SLUG+".git")
            def cold_git(*args):
                return cmd("git","-c","safe.directory="+str(repo),"--git-dir",repo,*args)
            need(cold_git("rev-parse","main").decode().strip()==final)
            cold_git("fsck","--strict","--full","--no-dangling")
            obj=new_lfs/"store/repos"/SLUG/oid
            need(obj.stat().st_size==65536 and sha(obj)==oid and not any((new_lfs/"store/staging").iterdir()))
            db=active/"auth/auth.sqlite3"
            need(not any(db.with_name(db.name+x).exists() for x in ("-wal","-shm","-journal")))
            with contextlib.closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as sql:
                need(sql.execute("PRAGMA integrity_check").fetchone()==("ok",))
                need(sql.execute("SELECT title,status FROM issues WHERE slug=? AND number=1",(SLUG,)).fetchone()==("Full OCI issue","open"))
                need(sql.execute("SELECT status,merged_oid FROM pull_requests WHERE slug=? AND number=1",(SLUG,)).fetchone()==("merged",merged))
            active_after=tree(active);lfs_after=tree(new_lfs)
            # Record actual stopped state before any new container is created.
            saved={p:tree(p) for p in (legacy,active,root/"journal",root/"control",old_lfs,new_lfs,root/"lfs-enrollment",root/"edge-spool",root/"trust",root/"writer",root/"browser",root/"pr")}
            def assert_persistent():
                for p,expected_tree in saved.items():need(tree(p)==expected_tree)
            first_config=config
            old_config={p.name:(p.stat().st_mode,sha(p)) for p in config.iterdir()}
            inspect_config=root/"stopped-inspector-config";inspect_config.mkdir(mode=0o755)
            inspect_grant=inspect_config/"paired-volumes.v1"
            fd=os.open(inspect_grant,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444)
            with os.fdopen(fd,"wb") as f:f.write((first_config/"paired-volumes.v1").read_bytes());f.flush();os.fsync(f.fileno())
            need(inspect_config.stat().st_uid==0 and inspect_grant.stat().st_uid==0)
            def native_stopped_inspect():
                # No serving owner or other source/copy client is running.
                # Seven fixed native custody mounts, never trust/edge/auth
                # aliases. Only same approved root config is bound RO.
                nonlocal cid
                diag={"check":"owner_stopped"}
                RESULT.setdefault("native_inspections",[]).append(diag)
                need(not json.loads(docker("inspect",cid))[0]["State"]["Running"])
                diag["check"]="operator_approval_exact"
                specs={
                    BASE+"legacy":(legacy,False),BASE+"active":(active,True),
                    BASE+"journal":(root/"journal",True),BASE+"control":(root/"control",True),
                    BASE+"lfs-original":(old_lfs,False),BASE+"lfs-copy":(new_lfs,True),
                    BASE+"lfs-enrollment":(root/"lfs-enrollment",True),
                    "/etc/rattlevcs":(inspect_config,False)}
                approval=inspect_grant
                need(list(inspect_config.iterdir())==[approval] and approval.read_bytes()==(first_config/"paired-volumes.v1").read_bytes())
                need(approval.stat().st_uid==0 and stat.S_IMODE(approval.stat().st_mode)==0o444)
                command=[BIN+"rv-enroll","inspect-stop-state-full",
                    BASE+"legacy",BASE+"active",BASE+"journal",BASE+"control",
                    BASE+"lfs-original",BASE+"lfs-copy",BASE+"lfs-enrollment",SLUG]
                # Create without start; inspect exact selected native operator
                # container before executing its read-only stopped-state code.
                diag["check"]="operator_create"
                op=docker("create",*docker_args(specs),"--entrypoint",command[0],image,*command[1:]).decode().strip()
                try:
                    diag["check"]="operator_container_policy"
                    v=json.loads(docker("inspect",op))[0];h=v["HostConfig"]
                    need(v["Image"]==image and v["Config"]["Entrypoint"]==command[:1] and v["Config"]["Cmd"]==command[1:]
                        and v["Config"]["User"]=="65532:65532" and not v["Config"]["OpenStdin"]
                        and h["NetworkMode"]=="none" and h["ReadonlyRootfs"] and not h["Privileged"] and not h["PortBindings"] and "ALL" in h["CapDrop"]
                        and not h.get("CapAdd") and any(x in ("no-new-privileges","no-new-privileges=true","no-new-privileges:true") for x in h["SecurityOpt"]))
                    diag["check"]="operator_exact_mounts"
                    binds={x["Destination"]:(Path(x["Source"]),x["RW"]) for x in v["Mounts"] if x["Type"]=="bind"}
                    need(binds==specs and all(x["Type"]=="bind" or (x["Type"]=="tmpfs" and x["Destination"]=="/state") for x in v["Mounts"]))
                    diag["check"]="native_inspector_execution"
                    try:
                        r=subprocess.run(["docker","--host",SOCKET,"start","-a",op],capture_output=True,env=ENV,timeout=45)
                    except subprocess.TimeoutExpired:
                        diag["outcome"]="timeout"
                        raise
                    st=json.loads(docker("inspect",op))[0]["State"]
                    # Finite categories only. No raw stdout/stderr, paths,
                    # data digest, or child diagnostic text ever reported.
                    known=b"Offline enrollment refused; check the selected mounts, existing grants and ownership.\n"
                    allowed_stages=("mount-scope","admission","receipt-pr-row","baseline-graph","database","census","lfs","deadline")
                    categories={("Offline stopped inspection refused: "+stage+".\n").encode():stage for stage in allowed_stages}
                    refusal_stage=categories.get(r.stderr)
                    if refusal_stage is not None:diag["native_stage"]=refusal_stage
                    diag.update(exit=int(r.returncode),container_exit=int(st["ExitCode"]),oom_killed=bool(st["OOMKilled"]),
                        running=bool(st["Running"]),stdout_shape=("empty" if not r.stdout else "digest" if re.fullmatch(rb"[0-9a-f]{64}\n",r.stdout) else "unexpected"),
                        stderr_category=("empty" if not r.stderr else "native_enrollment_refusal" if r.stderr==known else "native_inspector_refusal" if refusal_stage is not None else "other_redacted"))

                    need(r.returncode==0 and not st["Running"] and st["ExitCode"]==0 and not st["OOMKilled"] and not r.stderr)
                    diag["check"]="native_digest_shape"
                    need(re.fullmatch(rb"[0-9a-f]{64}\n",r.stdout))
                    out=r.stdout.decode().strip()
                finally:docker("rm","-f",op)
                diag["check"]="persistent_tree_unchanged"
                assert_persistent()
                diag["check"]="complete"
                return out
            PHASE="first_native_locked_stopped_state_digest"
            first_state_digest=native_stopped_inspect()
            docker("rm",cid);cid=None
            PHASE="stale_full_permit_fails_closed_in_new_namespace"
            cid=docker("create",*docker_args(mount_specs),image).decode().strip()
            docker("start",cid)
            code=docker("wait",cid,timeout=30).decode().strip()
            need(code.isdigit() and int(code)!=0)
            need(not any(x.startswith(("LISTEN ","EPOCH READY ")) for x in logs()))
            need(tree(legacy)==before and tree(old_lfs)==lfs_before and tree(active)==active_after and tree(new_lfs)==lfs_after)
            assert_persistent()
            docker("rm",cid);cid=None
            PHASE="prepare_fresh_rebind_operator_configuration"
            for role in ("trust","writer","browser","pr"):
                p=root/("rebind-"+role);p.mkdir(mode=0o700);os.chown(p,UID,UID)
                need(p.stat().st_ino!=(root/role).stat().st_ino)
            config=root/"rebind-operator-config";config.mkdir(mode=0o755)
            need(config.stat().st_uid==0 and not any(config.iterdir()))
            # Explicit same paired volume grant, not proof of fresh content or
            # permission to rerun pair/copy/LFS enrollment.
            grant=config/"paired-volumes.v1"
            grant.write_bytes((first_config/"paired-volumes.v1").read_bytes());grant.chmod(0o444)
            PHASE="rebind_isolated_bootstrap"
            mount_specs={
                BASE+"legacy":(legacy,False),BASE+"active":(active,True),
                BASE+"active-ro":(active,False),BASE+"journal":(root/"journal",True),
                BASE+"control":(root/"control",True),
                BASE+"reader-trust":(root/"rebind-trust",False),BASE+"active-auth-rw":(active/"auth",True),
                BASE+"writer-trust":(root/"rebind-writer",False),BASE+"browser-trust":(root/"rebind-browser",False),
                BASE+"pr-trust":(root/"rebind-pr",False),
                BASE+"lfs-original":(old_lfs,False),BASE+"lfs-copy":(new_lfs,True),
                BASE+"lfs-enrollment":(root/"lfs-enrollment",True),BASE+"edge-spool":(root/"edge-spool",True),
                "/etc/rattlevcs":(config,False)}
            def docker_args(specs):
                args=flags()
                for target,(source,writable) in specs.items():args.extend(bind(source,target,not writable))
                return args
            cid=docker("create",*docker_args(mount_specs),image).decode().strip()
            docker("start",cid)
            c=json.loads(docker("inspect",cid))[0]
            need(c["State"]["Running"] and c["HostConfig"]["NetworkMode"]=="none"
                 and c["HostConfig"]["ReadonlyRootfs"] and not c["HostConfig"]["Privileged"]
                 and not c["HostConfig"]["PortBindings"] and not c["Config"]["OpenStdin"]
                 and c["Config"]["User"]=="65532:65532"
                 and c["Config"]["Entrypoint"]==[BIN+"rv-owner-supervisor"] and c["Config"]["Cmd"]==["--operator-launch-full-v2"]
                 and "ALL" in c["HostConfig"]["CapDrop"]
                 and any(x in ("no-new-privileges","no-new-privileges=true","no-new-privileges:true")
                         for x in c["HostConfig"]["SecurityOpt"]))
            expected_mounts=mount_specs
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
            def observed_mounts():
                lines=[line.split() for line in (process/"mountinfo").read_text().splitlines()]
                ids={}; exact={}
                for f in lines:
                    if f[4] in expected_mounts:
                        need(f[4] not in ids)
                        ids[f[4]]=int(f[0]);exact[f[4]]=f
                        source,writable=expected_mounts[f[4]]
                        st=source.stat();observed=(internal/f[4].lstrip("/")).stat()
                        need((st.st_dev,st.st_ino)==(observed.st_dev,observed.st_ino))
                        need(("rw" in f[5].split(","))==writable and ("ro" in f[5].split(","))!=writable)
                need(set(ids)==set(expected_mounts) and len(set(ids.values()))==len(expected_mounts))
                for target in (BASE+"reader-trust",BASE+"writer-trust",BASE+"browser-trust",BASE+"pr-trust"):
                    f=exact[target];back=Path(f[3]);need(back.is_absolute() and "\\" not in f[3])
                    for r in lines:
                        need(not (r[4].startswith(target+"/")))
                        if r[2]==f[2] and "rw" in r[5].split(","):
                            x=Path(r[3]);need(x.is_absolute() and "\\" not in r[3] and not x.is_relative_to(back) and not back.is_relative_to(x))
                    need("ro" in f[5].split(","))
                need(not any(x[4].endswith("-setup") for x in lines))
                return ids
            mount_ids=observed_mounts()
            need(identity(process/"ns/mnt")!=first_mount_namespace and identity(process/"ns/net")!=first_network_namespace)
            need((internal/"proc/1/stat").read_text().rsplit(") ",1)[1].split()[19]!=first_ticks)
            for fd in namespace_fds:os.close(fd)
            namespace_fds=[]
            RESULT["all_trust_ro_at_create"]=True
            need((internal/"proc/1/exe").readlink().name=="rv-owner-supervisor")
            def logs():
                r=subprocess.run(["docker","--host",SOCKET,"logs",cid],capture_output=True,env=ENV,timeout=10)
                need(r.returncode==0)
                return (r.stdout+r.stderr).decode(errors="replace").splitlines()
            need(not any(x.startswith(("LISTEN ","EPOCH READY ")) for x in logs()))
            execargs=["exec","--user","65532:65532",cid]
            PHASE="rebind_emit_and_install_ro_trust"
            ro=BASE+"active-ro";rw=BASE+"active-auth-rw";ctl=BASE+"control"
            base_args=[BASE+"legacy",BASE+"active",BASE+"journal",ctl]
            roles={"reader":root/"rebind-trust","writer":root/"rebind-writer","browser":root/"rebind-browser","pr":root/"rebind-pr"}
            def devino(p):
                m=p.stat();return f"{m.st_dev}:{m.st_ino}"
            def assert_private_record(p,raw=None):
                m=p.lstat();need(stat.S_ISREG(m.st_mode) and m.st_uid==UID and m.st_gid==UID and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o600)
                if raw is not None:need(p.read_bytes()==raw)
            def install(role,raw,kind,wrong=False):
                nonlocal mount_ids
                backing=roles[role];target=BASE+role+"-trust"
                # Exact emitted bytes only: independent operator namespace
                # contains this one writable backing, root-owned RO permit,
                # and no original/copy/DB/running serving volume alias.
                before=tree(backing)
                approval=root/("rebind-install-"+role+"-"+kind+("-wrong" if wrong else ""))
                approval.mkdir(mode=0o755)
                digest=hashlib.sha256(raw).hexdigest()
                if wrong:digest="0"*64 if digest!="0"*64 else "1"*64
                name="install-emitted.v1"
                if kind=="enrollment":
                    permit=("RATTLEVCS-RUST-INSTALL-EMITTED-V1\nuid 65532\ngid 65532\n"
                        f"role {role}\npath {target}\nidentity {devino(backing)}\nslug {SLUG}\nrecord-sha256 {digest}\nedge-key create\n")
                    operation=["install-emitted",target,SLUG]
                    success=b"Installed approved private enrollment and generated an internal edge credential. Its value is not displayed.\n"
                else:
                    k={"roster":"roster-writer","pr":"pr","merge-issue":"browser-pr-merge-issue"}[kind]
                    need((role,k) in (("writer","roster-writer"),("pr","pr"),("browser","browser-pr-merge-issue")))
                    prior=sha(backing/".rv-collab-rw-enrollment") if role!="pr" else "none"
                    edge="preserve" if role!="pr" else "absent"
                    permit=("RATTLEVCS-RUST-INSTALL-GRANT-V1\nuid 65532\ngid 65532\n"
                        f"role {role}\nkind {k}\npath {target}\nidentity {devino(backing)}\nslug {SLUG}\n"
                        f"record-sha256 {digest}\nprior-record-sha256 {prior}\nedge-key {edge}\n")
                    operation=["install-emitted-grant",k,target,SLUG]
                    success=b"Installed approved private grant. No edge credential was generated or changed.\n"
                permit_path=approval/name
                fd=os.open(permit_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444)
                with os.fdopen(fd,"wb") as f:f.write(permit.encode());f.flush();os.fsync(f.fileno())
                need(stat.S_IMODE(permit_path.stat().st_mode)==0o444 and permit_path.stat().st_uid==0)
                def invoke(expect_success,case):
                    c2=docker("create","-i",*flags(),*bind(backing,target),*bind(approval,"/etc/rattlevcs",True),
                              "--entrypoint",BIN+"rv-enroll",image,*operation).decode().strip()
                    try:
                        v=json.loads(docker("inspect",c2))[0];h=v["HostConfig"]
                        need(v["Image"]==image and v["Config"]["User"]=="65532:65532" and v["Config"]["OpenStdin"]
                             and h["NetworkMode"]=="none" and h["ReadonlyRootfs"] and not h["Privileged"] and not h["PortBindings"] and "ALL" in h["CapDrop"]
                             and not h.get("CapAdd") and any(x in ("no-new-privileges","no-new-privileges=true","no-new-privileges:true") for x in h["SecurityOpt"]))
                        binds={x["Destination"]:(Path(x["Source"]),x["RW"]) for x in v["Mounts"] if x["Type"]=="bind"}
                        need(binds=={target:(backing,True),"/etc/rattlevcs":(approval,False)})
                        need(all(x["Type"]=="bind" or (x["Type"]=="tmpfs" and x["Destination"]=="/state") for x in v["Mounts"]))
                        r=subprocess.run(["docker","--host",SOCKET,"start","-a","-i",c2],input=raw,capture_output=True,env=ENV,timeout=30)
                        state=json.loads(docker("inspect",c2))[0]["State"]
                        RESULT.setdefault("installer",[]).append({"role":role,"record":kind,"case":case,"exit":r.returncode,"container_exit":state["ExitCode"]})
                        need(not state["Running"] and not state["OOMKilled"])
                        if expect_success:
                            need(r.returncode==0 and state["ExitCode"]==0 and r.stdout==success and not r.stderr)
                        else:
                            need(r.returncode!=0 and state["ExitCode"]!=0 and not r.stdout)
                    finally:docker("rm","-f",c2)
                    need(observed_mounts()==mount_ids)
                invoke(not wrong,"wrong_permit" if wrong else "approved")
                if wrong:need(tree(backing)==before)
                else:
                    # Same permit and exact stdin in a NEW disposable
                    # installer must refuse existing records, no overwrite.
                    sealed=tree(backing)
                    invoke(False,"stale_permit_reuse")
                    need(tree(backing)==sealed)
            active_dir=internal/(BASE+"active-ro").lstrip("/")
            auth_dir=active_dir/"auth";repos_dir=active_dir/"repos";repo_dir=repos_dir/(SLUG+".git")
            reg=(repo_dir/".rv-forge-registration").read_text()
            need(re.fullmatch(r"[a-z0-9-]+:[0-9a-f]{64}",reg) is not None)
            for role in ("reader","writer","browser"):
                target=BASE+role+"-trust";before_trust=tree(roles[role]);need(len(before_trust)==1)
                if role=="reader":
                    raw=docker(*execargs,BIN+"rv-enroll","emit-ro",ro,target,SLUG)
                    expected_raw="\n".join(["RATTLE-FORGE029-RO-ENROLLMENT-V1",SLUG,ro,str(mount_ids[ro]),
                        *[devino(x) for x in (active_dir,auth_dir,auth_dir/"auth.sqlite3",repos_dir,repo_dir)],reg,""]).encode()
                    leaf=".rv-cutover-enrollment"
                else:
                    raw=docker(*execargs,BIN+"rv-enroll","emit-rw",ro,rw,target,SLUG)
                    expected_raw="\n".join(["RATTLE-FORGE029-COLLAB-RW-ENROLLMENT-V1",SLUG,ro,rw,str(mount_ids[ro]),str(mount_ids[rw]),
                        *[devino(x) for x in (active_dir,auth_dir,repos_dir,repo_dir,auth_dir/"auth.sqlite3",repo_dir/".rv-forge-registration")],reg,""]).encode()
                    leaf=".rv-collab-rw-enrollment"
                need(raw==expected_raw and tree(roles[role])==before_trust)
                if role=="reader":install(role,raw,"enrollment",wrong=True)
                install(role,raw,"enrollment")
                assert_private_record(roles[role]/leaf,raw);assert_private_record(roles[role]/".rv-edge-key")
                need((internal/target.lstrip("/")/leaf).read_bytes()==raw)
            keys=[(roles[n]/".rv-edge-key").read_bytes() for n in ("reader","writer","browser")]
            need(len(set(keys))==3 and all(re.fullmatch(rb"[0-9a-f]{64}\n",k) for k in keys));keys.clear()
            PHASE="rebind_emit_secondary_grants"
            writer_raw=docker(*execargs,BIN+"rv-enroll","emit-roster-writer",*base_args,ro,rw,BASE+"writer-trust",SLUG,"340","340")
            need(writer_raw==f"RATTLE-RUST-COLLAB-WRITER-V1\npaired-anchor\n{reg}\n340\n340\n".encode())
            install("writer",writer_raw,"roster")
            assert_private_record(root/"rebind-writer"/".rv-roster-write-v1",writer_raw)
            pr_raw=docker(*execargs,BIN+"rv-enroll","emit-pr",*base_args,BASE+"pr-trust",SLUG,"open-and-ff-merge")
            parts=pr_raw.decode().splitlines();need(len(parts)==6 and parts[:3]==["RV-RUST-REGISTERED-PR-V1",SLUG,reg] and re.fullmatch(r"[0-9a-f]{64}",parts[3]) and parts[4:]==["1","1"])
            install("pr",pr_raw,"pr")
            assert_private_record(root/"rebind-pr"/".rv-rust-pr-lane-v1",pr_raw)
            marker=docker(*execargs,BIN+"rv-enroll","emit-browser-pr-merge-issue",*base_args,ro,rw,BASE+"browser-trust",BASE+"pr-trust",SLUG,"allow-mcp-pr-merge-issuance")
            need(marker==f"RATTLE-RUST-BROWSER-PR-MERGE-ISSUE-V1\n{SLUG}\n{reg}\n".encode())
            install("browser",marker,"merge-issue")
            assert_private_record(root/"rebind-browser"/".rv-browser-pr-merge-issue-v1",marker)
            assert_persistent()
            PHASE="rebind_explicit_pid1_permit"
            names=("legacy","active","journal","control","active-ro","reader-trust")
            volumes=(legacy,active,root/"journal",root/"control",active,root/"rebind-trust")
            def identity(p):
                m=p.stat()
                return f"{m.st_dev} {m.st_ino}"
            plan=("RATTLEVCS-RUST-LAUNCH-PLAN-V1\nprofile anchor-minimal-native\n"
                  f"slug {SLUG}\n"+
                  "".join(f"{n} {identity(v)}\n" for n,v in zip(names,volumes))+
                  f"owner-sha256 {pins['rv-owner-service']}\nreader-sha256 {pins['rv-mcp-reader']}\n"+
                  f"binding-sha256 {sha(root/'journal'/'binding')}\nauthority {HOST}\nlisten-port {PORT}\n")
            boot=(internal/"proc/sys/kernel/random/boot_id").read_text().strip()
            ticks=(internal/"proc/1/stat").read_text().rsplit(") ",1)[1].split()[19]
            permit=("RATTLEVCS-RUST-LAUNCH-PERMIT-V1\n"+
                     f"plan-sha256 {hashlib.sha256(plan.encode()).hexdigest()}\nboot-id {boot}\n"+
                     f"mount-namespace {identity(process/'ns/mnt')}\npid1-start-ticks {ticks}\n"+
                     "".join(f"mount-{n} {mount_ids[BASE+n]}\n" for n in names)+
                     f"reader-enrollment-sha256 {sha(root/'rebind-trust'/'.rv-cutover-enrollment')}\n")
            def publish(name,body):
                q=config/(name+".new")
                fd=os.open(q,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o444)
                with os.fdopen(fd,"wb") as f:
                    f.write(body.encode()); f.flush(); os.fsync(f.fileno())
                os.chmod(q,0o444); q.rename(config/name)
                d=os.open(config,os.O_RDONLY|os.O_DIRECTORY)
                try: os.fsync(d)
                finally: os.close(d)
            extra=("active-auth-rw","writer-trust","lfs-original","lfs-copy","lfs-enrollment","pr-trust","edge-spool","browser-trust")
            extra_volumes=(active/"auth",root/"rebind-writer",old_lfs,new_lfs,root/"lfs-enrollment",root/"rebind-pr",root/"edge-spool",root/"rebind-browser")
            full_plan=("RATTLEVCS-RUST-FULL-LAUNCH-PLAN-V2\nprofile anchor-full-native\n"
                f"base-plan-sha256 {hashlib.sha256(plan.encode()).hexdigest()}\n"+
                "".join(f"{n} {identity(v)}\n" for n,v in zip(extra,extra_volumes))+
                f"writer-sha256 {pins['rv-rust-collab']}\nbrowser-sha256 {pins['rv-browser']}\nedge-sha256 {pins['rv-edge']}\n"+
                "mcp-write-mask 340\napi-write-mask 340\npr-mode open-and-ff-merge\nbrowser-pr-merge-issue 1\nlfs-uploads 1\n"+
                f"edge-bind-ip 127.0.0.1\nedge-peer-ip 127.0.0.1\nedge-port {EDGE}\n")
            records=(root/"rebind-trust"/".rv-edge-key",root/"rebind-writer"/".rv-collab-rw-enrollment",
                root/"rebind-writer"/".rv-edge-key",root/"rebind-writer"/".rv-roster-write-v1",
                root/"rebind-browser"/".rv-collab-rw-enrollment",root/"rebind-browser"/".rv-edge-key",
                root/"control"/".rv-native-catalogue-plan",root/"lfs-enrollment"/"binding",
                root/"rebind-pr"/".rv-rust-pr-lane-v1",root/"rebind-trust"/".rv-cutover-enrollment",root/"rebind-browser"/".rv-browser-pr-merge-issue-v1")
            for p in records:
                m=p.stat();need(m.st_uid==UID and m.st_gid==UID and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o600)
            full_permit=("RATTLEVCS-RUST-FULL-LAUNCH-PERMIT-V2\n"+
                f"base-permit-sha256 {hashlib.sha256(permit.encode()).hexdigest()}\n"+
                f"full-plan-sha256 {hashlib.sha256(full_plan.encode()).hexdigest()}\n"+
                f"network-namespace {identity(process/'ns/net')}\n"+
                "".join(f"mount-{n} {mount_ids[BASE+n]}\n" for n in extra)+
                "".join(f"record-{i}-sha256 {sha(p)}\n" for i,p in enumerate(records)))
            publish("launcher-plan.v1",plan)
            publish("launcher-permit.v1",permit)
            publish("full-launch-plan.v2",full_plan)
            need(not any(x.startswith(("LISTEN ","EPOCH READY ")) for x in logs()))
            publish("full-launch-permit.v2",full_permit)
            PHASE="rebind_native_pid1_listen_ready"
            deadline=time.monotonic()+120
            while time.monotonic()<deadline:
                records=logs()
                if any(re.fullmatch(r"EPOCH READY 1 [0-9]+",x) for x in records):
                    break
                need(json.loads(docker("inspect",cid))[0]["State"]["Running"])
                time.sleep(.2)
            else: raise RuntimeError("missing PID1 owner ready")
            need(f"LISTEN 127.0.0.1:{PORT}" in records)
            need(any(x.startswith("EDGE ") for x in records))
            need(observed_mounts()==mount_ids)
            PHASE="rebind_stock_git_lfs_read_only"
            # One existing read PAT captured from first browser issuance in
            # a root-only fixture file. Pass via stdin only, never on argv.
            token_path=root/"rebind-read-pat"
            m=token_path.lstat();need(stat.S_ISREG(m.st_mode) and m.st_uid==0 and m.st_nlink==1 and stat.S_IMODE(m.st_mode)==0o600)
            pat=token_path.read_text();token_path.unlink()
            need(re.fullmatch(r"rvp_[A-Za-z0-9_-]{43}",pat))
            with tempfile.TemporaryDirectory(prefix="rv-owner-oci-lab.rebind.",dir="/tmp") as t2:
                cp=subprocess.Popen(["nsenter","--target",pid,"--net","--","unshare",
                    "--mount","--propagation","private","--",str(client_python),"-B",str(client_script),
                    str(t2),identity(process/"ns/net"),identity(Path("/proc/self/ns/mnt")),
                    str(lfs_client),lfs_pin],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    env=ENV,start_new_session=True)
                try:
                    out,_=cp.communicate(json.dumps({"mode":"rebind","pat":pat,"tip":final,"oid":oid}).encode(),timeout=160)
                except subprocess.TimeoutExpired:
                    os.killpg(cp.pid,signal.SIGTERM)
                    try:cp.wait(timeout=6)
                    except subprocess.TimeoutExpired:
                        os.killpg(cp.pid,signal.SIGKILL);cp.wait(timeout=5)
                    raise
                finally:
                    pat=None
                    if cp.poll() is None:
                        try:os.killpg(cp.pid,signal.SIGKILL)
                        except ProcessLookupError:pass
                        cp.wait(timeout=5)
                    need(sha(Path("/etc/hosts"))==host_hosts)
                readback=json.loads(out)
                RESULT["rebind_client"]=readback
                need(cp.returncode==0 and readback.get("status")=="PASS")
            PHASE="rebind_verified_stop"
            docker("stop","--time","240",cid,timeout=250)
            state=json.loads(docker("inspect",cid))[0]["State"];records=logs()
            need(not state["Running"] and state["ExitCode"]==0 and not state["OOMKilled"])
            need(records.count("EPOCH VERIFIED STOP 1")==1 and not any(x.startswith("EPOCH READY 2 ") for x in records))
            assert_persistent()
            need({p.name:(p.stat().st_mode,sha(p)) for p in first_config.iterdir()}==old_config)
            need(cold_git("rev-parse","main").decode().strip()==final)
            cold_git("fsck","--strict","--full","--no-dangling")
            need(sha(obj)==oid)
            with contextlib.closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as sql:
                need(sql.execute("PRAGMA integrity_check").fetchone()==("ok",))
                need(sql.execute("SELECT title,status FROM issues WHERE slug=? AND number=1",(SLUG,)).fetchone()==("Full OCI issue","open"))
                need(sql.execute("SELECT status,merged_oid FROM pull_requests WHERE slug=? AND number=1",(SLUG,)).fetchone()==("merged",merged))
            RESULT["rebind_persistent_byte_tree_unchanged"]=True
            PHASE="second_native_locked_stopped_state_digest"
            second_state_digest=native_stopped_inspect()
            need(second_state_digest==first_state_digest)
            RESULT["native_stopped_state_digest_equal"]=True
            print(json.dumps({"status":"PASS","native_arch":arch,"source_image_id":image,
                    "manifest_sha256":expected_manifest,"component_sha256":pins,
                    "actual_oci_pid1_supervisor":True,"fresh_operator_namespace_permit":True,
                    "native_fresh_forge_copy":True,"native_fresh_lfs_copy":True,
                    "native_full_anchor_enrollment":True,"all_trust_ro_from_create":True,"operator_native_installers":RESULT["installer"],"native_client_machine":host,"actual_sigterm_verified_clean_handback":True,
                    "stale_full_permit_refused_before_listen":True,"immutable_source_forge_and_lfs":True,
                    "cold_git_lfs_issue_pr_readback":True,"anchors_only":True,"no_host_ports_or_external_interfaces":True,
                    "client":client_details,"manual_rebind_after_witnessed_stop":True,"fresh_namespace_second_verified_stop":True,"durable_production_rebind_authorization":False,"rebind":readback,"persistent_data_and_old_grants_unchanged":True,"native_stopped_state_digest_equal":True,"native_inspections":RESULT["native_inspections"]},sort_keys=True))
        finally:
            for fd in namespace_fds:os.close(fd)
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
        print(json.dumps({"status":"FAIL","phase":PHASE,"reason":type(e).__name__,"checks":RESULT},sort_keys=True))
        raise SystemExit(1)
