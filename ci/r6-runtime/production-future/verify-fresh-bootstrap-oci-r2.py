#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""CI gate for exact HOST-only one-command bootstrap. Never deploys a real service.

Hosted disposable Linux runners only. No user volumes or published ports.
The base directory must be absent before this gate creates it exclusively.
"""
import contextlib, hashlib, json, os, platform, re, secrets, shutil
import sqlite3, stat, subprocess, sys
from pathlib import Path

WRAPPER_SHA = "72a2fa5f68bddbb1eb3d4483d697c01ed357d4c857aa9da9107d2fa52a503fd6"
BASE = Path("/var/lib/rattlevcs")
BIN = "/usr/local/bin/"
MOUNT = "/srv/rattlevcs/"
SOCKET = "unix:///var/run/docker.sock"
UID = 65532
SLUG = "first-repo"
OWNER = "fixtureowner"
ENV = {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C",
       "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0"}
PHASE = "preflight"
CHECKS = {}
KNOWN_PHASES = {"arguments","image","fresh_root","runtime_manifest","initialization","copy_fresh",
                "server_namespace","paired_and_lfs","native_trust","native_lfs_binding",
                "current_namespace_permit","ready","interrupted"}
def need(ok):
    if not ok: raise RuntimeError("gate refused")
def sha(p):
    with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()
def cmd(*argv, data=None, timeout=30):
    r=subprocess.run(list(map(str,argv)),input=data,capture_output=True,env=ENV,timeout=timeout)
    need(r.returncode==0)
    return r.stdout
def docker(*argv,**kw):
    return cmd("docker","--host",SOCKET,*argv,**kw)
def logs(cid):
    r=subprocess.run(["docker","--host",SOCKET,"logs",cid],capture_output=True,env=ENV,timeout=10)
    need(r.returncode==0)
    return (r.stdout+r.stderr).decode(errors="replace").splitlines()
def inspect(cid):
    v=json.loads(docker("inspect",cid))
    need(len(v)==1 and v[0]["Id"]==cid)
    return v[0]
def ids():
    v=set(docker("ps","-aq","--no-trunc").decode().splitlines())
    need(all(re.fullmatch("[a-f0-9]{64}",c) for c in v))
    return v
def ident(p):
    s=p.stat();return (s.st_dev,s.st_ino)
def root_id(p):
    s=p.lstat();need(stat.S_ISDIR(s.st_mode) and not p.is_symlink() and s.st_uid==0)
    return (s.st_dev,s.st_ino)
def private(p):
    s=p.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==UID and s.st_gid==UID and stat.S_IMODE(s.st_mode)==0o700)
def bind(p,d,ro=False):
    return ["--mount",f"type=bind,src={p},dst={d}"+(",readonly" if ro else "")]
def flags():
    return ["--pull","never","--network","none","--user",f"{UID}:{UID}","--read-only",
            "--cap-drop","ALL","--security-opt","no-new-privileges","--pids-limit","64","--restart","no",
            "--tmpfs","/state:size=16m,uid=65532,gid=65532,mode=0700,nosuid,nodev,noexec"]
def container_policy(v,image,specs,command,stdin=False):
    h=v["HostConfig"];c=v["Config"]
    need(v["Image"]==image and c["User"]=="65532:65532" and c["Entrypoint"]==command[:1] and c["Cmd"]==command[1:])
    need(bool(c["OpenStdin"])==stdin and h["NetworkMode"]=="none" and h["ReadonlyRootfs"] and not h["Privileged"] and not h["PortBindings"] and "ALL" in h["CapDrop"]
         and not h.get("CapAdd") and h["RestartPolicy"]["Name"]=="no"
         and any(x in ("no-new-privileges","no-new-privileges=true","no-new-privileges:true") for x in h["SecurityOpt"]))
    need({x["Destination"]:(Path(x["Source"]),x["RW"]) for x in v["Mounts"] if x["Type"]=="bind"}==specs)
    need(all(x["Type"]=="bind" or (x["Type"]=="tmpfs" and x["Destination"]=="/state") for x in v["Mounts"]))
    need(not any("docker.sock" in x["Destination"] or "docker.sock" in x.get("Source","") for x in v["Mounts"]))
def tree(p):
    d={};total=0
    for q in sorted([p,*p.rglob("*")]):
        s=q.lstat()
        need(s.st_uid==UID and s.st_gid==UID and (stat.S_ISDIR(s.st_mode) or
             (stat.S_ISREG(s.st_mode) and s.st_nlink==1)))
        if stat.S_ISREG(s.st_mode):
            total+=s.st_size
            need(total<=16*1024*1024)
        rel=str(q.relative_to(p));d[rel]=(s.st_mode,sha(q) if stat.S_ISREG(s.st_mode) else "")
        need(len(d)<=2048)
    return d
def independent(a,b):
    first=tree(a);need(tree(b)==first)
    need(all(ident(a/rel)!=ident(b/rel) for rel in first))
    return first
def mount_checks(v,specs):
    pid=v["State"]["Pid"]
    need(v["State"]["Running"] and isinstance(pid,int) and pid>1)
    proc=Path("/proc")/str(pid);inside=proc/"root"
    need(os.readlink(proc/"exe").endswith("/rv-owner-supervisor"))
    with (proc/"exe").open("rb") as f: elf=f.read(20)
    need(elf[:6]==b"\x7fELF\x02\x01" and int.from_bytes(elf[18:20],"little")=={"x86_64":62,"aarch64":183}[platform.machine()])
    status={x.split(":",1)[0]:x.split(":",1)[1].strip() for x in (proc/"status").read_text().splitlines() if ":" in x}
    need(status["Uid"].split()==[str(UID)]*4 and status["Gid"].split()==[str(UID)]*4 and status["NoNewPrivs"]=="1")
    need(all(int(status[k],16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb")))
    need({x.split(":")[0].strip() for x in (proc/"net/dev").read_text().splitlines() if ":" in x}=={"lo"})
    need(all(x.split()[0]=="lo" and x.split()[1]!="00000000" for x in (proc/"net/route").read_text().splitlines()[1:] if x))
    need(not (inside/"var/run/docker.sock").exists() and not (inside/"run/docker.sock").exists())
    lines=[x.split() for x in (proc/"mountinfo").read_text().splitlines()]
    roots=[x for x in lines if x[4]=="/"];need(len(roots)==1 and "ro" in roots[0][5].split(","))
    selected={}
    for dest,(source,writable) in specs.items():
        rows=[x for x in lines if x[4]==dest]
        need(len(rows)==1 and not any(x[4].startswith(dest+"/") for x in lines))
        row=rows[0];need(("rw" in row[5].split(","))==writable and ("ro" in row[5].split(","))!=writable)
        need(ident(source)==ident(inside/dest.lstrip("/")))
        selected[dest]=row
    need(len({x[0] for x in selected.values()})==len(specs))
    for role in ("reader","writer","browser","pr"):
        row=selected[MOUNT+role+"-trust"];back=Path(row[3])
        need(back.is_absolute() and "\\" not in row[3])
        for x in lines:
            if x[2]==row[2] and "rw" in x[5].split(","):
                q=Path(x[3]);need(q.is_absolute() and "\\" not in x[3] and not q.is_relative_to(back) and not back.is_relative_to(q))
    need(not any(x[4].endswith("-setup") for x in lines))
    return pid
def stopped_proof(root,image,cid):
    need(not inspect(cid)["State"]["Running"])
    config=root/"ci-inspect";config.mkdir(mode=0o755);config.chmod(0o755)
    approval=config/"paired-volumes.v1"
    with approval.open("xb") as f:
        f.write((root/"operator-config/paired-volumes.v1").read_bytes());f.flush();os.fsync(f.fileno())
    approval.chmod(0o444)
    names=("legacy","active","journal","control","lfs-original","lfs-copy","lfs-enrollment")
    specs={MOUNT+n:(root/n,n not in ("legacy","lfs-original")) for n in names}
    specs["/etc/rattlevcs"]=(config,False)
    cmdline=[BIN+"rv-enroll","inspect-stop-state-full",*[MOUNT+n for n in names],SLUG]
    mounts=[x for dest,(path,rw) in specs.items() for x in bind(path,dest,not rw)]
    op=docker("create",*flags(),*mounts,"--entrypoint",cmdline[0],image,*cmdline[1:]).decode().strip()
    need(re.fullmatch("[a-f0-9]{64}",op))
    container_policy(inspect(op),image,specs,cmdline)
    r=subprocess.run(["docker","--host",SOCKET,"start","-a",op],capture_output=True,env=ENV,timeout=45)
    state=inspect(op)["State"]
    code={"exit":r.returncode,"container_exit":state["ExitCode"],"oom_killed":bool(state["OOMKilled"])}
    stages=("mount-scope","admission","receipt-pr-row","baseline-graph","database","census","lfs","deadline")
    for stage in stages:
        if r.stderr==("Offline stopped inspection refused: "+stage+".\n").encode():code["native_stage"]=stage
    CHECKS["stopped_inspector"]=code
    need(r.returncode==0 and state["ExitCode"]==0 and not state["Running"] and not state["OOMKilled"] and not r.stderr)
    need(re.fullmatch(rb"[0-9a-f]{64}\n",r.stdout))
    docker("rm",op)
def safely_cleanup(image,previous,root,base_identity):
    # Only IDs newly created in this exclusive hosted-runner gate and whose
    # actual image/entrypoint/bind sources prove association with this root.
    if not BASE.exists() or root_id(BASE)!=base_identity:return False
    current=ids()-previous
    selected=[]
    for cid in current:
        v=inspect(cid);mounts=v["Mounts"]
        if v["Image"]!=image:continue
        binds=[x for x in mounts if x["Type"]=="bind"]
        if binds:
            if not all(Path(x["Source"]).is_relative_to(root) for x in binds):continue
        else:
            c=v["Config"]
            if c["Entrypoint"]!=[BIN+"rv"] or c["Cmd"]!=["--help"] or v["State"]["Running"]:continue
        need(v["Config"]["User"]=="65532:65532" and v["HostConfig"]["NetworkMode"]=="none"
             and not v["HostConfig"]["Privileged"] and v["HostConfig"]["ReadonlyRootfs"])
        selected.append(cid)
    for cid in selected:
        v=inspect(cid)
        if v["State"]["Running"]:docker("stop","--time","240",cid,timeout=250)
        need(not inspect(cid)["State"]["Running"])
        docker("rm",cid)
    # No remaining container may reference any part of the new root.
    for cid in ids():
        for x in inspect(cid)["Mounts"]:
            if x["Type"]=="bind":need(not Path(x["Source"]).is_relative_to(root))
    # No host mount at or below these paths may be traversed by deletion.
    for row in Path("/proc/self/mountinfo").read_text().splitlines():
        p=Path(row.split()[4]);need(not p.is_relative_to(BASE))
    need(root_id(BASE)==base_identity)
    if root.exists():
        need(root.parent==BASE and root.name.startswith("rv-ci-fresh-") and not root.is_symlink())
        need(shutil.rmtree.avoids_symlink_attacks)
        shutil.rmtree(root)
    need(not any(BASE.iterdir()));BASE.rmdir()
    return True
def run():
    global PHASE
    need(os.geteuid()==0 and len(sys.argv)==4 and sys.argv[1]=="--disposable-ci"
         and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted")
    temp=Path(os.environ["RUNNER_TEMP"]);need(temp.is_absolute() and temp.is_dir() and temp.resolve()==temp)
    image,mf=sys.argv[2:]
    need(re.fullmatch("sha256:[a-f0-9]{64}",image) and re.fullmatch("[a-f0-9]{64}",mf))
    wrapper=Path(__file__).with_name("bootstrap-fresh-isolated-r3.sh")
    need(wrapper.is_file() and sha(wrapper)==WRAPPER_SHA)
    cmd("bash","-n",wrapper)
    need(not BASE.exists() and not BASE.is_symlink())
    for directory in (Path("/"),Path("/var"),Path("/var/lib")):
        s=directory.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_mode&0o022==0)
    arch={"x86_64":"amd64","aarch64":"arm64"}[platform.machine()]
    iv=json.loads(docker("image","inspect",image))[0]
    need(iv["Id"]==image and iv["Architecture"]==arch and iv["Os"]=="linux")
    previous=ids()
    need(not any(inspect(c)["Image"]==image for c in previous))
    instance="rv-ci-fresh-"+secrets.token_hex(8)
    root=BASE/instance;BASE.mkdir(mode=0o755);base_identity=root_id(BASE);result=None
    try:
        PHASE="exact_wrapper"
        password=secrets.token_urlsafe(32)
        try:
            r=subprocess.run(["bash",str(wrapper),image,mf,instance,OWNER,SLUG,"git.example.org"],
                    input=(password+"\n").encode(),capture_output=True,env=ENV,timeout=420)
        finally:password=None
        CHECKS["wrapper_exit"]=r.returncode
        if r.returncode:
            match=re.search(rb"Bootstrap refused \(([a-z_]+)\)",r.stderr)
            if match and match[1].decode() in KNOWN_PHASES:CHECKS["wrapper_failure_phase"]=match[1].decode()
        need(r.returncode==0 and not r.stderr)
        expected=rb"Fresh isolated RattleVCS ready: "+re.escape(str(root).encode())+rb"\nContainer: ([a-f0-9]{64})\nNo external network or published ports\.\n"
        match=re.fullmatch(expected,r.stdout);need(match is not None)
        cid=match[1].decode();need(cid not in previous and cid in ids())
        PHASE="real_pid1"
        v=inspect(cid);need(v["Name"]=="/rattlevcs-isolated-"+instance)
        specs={MOUNT+n:(root/n,n not in ("legacy","reader-trust","writer-trust","browser-trust","pr-trust","lfs-original"))
               for n in ("legacy","active","journal","control","reader-trust","writer-trust","browser-trust","pr-trust","lfs-original","lfs-copy","lfs-enrollment","edge-spool")}
        specs[MOUNT+"active-ro"]=(root/"active",False);specs[MOUNT+"active-auth-rw"]=(root/"active/auth",True)
        specs["/etc/rattlevcs"]=(root/"operator-config",False)
        container_policy(v,image,specs,[BIN+"rv-owner-supervisor","--operator-launch-full-v2"])
        mount_checks(v,specs)
        records=logs(cid)
        need(records.count("LISTEN 127.0.0.1:18080")==1 and sum(bool(re.fullmatch("EPOCH READY 1 [0-9]+",x)) for x in records)==1)
        need(sum(x.startswith("EDGE ") for x in records)==1 and not any(x.startswith("EPOCH READY 2 ") for x in records))
        CHECKS["native_ready_no_external_network"]=True;CHECKS["all_trust_ro_no_socket"]=True
        PHASE="verified_sigterm"
        docker("stop","--time","240",cid,timeout=250)
        state=inspect(cid)["State"];records=logs(cid)
        need(not state["Running"] and state["ExitCode"]==0 and not state["OOMKilled"])
        need(records.count("EPOCH VERIFIED STOP 1")==1 and not any(x.startswith("EPOCH READY 2 ") for x in records))
        CHECKS["native_verified_sigterm"]=True
        PHASE="cold_exact_readback"
        independent(root/"legacy",root/"active")
        independent(root/"lfs-original",root/"lfs-copy")
        need(not any((root/"lfs-copy/store/repos").iterdir()) and not any((root/"lfs-copy/store/staging").iterdir()))
        repo=root/"active/repos"/(SLUG+".git")
        def git(*args):
            return cmd("git","-c","safe.directory="+str(repo),"--git-dir",repo,*args)
        tip=git("rev-parse","HEAD").decode().strip();need(re.fullmatch("[a-f0-9]{40}",tip))
        need(git("show","HEAD:README.md")==("# "+SLUG+"\n").encode())
        git("fsck","--strict","--full","--no-dangling")
        db=root/"active/auth/auth.sqlite3"
        need(not any(db.with_name(db.name+x).exists() for x in ("-wal","-shm","-journal")))
        with contextlib.closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as sql:
            need(sql.execute("PRAGMA integrity_check").fetchone()==("ok",))
            need(sql.execute("SELECT username,role,session_revision FROM users").fetchall()==[(OWNER,"owner",0)])
            need(sql.execute("SELECT slug FROM repositories").fetchall()==[(SLUG,)])
            for table in ("sessions","personal_tokens","issues","pull_requests","agent_credentials"):
                need(sql.execute("SELECT COUNT(*) FROM "+table).fetchone()==(0,))
        CHECKS["cold_stock_git_fsck_and_fresh_auth"]=True;CHECKS["independent_forge_lfs_bytes"]=True
        PHASE="native_stopped_inspection"
        stopped_proof(root,image,cid)
        CHECKS["native_stopped_full_digest"]=True
        # Wrapper left precisely its native server (all disposable installers
        # removed); remove only that stopped container before bounded cleanup.
        need(ids()-previous=={cid})
        docker("rm",cid)
        result={"status":"PASS","native_arch":arch,"source_image_id":image,"manifest_sha256":mf,
                "wrapper_sha256":WRAPPER_SHA,"checks":CHECKS,"live":False,"physical":False}
    finally:
        prior=PHASE;PHASE="cleanup"
        CHECKS["exact_synthetic_cleanup"]=safely_cleanup(image,previous,root,base_identity)
        need(CHECKS["exact_synthetic_cleanup"])
        PHASE=prior
    need(result is not None)
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":
    try: run()
    except Exception as e:
        print(json.dumps({"status":"FAIL","phase":PHASE,"reason":type(e).__name__,"checks":CHECKS},sort_keys=True))
        raise SystemExit(1)
