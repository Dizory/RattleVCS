#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""CI-only isolated, synthetic, independently initialized pairs; not multi-repo acceptance.
Run in fresh private mount/network namespace as non-root with mount capability.
No old app, secrets, user data or external agent. SDK 1.29.0 required.
"""
import asyncio, contextlib, fcntl, struct, hashlib, json, stat, os, re, secrets, selectors, shutil, socket, sqlite3, subprocess, sys, tempfile, time
from pathlib import Path
from importlib.metadata import version
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

HOST="owner.example.invalid:8443"
ENV={"PATH":"/usr/bin:/bin:/usr/local/bin","HOME":"/tmp","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0","LC_ALL":"C.UTF-8"}
PHASE="initial"
def need(x,name):
    if not x: raise AssertionError(name)
def cmd(*args,body=None,env=None,success=True):
    p=subprocess.run(list(map(str,args)),input=body,env=env or ENV,capture_output=True,timeout=30)
    need((p.returncode==0)==success,"command_"+Path(str(args[0])).name)
    return p.stdout
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def fresh(path):path.mkdir(mode=0o700); return path
def mount(stack,src,dst,ro=False):
    cmd("mount","--bind",src,dst)
    stack.callback(cmd,"umount",dst)
    if ro: cmd("mount","-o","remount,bind,ro",dst)
def seed(db,slug):
    now=int(time.time())
    pat="rvp_"+secrets.token_urlsafe(32)
    ag="rva_mcp_"+secrets.token_urlsafe(32)
    with sqlite3.connect(db) as c:
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("INSERT INTO personal_tokens VALUES(?,?,?,?,?,?,?,?)",(secrets.token_urlsafe(16),"fixture-owner",slug,hashlib.sha256(pat.encode()).digest(),"write","Fixture stock Git",now,now+3600))
        c.execute("INSERT INTO agent_credentials VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",(secrets.token_urlsafe(16),slug,"forge-mcp",hashlib.sha256(b"RattleVCS Forge service bearer credential v1\0forge-mcp\0"+ag.encode()).digest(),1,"Fixture SDK","fixture-owner",0,0,now,now,now+3600))
    return pat,ag
async def sdk(origin,slug,key,token,tip,expected):
    headers={"Host":HOST,"X-Rattle-Edge-Key":key,"Authorization":"Bearer "+token}
    async with httpx.AsyncClient(trust_env=False,timeout=20,headers=headers) as client:
        async with streamable_http_client(origin+f"/repos/{slug}/mcp",http_client=client) as (r,w,_),ClientSession(r,w) as sx:
            hello=await sx.initialize()
            need(hello.protocolVersion=="2025-11-25" and hello.serverInfo.name=="RattleVCS","sdk_initialize")
            tools={t.name for t in (await sx.list_tools()).tools}
            need(tools=={"repo_info","repo_branches","repo_browse","repo_search","mention_targets"},"sdk_filtered_tools")
            checks=[
              ("repo_info",{},lambda x:x.get("slug")==slug and x.get("visibility")=="private"),
              ("repo_branches",{},lambda x:x.get("branches",{}).get("main")==tip),
              ("repo_browse",{"branch":"main","section":"file","path":"README.md","expected_tip":tip},lambda x:x.get("text")==expected and x.get("tip")==tip),
              ("repo_search",{"branch":"main","query":"Fixture","expected_tip":tip},lambda x:"README.md" in str(x))]
            for name,args,predicate in checks:
                result=await sx.call_tool(name,args)
                need(not result.isError and isinstance(result.structuredContent,dict) and predicate(result.structuredContent),"sdk_"+name)
            return len(checks)
def ready(p):
    stop=time.monotonic()+60; port=None; linebuf=b""
    counts={"LISTEN":0,"EDGE":0,"READY":0,"DONE":0}
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(p.stdout,selectors.EVENT_READ)
            while time.monotonic()<stop:
                if not sel.select(.25):
                    if p.poll() is not None:break
                    continue
                chunk=os.read(p.stdout.fileno(),4096)
                if not chunk:break
                linebuf+=chunk
                need(len(linebuf)<65536,"supervisor_output_bound")
                while b"\n" in linebuf:
                    raw,linebuf=linebuf.split(b"\n",1)
                    for key,pattern in (("LISTEN",rb"LISTEN 127\.0\.0\.1:(\d+)"),("EDGE",rb"EDGE 127\.0\.0\.1:\d+"),("READY",rb"EPOCH READY \d+ \d+"),("DONE",rb"EPOCH DONE \d+")):
                        match=re.fullmatch(pattern,raw)
                        if match:
                            counts[key]+=1
                            if key=="LISTEN":port=int(match.group(1))
                    if re.fullmatch(rb"EPOCH READY 1 \d+",raw):need(port,"listen_before_ready");return port
        raise AssertionError("supervisor_ready")
    except Exception:
        print(json.dumps({"supervisor_known_events":counts,"supervisor_exit_observed":p.poll()},sort_keys=True),flush=True)
        raise
def stage_binaries(source,stage):
    # Cargo top-level target binary is often a hard link to target/deps.
    # Preserve release pin contract by copying bytes into independent private
    # files; rehash both source and copy, keep nlink=1 and mode 0500.
    result={}
    for name in ("rv-instance-init","rv-enroll","rv-owner-service","rv-owner-supervisor","rv-mcp-reader"):
        src=source/name
        m=src.stat()
        need(src.resolve(strict=True)==src and stat.S_ISREG(m.st_mode) and not src.is_symlink() and m.st_uid in (0,os.geteuid()) and m.st_mode&0o022==0 and m.st_mode&0o111!=0,"validated_cargo_binary")
        cap=8*1024**2 if name=="rv-mcp-reader" else 64*1024**2
        need(64<=m.st_size<=cap,"release_pin_size_"+name)
        pin=sha(src);dst=stage/name
        with src.open("rb") as source_file,dst.open("xb") as target:
            shutil.copyfileobj(source_file,target,256*1024)
            target.flush();os.fsync(target.fileno())
        dst.chmod(0o500)
        need(sha(src)==pin and sha(dst)==pin and dst.stat().st_nlink==1 and stat.S_IMODE(dst.stat().st_mode)==0o500,"independent_executable_pin")
        result[name]={"cargo_links":m.st_nlink,"staged_links":dst.stat().st_nlink,"bytes":m.st_size}
    ancestry=[]
    for parent in reversed(stage.parents):
        if parent==Path("/"):continue
        m=parent.stat();mode=stat.S_IMODE(m.st_mode)
        valid=stat.S_ISDIR(m.st_mode) and m.st_uid in (0,os.geteuid()) and (mode&0o022==0 or m.st_uid==0 and mode&0o1000!=0)
        ancestry.append({"owner_root_or_uid":m.st_uid in (0,os.geteuid()),"mode":oct(mode),"allowed":bool(valid)})
    m=stage.stat();mode=stat.S_IMODE(m.st_mode)
    ancestry.append({"owner_root_or_uid":m.st_uid in (0,os.geteuid()),"mode":oct(mode),"allowed":m.st_uid==os.geteuid() and mode==0o700})
    print(json.dumps({"synthetic_release_staging":result,"pin_ancestry":ancestry},sort_keys=True),flush=True)
    need(all(x["allowed"] for x in ancestry),"supervisor_pin_ancestry")
    return stage

def one(bins,slug):
    global PHASE
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="rv-newrepo-ci-",dir="/tmp") as t,contextlib.ExitStack() as stack:
        root=Path(t); f=fresh(root/"fixture")
        instance=f/"instance"
        PHASE=slug+"_initialize"
        cmd(bins/"rv-instance-init","--with-readme",instance,"ci-synthetic-"+slug,"fixture-owner",slug,body=(secrets.token_urlsafe(24)+"\n").encode())
        source=instance/"forge"; source.rename(f/"original"); source=f/"original"
        repo=source/"repos"/f"{slug}.git"
        expected="Fixture unique "+slug+"\n"
        # Build truly independent ordinary history before sealing both copies.
        work=fresh(root/"work")
        cmd("git","-C",work,"init","--initial-branch=main")
        cmd("git","-C",work,"pull","--ff-only",repo,"main")
        (work/"README.md").write_text(expected)
        cmd("git","-C",work,"add","README.md")
        cmd("git","-C",work,"-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-m","fixture history")
        cmd("git","-C",work,"push",repo,"main")
        # Raw Git is a test oracle. Owner custody requires private permissions.
        for p in repo.rglob("*"):
            if not p.is_symlink():p.chmod(0o700 if p.is_dir() else 0o600)
        pat,ag=seed(source/"auth/auth.sqlite3",slug)
        copy=f/"copy";shutil.copytree(source,copy,copy_function=shutil.copy2)
        journal=fresh(f/"enrollment");ctl=fresh(root/"control");ro=fresh(root/"ro");trust=fresh(root/"read-trust")
        PHASE=slug+"_enroll"
        mount(stack,source,source,True);mount(stack,copy,copy)
        PHASE=slug+"_enroll_pair"
        cmd(bins/"rv-enroll","pair",source,copy,journal,ctl,slug)
        mount(stack,copy,ro,True)
        PHASE=slug+"_enroll_ro"
        cmd(bins/"rv-enroll","ro",ro,trust,slug)
        PHASE=slug+"_enroll_edge_key"
        cmd(bins/"rv-enroll","edge-key",trust,slug)
        key=(trust/".rv-edge-key").read_text().strip()
        need(re.fullmatch(r"[a-f0-9]{64}",key),"private_edge_key_format")
        owner=bins/"rv-owner-service";reader=bins/"rv-mcp-reader";sup=bins/"rv-owner-supervisor"
        argv=list(map(str,[sup,"--service",owner,"--service-sha",sha(owner),"--port",0,"--max-epochs",2,"--","--source-forge",source,"--forge-copy",copy,"--enrollment",journal,"--registry",ctl,"--slug",slug,"--reader-trust",trust,"--reader-program",reader,"--reader-sha",sha(reader),"--worker-authority",HOST,"--mcp-authority",HOST,"--requests",96]))
        tip=cmd("git","--git-dir",repo,"rev-parse","main").decode().strip()
        PHASE=slug+"_start"
        with subprocess.Popen(["setpriv","--bounding-set=-all","--inh-caps=-all","--ambient-caps=-all","--no-new-privs","--",*argv],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV) as p:
            try:
                port=ready(p); origin=f"http://127.0.0.1:{port}"; url=origin+f"/git/{slug}.git"
                PHASE=slug+"_stock_git"
                # Header only on the private loopback; Basic password never included in argv.
                ge={**ENV,"GIT_CONFIG_COUNT":"1","GIT_CONFIG_KEY_0":"http.extraHeader","GIT_CONFIG_VALUE_0":"Authorization: Basic "+__import__("base64").b64encode(("fixture-owner:"+pat).encode()).decode()}
                # authorized Git read path does not send MCP edge key.
                need(cmd("git","-c","protocol.version=0","ls-remote",url,"refs/heads/main",env=ge).decode().split()==[tip,"refs/heads/main"],"stock_ls_remote")
                PHASE=slug+"_stock_clone"
                clone=root/"clone"
                cmd("git","-c","protocol.version=0","clone",url,clone,env=ge)
                need(cmd("git","-C",clone,"rev-parse","HEAD").decode().strip()==tip,"stock_tip")
                need((clone/"README.md").read_text()==expected,"stock_data")
                cmd("git","-C",clone,"fsck","--strict","--full")
                PHASE=slug+"_stock_push"
                old_tip=tip; expected="Fixture updated "+slug+"\n"
                (clone/"README.md").write_text(expected)
                cmd("git","-C",clone,"add","README.md")
                cmd("git","-C",clone,"-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-m","fixture update")
                tip=cmd("git","-C",clone,"rev-parse","HEAD").decode().strip()
                need(tip!=old_tip,"distinct_commit")
                cmd("git","-C",clone,"-c","protocol.version=0","push",url,"HEAD:main",env=ge)
                need(cmd("git","--git-dir",copy/"repos"/f"{slug}.git","rev-parse","main").decode().strip()==tip,"native_push_tip")
                need(cmd("git","--git-dir",repo,"rev-parse","main").decode().strip()==old_tip,"old_source_untouched")
                PHASE=slug+"_stock_fetch"
                cmd("git","-C",work,"-c","protocol.version=0","fetch",url,"main",env=ge)
                need(cmd("git","-C",work,"rev-parse","FETCH_HEAD").decode().strip()==tip,"native_fetch_tip")
                need(cmd("git","-C",work,"show","FETCH_HEAD:README.md").decode()==expected,"native_fetch_bytes")
                cmd("git","-C",work,"fsck","--strict","--full")
                PHASE=slug+"_sdk"
                calls=asyncio.run(sdk(origin,slug,key,ag,tip,expected))
                need(p.poll() is None,"supervisor_alive")
                return calls
            finally:
                if p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=12)
                    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
def main():
    global PHASE
    need(os.geteuid()!=0,"nonroot")
    # Required private namespaces; no external interfaces. Explicit runner guard.
    need({line.partition(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines() if ":" in line}=={"lo"},"loopback_only")
    need(os.getpid()==1,"private_pid1")
    for row in Path("/proc/net/route").read_text().splitlines()[1:]:
        fields=row.split()
        need(fields and fields[0]=="lo" and fields[1]!="00000000","no_ipv4_route")
    for row in Path("/proc/net/ipv6_route").read_text().splitlines():
        fields=row.split()
        need(fields and fields[-1]=="lo" and (fields[1]!="00" or int(fields[-2],16)&0x200),"no_ipv6_route")
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as fd:
        req=struct.pack("16sh22x",b"lo",0)
        flags=struct.unpack("16sh22x",fcntl.ioctl(fd,0x8913,req))[1]
        if not flags&1: fcntl.ioctl(fd,0x8914,struct.pack("16sh22x",b"lo",flags|1))
    with socket.socket() as sock: sock.bind(("127.0.0.1",0))
    need(version("mcp")=="1.29.0","sdk_pin")
    need(len(sys.argv)==2,"single_bin_path")
    source_bins=Path(sys.argv[1]).resolve(strict=True)
    cmd("mount","--make-rprivate","/")
    global PHASE
    PHASE="stage_immutable_release_copy"
    with tempfile.TemporaryDirectory(prefix="rv-ci-release-pin-",dir="/tmp") as td:
        bins=stage_binaries(source_bins,Path(td))
        totals=[one(bins,slug) for slug in ("fixture-alpha","fixture-beta")]
    print("PASS independent paired instances; stock push/clone/fetch/fsck; SDK executed",sum(totals),"of 8 planned read calls. Not combined multi-repo, MCP25, or TLS/LFS acceptance.")
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("FAIL phase",PHASE,"class",type(e).__name__,"check",str(e) if isinstance(e,AssertionError) and re.fullmatch(r"[A-Za-z0-9_-]+",str(e)) else "withheld")
        sys.exit(1)
