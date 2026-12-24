#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Same-owner ordinary anchor/peer + Classic Git HTTP write candidate.
Run only through verified private-sqlite namespace and exact public .29 source
fixture; no production state. 24 MiB thin and 32 MiB full are independent
fresh instances, not simultaneous oversized history.
"""
import contextlib,hashlib,json,os,random,re,ssl,stat,subprocess,sys,tempfile,time,fcntl
from pathlib import Path
from importlib.metadata import version
# Pin the exact R7 non-instrumented helper closure before importing it.
helpers=Path(__file__).resolve().parent.parent/"mcp"
for name,digest in {
 "native_combined_mcp25_r7.py":"2d6d562fe540a7e77e2c78419f6a84fc0170a804ba3724e2cd0fa02db9c5b01c",
 "v2_seed.py":"a3e6bd8bcf688c51cf9c250aa300b7c72634c2cb52a08feb9359ff9bdd50713a",
 "v2_matrix.py":"c9034ee632cdbc97f3160978ecf3d15bc73757ef20fb2c583a43adb7c0c29231",
}.items():
    helper=helpers/name
    if not helper.is_file() or helper.is_symlink() or hashlib.sha256(helper.read_bytes()).hexdigest()!=digest:
        raise SystemExit("helper pin refused")
sys.path.insert(0,str(helpers))
import native_combined_mcp25_r7 as m
import v2_seed as seed
CLASSIC="fixture-classic"
PHASE="initial"
def need(ok,name):
    if not ok: raise AssertionError(name)
def regular_census(repo):
    h=hashlib.sha256(b"Rattle registered offline copy census v1\0")
    def add(p,rel):
        st=p.lstat(); raw=rel.encode("ascii")
        d=stat.S_ISDIR(st.st_mode)
        need(d or stat.S_ISREG(st.st_mode) and st.st_nlink==1,"classic_census_type")
        need(st.st_uid==os.geteuid() and st.st_gid==os.getegid(),"classic_census_owner")
        h.update(b"D" if d else b"F");h.update(len(raw).to_bytes(2,"big"));h.update(raw)
        h.update(stat.S_IMODE(st.st_mode).to_bytes(4,"big"))
        if d:
            need(stat.S_IMODE(st.st_mode)==0o700,"classic_census_dir")
            for child in sorted(p.iterdir()):add(child,rel+"/"+child.name)
        else:
            h.update(st.st_size.to_bytes(8,"big"))
            with p.open("rb") as f:h.update(hashlib.file_digest(f,"sha256").digest())
    add(repo,"repos/"+repo.name)
    return h.hexdigest()
def grant(control,repo,copy):
    slot=control/"native-classic-write-v1"/CLASSIC
    slot.mkdir(parents=True,mode=0o700);slot.parent.chmod(0o700)
    journal=slot/"journal";journal.mkdir(mode=0o700)
    heads=repo/"refs/heads";ref=heads/"main";st=ref.stat()
    sec,nsec=divmod(st.st_mtime_ns,10**9)
    binding=control/"native-journals-v2"/CLASSIC/"binding"
    raw=("\n".join(("RATTLE-CLASSIC-ROSTER-FF-MAIN-V1",CLASSIC,m.sha(binding),seed.pair(repo),
            seed.pair(copy/"auth/auth.sqlite3"),seed.pair(heads),seed.pair(journal),
            ref.read_text().strip(),str(st.st_ino),str(sec),str(nsec),regular_census(repo)))+"\n").encode()
    file=slot/"grant";seed.new_file(file,raw);file.chmod(0o400)
    return journal
def pack(work,file,refs,thin=False):
    args=["git","-C",str(work),"pack-objects","--stdout","--revs"]
    args+=["--thin","--window=10","--depth=8"] if thin else ["--window=0"]
    with file.open("xb") as f:
        subprocess.run(args,input=refs.encode(),stdout=f,stderr=subprocess.PIPE,timeout=90,check=True,env=seed.ENV)
def fill(blob,rng,size):
    with blob.open("wb") as out:
        for _ in range(size//65536):out.write(rng.randbytes(65536))
def prepare(root,st,ctl,store,mib):
    global PHASE
    import forge_catalogue,forge_large_mode
    PHASE=f"classic_catalogue_{mib}"
    source,copy,state=map(st.__getitem__,("source","copy","state"))
    with (source/".rv-forge.lock").open("rb") as a,(copy/".rv-forge.lock").open("rb") as b:
        fcntl.flock(a,fcntl.LOCK_EX|fcntl.LOCK_NB);fcntl.flock(b,fcntl.LOCK_EX|fcntl.LOCK_NB)
        forge_catalogue.create(copy,store,CLASSIC)
        store.add_user("classicwriter",__import__("secrets").token_urlsafe(27),"writer")
        store.grant(CLASSIC,"classicwriter","contributor")
        need(store.access("classicwriter",m.ANCHOR)=="none" and store.access("classicwriter",m.SIBLING)=="none","classic_private_acl")
        need(store.access("otheruser",CLASSIC)=="none" and store.access("qa-anchor-reader",CLASSIC)=="none","ordinary_private_acl")
        read_id,read=store.issue_pat("classicwriter",CLASSIC,"read",1,"Synthetic Classic view")
        _,write=store.issue_pat("classicwriter",CLASSIC,"write",1,"Synthetic Classic write")
        repo=copy/"repos"/f"{CLASSIC}.git"
        PHASE=f"classic_activate_{mib}"
        need(forge_large_mode.activate(repo),"classic_activate")
        PHASE=f"classic_stock_seed_{mib}"
        work=root/"classic-work";work.mkdir(mode=0o700);seed.git(work,"init","--object-format=sha1","-b","main","-q")
        blob=work/"cad.bin";rng=random.Random(0x52564c47+mib)
        size=mib*1024**2;initial=size if mib==24 else 3*1024**2
        fill(blob,rng,initial);seed.git(work,"add",blob.name);seed.git(work,"commit","-qm","Synthetic Classic seed")
        old=seed.git(work,"rev-parse","HEAD")
        p=root/"initial.pack";pack(work,p,old+"\n");need(p.stat().st_size>initial,"initial_incompressible")
        # The public .29 SOURCE checkout intentionally has no legacy native
        # binaries. forge_large_objects.stage_pack calls APP/rv-blobstream
        # and forge_large_graph.receive calls APP/rv-core, causing ENOENT.
        # Independently unpack the stock full PACK into the new, activated
        # synthetic Classic layout, then advance only its unborn main.
        PHASE=f"classic_stock_unpack_{mib}"
        need(not (repo/"refs/heads/main").exists(),"classic_unborn_before_seed")
        with p.open("rb") as f:
            subprocess.run(["git","-C",str(repo),"unpack-objects","--strict"],stdin=f,
                           env=seed.ENV,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=120)
        seed.git(repo,"update-ref","refs/heads/main",old,"0"*40)
        seed.git(repo,"fsck","--strict","--full","--no-dangling")
        need(seed.git(repo,"rev-parse","main")==old,"classic_seed_ref")
        need(not list((repo/"objects/pack").iterdir()) and not list((repo/"objects/info").iterdir()),"classic_loose_only")
        need({x.name for x in repo.iterdir()}=={"HEAD","config","objects","refs",".rv-forge-registration"},"classic_exact_seed_layout")
        p.unlink()
        PHASE=f"classic_registry_grant_{mib}"
        mk=(repo/".rv-forge-registration").read_bytes()
        seed.new_file(ctl/"native-enrolled-v2"/CLASSIC,b"RATTLE-COLD-NATIVE-MEMBER-V2\n"+mk+b"\n"+seed.pair(repo).encode()+b"\n")
        d=ctl/"native-journals-v2"/CLASSIC;d.mkdir(parents=True,mode=0o700);d.parent.chmod(0o700)
        seed.new_file(d/"binding",b"RATTLE-DYNAMIC-WRITER-V2\n"+CLASSIC.encode()+b"\n"+mk+b"\n"+m.sha(state/"binding").encode()+b"\n"+seed.pair(repo).encode()+b"\n")
        seed.new_file(d/".rv-private-writer.lock",b"");(d/"receipts").mkdir(mode=0o700)
        j=grant(ctl,repo,copy)
    PHASE=f"classic_stock_update_{mib}"
    previous=m.sha(blob)
    if mib==24:
        with blob.open("r+b") as f:f.seek(65536);f.write(rng.randbytes(48))
    else:fill(blob,rng,size)
    want=m.sha(blob);need(want!=previous,"classic_changed")
    seed.git(work,"add",blob.name);seed.git(work,"commit","-qm","Synthetic Classic update")
    tip=seed.git(work,"rev-parse","HEAD")
    ext=seed.git(work,"rev-parse",old+":cad.bin")
    witness=root/"stock-witness.pack";pack(work,witness,tip+"\n^"+old+"\n",thin=True)
    pn=witness.stat().st_size
    if mib==24:need(32<pn<size//8 and bytes.fromhex(ext) in witness.read_bytes(),"genuine_thin_external_package")
    else:need(size<pn<40*1024**2,"full_large_package")
    witness.unlink()
    return dict(repo=repo,work=work,old=old,tip=tip,size=size,sha=want,journal=j,pack_bytes=pn,
         read=seed.auth("classicwriter",read),write=seed.auth("classicwriter",write),read_id=read_id)
def g(where,*args,secret=None,ca=None,ok=True,trace=None):
    e={**seed.ENV,"GIT_LFS_SKIP_SMUDGE":"1"}
    if secret:e.update(GIT_CONFIG_COUNT="1",GIT_CONFIG_KEY_0="http.extraHeader",GIT_CONFIG_VALUE_0="Authorization: Basic "+secret)
    if ca:e.update(GIT_SSL_CAINFO=str(ca))
    if trace:e.update(GIT_TRACE_CURL=str(trace),GIT_TRACE_CURL_NO_DATA="1")
    r=subprocess.run(["git","-C",str(where),"-c","protocol.version=0",*map(str,args)],env=e,capture_output=True,timeout=140)
    need((r.returncode==0)==ok,"stock_git_"+str(args[0]))
    return r.stdout.decode().strip()
def safe_push(root,c,url,ca,mib):
    trace=root/"curl-private.trace"
    try:
        g(c["work"],"push","--thin",url,"HEAD:refs/heads/main",secret=c["write"],ca=ca,trace=trace)
        raw=trace.read_text()
        lengths=[int(x) for x in re.findall(r"=> Send header: Content-Length: ([0-9]+)",raw,re.I)]
        chunked=bool(re.search(r"=> Send header: Transfer-Encoding: chunked",raw,re.I))
        if mib==24:need(any(32<n<c["size"]//8 for n in lengths) and not chunked,"actual_stock_thin_http_length")
        else:need(chunked,"default_stock_client_chunked_to_tls_proxy")
        return {"client_content_lengths":lengths,"client_chunked_to_tls_proxy":chunked}
    finally:
        if trace.exists():trace.unlink()
def adv_status(url,credential):
    with m.httpx.Client(verify=m.TLS,trust_env=False,timeout=12) as h:
        return h.get(url+"/info/refs?service=git-receive-pack",
                     headers={"Authorization":"Basic "+credential}).status_code
def check_ref(url,c,ca,expected):
    need(g(c["work"],"ls-remote",url,"refs/heads/main",secret=c["read"],ca=ca).split()==[expected,"refs/heads/main"],"classic_remote_tip")
def inspect_journal(c):
    j=c["journal"];records=sorted(j.iterdir())
    need(len(records)==2 and {p.suffix for p in records}=={".i",".t"} and records[0].stem==records[1].stem,"single_durable_intent_terminal")
    need(all(re.fullmatch(r"[a-f0-9]{32}\.[it]",f.name) and 0<f.stat().st_size<=512 and stat.S_IMODE(f.stat().st_mode)==0o400 for f in records),"private_terminal_record")
    return {f.name:m.sha(f) for f in records}
def cold_check(root,st,c):
    import forge_boot
    source,copy,state=map(st.__getitem__,("source","copy","state"))
    m.wait_leases(source,copy);need(seed.logical(source)==st["old"],"original_untouched")
    lease=forge_boot.prepare(copy,b"synthetic registered snapshot instance")
    try:
        with (state/".rv-native-publish.lock").open("rb") as p:
            fcntl.flock(p,fcntl.LOCK_EX|fcntl.LOCK_NB)
            # Public .29 schema/catalogue cold admission still runs, but the
            # old Large exporter additionally requires the unavailable
            # shipped rv-core executable. Use only stock Git as independent
            # full-pack and byte oracle under the same cold lease.
            need(seed.git(c["repo"],"rev-parse","main")==c["tip"],"cold_classic_ref")
            exported=root/"cold-stock.pack"
            pack(c["repo"],exported,c["tip"]+"\n")
            need(exported.stat().st_size>c["size"],"cold_stock_full_export")
            oracle=root/"classic-oracle.git";seed.git(root,"init","--bare","--initial-branch=main","-q",oracle)
            with exported.open("rb") as f:
                subprocess.run(["git","-C",str(oracle),"index-pack","--stdin"],stdin=f,env=seed.ENV,
                                check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=90)
            seed.git(oracle,"update-ref","refs/heads/main",c["tip"])
            seed.git(oracle,"fsck","--strict","--full","--no-dangling")
            result=root/"oracle.bin"
            with result.open("wb") as f:subprocess.run(["git","-C",str(oracle),"cat-file","blob",c["tip"]+":cad.bin"],stdout=f,env=seed.ENV,check=True,timeout=90)
            need(result.stat().st_size==c["size"] and m.sha(result)==c["sha"],"cold_stock_exact_bytes")
    finally:os.close(lease)
def stage_bins(root,binpath):
    bins=root/"bins";bins.mkdir(mode=0o700)
    for parent in [*reversed(bins.parents),bins]:
        if parent==Path("/"):continue
        sm=parent.stat();mode=stat.S_IMODE(sm.st_mode)
        need(stat.S_ISDIR(sm.st_mode) and sm.st_uid in (0,os.geteuid()) and
             (mode&0o022==0 or sm.st_uid==0 and mode&0o1000!=0),"supervisor_pin_ancestry")
    for key,name in {"owner":"rv-owner-service","browser":"rv-browser","writer":"rv-rust-collab","reader":"rv-mcp-reader","supervisor":"rv-owner-supervisor","edge":"rv-edge","enroll":"rv-enroll"}.items():
        src=m.pin_under(binpath/name);dst=bins/key
        cap=8*1024**2 if key in ("browser","writer","reader") else 64*1024**2
        need(64<=src.stat().st_size<=cap,"candidate_bin_bound")
        pin=m.sha(src);seed.new_file(dst,src.read_bytes());dst.chmod(0o500)
        need(m.sha(dst)==pin and m.sha(src)==pin and dst.stat().st_nlink==1,"candidate_bin_exact")
    return bins
def scenario(binpath,app,mib):
    global PHASE
    PHASE=f"seed_{mib}"
    with tempfile.TemporaryDirectory(prefix="rv-newrepo-classic-combined-",dir="/tmp") as t,contextlib.ExitStack() as stack:
        root=Path(t)
        PHASE=f"stage_native_bins_{mib}";bins=stage_bins(root,binpath)
        PHASE=f"seed_ordinary_pair_{mib}";st,ctl,store,infos,_,_=m.init_repos(root,app)
        c=prepare(root,st,ctl,store,mib)
        PHASE=f"register_{mib}"
        m.command("mount","--make-rprivate","/")
        pub,ca,cert,key=m.setup_tls(root,stack,None)
        m.TLS=ssl.create_default_context(cafile=str(ca));m.TLS.minimum_version=ssl.TLSVersion.TLSv1_3
        authority=f"{m.SITE}:{pub}";origin=f"https://{authority}"
        opts,lc,lfs_original=m.enroll(root,stack,bins,st,ctl,infos,authority)
        opts += ["--classic-large-read","1","--classic-large-write",CLASSIC]
        spool=root/"spool";spool.mkdir(mode=0o700)
        # Prove explicit Classic write registration is mandatory before opening
        # any listener. Remove only this new synthetic grant temporarily.
        PHASE=f"missing_grant_{mib}"
        grant_path=c["journal"].parent/"grant";hold=root/"withheld-classic-grant"
        grant_path.rename(hold)
        try:
            denied=m.command(*m.DROP,bins/"owner",*opts,"--port","0","--requests","1",ok=False,timeout=50)
            need(denied.returncode!=0 and not denied.stdout.startswith(b"LISTEN"),"missing_grant_refused")
            need(not list(c["journal"].iterdir()),"missing_grant_no_journal")
        finally:hold.rename(grant_path)
        m.wait_leases(st["source"],st["copy"])
        PHASE=f"owner_{mib}"
        with m.native(bins,opts,spool) as (p,events,edge,ident,pid,epid),m.nginx_tls(root,pub,edge,cert,key):
            url=m.tls_url(origin,CLASSIC);a=infos[m.ANCHOR];b=infos[m.SIBLING]
            au=m.tls_url(origin,m.ANCHOR);bu=m.tls_url(origin,m.SIBLING)
            check_ref(url,c,ca,c["old"])
            g(a["work"],"ls-remote",url,secret=a["auth_read"],ca=ca,ok=False)
            g(b["work"],"ls-remote",url,secret=b["auth_read"],ca=ca,ok=False)
            g(c["work"],"ls-remote",au,secret=c["read"],ca=ca,ok=False)
            g(c["work"],"ls-remote",bu,secret=c["read"],ca=ca,ok=False)
            need(g(a["work"],"ls-remote",au,"refs/heads/main",secret=a["auth_read"],ca=ca).split()==[a["base"],"refs/heads/main"],"anchor_ordinary_ref")
            # Publish first ordinary sibling commit via its own native lane.
            need(not (b["repo"]/"refs/heads/main").exists(),"ordinary_peer_unborn")
            g(b["work"],"push","-q",bu,"HEAD:main",secret=b["auth_write"],ca=ca)
            need(seed.git(b["repo"],"rev-parse","main")==b["base"],"ordinary_peer_first_push")
            # Denied attempts must neither move the ref nor write a receipt.
            PHASE=f"acl_{mib}"
            need(adv_status(url,c["read"])==401 and adv_status(url,a["auth_write"])==401,"classic_write_pat_denials")
            need(adv_status(url,c["write"])==200,"classic_writer_advertisement")
            g(c["work"],"push","--thin",url,"HEAD:refs/heads/main",secret=c["read"],ca=ca,ok=False)
            g(c["work"],"push","--thin",url,"HEAD:refs/heads/main",secret=a["auth_write"],ca=ca,ok=False)
            need(not list(c["journal"].iterdir()),"denied_no_journal")
            check_ref(url,c,ca,c["old"])
            PHASE=f"classic_push_{mib}"
            wire=safe_push(root,c,url,ca,mib)
            check_ref(url,c,ca,c["tip"])
            receipt=inspect_journal(c)
            clone=root/"classic-clone";g(root,"clone","-q",url,clone,secret=c["read"],ca=ca)
            need((clone/"cad.bin").stat().st_size==c["size"] and m.sha(clone/"cad.bin")==c["sha"],"classic_exact_clone")
            need(g(clone,"rev-parse","HEAD")==c["tip"],"classic_clone_tip")
            g(clone,"fsck","--strict","--full","--no-dangling")
            # A normal ordinary peer can write after the Classic commit.
            (b["work"]/"after-classic.txt").write_text("ordinary private peer\n")
            g(b["work"],"add","after-classic.txt");g(b["work"],"commit","-qm","Ordinary peer after Classic")
            final=g(b["work"],"rev-parse","HEAD");g(b["work"],"push","-q",bu,"HEAD:main",secret=b["auth_write"],ca=ca)
            need(seed.git(b["repo"],"rev-parse","main")==final,"ordinary_peer_write_after_classic")
            PHASE=f"restart_{mib}"
            nextpid=m.restart_owner(events,p,origin,pid,epid)
            need(nextpid!=pid and (p.pid,m.parent_stamp(p.pid))==ident,"same_supervisor_restart")
            check_ref(url,c,ca,c["tip"]);need(inspect_journal(c)==receipt,"restart_no_replay")
            g(clone,"fetch","-q",url,"main",secret=c["read"],ca=ca)
            need(g(clone,"rev-parse","FETCH_HEAD")==c["tip"],"classic_exact_fetch")
            peerclone=root/"ordinary-clone"
            g(root,"clone","-q",bu,peerclone,secret=b["auth_read"],ca=ca)
            need(g(peerclone,"rev-parse","HEAD")==final and (peerclone/"after-classic.txt").read_text()=="ordinary private peer\n","ordinary_peer_persisted")
            g(peerclone,"fsck","--strict","--full","--no-dangling")
            need(g(a["work"],"ls-remote",au,"refs/heads/main",secret=a["auth_read"],ca=ca).split()==[a["base"],"refs/heads/main"],"anchor_unchanged")
            # Invalidate the selected read PAT under the existing publication
            # gate; the independently scoped write PAT must remain usable.
            PHASE=f"revoke_{mib}"
            with (st["state"]/".rv-native-publish.lock").open("rb") as gate:
                fcntl.flock(gate,fcntl.LOCK_EX|fcntl.LOCK_NB)
                need(store.revoke_pat("classicwriter",c["read_id"]),"classic_pat_revocation")
            g(c["work"],"ls-remote",url,secret=c["read"],ca=ca,ok=False)
            need(g(c["work"],"ls-remote",url,"refs/heads/main",secret=c["write"],ca=ca).split()==[c["tip"],"refs/heads/main"],"classic_write_pat_still_scoped")
            need(inspect_journal(c)==receipt,"revoke_no_git_mutation")
        PHASE=f"cold_{mib}";cold_check(root,st,c)
        return dict(mib=mib,stock_witness_bytes=c["pack_bytes"],wire=wire,classic_clone_fetch_fsck=True,same_owner_ordinary_peer=True,acl_denials=True,missing_grant_refused=True,revocation_live=True,durable_journal_restart=True,cold_legacy_schema_admission=True,cold_stock_export=True,legacy_native_large_export=False,original_untouched=True)
def main():
    m.enable_private_loopback()
    # Gate input must be the exact R6 unified source manifest, never the
    # diagnostic-only build or one of its independent overlays.
    source=Path(os.environ["RV_SOURCE"]).resolve(strict=True)
    manifest=source/"SOURCE-FILES.sha256"
    need(m.sha(manifest)=="edd3be4e5f037b5b2ee52ecbb4844594ea82a7d10a124ca3afb6e198b88c8ae3","unified_source_manifest_pin")
    p=subprocess.run(["sha256sum","--strict","-c","SOURCE-FILES.sha256","--quiet"],
                     cwd=source,env=seed.ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
    need(p.returncode==0,"unified_source_bytes")
    need(version("mcp")=="1.29.0","fixture_sdk_pin")
    need(int(next(r.split()[1] for r in Path("/proc/meminfo").read_text().splitlines() if r.startswith("MemAvailable:")))>=2097152,"large_memory_floor")
    binpath,app=map(lambda x:Path(x).resolve(strict=True),sys.argv[1:])
    need(m.command("git","-C",app,"rev-parse","HEAD").stdout.decode().strip()=="22d9ffda167a86373f1d55cfdaffe9b46722c77c","public_source_commit")
    need(m.command("git","-C",app,"status","--porcelain","--untracked-files=all").stdout==b"","public_source_clean")
    need(m.sha(app/"forge_auth.py")=="18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283","public_source_pin")
    sys.path.insert(0,str(app))
    return {"status":"PASS","scenarios":[scenario(binpath,app,n) for n in (24,32)],"private_tls13":True,"not_physical":True,"not_live":True}
if __name__=="__main__":
    os.umask(0o077)
    try:print(json.dumps(main(),sort_keys=True))
    except Exception as e:
        label=str(e) if isinstance(e,AssertionError) and re.fullmatch(r"[A-Za-z0-9_]{1,85}",str(e)) else "withheld"
        # Only report a fixed basename category and numeric errno; never host
        # paths, raw subprocess errors, credentials, or traceback data.
        missing="not_applicable"
        if isinstance(e,FileNotFoundError):
            named=Path(os.fsdecode(e.filename)).name if e.filename else ""
            missing={"rv-blobstream":"legacy_blobstream","rv-core":"legacy_core",
                     "git":"stock_git","rv-owner-service":"native_owner",
                     "rv-enroll":"native_enroll","binding":"registration_binding",
                     "main":"main_ref","grant":"classic_grant","auth.sqlite3":"auth_db",
                     "initial.pack":"seed_pack","stock-witness.pack":"stock_witness"}.get(named,"other")
        print(json.dumps({"status":"FAIL","phase":PHASE,"check":label,"error_class":type(e).__name__,
                          "file_category":missing,"errno":e.errno if isinstance(e,OSError) else None}))
        sys.exit(1)
