#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Same-owner combined LFS transfer gate. Separate from MCP25x2.
All source and working stores generated locally from pinned public code.
No external targets, credentials, legacy daemon, or existing data.
"""
import contextlib,fcntl,hashlib,json,os,re,ssl,sys,tempfile,stat
from pathlib import Path
import httpx
import native_combined_mcp25_roster_r1 as base
from native_combined_mcp25_roster_r1 import (need,command,sha,pin_under,seed,SLUGS,ANCHOR,SIBLING,SITE,
    native,nginx_tls,tls_url,git,init_repos,enroll,setup_tls,wait_leases)
PHASE="initial"
RESULT={}
SIZES={ANCHOR:40*1024**2,SIBLING:64*1024}
def lfs(slug,root,origin,ca,info,n):
    url=tls_url(origin,slug);user=info['auth_write'];viewer=info['auth_read'];w=root/f'lfs-write-{slug}'
    git(root,'clone','-q',url,w,secret=user,ca=ca)
    env={**seed.ENV,'GIT_SSL_CAINFO':str(ca),'GIT_LFS_SKIP_SMUDGE':'1'}
    def lg(at,args,cred):
        e={**env,'GIT_CONFIG_COUNT':'1','GIT_CONFIG_KEY_0':'http.extraHeader','GIT_CONFIG_VALUE_0':'Authorization: Basic '+cred}
        return command('git','-C',at,*args,env=e,timeout=60).stdout
    lg(w,['lfs','install','--local','--skip-smudge'],user)
    lg(w,['config',f'lfs.{url}/info/lfs.locksverify','false'],user)
    (w/'.gitattributes').write_text('*.cadbin filter=lfs diff=lfs merge=lfs -text\n')
    path=w/'r6.cadbin'
    block=bytes((i*137+i//257+(1 if slug==ANCHOR else 7)*(i%13+2))%251 for i in range(256*1024))
    with path.open('xb') as f:
        for left in range(n,0,-len(block)):f.write(block[:min(left,len(block))])
    oid=sha(path);lg(w,['add','.gitattributes','r6.cadbin'],user);lg(w,['commit','-qm','R6 stock LFS pointer'],user)
    pointer=f'version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {n}\n'.encode()
    need(lg(w,['show','HEAD:r6.cadbin'],user)==pointer,'local_stock_clean_filter')
    lg(w,['lfs','push','--object-id','origin',oid],user)
    lg(w,['push','-q','origin','HEAD:main'],user)
    final=lg(w,['rev-parse','HEAD'],user).decode().strip()
    recv=root/f'lfs-read-{slug}'
    git(root,'clone','-q',url,recv,secret=viewer,ca=ca)
    need((recv/'r6.cadbin').read_bytes()==pointer,'clone_stores_exact_pointer')
    # The fixture deliberately disables both global and system Git config.
    # A fresh clone therefore has no local LFS filter installation. Stock
    # 3.6.1 checkout returns SUCCESS without restoring the pointer in that
    # case ("Git LFS is not installed"). Initialize only this test clone.
    lg(recv,['lfs','install','--local','--skip-smudge'],viewer)
    need(lg(recv,['config','--local','--get','filter.lfs.process'],viewer).strip()==b'git-lfs filter-process --skip','reader_local_stock_lfs_installed')
    cache=recv/'.git'/'lfs'/'objects'/oid[:2]/oid[2:4]/oid
    progress=RESULT.setdefault('stock_transfer_progress',{}).setdefault(slug,{})
    need(not cache.exists(),'reader_independent_lfs_cache_empty')
    progress['fresh_cache']=True
    lg(recv,['lfs','fetch','--all','origin'],viewer)
    need(cache.is_file() and not cache.is_symlink(),'stock_lfs_fetch_cache_object')
    progress['cache_bytes']=cache.stat().st_size
    need(progress['cache_bytes']==n and sha(cache)==oid,'stock_lfs_fetch_cache_exact')
    progress['cache_sha256_verified']=True
    need((recv/'r6.cadbin').read_bytes()==pointer,'fetch_preserves_worktree_pointer')
    lg(recv,['lfs','checkout'],viewer)
    restored=recv/'r6.cadbin'
    progress['checkout_bytes']=restored.stat().st_size
    need(progress['checkout_bytes']==n and sha(restored)==oid,'stock_lfs_exact_bytes')
    progress['checkout_sha256_verified']=True
    need(lg(recv,['show','HEAD:r6.cadbin'],viewer)==pointer,'restored_lfs_commit_keeps_pointer')
    need(lg(recv,['status','--porcelain','--untracked-files=all'],viewer)==b'','restored_stock_git_worktree_clean')
    git(recv,'fsck','--strict','--full','--no-dangling')
    progress['stock_git_fsck']=True
    return final,oid

def batch(client,origin,slug,cred,operation,oid,size):
    headers={"Accept":"application/vnd.git-lfs+json","Content-Type":"application/vnd.git-lfs+json"}
    if cred is not None:headers["Authorization"]="Basic "+cred
    r=client.post(tls_url(origin,slug)+"/info/lfs/objects/batch",headers=headers,json={
       "operation":operation,"transfers":["basic"],"objects":[{"oid":oid,"size":size}],
       "ref":{"name":"refs/heads/main"},"hash_algo":"sha256"})
    return r
def no_action(r):
    # Reject denial responses that accidentally advertise a transfer URL.
    return r.status_code in (401,403,404) and b'"actions"' not in r.content and b'"href"' not in r.content
def acl_checks(origin,ca,infos,oids,revoked):
    with httpx.Client(verify=ssl.create_default_context(cafile=str(ca)),trust_env=False,follow_redirects=False,timeout=12) as client:
        for slug,other in ((ANCHOR,SIBLING),(SIBLING,ANCHOR)):
            reader=infos[slug]["auth_read"];writer=infos[slug]["auth_write"]
            oid=oids[slug];size=SIZES[slug]
            otheroid=oids[other];othersize=SIZES[other]
            href=tls_url(origin,slug)+"/info/lfs/objects/"+oid
            # Prove own access; a failing network cannot masquerade as denial.
            ok=batch(client,origin,slug,reader,"download",oid,size)
            need(ok.status_code==200,"authorized_lfs_batch")
            obj=ok.json()["objects"]
            need(len(obj)==1 and obj[0]["oid"]==oid and obj[0]["size"]==size and obj[0]["actions"]["download"]["href"]==href,"exact_lfs_batch")
            for cred,name in ((None,"anonymous"),(infos[other]["auth_read"],"cross_repo_reader"),(infos[other]["auth_write"],"cross_repo_writer"),(revoked[slug],"revoked")):
                need(no_action(batch(client,origin,slug,cred,"download",oid,size)),"batch_denied_"+name)
                headers={} if cred is None else {"Authorization":"Basic "+cred}
                with client.stream("GET",href,headers=headers) as r:
                    need(r.status_code in (401,403,404),"direct_lfs_get_denied_"+name)
            missing=batch(client,origin,slug,reader,"download",otheroid,othersize)
            need(missing.status_code==200,"other_object_batch_status")
            row=missing.json()["objects"]
            need(len(row)==1 and row[0]["oid"]==otheroid and row[0]["error"]["code"]==404 and "actions" not in row[0],"repo_lfs_object_isolation")
            with client.stream("GET",tls_url(origin,slug)+"/info/lfs/objects/"+otheroid,headers={"Authorization":"Basic "+reader}) as r:
                need(r.status_code==404,"other_repo_object_get_denied")
            wrong=batch(client,origin,slug,reader,"download",oid,size+1)
            need(wrong.status_code==200 and wrong.json()["objects"][0]["error"]["code"]==422 and "actions" not in wrong.json()["objects"][0],"wrong_lfs_size_denied")
            absent=hashlib.sha256(("never-uploaded-"+slug).encode()).hexdigest()
            need(no_action(batch(client,origin,slug,reader,"upload",absent,1)),"read_pat_upload_denied")
            need(no_action(batch(client,origin,slug,revoked[slug],"upload",absent,1)),"revoked_upload_denied")
            # Direct PUT uses one-byte synthetic body, not a transfer asset.
            with client.stream("PUT",tls_url(origin,slug)+"/info/lfs/objects/"+absent,headers={"Authorization":"Basic "+reader,"Content-Type":"application/octet-stream"},content=b"x") as r:
                need(r.status_code in (401,403,404),"read_pat_direct_put_denied")
            check=batch(client,origin,slug,writer,"download",absent,1)
            need(check.status_code==200 and check.json()["objects"][0]["error"]["code"]==404,"denied_lfs_object_not_created")
    RESULT["acl"]={"anonymous":True,"cross_repo":True,"revoked_pat":True,"read_only":True,"other_object":True,"wrong_size":True}

def cold_lfs(st,store,infos,lc,lfs_original,finals,oids):
    import forge_boot,forge_git,forge_lfs_boot,forge_lfs_store
    global PHASE
    source,copy,state=map(st.__getitem__,("source","copy","state"))
    PHASE='old029_lfs_cold_release_leases'
    wait_leases(source,copy)
    need(seed.logical(source)==st["old"] and seed.logical(st["lfs"])==lfs_original,"source_data_untouched")
    RESULT['cold_original_unchanged']=True
    PHASE='old029_lfs_cold_schema_boot'
    legacy_app=Path(forge_git.__file__).resolve().parent
    need(all(not (legacy_app/n).exists() for n in ('rv-core','rv-pack','rv-indexpack')),'public_legacy_source_only')
    lease=forge_boot.prepare(copy,b"synthetic registered snapshot instance")
    RESULT['old029_cold_boot']=True
    try:
        PHASE='old029_lfs_cold_store_open'
        restored=forge_lfs_store.LFSStore(forge_lfs_boot.prepare(lc,copy,"existing"))
        with (state/".rv-native-publish.lock").open("rb") as lock,store._connection() as db:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            need(db.execute("PRAGMA integrity_check").fetchone()==("ok",),"schema6_integrity")
            need(db.execute('PRAGMA foreign_key_check').fetchone() is None,'schema6_foreign_keys')
            for slug in SLUGS:
                PHASE='old029_lfs_cold_records_'+slug
                repo=forge_git.repo_path(copy,slug)
                need(repo==infos[slug]['repo'],'legacy_exact_registered_path')
                need(seed.git(repo,'rev-parse','refs/heads/main')==finals[slug],'cold_stock_exact_ref')
                pointer=f'version https://git-lfs.github.com/spec/v1\noid sha256:{oids[slug]}\nsize {SIZES[slug]}\n'.encode()
                need(seed.git(repo,'show','refs/heads/main:r6.cadbin',binary=True)==pointer,'cold_stock_exact_lfs_pointer')
                with restored.open(slug,oids[slug]) as (f,n):
                    need(n==SIZES[slug] and hashlib.file_digest(f,"sha256").hexdigest()==oids[slug],"legacy_native_lfs_bytes")
                git(repo,"fsck","--strict","--full","--no-dangling")
                RESULT.setdefault('cold_repositories',{})[slug]={'old029_lfs_store_exact_bytes':True,'independent_stock_pointer_refs_fsck':True}
    finally:os.close(lease)

def run(binpath,app):
    global PHASE
    need(os.getpid()==1 and os.geteuid()!=0,'private_pid1')
    need({line.partition(':')[0].strip() for line in Path('/proc/net/dev').read_text().splitlines() if ':' in line}=={'lo'},'loopback_only')
    # Only the official archive-pinned test client staged by the hosted job.
    pinned=Path(os.environ["RV_PINNED_GIT_LFS"]).resolve(strict=True)
    need(pinned.name=="git-lfs" and pinned.is_file() and pinned.stat().st_uid==os.geteuid(),"private_pinned_lfs_client")
    seed.ENV["PATH"]=str(pinned.parent)+":"+seed.ENV["PATH"]
    os.environ["PATH"]=str(pinned.parent)+":"+os.environ["PATH"]
    need(os.environ.get("RV_EXPECTED_GIT_LFS_VERSION") is not None,"explicit_lfs_version_required")
    expected=os.environ["RV_EXPECTED_GIT_LFS_VERSION"]
    need(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+",expected),"configured_lfs_version")
    actual=command("git-lfs","version").stdout.decode().split()[0]
    need(actual=="git-lfs/"+expected,"stock_lfs_version_pin")
    need(command("git","lfs","version").stdout.decode().split()[0]==actual,"stock_git_dispatches_same_lfs_version")
    import shutil
    client_path=Path(shutil.which("git-lfs")).resolve(strict=True)
    need(client_path==pinned,"actual_pinned_lfs_client_path")
    client_sha=sha(client_path)
    with tempfile.TemporaryDirectory(prefix='rv-newrepo-multi-read-fixture-',dir='/tmp') as td, contextlib.ExitStack() as stack:
        root=Path(td)
        bins=root/'bins';bins.mkdir(0o700)
        ancestry=[]
        for parent in [*reversed(bins.parents),bins]:
            if parent==Path('/'):continue
            m=parent.stat();mode=stat.S_IMODE(m.st_mode)
            valid=stat.S_ISDIR(m.st_mode) and m.st_uid in (0,os.geteuid()) and (mode&0o022==0 or m.st_uid==0 and mode&0o1000!=0)
            ancestry.append({"owner_root_or_uid":m.st_uid in (0,os.geteuid()),"mode":oct(mode),"allowed":bool(valid)})
        RESULT["pin_ancestry"]=ancestry
        need(all(x["allowed"] for x in ancestry),"supervisor_pin_ancestry")
        pins={}
        for key,name in {'owner':'rv-owner-service','browser':'rv-browser','writer':'rv-rust-collab','reader':'rv-mcp-reader','supervisor':'rv-owner-supervisor','edge':'rv-edge','enroll':'rv-enroll'}.items():
            src=pin_under(binpath/name);dst=bins/key
            before=src.stat();pin=sha(src)
            cap=8*1024**2 if key in ('browser','writer','reader') else 64*1024**2
            need(64<=before.st_size<=cap,"release_pin_size_"+key)
            seed.new_file(dst,src.read_bytes());dst.chmod(0o500)
            after=dst.stat()
            need(sha(src)==pin and sha(dst)==pin and after.st_nlink==1 and stat.S_IMODE(after.st_mode)==0o500,"independent_executable_pin")
            pins[key]={"cargo_links":before.st_nlink,"staged_links":after.st_nlink,"bytes":after.st_size}
        RESULT["synthetic_release_staging"]=pins
        app=app.resolve(strict=True)
        need(command('git','-C',app,'rev-parse','HEAD').stdout.decode().strip()=='22d9ffda167a86373f1d55cfdaffe9b46722c77c','public_source_commit')
        need(command('git','-C',app,'status','--porcelain','--untracked-files=all').stdout==b'','public_source_clean')
        need(sha(app/'forge_auth.py')=='18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283','public_source_auth_pin')
        sys.path.insert(0,str(app))
        PHASE='seed_two_independent_repos'
        st,ctl,store,infos,pw,pw2=init_repos(root,app)
        revoked={}
        for slug in SLUGS:
            user=infos[slug]["user"]
            token_id,token=store.issue_pat(user,slug,"write",1,"Synthetic revoked LFS token")
            need(store.revoke_pat(user,token_id),"revoke_lfs_fixture_token")
            revoked[slug]=seed.auth(user,token)
        PHASE='paired_mounts_and_enrollment';command('mount','--make-rprivate','/')
        pub,ca,cert,key=setup_tls(root,stack,None)
        base.TLS=ssl.create_default_context(cafile=str(ca));base.TLS.minimum_version=ssl.TLSVersion.TLSv1_3
        authority=f'{SITE}:{pub}';origin=f'https://{authority}'
        opts,lc,lfs_original=enroll(root,stack,bins,st,ctl,infos,authority)
        spool=root/'spool';spool.mkdir(mode=0o700)
        finals={};oids={};metrics={}
        PHASE='native_entrypoint_and_tls'
        with native(bins,opts,spool) as (p,events,edge,ident,pid,epid),nginx_tls(root,pub,edge,cert,key):
            RESULT['same_origin']=True
            PHASE='stock_first_main_to_unborn_sibling'
            witness=infos[SIBLING]
            need(not (witness['repo']/'refs/heads/main').exists(),'startup_did_not_publish_sibling')
            sibling_url=tls_url(origin,SIBLING)
            git(witness['work'],'push','-q',sibling_url,'HEAD:main',secret=witness['auth_write'],ca=ca)
            need(seed.git(witness['repo'],'rev-parse','main')==witness['base'],'real_native_sibling_birth')
            for slug in SLUGS:
                PHASE="stock_lfs_"+slug
                finals[slug],oids[slug]=lfs(slug,root,origin,ca,infos[slug],SIZES[slug])
                need(seed.git(infos[slug]["repo"],"rev-parse","main")==finals[slug],"actual_lfs_branch_tip")
                metrics[slug]={"bytes":SIZES[slug],"sha256":oids[slug]}
            need((p.pid,base.parent_stamp(p.pid))==ident,"same_supervisor")
            need(set(base.children(p.pid))=={pid,epid},"same_owner_and_edge")
            RESULT.update(same_supervisor_pid=True,same_owner_pid=True,same_edge_pid=True)
            PHASE="lfs_scope_denials"
            acl_checks(origin,ca,infos,oids,revoked)
            need((p.pid,base.parent_stamp(p.pid))==ident,"same_supervisor_after_lfs_acl")
            need(set(base.children(p.pid))=={pid,epid},"same_owner_edge_after_lfs_acl")
        RESULT["native_lfs_binding"]=base.RESULT.get("native_lfs_binding")
        RESULT["native_roster_grant"]=base.RESULT.get("native_roster_grant")
        RESULT["supervisor_events"]=base.RESULT.get("supervisor_events")
        RESULT["supervisor_exit_observed"]=base.RESULT.get("supervisor_exit_observed")
        PHASE='old029_cold_readback'
        cold_lfs(st,store,infos,lc,lfs_original,finals,oids)
        RESULT.update(legacy_029_schema_cold=True,legacy_029_lfs_store=True,stock_cold_git=True,legacy_029_native_browser=False,source_untouched=True)
        return {'status':'PASS','phase':'complete','checks':RESULT,'stock_git_lfs':actual,'stock_git_lfs_sha256':client_sha,'repositories':metrics,'tls':'TLSv1.3','physical_arm':False,'docker':False,'live':False}

if __name__=="__main__":
    os.umask(0o077)
    try:
        base.enable_private_loopback()
        print(json.dumps(run(Path(sys.argv[1]),Path(sys.argv[2])),sort_keys=True));sys.exit(0)
    except Exception as exc:
        # Never output argv, HTTP response data, token values, or client logs.
        safe=str(exc) if isinstance(exc, AssertionError) and re.fullmatch(r'[A-Za-z0-9_]{1,85}',str(exc)) else None
        base_phase=base.PHASE if re.fullmatch(r"[A-Za-z0-9_]{1,85}",base.PHASE) else None
        RESULT["native_lfs_binding"]=base.RESULT.get("native_lfs_binding")
        RESULT["native_roster_grant"]=base.RESULT.get("native_roster_grant")
        RESULT["supervisor_events"]=base.RESULT.get("supervisor_events")
        RESULT["supervisor_exit_observed"]=base.RESULT.get("supervisor_exit_observed")
        print(json.dumps({"status":"FAILED","phase":PHASE,"base_phase":base_phase,"check":safe,"error_class":type(exc).__name__,"checks":RESULT,"live":False},sort_keys=True));sys.exit(2)
