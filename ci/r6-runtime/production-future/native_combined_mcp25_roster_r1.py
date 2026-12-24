#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Combined R6 owner, independent synthetic repos, stock Git+MCP25 each.
Public .29 source only supplies the test schema, records and post-stop oracle.
Runs only inside a fresh private Linux namespace. No product runtime .29.
"""
import asyncio,contextlib,fcntl,hashlib,json,os,re,secrets,socket,ssl,subprocess,sys,tempfile,time,struct,selectors,stat
from pathlib import Path
from importlib.metadata import version
from contextlib import closing
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
import v2_seed as seed
import v2_matrix as oracle
ANCHOR=seed.SLUG
SIBLING="fixture-sibling"
SLUGS=(ANCHOR,SIBLING)
SITE="forge.example.invalid"
NGINX="/usr/sbin/nginx"
DROP=["setpriv","--bounding-set=-all","--inh-caps=-all","--ambient-caps=-all","--no-new-privs","--"]
PHASE="entry"
RESULT={}
SCOPE={
 'read':['repo.read','issue.read','discussion.read','pr.read'],'issue':['issue.write'],
 'discussion':['discussion.write'],'discussion.peer':['discussion.write'],'pr':['pr.write'],'merge':['pr.merge'],
 'wake':['wake.consume'],'combined':['repo.read','issue.write'],'api.issue':['issue.write'],'retired':['repo.read']}
def wait_leases(source,copy):
 for _ in range(60):
  a=os.open(source/'.rv-forge.lock',os.O_RDONLY);b=os.open(copy/'.rv-forge.lock',os.O_RDONLY)
  try:
   fcntl.flock(a,fcntl.LOCK_EX|fcntl.LOCK_NB);fcntl.flock(b,fcntl.LOCK_EX|fcntl.LOCK_NB);return
  except BlockingIOError:time.sleep(.1)
  finally:os.close(a);os.close(b)
 raise AssertionError('owner epoch left a lease behind')

def parent_stamp(pid):
 raw=Path(f'/proc/{pid}/stat').read_text();f=raw[raw.rfind(')')+2:].split()
 return int(f[19])

def children(pid):
 # The procfs children file is not present in every Linux kernel. Inspect
 # the same private namespace's parent links without assuming that option.
 found=[]
 for d in Path('/proc').iterdir():
  if not d.name.isdigit():continue
  try:
   raw=(d/'stat').read_text();f=raw[raw.rfind(')')+2:].split()
   if int(f[1])==pid:found.append(int(d.name))
  except (OSError,ValueError,IndexError):continue
 return sorted(found)

class Events:
 def __init__(self,proc):
  self.proc=proc;self.buf=bytearray();self.lines=[];self.sel=selectors.DefaultSelector()
  self.sel.register(proc.stdout,selectors.EVENT_READ)
 def collect(self,timeout=.1):
  if self.sel.select(timeout):
   data=os.read(self.proc.stdout.fileno(),4096)
   if data:
    self.buf.extend(data)
    if len(self.buf)>65536:raise AssertionError('unbounded supervisor event output')
    while b'\n' in self.buf:
     raw,_,tail=self.buf.partition(b'\n');self.buf=bytearray(tail)
     self.lines.append(raw.decode('ascii','strict').strip())
     if len(self.lines)>128:raise AssertionError('unbounded supervisor events')
  return self.lines
 def wait(self,predicate,timeout=12):
  stop=time.monotonic()+timeout
  while time.monotonic()<stop:
   for line in self.collect(min(.1,max(0,stop-time.monotonic()))):
    if predicate(line):return line
   if self.proc.poll() is not None:break
  raise AssertionError('supervisor epoch event missing; witnessed '+','.join(l for l in self.lines if l.startswith(('LISTEN ','EPOCH READY ','EPOCH DONE '))))
 def close(self):self.sel.close()
def pack_pin(objects):
 root=objects.stat();out=bytearray(b"Rattle packed write object inventory v1\0"+struct.pack(">QQ",root.st_dev,root.st_ino))
 entries={sub:objects/sub for sub in ("info","pack")}
 for sub in ("info","pack"):
  entries.update({sub+"/"+p.name:p for p in (objects/sub).iterdir()})
 for name,p in sorted(entries.items()):
  s=p.stat();b=name.encode()
  ct,cn=divmod(s.st_ctime_ns,10**9);mt,mn=divmod(s.st_mtime_ns,10**9)
  out+=struct.pack(">H",len(b))+b+struct.pack(">QQQqqqq",s.st_dev,s.st_ino,s.st_size,ct,cn,mt,mn)
 return hashlib.sha256(out).hexdigest()

def tls_fixture(lab):
    with closing(socket.socket(socket.AF_INET,socket.SOCK_STREAM)) as listener:
        listener.bind(("127.0.0.1",0))
        pub=listener.getsockname()[1]
    ca,cap=lab/"ca.pem",lab/"ca.key"
    cert,tlskey,csr,ext=(lab/x for x in ("cert.pem","tls.key","edge.csr","ext.txt"))
    ext.write_text(f"subjectAltName=DNS:{SITE},IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
    command("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Synthetic Maintenance CA","-out",ca,"-keyout",cap)
    command("openssl","req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+SITE,"-out",csr,"-keyout",tlskey)
    command("openssl","x509","-req","-in",csr,"-CA",ca,"-CAkey",cap,"-CAcreateserial","-out",cert,"-days","1","-extfile",ext)
    for x in (cap,tlskey,cert):x.chmod(0o600)
    return pub,ca,cert,tlskey

def need(test,label):
    if not test:raise AssertionError(label)

def command(*args,input=None,env=None,ok=True,timeout=35):
    r=subprocess.run(list(map(str,args)),input=input,env=env,capture_output=True,timeout=timeout)
    if ok:need(r.returncode==0,'fixture_tool_'+Path(str(args[0])).name)
    return r

def sha(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def port():
    with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]

def pin_under(path):
    need(path.resolve(strict=True)==path and path.is_file() and not path.is_symlink(),'canonical_candidate')
    return path

def status(url,token=None,**extra):
    hdr={'Accept':'application/json, text/event-stream',**extra}
    if token:hdr['Authorization']='Bearer '+token
    with httpx.Client(verify=TLS,trust_env=False,timeout=12) as h:
       return h.post(url,headers=hdr,json={'jsonrpc':'2.0','id':1,'method':'ping','params':{}}).status_code

class Matrix(oracle.Matrix):
    async def with_session(self,alias,group,fn,route_alias=False):
        url=self.origin+('/r/' if route_alias else '/repos/')+self.slug+'/mcp'
        kwargs={'Authorization':'Bearer '+self.tokens[alias][1]}
        async with httpx.AsyncClient(verify=TLS,trust_env=False,timeout=22,headers=kwargs) as h:
            async with streamable_http_client(url,http_client=h) as (r,w,_),ClientSession(r,w) as s:
                hello=await s.initialize()
                need(hello.protocolVersion=='2025-11-25' and hello.serverInfo.name=='RattleVCS','sdk_initialize')
                listed=await s.list_tools();names=[x.name for x in listed.tools]
                need(set(names)==oracle.CAT[group] and len(names)==len(set(names)) and listed.nextCursor is None,'filtered_tools_list')
                need(all(x.inputSchema.get('type')=='object' for x in listed.tools),'input_schema')
                self.discovered[alias]=sorted(names)
                await fn(s)

def mount(stack,source,target,readonly=False):
    command('mount','--bind',source,target)
    stack.callback(command,'umount',target)
    if readonly:command('mount','-o','remount,bind,ro',target)

def setup_tls(root,stack,m):
    pub,ca,cert,key=tls_fixture(root)
    hosts=root/'isolated-hosts';seed.new_file(hosts,f'127.0.0.1 localhost {SITE}\n::1 localhost\n'.encode())
    mount(stack,hosts,Path('/etc/hosts'),True)
    need(socket.getaddrinfo(SITE,pub,socket.AF_INET)[0][-1]==('127.0.0.1',pub),'private_dns_binding')
    return pub,ca,cert,key

@contextlib.contextmanager
def nginx_tls(root,pub,up,cert,key):
    global PHASE
    PHASE="tls_proxy_configuration"
    authority=f'{SITE}:{pub}'
    config=root/'nginx.conf'
    seed.new_file(config,f"""
daemon off; master_process off; pid {root}/nginx.pid;
error_log stderr crit; events {{worker_connections 40;}}
http {{
 access_log off; keepalive_timeout 0;
 client_body_temp_path {root}/client;
 proxy_temp_path {root}/proxy;
 fastcgi_temp_path {root}/fastcgi;
 uwsgi_temp_path {root}/uwsgi;
 scgi_temp_path {root}/scgi;
 client_max_body_size 64m; server_names_hash_bucket_size 64;
 server {{
  listen 127.0.0.1:{pub} ssl;
  server_name {SITE};
  ssl_certificate {cert}; ssl_certificate_key {key};
  ssl_protocols TLSv1.3; ssl_session_tickets off;
  location / {{
   if ($http_host != "{authority}") {{ return 403; }}
   if ($ssl_server_name != "{SITE}") {{ return 403; }}
   if ($http_x_rattle_edge_key != "") {{ return 403; }}
   proxy_http_version 1.1; proxy_set_header Connection close;
   proxy_set_header Host "{authority}";
   proxy_set_header X-Forwarded-Proto https;
   proxy_set_header X-Forwarded-Host "{authority}";
   proxy_set_header X-Rattle-Edge-Key "";
   proxy_pass http://127.0.0.1:{up};
   proxy_next_upstream off; proxy_redirect off; proxy_cache off;
   proxy_request_buffering on; proxy_buffering off;
  }}
 }}
}}
""".encode())
    PHASE='tls_proxy_config_test'
    command(*DROP,NGINX,'-t','-p',root,'-c',config)
    PHASE='tls_proxy_spawn'
    p=subprocess.Popen(list(map(str,[*DROP,NGINX,'-p',root,'-c',config])),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        PHASE="tls_proxy_verified_handshake"
        until=time.monotonic()+8
        while time.monotonic()<until:
            need(p.poll() is None,'tls_proxy_start')
            try:
                with socket.create_connection(('127.0.0.1',pub),timeout=.3) as sock:
                    with TLS.wrap_socket(sock,server_hostname=SITE) as tls:
                        need(tls.version()=='TLSv1.3','verified_tls13')
                break
            except ConnectionRefusedError:time.sleep(.03)
        else:raise AssertionError('tls_proxy_ready')
        yield p
        need(p.poll() is None,'tls_proxy_alive')
    finally:
        if p.poll() is None:
            p.terminate()
            try:p.wait(7)
            except subprocess.TimeoutExpired:p.kill();p.wait(4)

@contextlib.contextmanager
def native(bins,opts,spool):
    global PHASE
    PHASE="native_supervisor_spawn"
    argv=[bins/'supervisor','--service',bins/'owner','--service-sha',sha(bins/'owner'),'--port','0','--max-epochs','8',
       '--edge',bins/'edge','--edge-sha',sha(bins/'edge'),'--edge-bind','127.0.0.1:0','--edge-peer','127.0.0.1','--edge-spool',spool,
       '--',*opts,'--requests','192']
    p=subprocess.Popen(list(map(str,[*DROP,*argv])),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={'PATH':os.environ['PATH']})
    ev=Events(p)
    try:
        PHASE='native_supervisor_listen'
        ev.wait(lambda s:s.startswith('LISTEN 127.0.0.1:'),30)
        PHASE='native_edge_listen'
        edge=ev.wait(lambda s:s.startswith('EDGE 127.0.0.1:'),30)
        PHASE='native_owner_ready_epoch1'
        line=ev.wait(lambda s:s.startswith('EPOCH READY 1 '),60)
        PHASE="native_supervision_children"
        ident=(p.pid,parent_stamp(p.pid))
        owner=int(line.split()[-1]);others=set(children(p.pid))-{owner}
        need(len(others)==1 and owner in children(p.pid),'same_native_supervision')
        yield p,ev,int(edge.rsplit(':',1)[1]),ident,owner,others.pop()
        need(p.poll() is None,'supervisor_still_live')
    finally:
        # Keep only known event classes and numeric counts/exit status. Do not
        # print process argv, stderr, unexpected event content, or any secret.
        known={"LISTEN":r"LISTEN 127\.0\.0\.1:\d+","EDGE":r"EDGE 127\.0\.0\.1:\d+",
               "READY":r"EPOCH READY \d+ \d+","DONE":r"EPOCH DONE \d+"}
        RESULT["supervisor_events"]={k:sum(re.fullmatch(pattern,row) is not None for row in ev.lines) for k,pattern in known.items()}
        RESULT["supervisor_exit_observed"]=p.poll()
        ev.close()
        if p.poll() is None:
            p.terminate()
            try:p.wait(timeout=12)
            except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)

def git(where,*args,secret=None,ca=None,ok=True):
    env={**seed.ENV,'GIT_LFS_SKIP_SMUDGE':'1'}
    if secret:
        env.update(GIT_CONFIG_COUNT='1',GIT_CONFIG_KEY_0='http.extraHeader',GIT_CONFIG_VALUE_0='Authorization: Basic '+secret)
    if ca:env.update(GIT_SSL_CAINFO=str(ca))
    r=command('git','-C',where,'-c','protocol.version=0',*args,env=env,ok=False)
    need((r.returncode==0)==ok,'stock_git_result_'+str(args[0]))
    return r.stdout

def tls_url(origin,slug):
    return origin+'/git/'+slug+'.git'

def init_repos(root,app):
    import forge_auth,forge_catalogue,forge_discussions,forge_agent_identity,forge_events,forge_lfs_boot
    f=root/'fixture';f.mkdir(mode=0o700)
    st=seed.seed_registered(f,app)
    source,copy,journal=map(st.__getitem__,('source','copy','state'))
    control=root/'control';control.mkdir(mode=0o700);registry=control/'native-enrolled-v2';registry.mkdir(mode=0o700)
    seed.new_file(control/'.rv-native-registered-binding',(journal/'binding').read_bytes())
    db=copy/'auth/auth.sqlite3';store=forge_auth.Store(copy/'auth')
    pw=secrets.token_urlsafe(27);pw2=secrets.token_urlsafe(27)
    with (source/'.rv-forge.lock').open('rb') as old,(copy/'.rv-forge.lock').open('rb') as new:
        fcntl.flock(old,fcntl.LOCK_EX|fcntl.LOCK_NB);fcntl.flock(new,fcntl.LOCK_EX|fcntl.LOCK_NB)
        forge_catalogue.create(copy,store,SIBLING)
        store.add_user('otheruser',pw,'writer');store.grant(SIBLING,'otheruser','contributor')
        store.add_user('qa-anchor-reader',pw2,'reader');store.grant(ANCHOR,'qa-anchor-reader','viewer')
        need(store.access('qa-anchor-reader',SIBLING)=='none' and store.access('otheruser',ANCHOR)=='none','strict_scoped_acl')
        _,write=store.issue_pat('otheruser',SIBLING,'write',1,'Synthetic seed writer')
        _,read=store.issue_pat('otheruser',SIBLING,'read',1,'Synthetic scoped viewer')
    repo=copy/'repos'/f'{SIBLING}.git'
    marker=(repo/'.rv-forge-registration').read_bytes()
    seed.new_file(registry/SIBLING,b'RATTLE-COLD-NATIVE-MEMBER-V2\n'+marker+b'\n'+seed.pair(repo).encode()+b'\n')
    w2=root/'second-work';w2.mkdir(mode=0o700)
    seed.git(w2,'init','-q','--initial-branch=main')
    (w2/'README.md').write_text('Independent private project.\n')
    (w2/'payload.txt').write_text('second-repo-only\n')
    seed.git(w2,'add','.');seed.git(w2,'commit','-qm','The second private project')
    tip=seed.git(w2,'rev-parse','HEAD')
    need(not (repo/'refs/heads/main').exists(),'sibling_unborn_before_start')
    infos={
        ANCHOR:{'user':'owner','auth_read':seed.auth('reader',st['read']),'auth_write':seed.auth('owner',st['pat']),'repo':st['active'],'base':st['initial'],'work':st['w']},
        SIBLING:{'user':'otheruser','auth_read':seed.auth('otheruser',read),'auth_write':seed.auth('otheruser',write),'repo':repo,'base':tip,'work':w2},
    }
    # Instance owner issues narrowly scoped tokens for each author subgroup;
    # Git PATs remain distinct user+slug pairs with no sibling privilege.
    with store._connection(write=True) as dbw:
        for slug in SLUGS:
            result={}
            for name,scopes in SCOPE.items():
                aud='forge-api' if name.startswith('api.') else 'forge-mcp'
                t=forge_agent_identity.issue(dbw,actor=st['session'],audience=aud,slug=slug,scopes=scopes,label='Synthetic R6 matrix')
                result[name]=(t.principal.credential_id,t.take_token())
            forge_events.subscribe(dbw,slug=slug,actor=st['session'],agent_id=result['wake'][0],audience='forge-mcp',kinds=['issue.opened'])
            need(forge_agent_identity.revoke(dbw,actor=st['session'],slug=slug,credential_id=result['retired'][0]),'revoke_synthetic')
            infos[slug]['tokens']=result
    for slug in SLUGS:
        forge_discussions.DiscussionStore(store).create_category(slug,actor=st['session'],name='Questions',kind='qa')
    need(seed.logical(source)==st['old'],'sealed_original_forge')
    return st,control,store,infos,pw,pw2

def enroll(root,stack,bins,st,control,infos,authority):
    source,copy,journal=map(st.__getitem__,('source','copy','state'))
    db=copy/'auth/auth.sqlite3'
    ro=root/'ro';rw=root/'rw';member=root/'member-trust';pa=root/'anchor-pr';rt=root/'anchor-reader';wt=root/'anchor-writer'
    for p in (ro,rw,member,pa,rt,wt):p.mkdir(mode=0o700)
    mount(stack,source,source,True);mount(stack,copy,copy);mount(stack,copy,ro,True);mount(stack,copy/'auth',rw)
    key=secrets.token_hex(32).encode()+b'\n'
    seed.new_file(rt/'.rv-edge-key',key)
    def pair_grant(slug,read,write,pr):
        kind='paired-anchor' if slug==ANCHOR else 'copy-born'
        repo=infos[slug]['repo'];reg=(repo/'.rv-forge-registration').read_bytes()
        stock_pin=pack_pin(repo/'objects')
        if slug!=ANCHOR:seed.new_file(write/'.rv-roster-write-v1',b'RATTLE-RUST-COLLAB-WRITER-V1\n'+kind.encode()+b'\n'+reg+b'\n340\n340\n')
        seed.new_file(pr/'.rv-rust-pr-lane-v1',f'RV-RUST-REGISTERED-PR-V1\n{slug}\n{reg.decode()}\n{stock_pin}\n1\n1\n'.encode())
        command(*DROP,bins/'enroll','ro',ro,read,slug)
        command(*DROP,bins/'enroll','rw',ro,rw,write,slug)
    pair_grant(ANCHOR,rt,wt,pa)
    sibling=member/SIBLING;sibling.mkdir(mode=0o700)
    rs,ws,ps=[sibling/n for n in ('reader','writer','pr')]
    for p in (rs,ws,ps):p.mkdir(mode=0o700)
    for p in (rs,ws):seed.new_file(p/'.rv-edge-key',key)
    pair_grant(SIBLING,rs,ws,ps)
    command(*DROP,bins/'enroll','rw',ro,rw,control,ANCHOR)
    cat='\n'.join(['RATTLE-LOCAL-CATALOGUE-PLAN-V1',str(source),str(copy),ANCHOR,'owner-catalogue-v2',
                    seed.pair(source),seed.pair(copy),seed.pair(db),seed.pair(source/'.rv-forge.lock'),seed.pair(copy/'.rv-forge.lock'),''])
    seed.new_file(control/'.rv-native-catalogue-plan',cat.encode())
    lfs=st['lfs'];lc=root/'lfs-copy';la=root/'lfs-enrollment';la.mkdir(mode=0o700)
    lfs_original=seed.logical(lfs);seed.sync_copy(lfs,lc);need(seed.logical(lc)==lfs_original,'separate_lfs_cold_copy')
    reg=(infos[ANCHOR]['repo']/'.rv-forge-registration').read_text()
    bind=f"RattleVCS Registered LFS isolated copy v1\n{ANCHOR}\n{seed.pair(source)}\n{seed.pair(copy)}\n{seed.pair(lfs)}\n{seed.pair(lc)}\n{seed.pair(infos[ANCHOR]['repo'])}\n{seed.pair(db)}\n{reg}\n"
    # Native first enrollment rather than manufacturing a trust marker.
    args=[*DROP,bins/'enroll','lfs',source,copy,journal,control,lfs,lc,la,ANCHOR]
    unchanged=(seed.logical(source),seed.logical(copy),seed.logical(lfs),seed.logical(lc))
    # Negative controls all use fresh synthetic paths, never live files.
    wrong=args[:-1]+['not-registered']
    need(command(*wrong,ok=False,timeout=90).returncode!=0 and not any(la.iterdir()),'lfs_native_unknown_anchor_refused')
    alias=[*DROP,bins/'enroll','lfs',source,copy,journal,control,lfs,lfs,la,ANCHOR]
    need(command(*alias,ok=False,timeout=90).returncode!=0 and not any(la.iterdir()),'lfs_native_alias_refused')
    occupied=la/'unexpected';seed.new_file(occupied,b'fixture sentinel')
    need(command(*args,ok=False,timeout=90).returncode!=0 and occupied.read_bytes()==b'fixture sentinel' and sorted(p.name for p in la.iterdir())==['unexpected'],'lfs_native_nonempty_trust_refused')
    occupied.unlink()
    # A legitimate-shaped but mismatching private copy must not be adopted.
    extra=lc/'store'/'repos'/ANCHOR;extra.mkdir(mode=0o700)
    content=b'fixture difference';oid=hashlib.sha256(content).hexdigest();bad=extra/oid
    seed.new_file(bad,content);bad.chmod(0o400)
    need(command(*args,ok=False,timeout=90).returncode!=0 and not any(la.iterdir()),'lfs_native_mismatched_store_refused')
    bad.unlink();extra.rmdir()
    need((seed.logical(source),seed.logical(copy),seed.logical(lfs),seed.logical(lc))==unchanged,'lfs_native_negatives_leave_stores_unchanged')
    command(*args,timeout=90)
    binding=la/'binding'
    need(binding.read_bytes()==bind.encode() and stat.S_IMODE(binding.stat().st_mode)==0o600 and binding.stat().st_nlink==1 and sorted(p.name for p in la.iterdir())==['binding'],'lfs_native_exact_binding_without_ready')
    need(command(*args,ok=False,timeout=90).returncode!=0 and binding.read_bytes()==bind.encode(),'lfs_native_no_overwrite')
    need((seed.logical(source),seed.logical(copy),seed.logical(lfs),seed.logical(lc))==unchanged,'lfs_native_enrollment_leaves_stores_unchanged')
    RESULT['native_lfs_binding']={'unknown_anchor_denied':True,'alias_denied':True,'nonempty_trust_denied':True,'mismatch_denied':True,'no_overwrite':True,'exact_binding':True,'no_ready_before_runtime':True,'stores_unchanged':True}

    # The LFS cold admission above has initialized the known roster journal
    # roots. The writer command must not infer/initialize a new member.
    writer_args=[*DROP,bins/'enroll','roster-writer',source,copy,journal,control,ro,rw,wt,ANCHOR]
    edge_args=[*DROP,bins/'enroll','edge-key-rw',source,copy,journal,control,ro,rw]
    grant=wt/'.rv-roster-write-v1';key_path=wt/'.rv-edge-key'
    need(command(*writer_args,'340','340',ok=False,timeout=90).returncode!=0 and not grant.exists(),'roster_native_missing_edge_denied')
    for mask1,mask2 in [('0','0'),('512','0'),('4','1'),('+4','4'),('04','4')]:
        need(command(*writer_args,mask1,mask2,ok=False,timeout=90).returncode!=0 and not grant.exists(),'roster_native_invalid_mask_denied')
    wrong_writer=writer_args[:-2]+[control,ANCHOR]
    need(command(*wrong_writer,'340','340',ok=False,timeout=90).returncode!=0 and not (control/'.rv-roster-write-v1').exists(),'roster_native_control_not_writer')
    need(command(*writer_args[:-1],SIBLING,'340','340',ok=False,timeout=90).returncode!=0 and not grant.exists(),'roster_native_copy_born_denied')
    # A similarly shaped but mismatched manifest may not be adopted. Only
    # the disposable fixture's own temporary writer trust is used here.
    wrong=root/'mismatched-rw-trust';wrong.mkdir(mode=0o700)
    original=(wt/'.rv-collab-rw-enrollment').read_bytes()
    seed.new_file(wrong/'.rv-collab-rw-enrollment',original.replace(b'RATTLE-FORGE029-COLLAB-RW-ENROLLMENT-V1',b'RATTLE-FORGE029-COLLAB-RW-ENROLLMENT-V0',1))
    need(command(*edge_args,wrong,ANCHOR,ok=False,timeout=90).returncode!=0 and not (wrong/'.rv-edge-key').exists(),'roster_native_bad_rw_manifest_denied')
    command(*edge_args,wt,ANCHOR,timeout=90)
    command(*edge_args,control,ANCHOR,timeout=90)
    akey=key_path.read_bytes();bkey=(control/'.rv-edge-key').read_bytes()
    need(re.fullmatch(rb'[0-9a-f]{64}\n',akey) and re.fullmatch(rb'[0-9a-f]{64}\n',bkey) and akey!=bkey,'roster_native_private_keys')
    need(command(*edge_args,wt,ANCHOR,ok=False,timeout=90).returncode!=0 and key_path.read_bytes()==akey,'roster_native_key_no_overwrite')
    command(*writer_args,'340','340',timeout=90)
    expected=f'RATTLE-RUST-COLLAB-WRITER-V1\npaired-anchor\n{reg}\n340\n340\n'.encode()
    need(grant.read_bytes()==expected and stat.S_IMODE(grant.stat().st_mode)==0o600 and grant.stat().st_nlink==1,'roster_native_exact_grant')
    need(command(*writer_args,'4','0',ok=False,timeout=90).returncode!=0 and grant.read_bytes()==expected,'roster_native_grant_no_overwrite')
    need((seed.logical(source),seed.logical(copy),seed.logical(lfs),seed.logical(lc))==unchanged,'roster_native_no_forge_or_lfs_changes')
    RESULT['native_roster_grant']={'missing_edge_denied':True,'invalid_masks_denied':True,'copy_born_denied':True,'control_writer_denied':True,'bad_rw_manifest_denied':True,'separate_private_edge_keys':True,'key_no_overwrite':True,'exact_grant':True,'grant_no_overwrite':True,'stores_unchanged':True}
    opts=['--source-forge',source,'--forge-copy',copy,'--enrollment',journal,'--registry',control,'--slug',ANCHOR,
      '--multi-repo','1','--member-trust',member,'--reader-trust',rt,'--reader-program',bins/'reader','--reader-sha',sha(bins/'reader'),
      '--worker-authority',authority,'--mcp-authority',authority,'--writer-trust',wt,'--writer-program',bins/'writer',
      '--writer-sha',sha(bins/'writer'),'--writer-mask','340','--api-mask','340','--pr-trust',pa,'--pr-open','1','--pr-merge','1',
      '--lfs-original',lfs,'--lfs-copy',lc,'--lfs-enrollment',la,'--lfs-public-host',SITE,'--lfs-public-port',authority.split(':')[-1],
      '--lfs-uploads','1','--browser-trust',control,'--browser-program',bins/'browser',
      '--browser-sha',sha(bins/'browser'),'--browser-authority',authority]
    return opts,lc,lfs_original

def git_write_and_matrix(slug,origin,ca,info,other):
    url=tls_url(origin,slug);w=info['work'];writer=info['auth_write'];reader=info['auth_read'];tokens=info['tokens']
    need(git(w,'ls-remote',url,'refs/heads/main',secret=reader,ca=ca).split()[0].decode()==info['base'],'scoped_stock_ls_remote')
    git(w,'ls-remote',url,secret=other['auth_read'],ca=ca,ok=False)
    ownpath=origin+'/repos/'+slug+'/mcp'
    need(status(ownpath,other['tokens']['read'][1])==401,'cross_repo_mcp')
    need(status(ownpath,tokens['retired'][1])==401,'revoked_mcp')
    need(status(ownpath,tokens['api.issue'][1])==401,'wrong_mcp_audience')
    need(status(ownpath,tokens['read'][1],Origin='https://wrong.invalid') in (400,403),'cross_origin_denied')
    git(w,'push','-q',url,'main:review',secret=writer,ca=ca)
    git(w,'switch','-c','review')
    (w/'review.txt').write_text('Private initialized stock witness '+slug+'\n')
    git(w,'add','review.txt');git(w,'commit','-qm','Native acceptance review')
    tip=git(w,'rev-parse','HEAD').decode().strip()
    git(w,'push','-q',url,'HEAD:review',secret=reader,ca=ca,ok=False)
    git(w,'push','-q',url,'HEAD:review',secret=writer,ca=ca)
    mat=Matrix(url,'',tokens,slug)
    complete=False
    try:
        asyncio.run(oracle.mcp(mat,info['base'],tip))
        need(mat.actual==oracle.ALL and len(mat.actual)==25,'sdk_full_matrix')
        need(seed.git(info['repo'],'rev-parse','main')==tip and seed.git(info['repo'],'rev-parse','review')==tip,'real_native_refs')
        git(w,'fetch','-q',url,'refs/heads/main',secret=reader,ca=ca)
        need(git(w,'rev-parse','FETCH_HEAD').decode().strip()==tip,'stock_fetch_merged_tip')
        need(git(w,'show','FETCH_HEAD:review.txt').decode()=='Private initialized stock witness '+slug+'\n','stock_fetch_exact_bytes')
        git(w,'fsck','--strict','--full','--no-dangling')
        complete=True
        return tip,{'tools':sorted(mat.actual),'positive_calls':sum(r['kind']=='mcp_positive' for r in mat.rows),
                       'checked_denials':sum(r['kind']=='mcp_denial' for r in mat.rows)+6}
    finally:
        # Only known tool names and counters, no payloads/credentials/OIDs.
        RESULT.setdefault("repository_progress",{})[slug]={
            "tools":sorted(mat.actual & oracle.ALL),
            "positive_calls":sum(r['kind']=='mcp_positive' for r in mat.rows),
            "checked_denials":sum(r['kind']=='mcp_denial' for r in mat.rows)+6,
            "matrix_and_stock_complete":complete
        }

def restart_owner(ev,p,origin,prior,edge):
    # The canonical GET /login requires the real browser navigation contract;
    # human_auth::route rejects absent Sec-Fetch-* metadata with 403.
    # This is an idempotent public view: no session, password, or write.
    headers={"Sec-Fetch-Site":"none","Sec-Fetch-Mode":"navigate","Sec-Fetch-Dest":"document"}
    RESULT["owner_epoch_fill"]={"verified_login_views":0,"retirement_503":0}
    with httpx.Client(verify=TLS,trust_env=False,follow_redirects=False,timeout=8,headers=headers) as h:
        for _ in range(194):
            if any(line=="EPOCH DONE 1" for line in ev.collect(0)):break
            r=h.get(origin+'/login')
            if r.status_code==200:
                need(r.headers.get("content-type","").split(";")[0].strip()=="text/html" and "set-cookie" not in r.headers,
                     "bounded_epoch_login_response_headers")
                need('id="signin-form"' in r.text and 'action="/login"' in r.text,"bounded_epoch_real_login_view")
                RESULT["owner_epoch_fill"]["verified_login_views"]+=1
                continue
            if r.status_code==503:
                # A retirement gap is accepted ONLY when the supervisor's
                # authenticated clean DONE record is independently witnessed.
                RESULT["owner_epoch_fill"]["retirement_503"]+=1
                ev.wait(lambda line:line=="EPOCH DONE 1",12)
                break
            RESULT["owner_epoch_fill"]["unexpected_status"]=r.status_code
            raise AssertionError("bounded_epoch_login")
        else:raise AssertionError('clean_first_epoch_not_seen')
    ready=ev.wait(lambda line:line.startswith('EPOCH READY 2 '),65)
    new=int(ready.split()[-1])
    need(new!=prior and set(children(p.pid))=={new,edge},'new_owner_same_native_edge')
    return new

def cold(root,st,store,infos,lc,lfs_original,finals,oids):
    import forge_boot,forge_git,forge_lfs_boot,forge_lfs_store
    global PHASE
    source,copy,state=map(st.__getitem__,('source','copy','state'))
    PHASE='old029_cold_release_leases'
    wait_leases(source,copy)
    need(seed.logical(source)==st['old'] and seed.logical(st['lfs'])==lfs_original,'source_data_untouched')
    RESULT['cold_original_unchanged']=True
    PHASE='old029_cold_schema_boot'
    # The pinned PUBLIC .29 source deliberately has no historical rv-core,
    # rv-pack, rv-indexpack executables. Its legacy browser snapshot resolves
    # those files strictly, raising FileNotFoundError inside Store._connection
    # (reported as StoreError in R7). Do not supply old binaries or substitute
    # an implementation while claiming the old native browser was tested.
    legacy_app=Path(forge_git.__file__).resolve().parent
    need(all(not (legacy_app/n).exists() for n in ('rv-core','rv-pack','rv-indexpack')),'public_legacy_source_only')
    lease=forge_boot.prepare(copy,b'synthetic registered snapshot instance')
    RESULT['old029_cold_boot']=True
    try:
        restored=forge_lfs_store.LFSStore(forge_lfs_boot.prepare(lc,copy,'existing')) if oids else None
        PHASE='old029_cold_schema_integrity_and_acl'
        with (state/'.rv-native-publish.lock').open('rb') as lock,store._connection() as db:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            need(db.execute('PRAGMA integrity_check').fetchone()==('ok',),'schema6_integrity')
            need(db.execute('PRAGMA foreign_key_check').fetchone() is None,'schema6_foreign_keys')
            need(db.execute('SELECT COUNT(*) FROM forge_merge_event_gates').fetchone()==(0,),'no_pending_merge_gate')
            need(db.execute('SELECT COUNT(*) FROM pull_request_merges').fetchone()==(0,),'no_pending_pr_merge')
            need(set(store.repos())==set(SLUGS),'legacy_registered_roster')
            need(store.access('qa-anchor-reader',ANCHOR)=='viewer' and store.access('qa-anchor-reader',SIBLING)=='none' and store.access('otheruser',SIBLING)=='contributor' and store.access('otheruser',ANCHOR)=='none','legacy_exact_scoped_acl')
            RESULT['old029_cold_schema_acl']=True
            for (slug,size) in zip(SLUGS,(40*1024**2,64*1024)):
                PHASE='old029_cold_records_and_stock_'+slug
                repo=forge_git.repo_path(copy,slug)
                need(repo==infos[slug]['repo'],'legacy_exact_registered_path')
                need(seed.git(repo,'rev-parse','refs/heads/main')==finals[slug] and seed.git(repo,'rev-parse','refs/heads/review')==finals[slug],'cold_stock_exact_refs')
                need(seed.git(repo,'show','refs/heads/main:review.txt',binary=True)==('Private initialized stock witness '+slug+'\n').encode(),'cold_stock_exact_bytes')
                need(db.execute('SELECT status FROM issues WHERE slug=?',(slug,)).fetchall()==[('open',)],'legacy_issue')
                need(db.execute('SELECT accepted_reply FROM discussion_topics WHERE slug=?',(slug,)).fetchall()==[(1,)],'legacy_discussion')
                need(sorted(r[0] for r in db.execute('SELECT status FROM pull_requests WHERE slug=?',(slug,)))==['closed','merged'],'legacy_pr')
                need(db.execute("SELECT COUNT(*) FROM forge_wake_jobs WHERE slug=? AND state='completed'",(slug,)).fetchone()==(1,),'legacy_wake')
                if restored:
                    with restored.open(slug,oids[slug]) as (f,n):need(n==size and hashlib.file_digest(f,'sha256').hexdigest()==oids[slug],'legacy_native_lfs_bytes')
                git(repo,'fsck','--strict','--full','--no-dangling')
                RESULT.setdefault('cold_repositories',{})[slug]={'old029_registry_and_records':True,'independent_stock_refs_bytes_fsck':True}
    finally:os.close(lease)

def run(binpath,app):
    global PHASE,TLS
    need(os.getpid()==1 and os.geteuid()!=0,'private_pid1')
    need({line.partition(':')[0].strip() for line in Path('/proc/net/dev').read_text().splitlines() if ':' in line}=={'lo'},'loopback_only')
    need(version('mcp')=='1.29.0','official_sdk_version')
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
        PHASE='paired_mounts_and_enrollment';command('mount','--make-rprivate','/')
        pub,ca,cert,key=setup_tls(root,stack,None)
        TLS=ssl.create_default_context(cafile=str(ca));TLS.minimum_version=ssl.TLSVersion.TLSv1_3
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
            for slug,name,size in ((ANCHOR,SIBLING,40*1024**2),(SIBLING,ANCHOR,64*1024)):
                PHASE='stock_git_mcp25_'+slug
                finals[slug],metrics[slug]=git_write_and_matrix(slug,origin,ca,infos[slug],infos[name])
                if slug==ANCHOR:
                    PHASE='clean_owner_epoch_change'
                    pid2=restart_owner(events,p,origin,pid,epid)
                    need((p.pid,parent_stamp(p.pid))==ident,'same_supervisor_pid')
                    RESULT.update(same_edge_pid=True,distinct_restarted_owner_pid=pid2!=pid)
                    need(git(root,'ls-remote',tls_url(origin,ANCHOR),'refs/heads/main',secret=infos[ANCHOR]['auth_read'],ca=ca).split()[0].decode()==finals[ANCHOR],'anchor_exact_after_owner_restart')
            RESULT['all_25_each']=True
            for slug in SLUGS:
                PHASE='stock_clone_final_'+slug
                clone=root/f'final-{slug}'
                git(root,'clone','-q',tls_url(origin,slug),clone,secret=infos[slug]['auth_read'],ca=ca)
                need(git(clone,'rev-parse','HEAD').decode().strip()==finals[slug],'stock_final_head')
                git(clone,'fsck','--strict','--full','--no-dangling')
        PHASE='old029_cold_readback'
        cold(root,st,store,infos,lc,lfs_original,finals,oids)
        RESULT.update(legacy_029_schema_cold=True,stock_cold_git=True,legacy_029_native_browser=False,source_untouched=True)
        return {'status':'PASS','phase':'complete','checks':RESULT,'mcp_sdk':version('mcp'),'repositories':metrics,'tls':'TLSv1.3','physical_arm':False,'docker':False,'live':False}

def enable_private_loopback():
    if len(sys.argv)!=3 or os.geteuid()==0:
        raise SystemExit("a nonroot private network fixture is required")
    if os.getpid()!=1:
        raise SystemExit("fixture must own PID 1 in a private process namespace")
    # Linux exposes the names/routes of the actual network namespace through
    # procfs. Avoid needing access to the host's sysfs or raw netlink.
    status=Path("/proc/net/dev").read_text("ascii")
    names={line.partition(":")[0].strip() for line in status.splitlines() if ":" in line}
    if names!={"lo"}:
        raise SystemExit("private network contains an external interface")
    for r in Path("/proc/net/route").read_text("ascii").splitlines()[1:]:
        row=r.split()
        if not row or row[0]!="lo" or row[1]=="00000000":
            raise SystemExit("unexpected IPv4 route")
    for r in Path("/proc/net/ipv6_route").read_text("ascii").splitlines():
        row=r.split()
        # A normal new namespace has a loopback-only kernel unreachable
        # pseudo-route; the 0x200 (RTF_REJECT) flag guarantees it isn't usable.
        if not row or row[-1]!="lo" or (row[1]=="00" and not int(row[-2],16)&0x200):
            raise SystemExit("unexpected IPv6 route")
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as fd:
        req=struct.pack("16sh22x",b"lo",0)  # struct ifreq, Linux 64-bit
        info=fcntl.ioctl(fd,0x8913,req)  # SIOCGIFFLAGS
        current=struct.unpack("16sh22x",info)[1]
        if not current&0x0001:  # IFF_UP
            fcntl.ioctl(fd,0x8914,struct.pack("16sh22x",b"lo",current|0x0001))
    with socket.socket() as probe:
        probe.bind(("127.0.0.1",0))


if __name__=="__main__":
    os.umask(0o077)
    try:
        enable_private_loopback()
        print(json.dumps(run(Path(sys.argv[1]),Path(sys.argv[2])),sort_keys=True));sys.exit(0)
    except Exception as exc:
        # Never output argv, SDK exception payloads, credential material, logs.
        safe=str(exc) if isinstance(exc, AssertionError) and re.fullmatch(r'[A-Za-z0-9_]{1,85}',str(exc)) else None
        print(json.dumps({'status':'FAILED','phase':PHASE,'check':safe,'error_class':type(exc).__name__,'checks':RESULT,'live':False},sort_keys=True))
        sys.exit(2)
