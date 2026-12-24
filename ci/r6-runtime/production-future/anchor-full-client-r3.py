#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""CI-only local TLS client/proxy for actual full native OCI PID1.
Invoked via nsenter into the selected network-only Docker namespace and
unshare into a new PRIVATE host mount namespace, never the container rootfs.
Receives one synthetic password via stdin, never emits it or any credentials.
"""
import asyncio,base64,contextlib,hashlib,http.cookies,importlib.metadata,json,os,re,shutil,socket,ssl,stat,subprocess,sys,time
from pathlib import Path
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import McpError
SITE="git.example.org"; ORIGIN="https://"+SITE; SLUG="oci-fixture"; EDGE=18081
PHASE="initial"; RESULT={}
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C.UTF-8","GIT_CONFIG_GLOBAL":"/dev/null","GIT_CONFIG_NOSYSTEM":"1","GIT_TERMINAL_PROMPT":"0","GIT_AUTHOR_NAME":"OCI Fixture","GIT_AUTHOR_EMAIL":"fixture@example.invalid","GIT_COMMITTER_NAME":"OCI Fixture","GIT_COMMITTER_EMAIL":"fixture@example.invalid","GIT_LFS_SKIP_SMUDGE":"1"}
def need(ok,label):
 if not ok: raise AssertionError(label)
def cmd(*args,env=ENV,ok=True,timeout=40):
 r=subprocess.run(list(map(str,args)),capture_output=True,env=env,timeout=timeout)
 need((r.returncode==0)==ok,"stock_command_"+Path(str(args[0])).name)
 return r.stdout
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def identity(p):
 s=p.stat();return f"{s.st_dev} {s.st_ino}"
def private(root,net,mnt):
 need(os.geteuid()==0 and root.is_dir() and root.parent==Path('/tmp') and root.name.startswith('rv-owner-oci-lab.'),'private_oci_root')
 need(identity(Path('/proc/self/ns/net'))==net and identity(Path('/proc/self/ns/mnt'))!=mnt,'actual_isolated_namespaces')
 need({x.split(':',1)[0].strip() for x in Path('/proc/net/dev').read_text().splitlines() if ':' in x}=={'lo'},'no_external_interfaces')
 need(all(x.split()[0]=='lo' and x.split()[1]!='00000000' for x in Path('/proc/net/route').read_text().splitlines()[1:] if x),'no_ipv4_external_routes')
 hosts=root/'client-hosts';hosts.write_text('127.0.0.1 localhost '+SITE+'\n::1 localhost\n')
 cmd('/bin/mount','--bind',hosts,'/etc/hosts')
 need({a[-1] for a in socket.getaddrinfo(SITE,443,socket.AF_INET,socket.SOCK_STREAM)}=={('127.0.0.1',443)},'private_dns_exact')
 RESULT['isolated_netns_and_mount_dns']=True
@contextlib.contextmanager
def proxy(root):
 global PHASE
 PHASE='synthetic_ca'
 ca,cap=root/'ca.pem',root/'ca.key';cert,key,csr,ext=[root/x for x in ('server.pem','server.key','server.csr','ext.txt')]
 ext.write_text('subjectAltName=DNS:'+SITE+'\nextendedKeyUsage=serverAuth\n')
 cmd('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Isolated CI CA','-out',ca,'-keyout',cap)
 cmd('openssl','req','-new','-newkey','rsa:2048','-nodes','-subj','/CN='+SITE,'-out',csr,'-keyout',key)
 cmd('openssl','x509','-req','-in',csr,'-CA',ca,'-CAkey',cap,'-CAcreateserial','-out',cert,'-days','1','-extfile',ext)
 for p in (ca,cap,cert,key):p.chmod(0o600)
 ctx=ssl.create_default_context(cafile=str(ca));ctx.minimum_version=ssl.TLSVersion.TLSv1_3
 conf=root/'nginx.conf'
 conf.write_text(f"""
user root root; daemon off; master_process off; pid {root}/nginx.pid;
error_log stderr crit; events {{ worker_connections 40; }}
http {{
 access_log off; keepalive_timeout 0;
 client_body_temp_path {root}/ng-client;
 proxy_temp_path {root}/ng-proxy;
 fastcgi_temp_path {root}/ng-fastcgi;
 uwsgi_temp_path {root}/ng-uwsgi;
 scgi_temp_path {root}/ng-scgi;
 client_max_body_size 64m; server_names_hash_bucket_size 64;
 server {{
  listen 127.0.0.1:443 ssl;
  server_name {SITE};
  ssl_certificate {cert}; ssl_certificate_key {key};
  ssl_protocols TLSv1.3; ssl_session_tickets off;
  location / {{
   if ($http_host != "{SITE}") {{ return 403; }}
   if ($ssl_server_name != "{SITE}") {{ return 403; }}
   if ($http_x_rattle_edge_key != "") {{ return 403; }}
   proxy_http_version 1.1; proxy_set_header Connection close;
   proxy_set_header Host "{SITE}"; proxy_set_header X-Forwarded-Proto https;
   proxy_set_header X-Forwarded-Host "{SITE}"; proxy_set_header X-Rattle-Edge-Key "";
   proxy_bind 127.0.0.1; proxy_pass http://127.0.0.1:{EDGE};
   proxy_next_upstream off; proxy_redirect off; proxy_cache off;
   proxy_request_buffering on; proxy_buffering off;
  }}
 }}
}}
""")
 PHASE='proxy_443'
 # No network interfaces except loopback. Drop every capability except bind
 # to 443, and keep the Nginx process in this exact disposable namespace.
 argv=['/usr/bin/setpriv','--bounding-set=-all,+net_bind_service','--inh-caps=-all,+net_bind_service','--ambient-caps=-all,+net_bind_service','--no-new-privs','--','/usr/sbin/nginx','-p',str(root),'-c',str(conf)]
 cmd(*argv,'-t')
 p=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=ENV)
 try:
  end=time.monotonic()+8
  while time.monotonic()<end:
   need(p.poll() is None,'proxy_running')
   try:
    with socket.create_connection(('127.0.0.1',443),timeout=.3) as sock:
     with ctx.wrap_socket(sock,server_hostname=SITE) as tls:need(tls.version()=='TLSv1.3','private_tls13')
    break
   except ConnectionRefusedError:time.sleep(.03)
  else:raise AssertionError('proxy_ready')
  status=dict((x.split(':',1)[0],x.split(':',1)[1].strip()) for x in Path(f'/proc/{p.pid}/status').read_text().splitlines() if ':' in x)
  need(status['NoNewPrivs']=='1' and all(int(status[k],16)&~(1<<10)==0 for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')),'proxy_only_bind_cap')
  yield ctx,ca
  need(p.poll() is None,'proxy_still_alive')
 finally:
  if p.poll() is None:
   p.terminate()
   try:p.wait(7)
   except subprocess.TimeoutExpired:p.kill();p.wait(4)
def nav(cookie=None,origin=False):
 h={'Sec-Fetch-Site':'same-origin','Sec-Fetch-Mode':'navigate','Sec-Fetch-Dest':'document','Cookie':'__Host-rvlocale=en'}
 if cookie:h['Cookie']+='; __Host-rvsession='+cookie
 if origin:h['Origin']=ORIGIN
 return h
def tls_denied(ctx,sni):
 try:
  with socket.create_connection(('127.0.0.1',443),timeout=4) as s:
   with ctx.wrap_socket(s,server_hostname=sni):pass
 except ssl.SSLCertVerificationError:return
 raise AssertionError('tls_untrusted_or_wrong_name')
def direct_edge(src,headers):
 with socket.create_connection(('127.0.0.1',EDGE),source_address=(src,0),timeout=4) as s:
  s.sendall(("GET /login HTTP/1.1\r\n"+headers+"Connection: close\r\n\r\n").encode())
  b=b''
  while b'\r\n' not in b and len(b)<512:
   c=s.recv(512-len(b))
   if not c:break
   b+=c
  m=re.match(rb'^HTTP/1\.[01] (\d{3}) ',b);need(m is not None,'direct_edge_status')
  return int(m.group(1))
def ingress(h,ctx):
 need(h.get(ORIGIN+'/login',headers=nav()).status_code==200,'canonical_login_page')
 for host in ('wrong.example.org','git.example.org:443','Git.Example.org'):
  need(h.get(ORIGIN+'/login',headers={**nav(),'Host':host}).status_code==403,'proxy_wrong_host')
 need(h.get(ORIGIN+'/login',headers={**nav(),'X-Rattle-Edge-Key':'fake'}).status_code==403,'edge_key_injection_denied')
 need(h.get(ORIGIN+'/login',headers={**nav(),'Origin':'https://wrong.example.org'}).status_code in (400,403),'wrong_origin')
 need(direct_edge('127.0.0.1','Host: '+SITE+'\r\n')==400,'edge_missing_proto')
 need(direct_edge('127.0.0.2','Host: '+SITE+'\r\nX-Forwarded-Proto: https\r\n')==403,'edge_untrusted_source')
 tls_denied(ssl.create_default_context(),SITE);tls_denied(ctx,'wrong.example.org')
 RESULT['canonical_tls_and_ingress_denials']=True
def login(h,password):
 page=h.get(ORIGIN+'/login',headers=nav());need(page.status_code==200 and 'id="signin-form"' in page.text,'actual_signin_form')
 r=h.post(ORIGIN+'/login',headers=nav(origin=True),data={'username':'fixtureowner','password':password})
 need(r.status_code==303 and r.headers.get('location')=='/','actual_login')
 raw=r.headers.get_list('set-cookie');need(len(raw)==1,'single_session_cookie')
 jar=http.cookies.SimpleCookie();jar.load(raw[0]);need(list(jar)==['__Host-rvsession'],'session_cookie_name')
 m=jar['__Host-rvsession'];need(m['secure'] and m['httponly'] and m['samesite'].lower()=='strict' and m['path']=='/' and not m['domain'],'secure_session_cookie')
 need(re.fullmatch('[A-Za-z0-9_-]{43}',m.value),'session_cookie_shape')
 page=h.get(ORIGIN+'/r/'+SLUG,headers=nav(m.value))
 need(page.status_code==200 and ORIGIN+'/git/'+SLUG+'.git' in page.text and SITE+':443/git/' not in page.text,'canonical_repo_clone_link')
 RESULT['actual_browser_login']=True
 return m.value
def form(h,cookie,path,formid):
 r=h.get(ORIGIN+path,headers=nav(cookie));need(r.status_code==200,'credential_form')
 m=re.search(r'<form id="'+formid+r'"[^>]*>.*?</form>',r.text,re.S);need(m is not None,'credential_form_id')
 vals={}
 for n in ('csrf','nonce'):
  t=re.search(r'name="'+n+r'" value="([A-Za-z0-9_-]{43})"',m.group(0));need(t is not None,'credential_form_nonce');vals[n]=t.group(1)
 return vals
def secret(r,prefix,code):
 need(r.status_code==code and 'no-store' in r.headers.get('cache-control',''),'credential_receipt')
 m=re.search(r'<code id="pat-secret"[^>]*>('+prefix+r'[A-Za-z0-9_-]{43})</code>',r.text);need(m is not None,'one_time_secret_receipt')
 return m.group(1)
def issue_pat(h,cookie,scope):
 path='/r/'+SLUG+'/tokens'
 vals=form(h,cookie,path,'pat-issue');vals.update(scope=scope,days='1',label='OCI fixture '+scope)
 return secret(h.post(ORIGIN+path+'/issue',headers=nav(cookie,True),data=vals),'rvp_',200)
def issue_agent(h,cookie,scope):
 path='/native/agents/'+SLUG;vals=form(h,cookie,path,'service-issue')
 vals.update(audience='forge-mcp',days='1',label='OCI fixture '+scope)
 vals['scope_'+scope]='1'
 if scope=='pr_merge':vals['confirm_pr_merge']='1'
 return secret(h.post(ORIGIN+path+'/create',headers=nav(cookie,True),data=vals),'rva_mcp_',201)
def git_env(pat,ca):
 auth=base64.b64encode(('fixtureowner:'+pat).encode()).decode()
 return {**ENV,'GIT_SSL_CAINFO':str(ca),'GIT_CONFIG_COUNT':'2','GIT_CONFIG_KEY_0':'protocol.version','GIT_CONFIG_VALUE_0':'0','GIT_CONFIG_KEY_1':'http.extraHeader','GIT_CONFIG_VALUE_1':'Authorization: Basic '+auth}
# Never print stderr/stdout, URLs, paths, command arrays or auth headers.
# The finite diagnostic vocabulary is derived from stock Git's C locale.
def git_error(stderr):
 raw=stderr[-16384:].lower()
 statuses=re.findall(rb'(?:requested url returned error: |http/[12](?:\.[01])? )[1-5][0-9][0-9]',raw)
 status=int(statuses[-1][-3:]) if statuses else None
 if status in (401,403) or b'authentication failed' in raw:return 'authentication_rejected',status
 if status is not None:return 'http_error',status
 if b'ssl certificate' in raw or b'certificate verification' in raw:return 'tls_verification',None
 if b'could not resolve host' in raw:return 'dns',None
 if b'failed to connect' in raw or b'connection refused' in raw:return 'connection',None
 if b'remote rejected' in raw or b'failed to update ref' in raw:return 'remote_ref_rejected',None
 if b'unpack failed' in raw or b'unpacker error' in raw:return 'unpack_rejected',None
 if b'not a git repository' in raw:return 'local_repository',None
 if b'refusing to merge' in raw or b'not possible to fast-forward' in raw:return 'local_merge_refused',None
 return 'other_git_failure',None
def git(at,*args,pat=None,ca=None,ok=True,label):
 global PHASE
 need(re.fullmatch('[a-z0-9_]{1,72}',label) is not None,'stock_git_label')
 PHASE=label
 try:
  r=subprocess.run(['git','-C',str(at),*map(str,args)],capture_output=True,env=git_env(pat,ca) if pat else ENV,timeout=60)
 except subprocess.TimeoutExpired:
  RESULT['git_failure']={'operation':label,'category':'timeout','exit':None,'http_status':None}
  raise AssertionError('stock_git_timeout')
 if r.returncode!=0:
  category,status=git_error(r.stderr)
  if ok or category!='authentication_rejected':
   RESULT['git_failure']={'operation':label,'category':category,'exit':int(r.returncode),'http_status':status}
   raise AssertionError('stock_git_expected_success' if ok else 'stock_git_expected_auth_denial')
  RESULT[label+'_denial']={'category':category,'exit':int(r.returncode),'http_status':status}
 elif not ok:
  RESULT['git_failure']={'operation':label,'category':'unexpected_success','exit':0,'http_status':None}
  raise AssertionError('stock_git_expected_auth_denial')
 return r.stdout
async def mcp_call(ctx,key,tool,args,check,expected_tools=None,deny=None):
 async with httpx.AsyncClient(verify=ctx,trust_env=False,timeout=20,headers={'Authorization':'Bearer '+key}) as client:
  async with streamable_http_client(ORIGIN+'/repos/'+SLUG+'/mcp',http_client=client) as (r,w,_),ClientSession(r,w) as s:
   init=await s.initialize();need(init.protocolVersion=='2025-11-25' and init.serverInfo.name=='RattleVCS','actual_sdk_protocol')
   tools={x.name for x in (await s.list_tools()).tools};need(tool in tools and (expected_tools is None or tools==expected_tools),'actual_sdk_scope_catalogue')
   result=await s.call_tool(tool,args);need(not result.isError and isinstance(result.structuredContent,dict) and check(result.structuredContent),'mcp_semantic_'+tool)
   if deny:
    try:x=await s.call_tool(deny[0],deny[1])
    except McpError as e:need(e.error.code==-32602,'strict_scope_rpc_denial')
    else:need(x.isError is True and x.structuredContent is None,'strict_scope_tool_denial')
def stock_lfs(root,work,read,write,ca):
 url=ORIGIN+'/git/'+SLUG+'.git';n=65536
 git(work,'lfs','install','--local','--skip-smudge',pat=write,ca=ca,label='stock_lfs_writer_install')
 git(work,'config',f'lfs.{url}/info/lfs.locksverify','false',pat=write,ca=ca,label='stock_lfs_writer_config')
 (work/'.gitattributes').write_text('*.cadbin filter=lfs diff=lfs merge=lfs -text\n')
 file=work/'fixture.cadbin';file.write_bytes(bytes((i*137+i//257)%251 for i in range(n)))
 oid=sha(file);git(work,'add','.gitattributes','fixture.cadbin',pat=write,ca=ca,label='stock_lfs_add');git(work,'commit','-qm','Native LFS fixture',pat=write,ca=ca,label='stock_lfs_commit')
 pointer=f'version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {n}\n'.encode()
 need(git(work,'show','HEAD:fixture.cadbin',label='stock_lfs_committed_pointer')==pointer,'stock_lfs_pointer')
 git(work,'lfs','push','--object-id','origin',oid,pat=write,ca=ca,label='stock_lfs_object_upload')
 git(work,'push','-q','origin','HEAD:main',pat=write,ca=ca,label='stock_lfs_main_push')
 tip=git(work,'rev-parse','HEAD',label='stock_lfs_writer_tip').decode().strip()
 recv=root/'lfs-recv';git(root,'clone','-q',url,recv,pat=read,ca=ca,label='stock_lfs_reader_clone')
 need((recv/'fixture.cadbin').read_bytes()==pointer,'reader_exact_pointer')
 git(recv,'lfs','install','--local','--skip-smudge',pat=read,ca=ca,label='stock_lfs_reader_install')
 cache=recv/'.git/lfs/objects'/oid[:2]/oid[2:4]/oid
 need(not cache.exists(),'reader_empty_lfs_cache')
 git(recv,'lfs','fetch','--all','origin',pat=read,ca=ca,label='stock_lfs_fetch')
 need(cache.stat().st_size==n and sha(cache)==oid,'reader_exact_lfs_cache')
 git(recv,'lfs','checkout',pat=read,ca=ca,label='stock_lfs_checkout')
 need((recv/'fixture.cadbin').stat().st_size==n and sha(recv/'fixture.cadbin')==oid,'stock_lfs_checkout')
 need(git(recv,'status','--porcelain','--untracked-files=all',pat=read,ca=ca,label='stock_lfs_reader_status')==b'','stock_lfs_clean')
 git(recv,'fsck','--strict','--full','--no-dangling',label='stock_lfs_reader_fsck')
 need(git(recv,'rev-parse','HEAD',label='stock_lfs_reader_tip').decode().strip()==tip,'stock_clone_final_tip')
 git(recv,'push','-q','origin','HEAD:reader-denied',pat=read,ca=ca,ok=False,label='stock_lfs_reader_push_denied')
 need(git(root,'ls-remote',url,'refs/heads/reader-denied',pat=read,ca=ca,label='stock_lfs_no_denied_ref')==b'','reader_denied_ref_absent')
 RESULT['stock_lfs_bytes']=n;RESULT['stock_lfs_sha256']=oid;RESULT['final_tip']=tip;RESULT['read_pat_write_denied']=True
 return oid
def run(root,net,mnt,lfs,pin):
 global PHASE
 private(root,net,mnt)
 home=root/'client-home';home.mkdir(mode=0o700);ENV['HOME']=str(home)
 need(importlib.metadata.version('mcp')=='1.29.0','official_sdk_version')
 need(lfs.is_file() and lfs.name=='git-lfs' and re.fullmatch('[a-f0-9]{64}',pin) and sha(lfs)==pin,'pinned_stock_lfs_sha')
 ENV['PATH']=str(lfs.parent)+':'+ENV['PATH']
 need(Path(shutil.which('git-lfs',path=ENV['PATH'])).resolve()==lfs.resolve(),'pinned_stock_lfs_path')
 need(cmd('git','lfs','version').decode().split()[0]=='git-lfs/3.6.1','pinned_stock_lfs_version')
 data=json.loads(sys.stdin.read(2048));password=data['password'];initial=data['initial']
 need(re.fullmatch('[a-f0-9]{40}',initial) is not None,'fixture_initial_tip')
 with proxy(root) as (ctx,ca),httpx.Client(verify=ctx,trust_env=False,follow_redirects=False,timeout=15) as h:
  PHASE='canonical_ingress';ingress(h,ctx)
  PHASE='browser_login_and_credentials';cookie=login(h,password);password=None
  read=issue_pat(h,cookie,'read');write=issue_pat(h,cookie,'write')
  repo_token=issue_agent(h,cookie,'repo_read');issue_token=issue_agent(h,cookie,'issue_write')
  pr_token=issue_agent(h,cookie,'pr_write');merge_token=issue_agent(h,cookie,'pr_merge')
  RESULT['native_browser_issued_scoped_credentials']=True
  url=ORIGIN+'/git/'+SLUG+'.git';w=root/'git-work'
  need(git(root,'ls-remote',url,'refs/heads/main',pat=read,ca=ca,label='stock_git_initial_ref').decode().strip()==initial+'\trefs/heads/main','stock_initial_tip')
  git(root,'clone','-q',url,w,pat=write,ca=ca,label='stock_git_initial_clone')
  need(git(w,'rev-parse','HEAD',label='stock_git_clone_tip').decode().strip()==initial,'stock_clone_initial_tip')
  # Current bounded receive ABI accepts noninaugural ref creation only at an
  # already reachable commit (no object pack), then an existing-ref FF push.
  # This is the same stock-client sequence already verified in R8.
  git(w,'push','-q','origin','main:review',pat=write,ca=ca,label='stock_git_create_review')
  need(git(root,'ls-remote',url,'refs/heads/review',pat=read,ca=ca,label='stock_git_created_review_ref').decode().strip()==initial+'\trefs/heads/review','stock_zero_object_review_ref')
  git(w,'switch','-c','review',label='stock_git_switch_review')
  (w/'review.txt').write_text('Private full OCI witness\n')
  git(w,'add','review.txt',label='stock_git_review_add')
  git(w,'commit','-qm','Full anchor review',label='stock_git_review_commit')
  tip=git(w,'rev-parse','HEAD',label='stock_git_review_tip').decode().strip()
  need(re.fullmatch('[a-f0-9]{40}',tip) and tip!=initial,'stock_nontrivial_review_tip')
  git(w,'push','-q','origin','HEAD:review',pat=read,ca=ca,ok=False,label='stock_git_read_pat_ff')
  need(git(root,'ls-remote',url,'refs/heads/review',pat=read,ca=ca,label='stock_git_denied_review_ref').decode().strip()==initial+'\trefs/heads/review','read_pat_did_not_change_review')
  git(w,'push','-q','origin','HEAD:review',pat=write,ca=ca,label='stock_git_write_pat_ff')
  need(git(root,'ls-remote',url,'refs/heads/review',pat=read,ca=ca,label='stock_git_pushed_review_ref').decode().strip()==tip+'\trefs/heads/review','stock_ff_review_ref')
  RESULT['stock_git_two_step_review_and_read_pat_denial']=True
  PHASE='actual_scoped_mcp'
  asyncio.run(mcp_call(ctx,repo_token,'repo_info',{},lambda x:x.get('slug')==SLUG and x.get('visibility')=='private',
    {'repo_info','repo_branches','repo_browse','repo_search','mention_targets'},('issue_create',{'title':'Denied','body':''})))
  asyncio.run(mcp_call(ctx,issue_token,'issue_create',{'title':'Full OCI issue','body':'Private fixture'},
    lambda x:x.get('number')==1 and x.get('title')=='Full OCI issue' and x.get('status')=='open',
    {'issue_create','issue_comment','issue_close','issue_reopen'}))
  asyncio.run(mcp_call(ctx,pr_token,'pr_open',{'title':'Full OCI review','body':'Private fixture','source':'review','target':'main','expected_source':tip,'expected_target':initial},
    lambda x:x.get('number')==1 and x.get('source')=='review' and x.get('status')=='open',
    {'pr_open','pr_comment','pr_close'},('pr_merge',{'number':1,'expected_source':tip,'expected_target':initial})))
  asyncio.run(mcp_call(ctx,merge_token,'pr_merge',{'number':1,'expected_source':tip,'expected_target':initial},
    lambda x:x=={'number':1,'status':'merged','merged_oid':tip},{'pr_merge'}))
  need(git(root,'ls-remote',url,'refs/heads/main',pat=read,ca=ca,label='stock_git_merged_main_ref').decode().strip()==tip+'\trefs/heads/main','native_pr_merge_stock_visible')
  RESULT['actual_mcp_read_write_pr_merge']=True;RESULT['merged_tip']=tip
  git(w,'switch','main',label='stock_git_switch_main')
  git(w,'fetch','-q','origin','main',pat=read,ca=ca,label='stock_git_fetch_merged_main')
  git(w,'merge','--ff-only','FETCH_HEAD',label='stock_git_fast_forward_main')
  need(git(w,'rev-parse','HEAD',label='stock_git_local_merged_tip').decode().strip()==tip,'stock_git_local_main_matches_merge')
  RESULT['stock_git_local_main_merged']=True
  PHASE='stock_lfs_transfer';oid=stock_lfs(root,w,read,write,ca)
  r=h.post(url+'/info/lfs/objects/batch',headers={'Authorization':'Basic '+base64.b64encode(('fixtureowner:'+read).encode()).decode(),'Content-Type':'application/vnd.git-lfs+json','Accept':'application/vnd.git-lfs+json'},
    json={'operation':'download','transfers':['basic'],'objects':[{'oid':oid,'size':65536}],'ref':{'name':'refs/heads/main'},'hash_algo':'sha256'})
  need(r.status_code==200 and r.json()['objects'][0]['actions']['download']['href']==url+'/info/lfs/objects/'+oid,'portless_lfs_href')
  RESULT['portless_lfs_action']=True
  PHASE='browser_logout'
  r=h.get(ORIGIN+'/r/'+SLUG+'/settings',headers=nav(cookie))
  need(r.status_code==200,'authenticated_settings')
  m=re.search(r'name="csrf" value="([A-Za-z0-9_-]{43})"',r.text);need(m is not None,'logout_csrf')
  need(h.post(ORIGIN+'/logout',headers=nav(cookie,True),data={'csrf':m.group(1)}).status_code==303,'actual_logout')
 return {'status':'PASS','phase':'complete','checks':RESULT,'mcp_sdk':'1.29.0','git_lfs':'3.6.1'}
if __name__=='__main__':
 os.umask(0o077)
 try:
  need(len(sys.argv)==6,'exact_client_args')
  print(json.dumps(run(Path(sys.argv[1]),sys.argv[2],sys.argv[3],Path(sys.argv[4]),sys.argv[5]),sort_keys=True))
 except Exception as e:
  safe=str(e) if isinstance(e,AssertionError) and re.fullmatch('[A-Za-z0-9_]{1,85}',str(e)) else None
  print(json.dumps({'status':'FAIL','phase':PHASE,'check':safe,'error_class':type(e).__name__,'checks':RESULT},sort_keys=True));sys.exit(1)
