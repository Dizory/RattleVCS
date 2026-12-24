#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Native canonical TLS443 ingress, synthetic-only isolated production analogue.

Requires an approved private Linux user+mount+network+PID namespace. Do not
run outside the namespace. No host configuration changes, no actual
production domain, no real accounts. TLS certificate valid only under our
new local CA; all connections are loopback. Native product owner has zero
capabilities. Nginx receives only CAP_NET_BIND_SERVICE to listen on 443.
"""
import contextlib,hashlib,importlib.util,json,os,re,shutil,socket,ssl,stat,subprocess,sys,tempfile,time
from pathlib import Path
import httpx
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'mcp'))
sys.path.insert(0,str(HERE.parent/'release-check'))
import native_combined_mcp25_r8 as lab
import native_combined_lfs_r9 as lfs
ui_path=HERE.parent/'release-check'/'native-release-ui-r3.py'
ui_spec=importlib.util.spec_from_file_location('rv_release_ui_fixture',ui_path)
ui=importlib.util.module_from_spec(ui_spec)
ui_spec.loader.exec_module(ui)
SITE="git.example.org"
ORIGIN="https://"+SITE
WORKER="worker.example.invalid:8443"
CAP=1<<10 # CAP_NET_BIND_SERVICE; child owns private network namespace only
PROXY=["setpriv","--bounding-set=-all,+net_bind_service","--inh-caps=-all,+net_bind_service","--ambient-caps=-all,+net_bind_service","--no-new-privs","--"]
PHASE="initial"
RESULT={}
def need(condition,label):
 if not condition:raise AssertionError(label)
def private_guard():
 source=Path(os.environ['RV_SOURCE']).resolve(strict=True)
 manifest=source/'SOURCE-FILES.sha256'
 need(lab.sha(manifest)=='399da8be23b60d36a2ebad20465ab540b7613f858dac60315159f011b02182c8','production_candidate_manifest')
 need(subprocess.run(['sha256sum','--strict','-c','SOURCE-FILES.sha256','--quiet'],cwd=source,env=lab.seed.ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30).returncode==0,'production_candidate_source_files')
 lab.enable_private_loopback()
 need(os.getpid()==1 and os.geteuid()!=0,'nonroot_private_pid1')
 for name,n in [('uid_map',os.geteuid()),('gid_map',os.getegid())]:
  need(Path('/proc/self',name).read_text().split()==[str(n),str(n),'1'],'one_uid_gid_mapping')
 need({x.split(':',1)[0].strip() for x in Path('/proc/net/dev').read_text().splitlines() if ':' in x}=={'lo'},'no_external_interfaces')
def assert_caps(pid,allowed):
 m={x.split(':',1)[0]:x.split(':',1)[1].strip() for x in Path(f'/proc/{pid}/status').read_text().splitlines() if ':' in x}
 need(m['NoNewPrivs']=='1','no_new_privileges')
 for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb'):
  need(int(m[k],16)&~allowed==0,'no_extra_caps_'+k)
 if allowed:need(int(m['CapBnd'],16)==allowed and int(m['CapEff'],16)==allowed,'only_bind_cap')
def tls(root,stack):
 lab.SITE=SITE
 ca,cap=root/'ca.pem',root/'ca.key'
 cert,key,csr,ext=[root/x for x in ('cert.pem','tls.key','server.csr','ext.txt')]
 ext.write_text('subjectAltName=DNS:'+SITE+'\nextendedKeyUsage=serverAuth\n')
 lab.command("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Isolated CI CA","-out",ca,"-keyout",cap)
 lab.command("openssl","req","-new","-newkey","rsa:2048","-nodes","-subj","/CN="+SITE,"-out",csr,"-keyout",key)
 lab.command("openssl","x509","-req","-in",csr,"-CA",ca,"-CAkey",cap,"-CAcreateserial","-out",cert,"-days","1","-extfile",ext)
 for x in (ca,cap,cert,key):x.chmod(0o600)
 hosts=root/'isolated-hosts'
 lab.seed.new_file(hosts,('127.0.0.1 localhost '+SITE+'\n::1 localhost\n').encode())
 lab.mount(stack,hosts,Path('/etc/hosts'),True)
 addrs={row[-1] for row in socket.getaddrinfo(SITE,443,socket.AF_INET,socket.SOCK_STREAM)}
 need(addrs=={('127.0.0.1',443)},'private_dns_only')
 lab.TLS=ssl.create_default_context(cafile=str(ca));lab.TLS.minimum_version=ssl.TLSVersion.TLSv1_3
 return ca,cert,key
@contextlib.contextmanager
def proxy(root,up,cert,key):
 global PHASE
 PHASE='proxy_443_config'
 config=root/'nginx.conf'
 # The configured public Host is canonical, not request-inferred.
 # The proxy overwrites both forwarded fields, rejects client edge keys,
 # and binds its upstream source to the single trusted peer.
 lab.seed.new_file(config,f"""
daemon off; master_process off; pid {root}/nginx.pid;
error_log stderr crit; events {{ worker_connections 40; }}
http {{
 access_log off; keepalive_timeout 0;
 client_body_temp_path {root}/client;
 proxy_temp_path {root}/proxy;
 fastcgi_temp_path {root}/fastcgi;
 uwsgi_temp_path {root}/uwsgi;
 scgi_temp_path {root}/scgi;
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
   proxy_set_header Host "{SITE}";
   proxy_set_header X-Forwarded-Proto https;
   proxy_set_header X-Forwarded-Host "{SITE}";
   proxy_set_header X-Rattle-Edge-Key "";
   proxy_bind 127.0.0.1;
   proxy_pass http://127.0.0.1:{up};
   proxy_next_upstream off; proxy_redirect off; proxy_cache off;
   proxy_request_buffering on; proxy_buffering off;
  }}
 }}
}}
""".encode())
 lab.command(*PROXY,lab.NGINX,'-t','-p',root,'-c',config)
 PHASE='proxy_443_spawn'
 p=subprocess.Popen(list(map(str,[*PROXY,lab.NGINX,'-p',root,'-c',config])),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 try:
  deadline=time.monotonic()+8
  while time.monotonic()<deadline:
   need(p.poll() is None,'proxy_443_running')
   try:
    with socket.create_connection(('127.0.0.1',443),timeout=.3) as sock:
     with lab.TLS.wrap_socket(sock,server_hostname=SITE) as tls:
      need(tls.version()=='TLSv1.3','private_tls13')
    break
   except ConnectionRefusedError:time.sleep(.03)
  else:raise AssertionError('proxy_443_ready')
  assert_caps(p.pid,CAP)
  RESULT['proxy_bind_cap_only']=True
  yield p
  need(p.poll() is None,'proxy_still_alive')
 finally:
  if p.poll() is None:
   p.terminate()
   try:p.wait(7)
   except subprocess.TimeoutExpired:p.kill();p.wait(4)
def direct_edge(edge,headers,src):
 with socket.create_connection(('127.0.0.1',edge),timeout=4,source_address=(src,0)) as s:
  s.sendall(("GET /login HTTP/1.1\r\n"+headers+"Connection: close\r\n\r\n").encode())
  s.settimeout(4)
  buf=b''
  while b'\r\n' not in buf and len(buf)<512:
   chunk=s.recv(512-len(buf))
   if not chunk:break
   buf+=chunk
  m=re.match(rb'^HTTP/1\.[01] (\d{3}) ',buf)
  need(m is not None,'direct_edge_status')
  return int(m.group(1))
def tls_denied(ctx,sni):
 try:
  with socket.create_connection(('127.0.0.1',443),timeout=4) as sock:
   with ctx.wrap_socket(sock,server_hostname=sni):pass
 except ssl.SSLCertVerificationError:return
 raise AssertionError('certificate_or_hostname_must_be_denied')
def ingress_negatives(h,edge):
 hds=ui.nav()
 ok=h.get(ORIGIN+'/login',headers=hds);need(ok.status_code==200 and 'id="signin-form"' in ok.text,'actual_canonical_login_page')
 for host in ('wrong.example.org','git.example.org:443','Git.Example.org'):
  r=h.get(ORIGIN+'/login',headers={**hds,'Host':host});need(r.status_code==403,'proxy_canonical_host_denied')
 r=h.get(ORIGIN+'/login',headers={**hds,'Origin':'https://wrong.example.org'})
 need(r.status_code in (400,403),'edge_wrong_origin')
 r=h.get(ORIGIN+'/login',headers={**hds,'X-Rattle-Edge-Key':'synthetic-injected-key'})
 need(r.status_code==403,'client_edge_key_denied')
 # Caller-supplied forwarding is overwritten by the trusted proxy, not
 # blindly trusted. Observe a real valid response after sanitization.
 r=h.get(ORIGIN+'/login',headers={**hds,'X-Forwarded-Proto':'http','X-Forwarded-Host':'wrong.example.org'})
 need(r.status_code==200 and 'id="signin-form"' in r.text,'trusted_proxy_overwrites_forwarding')
 base='Host: '+SITE+'\r\n'
 need(direct_edge(edge,base,'127.0.0.1')==400,'edge_missing_forwarded_proto')
 need(direct_edge(edge,base+'X-Forwarded-Proto: http\r\n','127.0.0.1')==400,'edge_wrong_forwarded_proto')
 need(direct_edge(edge,base+'X-Forwarded-Proto: https\r\n','127.0.0.2')==403,'edge_untrusted_source_peer')
 tls_denied(ssl.create_default_context(),SITE)
 tls_denied(lab.TLS,'wrong.example.org')
 RESULT['ingress_negatives']={'wrong_host':True,'explicit_443':True,'upper_case':True,'wrong_origin':True,'caller_edge_key':True,'forwarding_overwrite':True,'missing_or_wrong_forwarded':True,'wrong_proxy_peer':True,'untrusted_ca':True,'wrong_sni_name':True}
def stock_client():
 pinned=Path(os.environ['RV_PINNED_GIT_LFS']).resolve(strict=True)
 need(pinned.name=='git-lfs' and pinned.is_file() and pinned.stat().st_uid==os.geteuid(),'private_pinned_lfs_client')
 need(os.environ.get('RV_EXPECTED_GIT_LFS_VERSION')=='3.6.1','explicit_lfs_version')
 lab.seed.ENV['PATH']=str(pinned.parent)+':'+lab.seed.ENV['PATH']
 os.environ['PATH']=str(pinned.parent)+':'+os.environ['PATH']
 need(Path(shutil.which('git-lfs')).resolve(strict=True)==pinned,'stock_lfs_exact_path')
 need(lab.command('git','lfs','version').stdout.decode().split()[0]=='git-lfs/3.6.1','stock_lfs_exact_version')
def set_option(opts,k,expected,value):
 need(opts.count(k)==1,'unique_owner_option')
 n=opts.index(k)+1;need(opts[n]==expected,'expected_legacy_helper_option');opts[n]=value
def run(binpath,app):
 global PHASE
 stock_client()
 with tempfile.TemporaryDirectory(prefix='rv-newrepo-canonical-ingress-',dir='/tmp') as td,contextlib.ExitStack() as stack:
  root=Path(td).resolve();bins=root/'bins';bins.mkdir(0o700)
  for parent in [*reversed(bins.parents),bins]:
   if parent==Path('/'):continue
   m=parent.stat();mode=stat.S_IMODE(m.st_mode)
   need(stat.S_ISDIR(m.st_mode) and m.st_uid in (0,os.geteuid()) and (mode&0o022==0 or m.st_uid==0 and mode&0o1000!=0),'supervisor_pin_ancestry')
  for k,n in {'owner':'rv-owner-service','browser':'rv-browser','writer':'rv-rust-collab','reader':'rv-mcp-reader','supervisor':'rv-owner-supervisor','edge':'rv-edge','enroll':'rv-enroll'}.items():
   s=lab.pin_under(binpath/n);d=bins/k;digest=lab.sha(s);cap=8*1024**2 if k in ('browser','writer','reader') else 64*1024**2
   need(64<=s.stat().st_size<=cap,'release_pin_size_'+k)
   lab.seed.new_file(d,s.read_bytes());d.chmod(0o500)
   need(lab.sha(s)==digest==lab.sha(d) and d.stat().st_nlink==1 and stat.S_IMODE(d.stat().st_mode)==0o500,'independent_native_pin')
  app=app.resolve(strict=True)
  need(lab.command('git','-C',app,'rev-parse','HEAD').stdout.decode().strip()=='22d9ffda167a86373f1d55cfdaffe9b46722c77c','public_source_commit')
  need(lab.command('git','-C',app,'status','--porcelain','--untracked-files=all').stdout==b'','public_source_clean')
  need(lab.sha(app/'forge_auth.py')=='18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283','public_source_auth_pin')
  PHASE='fresh_synthetic_forge'
  sys.path.insert(0,str(app));import forge_auth
  saved=[];bootstrap=forge_auth.Store.bootstrap
  def capture(self,name,password):
   need(name=='owner' and not saved,'fixture_bootstrap_owner');saved.append(password)
   return bootstrap(self,name,password)
  forge_auth.Store.bootstrap=capture
  try:st,ctl,store,infos,pw,pw2=lab.init_repos(root,app)
  finally:forge_auth.Store.bootstrap=bootstrap
  need(len(saved)==1,'fixture_password_generated');owner_pw=saved.pop()
  need(st['source']==root/'fixture/original' and st['copy']==root/'fixture/copy' and ctl==root/'control','isolated_layout')
  lab.command('mount','--make-rprivate','/')
  PHASE='private_tls_and_operator_enrollment'
  ca,cert,key=tls(root,stack)
  opts,lc,lfs_orig=lab.enroll(root,stack,bins,st,ctl,infos,SITE+':443')
  set_option(opts,'--worker-authority',SITE+':443',WORKER)
  for k in ('--mcp-authority','--browser-authority'):set_option(opts,k,SITE+':443',SITE)
  need(opts[opts.index('--lfs-public-host')+1]==SITE and opts[opts.index('--lfs-public-port')+1]=='443','exact_canonical_lfs_tuple')
  spool=root/'spool';spool.mkdir(0o700)
  PHASE='actual_native_and_proxy_443'
  with lab.native(bins,opts,spool) as (proc,events,edge,ident,pid,epid),proxy(root,edge,cert,key),httpx.Client(verify=lab.TLS,trust_env=False,follow_redirects=False,timeout=12) as h:
   for n in (proc.pid,pid,epid):assert_caps(n,0)
   RESULT['native_no_capabilities']=True
   PHASE='canonical_ingress_negatives';ingress_negatives(h,edge)
   PHASE='canonical_browser_owner_login'
   owner=ui.login(h,ORIGIN,'owner',owner_pw);owner_pw=None
   card,csrf=ui.readcard(h,ORIGIN,lab.ANCHOR,owner)
   need('Installed: <code>0.30.0</code>' in card,'actual_owner_settings')
   page=h.get(ORIGIN+'/r/'+lab.ANCHOR,headers=ui.nav(owner))
   need(page.status_code==200 and ORIGIN+'/git/'+lab.ANCHOR+'.git' in page.text,'portless_clone_href')
   need(SITE+':443/git/' not in page.text,'no_explicit_port_clone_href')
   need(h.post(ORIGIN+'/logout',headers=ui.nav(owner,ORIGIN),data={'csrf':csrf}).status_code==303,'owner_session_logout')
   RESULT['canonical_browser_login_and_clone_url']=True
   PHASE='stock_git_and_sdk25'
   a,b=lab.ANCHOR,lab.SIBLING
   witness=infos[b];lab.git(witness['work'],'push','-q',lab.tls_url(ORIGIN,b),'HEAD:main',secret=witness['auth_write'],ca=ca)
   need(lab.seed.git(witness['repo'],'rev-parse','main')==witness['base'],'native_sibling_birth')
   tip,metrics=lab.git_write_and_matrix(a,ORIGIN,ca,infos[a],infos[b])
   need(len(metrics['tools'])==25,'actual_all25_anchor')
   RESULT['stock_git_and_sdk25']=metrics
   PHASE='stock_lfs_canonical_64K'
   final,oid=lfs.lfs(a,root,ORIGIN,ca,infos[a],64*1024)
   r=lfs.batch(h,ORIGIN,a,infos[a]['auth_read'],'download',oid,64*1024)
   need(r.status_code==200,'lfs_download_batch')
   row=r.json()['objects']
   expected=ORIGIN+'/git/'+a+'.git/info/lfs/objects/'+oid
   need(len(row)==1 and row[0]['oid']==oid and row[0]['size']==64*1024 and row[0]['actions']['download']['href']==expected,'lfs_canonical_portless_href')
   need(lfs.no_action(lfs.batch(h,ORIGIN,a,infos[b]['auth_read'],'download',oid,64*1024)),'lfs_cross_repo_denial')
   RESULT['stock_lfs_64KiB_and_portless_href']=True
   PHASE='stock_clone_final_fsck'
   clone=root/'final-clone';lab.git(root,'clone','-q',lab.tls_url(ORIGIN,a),clone,secret=infos[a]['auth_read'],ca=ca)
   need(lab.git(clone,'rev-parse','HEAD').decode().strip()==final,'final_canonical_tip')
   lab.git(clone,'fsck','--strict','--full','--no-dangling')
   RESULT['stock_clone_fsck']=True
  PHASE='cold_original_unchanged'
  lab.wait_leases(st['source'],st['copy'])
  need(lab.seed.logical(st['source'])==st['old'] and lab.seed.logical(st['lfs'])==lfs_orig,'old_original_unchanged')
  RESULT['old_original_unchanged']=True
 return {'status':'PASS','checks':RESULT,'canonical_443':True,'external_dns':False,'external_tls':False,'physical_arm':False,'live':False}
if __name__=='__main__':
 os.umask(0o077)
 try:
  private_guard();print(json.dumps(run(Path(sys.argv[1]),Path(sys.argv[2])),sort_keys=True))
 except Exception as e:
  safe=str(e) if isinstance(e,AssertionError) and re.fullmatch(r'[A-Za-z0-9_]{1,85}',str(e)) else None
  print(json.dumps({'status':'FAILED','phase':PHASE,'fixture_phase':lab.PHASE,'check':safe,'error_class':type(e).__name__,'checks':RESULT,'live':False},sort_keys=True));sys.exit(2)
