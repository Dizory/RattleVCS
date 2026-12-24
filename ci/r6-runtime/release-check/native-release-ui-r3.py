#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Real combined R6/browser/edge/supervisor, HTTP TLS1.3, owner Settings.
Native release sidecar runs without external network inside the same disposable
namespace. Only successful remote tag cases are synthetic fixtures; no Chromium.
"""
import contextlib,ctypes,datetime,hashlib,http.cookies,json,os,re,ssl,stat,subprocess,sys,tempfile,time
from pathlib import Path
import httpx
# The exact paired fixture lives beside this CI lane, not in private libraries.
here=Path(__file__).resolve().parent
sys.path.insert(0,str(here.parent/'mcp'))
import native_combined_mcp25_r4 as lab
VERSION='0.30.0'
LATEST='v0.31.0'
CARD='id="server-release-check"'
NO_RECENT='No recent verified result.'
NO_UPDATE='No newer version'
PHASE='entry'
RESULT={}
def need(condition,label):
 if not condition:raise AssertionError(label)
def readcard(h,origin,slug,cookie):
 r=h.get(origin+'/r/'+slug+'/settings',headers=nav(cookie))
 need(r.status_code==200,'owner_settings_http_'+str(r.status_code))
 need(r.text.count(CARD)==1,'release_card_unique')
 need('no-store' in r.headers.get('cache-control',''),'settings_no_store')
 match=re.search(r'<section class="panel" id="server-release-check">.*?</section>',r.text,re.S)
 need(match is not None,'card_markup')
 card=match.group(0)
 need('Installed: <code>'+VERSION+'</code>' in card,'real_build_version')
 csrf=re.search(r'<input type="hidden" name="csrf" value="([A-Za-z0-9_-]{43})">',r.text)
 need(csrf is not None,'real_csrf')
 return card,csrf.group(1)
def nav(cookie=None,origin=None):
 h={'Sec-Fetch-Site':'same-origin','Sec-Fetch-Mode':'navigate','Sec-Fetch-Dest':'document','Cookie':'__Host-rvlocale=en'}
 if cookie:h['Cookie']+='; __Host-rvsession='+cookie
 if origin:h['Origin']=origin
 return h
def login(h,origin,name,password):
 r=h.get(origin+'/login',headers=nav())
 need(r.status_code==200,'login_page_'+str(r.status_code))
 need('name="username"' in r.text and 'name="password"' in r.text,'login_form')
 r=h.post(origin+'/login',headers=nav(origin=origin),data={'username':name,'password':password})
 need(r.status_code==303 and r.headers.get('location')=='/','login_post_'+str(r.status_code))
 raw=r.headers.get_list('set-cookie')
 need(len(raw)==1,'login_cookie_once')
 c=http.cookies.SimpleCookie();c.load(raw[0])
 need(list(c)==['__Host-rvsession'],'login_cookie_name')
 m=c['__Host-rvsession'];need(m['secure'] and m['httponly'] and m['samesite'].lower()=='strict' and m['path']=='/' and not m['domain'],'login_cookie_security')
 need(re.fullmatch(r'[A-Za-z0-9_-]{43}',m.value) is not None,'login_token_shape')
 r=h.get(origin+'/login',headers=nav(m.value))
 need(r.status_code==303 and r.headers.get('location')=='/','live_session_redirect')
 return m.value
def denied(h,origin,slug,cookie):
 r=h.get(origin+'/r/'+slug+'/settings',headers=nav(cookie))
 need(r.status_code in (403,404) and CARD not in r.text,'unauthorized_settings_'+str(r.status_code))
def write_status(path,tag,checked,installed=VERSION):
 p=path.with_name('.next')
 raw=f'RV-RELEASE-1\n{installed}\n{checked}\n{tag}\n'.encode()
 with p.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
 os.replace(p,path)
def real_sidecar(binpath,record):
 # Fixed upstream URL remains unchanged. No interfaces except lo: query
 # must fail closed even if an external hostname resolves from cache.
 exe=lab.pin_under(binpath/'rv-release-check')
 need(exe.stat().st_mode & 0o111 != 0,'native_sidecar_executable')
 raw=subprocess.run([*lab.DROP,str(exe),'--query'],stdin=subprocess.DEVNULL,
                     capture_output=True,env={},timeout=20)
 need(raw.returncode==1 and not raw.stdout,'network_none_query_denied')
 p=subprocess.Popen([*lab.DROP,str(exe)],stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env={})
 lines=None
 try:
  deadline=time.monotonic()+25
  while time.monotonic()<deadline:
   need(p.poll() is None,'daily_sidecar_running')
   if record.is_file():
    lines=record.read_text().splitlines();break
   time.sleep(.1)
  need(lines is not None and len(lines)==4,'real_sidecar_record')
  need(lines[:2]==['RV-RELEASE-1',VERSION] and lines[3]=='-','real_sidecar_fail_closed')
  need(abs(int(lines[2])-int(time.time()))<=60,'real_sidecar_fresh_timestamp')
  p.terminate()
  need(p.wait(timeout=5)==0,'real_sidecar_SIGTERM')
 finally:
  if p.poll() is None:
   p.kill();p.wait(timeout=3)
 return int(lines[2])
def run(binpath,app,synthetic_only):
 # Ubuntu 22.04 libcurl 7.81 lacks CURLOPT_PROTOCOLS_STR (7.85+).
 # A real sidecar test must not pass merely because unsupported options
 # fail earlier than the actual bounded HTTPS request.
 if not synthetic_only:
  curl=ctypes.CDLL('libcurl.so.4')
  curl.curl_version.restype=ctypes.c_char_p
  v=re.match(rb'^libcurl/(\d+)\.(\d+)\.(\d+)',curl.curl_version())
  need(v is not None and tuple(map(int,v.groups())) >= (7,85,0),'actual_sidecar_curl_version')

 global PHASE
 need(os.getpid()==1 and os.geteuid()!=0,'private_pid1')
 need({line.partition(':')[0].strip() for line in Path('/proc/net/dev').read_text().splitlines() if ':' in line}=={'lo'},'loopback_only')
 for m,i in [('uid_map',os.geteuid()),('gid_map',os.getegid())]:
  need(Path('/proc/self',m).read_text().split()==[str(i),str(i),'1'],'one_uid_gid_mapping')
 with tempfile.TemporaryDirectory(prefix='rv-newrepo-release-ui-ci-',dir='/tmp') as td,contextlib.ExitStack() as stack:
  root=Path(td).resolve();bins=root/'bins';bins.mkdir(0o700)
  for parent in [*reversed(bins.parents),bins]:
   if parent==Path('/'):continue
   m=parent.stat();mode=stat.S_IMODE(m.st_mode)
   need(stat.S_ISDIR(m.st_mode) and m.st_uid in (0,os.geteuid()) and (mode&0o022==0 or m.st_uid==0 and mode&0o1000!=0),'supervisor_pin_ancestry')
  for key,name in {'owner':'rv-owner-service','browser':'rv-browser','writer':'rv-rust-collab','reader':'rv-mcp-reader','supervisor':'rv-owner-supervisor','edge':'rv-edge','enroll':'rv-enroll'}.items():
   src=lab.pin_under(binpath/name);dst=bins/key;before=src.stat();pin=lab.sha(src)
   cap=8*1024**2 if key in ('browser','writer','reader') else 64*1024**2
   need(64<=before.st_size<=cap,'release_pin_size_'+key)
   lab.seed.new_file(dst,src.read_bytes());dst.chmod(0o500)
   after=dst.stat()
   need(lab.sha(src)==pin and lab.sha(dst)==pin and after.st_nlink==1 and stat.S_IMODE(after.st_mode)==0o500,'independent_executable_pin')
  app=app.resolve(strict=True)
  need(lab.command('git','-C',app,'rev-parse','HEAD').stdout.decode().strip()=='22d9ffda167a86373f1d55cfdaffe9b46722c77c','public_source_commit')
  need(lab.command('git','-C',app,'status','--porcelain','--untracked-files=all').stdout==b'','public_source_clean')
  need(lab.sha(app/'forge_auth.py')=='18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283','public_source_auth_pin')
  sys.path.insert(0,str(app));import forge_auth
  # Capture only the new synthetic bootstrap password generated by exact
  # seed_registered; never touch login/store code after fixture initialization.
  saved=[];bootstrap=forge_auth.Store.bootstrap
  def capture(self,name,password):
   need(name=='owner' and not saved,'fixture_bootstrap_owner')
   saved.append(password);return bootstrap(self,name,password)
  PHASE='seed'
  forge_auth.Store.bootstrap=capture
  try:st,ctl,store,infos,pw,pw2=lab.init_repos(root,app)
  finally:forge_auth.Store.bootstrap=bootstrap
  need(len(saved)==1,'fixture_password_generated');owner_pw=saved.pop()
  # Match Root::load / copy_lease's existing isolated fixture contract.
  # Never bypass it with production paths or Rust edits.
  need(root.parent==Path('/tmp') and root.name.startswith('rv-newrepo-') and
       st['source']==root/'fixture/original' and st['copy']==root/'fixture/copy' and ctl==root/'control',
       'admitted_isolated_owner_fixture_layout')
  RESULT['owner_fixture_layout_admitted']=True
  PHASE='private_status_volume'
  lab.command('mount','--make-rprivate','/')
  # Bind over /run only within this private mount namespace: no mkdir or
  # writes on the host's /run. The fixture operator writes backing source;
  # the real server sees only the read-only alias.
  runtime=root/'run-source';runtime.mkdir(0o700);rs=runtime/'rattlevcs-release-check';rs.mkdir(0o700);record=rs/'release.status'
  lab.mount(stack,runtime,Path('/run'),synthetic_only)
  checked=None
  if not synthetic_only:
   PHASE='real_sidecar_network_none'
   checked=real_sidecar(binpath,record)
   lab.command('mount','-o','remount,bind,ro','/run')
  PHASE='private_status_volume_ro'
  need(os.statvfs('/run').f_flag & os.ST_RDONLY,'browser_status_mount_ro')
  pub,ca,cert,key=lab.setup_tls(root,stack,None)
  lab.TLS=ssl.create_default_context(cafile=str(ca));lab.TLS.minimum_version=ssl.TLSVersion.TLSv1_3
  authority=f'{lab.SITE}:{pub}';origin=f'https://{authority}'
  opts,lc,lfs_orig=lab.enroll(root,stack,bins,st,ctl,infos,authority)
  spool=root/'spool';spool.mkdir(0o700)
  PHASE='actual_owner_login_and_settings'
  with lab.native(bins,opts,spool) as (proc,events,edge,ident,pid,epid),lab.nginx_tls(root,pub,edge,cert,key),httpx.Client(verify=lab.TLS,trust_env=False,follow_redirects=False,timeout=12) as h, httpx.Client(verify=lab.TLS,trust_env=False,follow_redirects=False,timeout=12) as viewer:
   denied(h,origin,lab.ANCHOR,None)
   owner=login(h,origin,'owner',owner_pw);owner_pw=None
   reader=login(viewer,origin,'qa-anchor-reader',pw2);pw2=None
   # Known authorized repo reader with actual session, not only anonymous.
   rr=viewer.get(origin+'/r/'+lab.ANCHOR,headers=nav(reader))
   need(rr.status_code==200 and CARD not in rr.text,'viewer_repository_access')
   denied(viewer,origin,lab.ANCHOR,reader)
   card,csrf=readcard(h,origin,lab.ANCHOR,owner)
   if not synthetic_only:
    need('Check unavailable.' in card,'actual_sidecar_visible')
    stamp=datetime.datetime.fromtimestamp(checked,datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    need('Last check: '+stamp in card,'actual_sidecar_timestamp_visible')
    need('Update available' not in card,'actual_sidecar_no_false_update')
    record.unlink()
    card,csrf=readcard(h,origin,lab.ANCHOR,owner)
   need(NO_RECENT in card,'absent_status')
   now=int(time.time())
   def check(tag,checked,label,match,installed=VERSION):
    write_status(record,tag,checked,installed)
    card,_=readcard(h,origin,lab.ANCHOR,owner)
    need(match in card,label)
    need('<script>' not in card and 'javascript:' not in card,'status_no_injection')
    if match!= 'Update available':need('Update available' not in card,'no_false_update')
    return card
   card=check(LATEST,now,'stable_new_release','Update available')
   need('Latest stable release: <a href="https://github.com/Dizory/RattleVCS/releases/tag/'+LATEST+'" rel="noreferrer">'+LATEST+'</a>' in card,'stable_fixed_link')
   stamp=datetime.datetime.fromtimestamp(now,datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
   need('Last check: '+stamp in card,'checked_utc')
   check('v0.29.0',now,'old_release_no_update',NO_UPDATE)
   check('v0.30.0',now,'equal_release_no_update',NO_UPDATE)
   check('-',now,'unavailable_check','Check unavailable.')
   check(LATEST,now-172801,'stale_status_no_update',NO_RECENT)
   check(LATEST,now+600,'future_status_no_update',NO_RECENT)
   check(LATEST,now,'mismatched_build_no_update',NO_RECENT,installed='0.29.0')
   check('v0.31.0-rc.1',now,'prerelease_no_update',NO_RECENT)
   check('<script>javascript:fixture</script>',now,'rejected_malicious_status',NO_RECENT)
   record.unlink()
   attack=rs/'probe-target';write_status(attack,LATEST,now);record.symlink_to(attack)
   card,_=readcard(h,origin,lab.ANCHOR,owner);need(NO_RECENT in card,'symlink_status_refused')
   record.unlink()
   # Cross-owner restriction: reader must not see the status even if valid.
   check(LATEST,now,'stable_status_restored','Update available')
   denied(viewer,origin,lab.ANCHOR,reader)
   r=h.post(origin+'/logout',headers=nav(owner,origin),data={'csrf':csrf})
   need(r.status_code==303 and r.headers.get('location')=='/login','session_logout')
   denied(h,origin,lab.ANCHOR,owner)
   RESULT.update(actual_sidecar=not synthetic_only,actual_network_none=not synthetic_only,actual_sidecar_clean_shutdown=not synthetic_only,synthetic_positive_release_fixtures=True,owner_login=True,viewer_denied=True,session_revocation=True,stable_link_utc=True,old_equal=True,absent_unavailable=True,stale_future_mismatch=True,prerelease_injection_symlink=True,status_readonly=True)
  PHASE='cold_original_unchanged'
  lab.wait_leases(st['source'],st['copy'])
  need(lab.seed.logical(st['source'])==st['old'] and lab.seed.logical(st['lfs'])==lfs_orig,'source_untouched')
 return {'status':'PASS','checks':RESULT,'native_browser':True,'raw_http_tls13':True,'chromium':False,'release_network_fetch':False,'physical_arm':False,'docker':False,'live':False}
if __name__=='__main__':
 os.umask(0o077)
 try:
  lab.enable_private_loopback()
  need(len(sys.argv)==3,'two_fixture_paths')
  mode=os.environ.get('RV_RELEASE_UI_MODE','real')
  need(mode in ('real','synthetic-only'),'explicit_fixture_mode')
  print(json.dumps(run(Path(sys.argv[1]),Path(sys.argv[2]),mode=='synthetic-only'),sort_keys=True))
 except Exception as e:
  safe=str(e) if isinstance(e,AssertionError) and re.fullmatch(r'[A-Za-z0-9_]{1,85}',str(e)) else None
  # The R4 shared helper already records only allowlisted event-class
  # counts and integer exit status. Preserve those narrow observations
  # without dumping stderr, process arguments, network data or credentials.
  ev=lab.RESULT.get('supervisor_events')
  if isinstance(ev,dict):
   RESULT['supervisor_events']={k:ev[k] for k in ('LISTEN','EDGE','READY','DONE') if type(ev.get(k)) is int and 0<=ev[k]<=128}
  if 'supervisor_exit_observed' in lab.RESULT:
   rc=lab.RESULT['supervisor_exit_observed']
   if rc is None or type(rc) is int:RESULT['supervisor_exit_observed']=rc
  print(json.dumps({'status':'FAILED','phase':PHASE,'fixture_phase':lab.PHASE,'check':safe,'error_class':type(e).__name__,'checks':RESULT,'live':False},sort_keys=True))
  sys.exit(2)
