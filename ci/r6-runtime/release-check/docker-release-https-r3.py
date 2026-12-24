#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Native packaged sidecar HTTPS proof in a local rootful Docker network=none
namespace. Host TLS helper enters ONLY that net namespace. Host DNS/CA and
sysctls untouched; no registry, external packets or production volume."""
import contextlib,hashlib,http.server,json,os,re,select,signal,socket,ssl,stat,subprocess,sys,tempfile,time
from pathlib import Path
HOST='api.github.com';EXE='/usr/local/bin/rv-release-check';STATUS='/run/rattlevcs-release-check'
DOC='/usr/share/doc/rattlevcs-release-check/NATIVE-RUNTIME-FILES.sha256'
PHASE='entry';RESULT={}
def need(condition,label):
 if not condition:raise AssertionError(label)
def cmd(*args,ok=True,timeout=25):
 r=subprocess.run(list(map(str,args)),capture_output=True,timeout=timeout)
 if ok:need(r.returncode==0,'fixture_tool_'+Path(str(args[0])).name)
 return r
def sha(data):return hashlib.sha256(data).hexdigest()
def info(container):return json.loads(cmd('docker','inspect',container).stdout)[0]
def file(path,data):
 with path.open('xb') as f:f.write(data)
def certificates(root):
 ca,cap=root/'ca.pem',root/'ca.key'
 cmd('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Synthetic Release CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',cap,'-out',ca)
 certs={}
 for alias,hostname in [('correct',HOST),('wrong_host','other.example.invalid')]:
  cert,key,csr,ext=[root/(alias+x) for x in ('.pem','.key','.csr','.ext')]
  file(ext,('subjectAltName=DNS:'+hostname+'\nextendedKeyUsage=serverAuth\n').encode())
  cmd('openssl','req','-new','-newkey','rsa:2048','-nodes','-subj','/CN='+hostname,'-out',csr,'-keyout',key)
  cmd('openssl','x509','-req','-in',csr,'-CA',ca,'-CAkey',cap,'-CAcreateserial','-out',cert,'-days','1','-extfile',ext)
  certs[alias]=(cert,key)
 cert,key=root/'wrongca.pem',root/'wrongca.key'
 cmd('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+HOST,'-addext','subjectAltName=DNS:'+HOST,'-keyout',key,'-out',cert)
 certs['wrong_ca']=(cert,key)
 ca.chmod(0o644)
 return ca,certs
def serve(case,expected_ns,host_ns):
 # This is the only sudo-launched helper, after nsenter --net. Verify
 # actual namespace identity and routes before opening TLS listener.
 actual=os.readlink('/proc/self/ns/net')
 need(actual==expected_ns and actual!=host_ns,'private_container_netns')
 need({x.partition(':')[0].strip() for x in Path('/proc/net/dev').read_text().splitlines() if ':' in x}=={'lo'},'loopback_only')
 for row in Path('/proc/net/route').read_text().splitlines()[1:]:
  a=row.split();need(a[0]=='lo' and a[1]!='00000000','no_external_route')
 for row in Path('/proc/net/ipv6_route').read_text().splitlines():
  a=row.split();need(a[-1]=='lo' and not(a[1]=='00' and not int(a[-2],16)&0x200),'no_external_ipv6_route')
 conf=json.loads((case/'config').read_text());body=(case/'body').read_bytes()
 calls=[];errors=[]
 class Server(http.server.ThreadingHTTPServer):
  allow_reuse_address=True
  daemon_threads=True
 class Handler(http.server.BaseHTTPRequestHandler):
  protocol_version='HTTP/1.1'
  def log_message(self,*_):pass
  def do_GET(self):
   try:
    need(self.request.version()=='TLSv1.3','native_tls13')
    need(self.path=='/repos/Dizory/RattleVCS/releases/latest','fixed_release_url')
    need(self.headers.get_all('Host')==[HOST],'fixed_hostname')
    need(self.headers.get_all('User-Agent')==['RattleVCS-release-check/1'],'fixed_user_agent')
    need(not any(self.headers.get(k) is not None for k in ('Authorization','Proxy-Authorization','Cookie','Referer','X-Rattle-Edge-Key')),'no_user_credentials')
    calls.append(1)
    self.send_response(conf['code']);self.send_header('Content-Type','application/json')
    if conf['location']:self.send_header('Location',conf['location'])
    self.send_header('Content-Length',str(len(body)));self.send_header('Connection','close');self.end_headers();self.wfile.write(body)
   except Exception as e:errors.append(str(e) if isinstance(e,AssertionError) else type(e).__name__)
 server=Server(('127.0.0.1',443),Handler);ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_3
 ctx.load_cert_chain(conf['cert'],conf['key']);server.socket=ctx.wrap_socket(server.socket,server_side=True);server.timeout=.20
 print('READY',flush=True)
 until=time.monotonic()+70
 try:
  while not (case/'stop').exists() and time.monotonic()<until:server.handle_request()
 finally:server.server_close()
 need((case/'stop').is_file(),'explicit_server_stop')
 print(json.dumps({'calls':len(calls),'errors':errors},sort_keys=True),flush=True)

@contextlib.contextmanager
def endpoint(root,label,cert,key,body,code,location,pid,expected_ns,host_ns):
 case=root/label;case.mkdir(mode=0o700)
 file(case/'config',json.dumps({'cert':str(cert),'key':str(key),'code':code,'location':location}).encode())
 file(case/'body',body)
 # Only this helper gains CAP_NET_BIND_SERVICE in an isolated Docker netns.
 p=subprocess.Popen(['sudo','-n','nsenter','--target',str(pid),'--net','--','/usr/bin/python3','-B',str(Path(__file__).resolve()),'--serve',str(case),expected_ns,host_ns],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,start_new_session=True)
 obs={}
 try:
  need(bool(select.select([p.stdout],[],[],8)[0]),'tls_helper_ready_timeout')
  need(p.stdout.readline().strip()=='READY','tls_helper_ready')
  yield obs
 finally:
  (case/'stop').touch()
  try:out,_=p.communicate(timeout=12)
  except subprocess.TimeoutExpired:
   # Exact still-running subprocess group created above, never host process
   # discovery or a broad signal pattern.
   if p.poll() is None:cmd('sudo','-n','kill','-TERM','--','-'+str(p.pid),ok=False)
   try:out,_=p.communicate(timeout=5)
   except subprocess.TimeoutExpired:
    if p.poll() is None:cmd('sudo','-n','kill','-KILL','--','-'+str(p.pid),ok=False)
    out,_=p.communicate(timeout=5)
  need(p.returncode==0,'tls_helper_exit')
  parsed=json.loads(out);need(set(parsed)=={'calls','errors'} and isinstance(parsed['calls'],int) and not parsed['errors'],'tls_helper_contract')
  obs.update(parsed)

def mountopt(src,dst,readonly=True):
 return ['--mount',f'type=bind,src={src},dst={dst}'+(',readonly' if readonly else '')]
def launch(image,mode,ca,status):
 status.mkdir(mode=0o700);cmd('sudo','-n','chown','65532:65532',status)
 args=['docker','run','-d','--pull=never','--network',mode,'--read-only','--cap-drop=ALL','--security-opt=no-new-privileges','--pids-limit=64']
 # Docker generates the synthetic /etc/hosts for the isolated anchor.
 # container:<id> shares its network and generated DNS configuration.
 # Do not place explicit binds on Docker's special /etc/hosts path.
 if mode=='none':args+=['--add-host','api.github.com:127.0.0.1']
 args+=mountopt(ca,'/etc/ssl/certs/ca-certificates.crt')
 args+=mountopt(status,STATUS,False)
 cidfile=status.parent/(status.name+'.cid')
 try:
  r=cmd(*args,'--cidfile',cidfile,image,ok=False)
  cid=cidfile.read_text().strip() if cidfile.exists() else ''
  need(r.returncode==0 and re.fullmatch(r'[a-f0-9]{64}',cid) is not None and r.stdout.decode().strip()==cid,'container_id')
  return cid
 except BaseException:
  if cidfile.exists():
   stale=cidfile.read_text().strip()
   if re.fullmatch(r'[a-f0-9]{64}',stale):cmd('docker','rm','-f',stale,ok=False)
  raise
 finally:
  if cidfile.exists():cidfile.unlink()
def reown(path):
 if path.is_dir():cmd('sudo','-n','chown','-R',f'{os.getuid()}:{os.getgid()}',path)
def remove(cid):
 r=cmd('docker','rm','-f',cid,ok=False)
 need(r.returncode==0,'fixture_container_removed')
def guard(c,image,mode,ca,status,root):
 i=info(c);hc=i['HostConfig']
 need(i['Image']==image and i['Config']['User']=='65532:65532','exact_native_image_nonroot')
 need(hc['ReadonlyRootfs'] is True and hc['NetworkMode']==mode and 'ALL' in hc['CapDrop'],'network_and_rootfs_isolation')
 need(any(x in ('no-new-privileges','no-new-privileges:true') for x in hc['SecurityOpt']),'no_new_privileges')
 need(not hc.get('Privileged') and not hc.get('PortBindings') and not hc.get('CapAdd'),'no_exposed_ports_or_extra_caps')
 mounts={x['Destination']:x for x in i['Mounts']}
 for path,target,w in [(ca,'/etc/ssl/certs/ca-certificates.crt',False),(status,STATUS,True)]:
  need(target in mounts and Path(mounts[target]['Source']).resolve()==path and mounts[target]['RW']==w,'exact_test_mounts')
 need(set(mounts)=={'/etc/ssl/certs/ca-certificates.crt',STATUS},'no_unexpected_user_mounts')
 # Inspect the actual container-generated synthetic host file, and the
 # package's immutable nsswitch. Never change host /etc or DNS.
 hosts=root/('hosts-'+c[:12]);nss=root/('nss-'+c[:12])
 cmd('docker','cp',c+':/etc/hosts',hosts);cmd('docker','cp',c+':/etc/nsswitch.conf',nss)
 addresses={f[0] for line in hosts.read_text().splitlines() if (f:=line.split('#',1)[0].split()) and HOST in f[1:]}
 need(addresses=={'127.0.0.1'},'exact_generated_private_dns')
 need(nss.read_text()=='hosts: files dns\n','packaged_nsswitch')
 hosts.unlink();nss.unlink()
 return i
def record(status,version,expected,pre,container):
 p=status/'release.status';end=time.monotonic()+22
 while time.monotonic()<end:
  need(info(container)['State']['Running'],'daily_loop_running')
  if cmd('sudo','-n','test','-s',p,ok=False).returncode==0:break
  time.sleep(.10)
 raw=cmd('sudo','-n','cat',p).stdout;lines=raw.decode().splitlines()
 need(len(lines)==4 and lines[:2]==['RV-RELEASE-1',version] and lines[3]==(expected or '-'),'native_status_exact')
 stamp=int(lines[2]);need(pre<=stamp<=int(time.time()),'native_status_checked_time')
 mode=cmd('sudo','-n','stat','-c','%a:%u:%g',p).stdout.strip()
 need(mode==b'644:65532:65532','native_status_mode')
 return raw
def run(image,manifest,version):
 global PHASE
 need(re.fullmatch(r'sha256:[a-f0-9]{64}',image) is not None,'exact_image_id')
 need(re.fullmatch(r'v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)',version) is not None,'stable_candidate_version')
 imageinfo=json.loads(cmd('docker','image','inspect',image).stdout)[0]
 need(imageinfo['Id']==image and imageinfo['Config']['User']=='65532:65532' and imageinfo['Config']['Entrypoint']==[EXE],'exact_packaged_sidecar')
 need(not imageinfo['Config'].get('ExposedPorts') and not imageinfo['Config'].get('Volumes'),'image_no_ports_volumes')
 with tempfile.TemporaryDirectory(prefix='rv-docker-release-https-') as td,contextlib.ExitStack() as stack:
  root=Path(td).resolve();ca,certs=certificates(root)
  # Host tmp root is never a runtime mount. CA bind is RO; only synthetic
  # status volume is RW. Docker generates its own /etc/hosts in the anchor.
  PHASE='exact_image_manifest_and_idle_anchor'
  verify=cmd('docker','create','--pull=never','--network=none','--read-only',image).stdout.decode().strip()
  need(re.fullmatch('[a-f0-9]{64}',verify) is not None,'manifest_container_id')
  try:
   copied=root/'runtime.sha256';cmd('docker','cp',verify+':'+DOC,copied)
   need(copied.read_bytes()==manifest.read_bytes(),'packaged_runtime_manifest_exact')
  finally:remove(verify)
  status=root/'idle-status';pre=int(time.time())
  stack.callback(reown,status)
  anchor=launch(image,'none',ca,status);stack.callback(remove,anchor)
  i=guard(anchor,image,'none',ca,status,root)
  # No listener exists yet: first native query must fail closed, then the
  # genuine daily loop stays alive and owns this private network namespace.
  record(status,version,None,pre,anchor)
  pid=i['State']['Pid'];need(pid>1,'anchor_native_pid')
  host_ns=os.readlink('/proc/self/ns/net')
  container_ns=cmd('sudo','-n','readlink',f'/proc/{pid}/ns/net').stdout.decode().strip()
  need(container_ns!=host_ns,'distinct_container_netns')
  def payload(tag,**extra):
   obj=dict(draft=False,prerelease=False,tag_name=tag,html_url='https://github.com/Dizory/RattleVCS/releases/tag/'+tag);obj.update(extra);return json.dumps(obj,separators=(',',':')).encode()
  cases=[
   ('stable_new',payload('v0.31.0'),200,None,'v0.31.0','correct',True),
   ('stable_old',payload('v0.29.0'),200,None,'v0.29.0','correct',True),
   ('stable_equal',payload('v0.30.0'),200,None,'v0.30.0','correct',True),
   ('prerelease',payload('v0.31.0-rc.1',prerelease=True),200,None,None,'correct',True),
   ('draft',payload('v0.31.0',draft=True),200,None,None,'correct',False),
   ('not_found',payload('v0.31.0'),404,None,None,'correct',True),
   ('malformed',b'{"draft":false',200,None,None,'correct',True),
   ('untrusted_release_url',payload('v0.31.0',html_url='https://other.invalid/release'),200,None,None,'correct',False),
   ('redirect',payload('v0.31.0'),302,'https://other.invalid/metadata',None,'correct',False),
   ('wrong_host',payload('v0.31.0'),200,None,None,'wrong_host',False),
   ('wrong_ca',payload('v0.31.0'),200,None,None,'wrong_ca',False)]
  need(version=='0.30.0','test_candidate_version_contract')
  for label,body,code,location,expected,tls,daily in cases:
   PHASE=label
   need(info(anchor)['State']['Running'] and info(anchor)['State']['Pid']==pid,'same_idle_anchor_namespace')
   with endpoint(root,label,*certs[tls],body,code,location,pid,container_ns,host_ns) as observed:
    r=cmd('docker','exec','--user','65532:65532',anchor,EXE,'--query',ok=False,timeout=20)
    need(r.returncode==(0 if expected else 1),'query_exit_'+str(r.returncode))
    need(r.stdout==(expected.encode() if expected else b'') and not r.stderr,'query_exact_tag_no_diagnostics')
    if daily:
     daily_status=root/(label+'-status');pre=int(time.time())
     mode='container:'+anchor
     with contextlib.ExitStack() as one:
      one.callback(reown,daily_status)
      c=launch(image,mode,ca,daily_status);one.callback(remove,c)
      j=guard(c,image,mode,ca,daily_status,root)
      need(cmd('sudo','-n','readlink',f"/proc/{j['State']['Pid']}/ns/net").stdout.decode().strip()==container_ns,'same_private_netns')
      raw=record(daily_status,version,expected,pre,c);time.sleep(1.25)
      need(info(c)['State']['Running'] and cmd('sudo','-n','cat',daily_status/'release.status').stdout==raw,'no_immediate_daily_repeat')
      cmd('docker','stop','--time','5',c);need(info(c)['State']['ExitCode']==0,'native_daily_sigterm')
   want=(1+int(daily)) if tls=='correct' else 0
   need(observed['calls']==want,'exact_https_request_count')
   RESULT[label]={'query_success':expected is not None,'native_https_requests':want,'native_status_sigterm':daily}
  cmd('docker','stop','--time','5',anchor);need(info(anchor)['State']['ExitCode']==0,'idle_anchor_sigterm')

 return {'status':'PASS','checks':RESULT,'native_packaged_sidecar':True,'tls13_synthetic_fixed_hostname_ca':True,'packaged_manifest_sha256':sha(manifest.read_bytes()),'native_container_uid':65532,'network_none':True,'real_github':False,'external_network':False,'daily_86400_waited':False,'live':False}
if __name__=='__main__':
 os.umask(0o077)
 def cancelled(_sig,_frame):raise RuntimeError('fixture_interrupted')
 if not (len(sys.argv)==5 and sys.argv[1]=='--serve'):
  signal.signal(signal.SIGTERM,cancelled);signal.signal(signal.SIGINT,cancelled)
 try:
  if len(sys.argv)==5 and sys.argv[1]=='--serve':serve(Path(sys.argv[2]),sys.argv[3],sys.argv[4])
  else:print(json.dumps(run(sys.argv[1],Path(sys.argv[2]).resolve(strict=True),sys.argv[3]),sort_keys=True))
 except Exception as e:
  safe=str(e) if isinstance(e,AssertionError) and re.fullmatch(r'[A-Za-z0-9_]{1,85}',str(e)) else None
  print(json.dumps({'status':'FAILED','phase':PHASE,'check':safe,'error_class':type(e).__name__,'checks':RESULT,'live':False},sort_keys=True));sys.exit(2)
