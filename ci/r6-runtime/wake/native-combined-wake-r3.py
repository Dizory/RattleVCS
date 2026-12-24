#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Two independently registered repos on the real merged owner, exact native
webhook worker -> TLS1.3 -> native receiver -> actual scoped Wake API + harness.
Synthetic local target only. No mock API, no fabricated leases, no provider.
"""
import asyncio,contextlib,hashlib,hmac,http.client,http.server,json,os,re,secrets,socket,ssl,stat,subprocess,sys,tempfile,threading,time
from pathlib import Path
from importlib.metadata import version
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'mcp'))
import native_combined_mcp25_r4 as m
KIND=('discussion.topic.created','discussion.reply.created')
HOST='owner.example.invalid:8443'
PHASE='entry';RESULT={}
def need(condition,label):
 if not condition:raise AssertionError(label)
def make(path):path.mkdir(mode=0o700);return path
def file(path,data):
 m.seed.new_file(path,data)
def packed(path,*v):file(path,('\n'.join(v)+'\n').encode())
def jfile(path,value):file(path,json.dumps(value,separators=(',',':')).encode())
def ready(fn,label,seconds=25):
 stop=time.monotonic()+seconds
 while time.monotonic()<stop:
  if fn():return
  time.sleep(.10)
 raise AssertionError(label)
@contextlib.contextmanager
def receiver(binpath,rc):
 p=subprocess.Popen([*m.DROP,binpath,'--fixture-receiver-v1',rc,'16'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,env={'PATH':os.environ['PATH']})
 try:
  import select
  need(bool(select.select([p.stdout],[],[],8)[0]),'receiver_ready_timeout')
  line=p.stdout.readline().strip();need(re.fullmatch(r'READY [0-9]{1,5}',line) is not None,'receiver_ready')
  yield p,int(line.split()[1])
 finally:
  if p.poll() is None:p.terminate()
  try:p.wait(timeout=5)
  except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)

@contextlib.contextmanager
def tls_forward(front,cert,tlskey,backend,sign,slug,refuse_once):
 # This test front verifies TLS origin and records only bounded synthetic
 # metadata. It can refuse the first delivery; it never implements Wake API.
 seen=[];problems=[]
 class Server(http.server.HTTPServer):
  allow_reuse_address=True
 class Handler(http.server.BaseHTTPRequestHandler):
  protocol_version='HTTP/1.1'
  def log_message(self,*_):pass
  def do_POST(self):
   code=503
   try:
    need(self.path=='/sink' and self.request.version()=='TLSv1.3','native_tls13')
    need(self.headers.get_all('Host')==[f'fixture-webhook.invalid:{front}'],'fixed_webhook_host')
    need(self.headers.get_all('Content-Type')==['application/json'],'metadata_content_type')
    n=int(self.headers['Content-Length']);need(0<n<=1024,'metadata_bound')
    b=self.rfile.read(n);obj=json.loads(b)
    need(list(obj)==['entity','event_id','kind','slug'] and obj['slug']==slug and obj['kind'] in KIND,'canonical_repo_metadata')
    need(re.fullmatch('[a-f0-9]{32}',obj['event_id']) is not None,'event_id_format')
    need(self.headers['X-Rattle-Event-Id']==obj['event_id'],'same_event_header')
    stamp=self.headers['X-Rattle-Timestamp'];need(abs(int(stamp)-int(time.time()))<=120,'signed_timestamp')
    sig='v1='+hmac.new(sign.encode(),stamp.encode()+b'.'+b,hashlib.sha256).hexdigest()
    need(hmac.compare_digest(sig,self.headers['X-Rattle-Signature']),'real_sender_signature')
    if refuse_once and not seen:code=503
    else:
     headers={k:self.headers[k] for k in ('Content-Type','X-Rattle-Event-Id','X-Rattle-Timestamp','X-Rattle-Signature')}
     c=http.client.HTTPConnection('127.0.0.1',backend,timeout=12)
     try:c.request('POST','/sink',b,headers=dict(headers,Host='127.0.0.1'));r=c.getresponse();r.read();code=r.status
     finally:c.close()
    seen.append((obj['event_id'],obj['kind'],code,b))
   except Exception as e:
    problems.append(str(e) if isinstance(e,AssertionError) else type(e).__name__)
   self.send_response(code);self.send_header('Content-Length','0');self.send_header('Connection','close');self.end_headers()
 server=Server(('127.0.0.1',front),Handler)
 ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(cert,tlskey)
 server.socket=ctx.wrap_socket(server.socket,server_side=True)
 thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
 try:yield seen,problems
 finally:server.shutdown();server.server_close();thread.join(timeout=3)

def run(binpath,app):
 global PHASE
 need(os.getpid()==1 and os.geteuid()!=0,'private_pid1')
 need({x.partition(':')[0].strip() for x in Path('/proc/net/dev').read_text().splitlines() if ':' in x}=={'lo'},'loopback_only')
 for n,ident in [('uid_map',os.geteuid()),('gid_map',os.getegid())]:
  need(Path('/proc/self',n).read_text().split()==[str(ident),str(ident),'1'],'one_uid_gid')
 need(version('mcp')=='1.29.0','official_sdk_version')
 m.SITE='owner.example.invalid'
 with tempfile.TemporaryDirectory(prefix='rv-newrepo-native-wake-ci-',dir='/tmp') as td,contextlib.ExitStack() as stack:
  root=Path(td).resolve();bins=make(root/'bins')
  for key,name in {'owner':'rv-owner-service','browser':'rv-browser','writer':'rv-rust-collab','reader':'rv-mcp-reader','supervisor':'rv-owner-supervisor','edge':'rv-edge','enroll':'rv-enroll','sender':'rv-webhook-event-next','receiver':'rv-local-wake-receiver','harness':'rv-harness-receipt'}.items():
   src=m.pin_under(binpath/name);dst=bins/key;cap=64*1024**2 if key in ('owner','supervisor','edge') else 8*1024**2
   need(64<=src.stat().st_size<=cap,'release_pin_size_'+key)
   pin=m.sha(src);file(dst,src.read_bytes());dst.chmod(0o500)
   need(m.sha(dst)==pin and m.sha(src)==pin and dst.stat().st_nlink==1 and stat.S_IMODE(dst.stat().st_mode)==0o500,'release_pin_exact')
  app=app.resolve(strict=True)
  need(m.command('git','-C',app,'rev-parse','HEAD').stdout.decode().strip()=='22d9ffda167a86373f1d55cfdaffe9b46722c77c','public_source_commit')
  need(m.command('git','-C',app,'status','--porcelain','--untracked-files=all').stdout==b'','public_source_clean')
  need(m.sha(app/'forge_auth.py')=='18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283','public_source_auth_pin')
  sys.path.insert(0,str(app));import forge_agent_identity,forge_events,forge_webhooks
  PHASE='seed_native_roster';st,ctl,store,infos,_,_=m.init_repos(root,app);actor=st['session']
  # Mirror exact dynamic_admission.rs synthetic path contract, never turn
  # off the production custody guard. This was the concrete R7 mismatch.
  need(root.parent==Path('/tmp') and root.name.startswith('rv-newrepo-') and st['source']==root/'fixture/original' and st['copy']==root/'fixture/copy' and ctl==root/'control','exact_named_custody_fixture_layout')
  RESULT['named_custody_fixture_layout']=True
  m.command('mount','--make-rprivate','/')
  # Receiver's operator-only contract fixes HOST to owner.example.invalid:8443.
  # In this fresh namespace reserve that address, no host port is exposed.
  _,ca,cert,key=m.setup_tls(root,stack,None);pub=8443
  with socket.socket() as reserve:reserve.bind(('127.0.0.1',pub))
  m.TLS=ssl.create_default_context(cafile=str(ca));m.TLS.minimum_version=ssl.TLSVersion.TLSv1_3
  origin='https://'+HOST
  opts,lc,lfs_orig=m.enroll(root,stack,bins,st,ctl,infos,HOST)
  edge=(ctl/'.rv-edge-key').read_text().strip();need(re.fullmatch('[a-f0-9]{64}',edge) is not None,'edge_key_shape')
  ht=make(root/'hooks');owners={}
  PHASE='enroll_native_hook_roster'
  for slug in m.SLUGS:
   trust=make(ht/slug);file(trust/'.rv-edge-key',(edge+'\n').encode())
   m.command(*m.DROP,bins/'enroll','rw',root/'ro',root/'rw',trust,slug,env={'PATH':os.environ['PATH']})
   master=secrets.token_bytes(32);file(trust/'.rv-webhook-lab-seed',master)
   tls=make(root/('tls-'+slug));scert=tls/'receiver-ca.pem';skey=tls/'receiver-key.pem'
   m.command('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=fixture-webhook.invalid','-addext','subjectAltName=DNS:fixture-webhook.invalid','-keyout',skey,'-out',scert)
   port=m.port();need(port!=8443 and all(x['front']!=port for x in owners.values()),'unique_local_sink_port')
   file(trust/'.rv-webhook-lab-ca',scert.read_bytes());packed(trust/'.rv-webhook-lab-port',str(port))
   rc=make(root/('receiver-'+slug));make(rc/'acks');make(rc/'pending')
   base={'session':actor[0],'csrf':actor[1]}
   jfile(trust/'.rv-live-register',dict(base,op='register',target='fixture-sink',events=','.join(KIND)))
   with store._connection(write=True) as db:
    t=forge_agent_identity.issue(db,actor=actor,audience='forge-api',slug=slug,scopes=['wake.consume'],label='Synthetic isolated Wake receiver')
    agent,token=t.principal.credential_id,t.take_token()
    forge_events.subscribe(db,slug=slug,actor=actor,agent_id=agent,audience='forge-api',kinds=list(KIND))
   owners[slug]=dict(trust=trust,master=master,cert=scert,key=skey,front=port,rc=rc,base=base,agent=agent,token=token)
  hook_args=['--local-hook-roster',ht,'--local-hook-program',bins/'sender','--local-hook-sha',m.sha(bins/'sender')]
  reg=[*m.DROP,bins/'owner',*opts,'--port',str(m.port()),'--requests','64',*hook_args,'--local-hook-register','1']
  def registration_census():
   with store._connection() as db:
    return [db.execute('SELECT COUNT(*) FROM forge_webhooks WHERE slug=?',(slug,)).fetchone()[0] for slug in m.SLUGS]
  need(registration_census()==[0,0],'fresh_hook_census')
  PHASE='unknown_roster_enrollment_denial'
  bad=m.command(*reg,'--local-hook-member','not-registered',ok=False,env={'PATH':os.environ['PATH']})
  RESULT['unknown_member_refused']={'exit':bad.returncode,'fixed_owner_refusal':bad.stderr.strip()==b'Registered owner service refused or became unavailable.','hook_census':registration_census()}
  need(bad.returncode!=0 and not bad.stdout and registration_census()==[0,0],'unknown_roster_enrollment_denied')
  PHASE='actual_native_hook_registration'
  RESULT['registration']={}
  for slug,o in owners.items():
   label='anchor' if slug==m.ANCHOR else 'sibling'
   PHASE='native_hook_registration_'+label
   r=m.command(*reg,'--local-hook-member',slug,ok=False,env={'PATH':os.environ['PATH']})
   line=r.stdout.decode('ascii','replace').strip()
   shape=re.fullmatch(r'HOOK_REGISTERED [a-f0-9]{32}',line) is not None
   RESULT['registration'][label]={'exit':r.returncode,'fixed_owner_refusal':r.stderr.strip()==b'Registered owner service refused or became unavailable.','registered_line_shape':shape,'hook_census':registration_census()}
   need(r.returncode==0 and shape,'native_hook_registered_'+label)
   hook=line.split()[1];o['hook']=hook
   with store._connection() as db:
    row=db.execute('SELECT binding,key_salt,generation,slug FROM forge_webhooks WHERE hook_id=?',(hook,)).fetchone()
    need(row is not None and row[2:]==(1,slug),'exact_registration_scope')
   sign=forge_webhooks.SigningKey(o['master']).derive(row[0],hook,row[2],row[1]);o['sign']=sign
   jfile(o['trust']/'.rv-live-hook',dict(o['base'],op='stage',hook=hook))
   for name,k in zip(('topic-grant','reply-grant'),KIND):
    g=make(o['rc']/name);make(g/'receipts')
    packed(g/'grant','RV_GRANT1',secrets.token_hex(16),slug,o['agent'],'local-synthetic',k,'metadata-receipt')
   worker=o['rc']/'harness-native';file(worker,(bins/'harness').read_bytes());worker.chmod(0o500)
   need(m.sha(worker)==m.sha(bins/'harness'),'harness_copy_pin')
   o['worker']=worker
  need(len({o['hook'] for o in owners.values()})==2,'independent_native_hooks')
  spool=make(root/'spool')
  PHASE='actual_combined_owner_and_sender_start'
  with m.native(bins,[*opts,*hook_args,'--local-hook-register','0'],spool) as (proc,ev,edgeport,ident,pid,epid),m.nginx_tls(root,pub,edgeport,cert,key),contextlib.ExitStack() as running:
   line=ev.wait(lambda s:s.startswith('LISTEN 127.0.0.1:'),5)
   ownerport=int(line.rsplit(':',1)[1]);need(ownerport>1024,'private_owner_port')
   for slug,o in owners.items():
    packed(o['rc']/'receiver.conf','RV_LOCAL_RECEIVER1',slug,o['agent'],o['token'],edge,o['sign'],HOST,str(ownerport),str(o['worker']),m.sha(o['worker']))
    rx,port=running.enter_context(receiver(bins/'receiver',o['rc']))
    o['rx']=rx;o['seen'],o['errors']=running.enter_context(tls_forward(o['front'],o['cert'],o['key'],port,o['sign'],slug,slug==m.ANCHOR))
   sibling=infos[m.SIBLING]
   m.git(sibling['work'],'push','-q',m.tls_url(origin,m.SIBLING),'HEAD:main',secret=sibling['auth_write'],ca=ca)
   need(m.seed.git(sibling['repo'],'rev-parse','main')==sibling['base'],'sibling_native_birth')
   for slug,o in owners.items():
    PHASE='native_signed_wake_'+slug
    other=next(x for x in owners if x!=slug)
    toks=infos[slug]['tokens'];foreign=infos[other]['tokens']['discussion'][1]
    need(m.status(origin+'/repos/'+slug+'/mcp',foreign)==401,'foreign_repo_sdk_denied')
    matrix=m.Matrix(m.tls_url(origin,slug),'',toks,slug)
    async def create(s):
     await matrix.pos(s,'discussion','discussion_create',{'category_number':1,'title':'Synthetic local topic','body':'Private fixture text'},lambda x:x.get('number')==1)
    asyncio.run(matrix.with_session('discussion','discussion',create))
    def committed(count):
     need(proc.poll() is None and o['rx'].poll() is None and not o['errors'],'native_pipeline_alive')
     with store._connection() as db:
      rows=db.execute('SELECT event_id,state,attempts FROM forge_webhook_deliveries WHERE hook_id=?',(o['hook'],)).fetchall()
     return len(rows)==count and all(x[1]=='delivered' for x in rows) and {e.name for e in (o['rc']/'acks').iterdir()}=={x[0] for x in rows}
    ready(lambda:committed(1),'topic_delivery_not_completed',40)
    async def reply(s):
     await matrix.pos(s,'discussion.peer','discussion_reply',{'number':1,'body':'Private fixture answer','parent_number':None},lambda x:x.get('number')==1)
    asyncio.run(matrix.with_session('discussion.peer','discussion',reply))
    ready(lambda:committed(2),'reply_delivery_not_completed',35)
   PHASE='actual_durable_delivery_and_wake_census'
   with store._connection() as db:
    need(db.execute('PRAGMA integrity_check').fetchone()==('ok',),'schema6_integrity')
    for slug,o in owners.items():
     events=db.execute("SELECT event_id,kind,entity FROM forge_events WHERE slug=? AND kind IN (?,?) ORDER BY sequence",(slug,*KIND)).fetchall()
     need(len(events)==2 and tuple(x[1] for x in events)==KIND,'real_event_order')
     actual=db.execute('SELECT event_id,state,attempts,generation FROM forge_webhook_deliveries WHERE hook_id=?',(o['hook'],)).fetchall()
     attempts=(2,1) if slug==m.ANCHOR else (1,1)
     need(set(actual)=={(e,'delivered',a,1) for (e,_,_),a in zip(events,attempts)},'actual_sender_retry_and_delivered')
     jobs=db.execute("SELECT event_id,slug,state,attempts FROM forge_wake_jobs WHERE agent_id=?",(o['agent'],)).fetchall()
     need(set(jobs)=={(e,slug,'completed',1) for e,_,_ in events},'actual_receiver_claim_finish_once')
     counts={e:[x[2] for x in o['seen'] if x[0]==e] for e,_,_ in events}
     need(counts=={events[0][0]:([503,204] if slug==m.ANCHOR else [204]),events[1][0]:[204]},'actual_tls_response_history')
     for (eid,k,ent),folder in zip(events,('topic-grant','reply-grant')):
      receipt=(o['rc']/folder/'receipts'/eid).read_bytes()
      need((o['rc']/'acks'/eid).is_file() and slug.encode() in receipt and k.encode() in receipt and ent.encode() in receipt,'native_harness_receipt')
      need(all(x not in receipt for x in [o['token'].encode(),o['sign'].encode(),b'Private fixture',b'Synthetic local topic']),'metadata_only_receipt')
      need(len({x[3] for x in o['seen'] if x[0]==eid})==1,'retry_identical_pulse_bytes')
     RESULT['anchor' if slug==m.ANCHOR else 'sibling']={'delivered':2,'actual_wake_completed_once':2,'sender_attempts':list(attempts),'tls_signature_verified':True}
    need(db.execute('SELECT COUNT(*) FROM forge_wake_jobs j JOIN forge_events e ON j.slug=e.slug AND j.event_id=e.event_id WHERE j.agent_id=e.origin_agent').fetchone()==(0,),'no_self_origin')
  PHASE='cold_original_unchanged'
  m.wait_leases(st['source'],st['copy'])
  need(m.seed.logical(st['source'])==st['old'] and m.seed.logical(st['lfs'])==lfs_orig,'original_untouched')
 return {'status':'PASS','checks':RESULT,'native_combined_owner':True,'native_queued_sender':True,'native_receiver_harness':True,'mock_owner_api':False,'real_scoped_claim_finish':True,'official_sdk':version('mcp'),'local_tls13':True,'production':False,'live':False,'external_provider':False,'physical_arm':False,'docker':False}
if __name__=='__main__':
 os.umask(0o077)
 try:
  m.enable_private_loopback()
  print(json.dumps(run(Path(sys.argv[1]),Path(sys.argv[2])),sort_keys=True))
 except Exception as exc:
  safe=str(exc) if isinstance(exc,AssertionError) and re.fullmatch(r'[A-Za-z0-9_]{1,85}',str(exc)) else None
  print(json.dumps({'status':'FAILED','phase':PHASE,'fixture_phase':m.PHASE,'check':safe,'error_class':type(exc).__name__,'checks':RESULT,'live':False},sort_keys=True))
  sys.exit(2)
