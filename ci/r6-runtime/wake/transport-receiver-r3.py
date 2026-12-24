#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Real Rust signer/transport -> TLS front -> real local receiver -> native harness.
The API below is a synthetic strict mock: no real owner/custody or delivery DB claimed."""
import hashlib, http.client, http.server, json, os, secrets, ssl, subprocess, sys, tempfile, threading, time
from pathlib import Path
assert os.geteuid()!=0
assert Path('/proc/self/uid_map').read_text().split()[-1]=='1'
assert {x.split(':')[0].strip() for x in Path('/proc/net/dev').read_text().splitlines() if ':' in x}=={'lo'}
probe,receiver,harness=map(lambda p:Path(p).resolve(strict=True),sys.argv[1:])
def run(*args, **kw):return subprocess.run(args,check=True,timeout=10,capture_output=True,**kw)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def private(p,b):p.write_bytes(b);p.chmod(0o600)
def pack(p,*v):private(p,('\n'.join(v)+'\n').encode())
def reply(h,code,body=None):
 b=b'' if body is None else json.dumps(body,separators=(',',':')).encode()
 h.send_response(code);h.send_header('Content-Length',str(len(b)));h.send_header('Connection','close')
 if body is not None:h.send_header('Content-Type','application/json')
 h.end_headers();h.wfile.write(b)
os.umask(0o077)
with tempfile.TemporaryDirectory(prefix='rv-wake-ci-') as td:
 root=Path(td).resolve();key=secrets.token_urlsafe(32);agent=secrets.token_urlsafe(16);token='rva_api_'+secrets.token_urlsafe(32);edge=secrets.token_hex(32);lease=secrets.token_hex(16)
 eid='a'*32;kind='discussion.topic.created';ent='topic:1';slug='sample'
 private(root/'sign',key.encode())
 state={'claim':0,'finish':0,'ready':False}
 class Api(http.server.BaseHTTPRequestHandler):
  protocol_version='HTTP/1.1'
  def log_message(self,*_):pass
  def do_POST(self):
   assert self.headers['Authorization']=='Bearer '+token and self.headers['X-Rattle-Edge-Key']==edge
   p=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
   assert p['agent_id']==agent
   if self.path=='/repos/sample/api/v1/wake/claim':
    state['claim']+=1
    assert p=={'agent_id':agent,'lease_seconds':30}
    job=None if not state['ready'] or state['finish'] else {'job_id':1,'lease_token':lease,'lease_until':int(time.time())+30,'attempt':1,'wake':{'slug':slug,'kind':kind,'entity':ent,'event_id':eid}}
    reply(self,200,{'job':job})
   elif self.path=='/repos/sample/api/v1/wake/finish':
    assert p=={'agent_id':agent,'job_id':1,'lease_token':lease,'outcome':'completed'} and state['finish']==0
    state['finish']+=1;reply(self,200,{'state':'completed'})
   else:reply(self,404)
 api=http.server.HTTPServer(('127.0.0.1',0),Api)
 threading.Thread(target=api.serve_forever,daemon=True).start()
 rc=root/'receiver';rc.mkdir(mode=0o700)
 for n in ('acks','pending'): (rc/n).mkdir(mode=0o700)
 for name,k in [('topic-grant',kind),('reply-grant','discussion.reply.created')]:
  p=rc/name;p.mkdir(mode=0o700);(p/'receipts').mkdir(mode=0o700)
  pack(p/'grant','RV_GRANT1',secrets.token_hex(16),slug,agent,'local-synthetic',k,'metadata-receipt')
 worker=rc/'harness-native';worker.write_bytes(harness.read_bytes());worker.chmod(0o500)
 pack(rc/'receiver.conf','RV_LOCAL_RECEIVER1',slug,agent,token,edge,key,'owner.example.invalid:8443',str(api.server_port),str(worker),sha(worker))
 cert=root/'ca.pem';tlskey=root/'cert-key.pem'
 for name,cn in [('ca','fixture-webhook.invalid'),('wrong','wrong.invalid')]:
  run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+cn,'-addext','subjectAltName=DNS:'+cn,'-keyout',root/(name+'-key.pem'),'-out',root/(name+'.pem'))
 tlskey=root/'ca-key.pem'
 with subprocess.Popen([receiver,'--fixture-receiver-v1',rc,'5'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True) as rx:
  try:
   import select
   assert select.select([rx.stdout],[],[],5)[0]
   line=rx.stdout.readline().strip();assert line.startswith('READY ');port=int(line.split()[1])
   seen=[]
   class Front(http.server.BaseHTTPRequestHandler):
    def log_message(self,*_):pass
    def do_POST(self):
     assert self.path=='/sink' and self.request.version()=='TLSv1.3'
     b=self.rfile.read(int(self.headers['Content-Length']));seen.append(b)
     h={k:self.headers[k] for k in ('Content-Type','X-Rattle-Event-Id','X-Rattle-Timestamp','X-Rattle-Signature')}
     c=http.client.HTTPConnection('127.0.0.1',port,timeout=7)
     try:c.request('POST','/sink',b,headers=dict(h,Host='127.0.0.1'));r=c.getresponse();r.read();reply(self,r.status)
     finally:c.close()
   front=http.server.HTTPServer(('127.0.0.1',0),Front);tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.minimum_version=ssl.TLSVersion.TLSv1_3;tls.load_cert_chain(cert,tlskey);front.socket=tls.wrap_socket(front.socket,server_side=True)
   threading.Thread(target=front.serve_forever,daemon=True).start()
   def pulse(mode,ca=cert):return int(run(probe,ca,str(front.server_port),root/'sign',mode).stdout)
   def check(label,code,claims,finished,mode='valid',ca=cert):
    actual=pulse(mode,ca)
    observed=(actual,state['claim'],state['finish'])
    expected=(code,claims,finished)
    assert observed==expected,(label,observed,expected)
    print(label,actual,claims,finished,flush=True)
   try:
    check('wrong_ca',0,0,0,ca=root/'wrong.pem');assert not seen
    check('revoked',-1,0,0,mode='revoked');assert not seen
    check('forged',403,0,0,mode='forged')
    check('noncanonical_signed',403,0,0,mode='noncanonical')
    check('empty_queue',503,1,0)
    state['ready']=True
    check('ready_queue',204,2,1)
    ack=rc/'acks'/eid;receipt=rc/'topic-grant'/'receipts'/eid
    before=(sha(ack),sha(receipt))
    check('replay',204,2,1)
    assert before==(sha(ack),sha(receipt)) and len(seen)==5
    assert seen[0]==seen[2]==seen[3]==seen[4] and seen[1]!=seen[0]
    assert json.loads(seen[1])==json.loads(seen[0])
    assert len(list((rc/'acks').iterdir()))==len(list((receipt.parent).iterdir()))==1
    assert rx.wait(timeout=5)==0
   finally:front.shutdown();front.server_close()
  finally:
   if rx.poll() is None:rx.kill();rx.wait()
 api.shutdown();api.server_close()
print(json.dumps({'status':'PASS','real_native_signer_tls_receiver_harness':True,'mock_owner_api':True,'actual_owner_delivery_db':False,'tls_1_3':True,'wrong_ca_rejected':True,'revoked_send_denied':True,'forged_rejected':True,'signed_noncanonical_rejected':True,'retry_503_to_204':True,'one_receipt_ack':True,'replay_no_api_calls':True}))
