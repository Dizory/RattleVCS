"""Reproducible bounded loopback benchmark; not a public performance or denial-of-service test.
Each invocation runs one synthetic working repo. 'direct' tests backend without Nginx
and optionally enlarges only stock Git's outgoing HTTP buffer to supply Content-Length.
'edge' runs a disposable real Nginx listener buffering stock Git requests.
"""
import argparse, contextlib, json, os, random, resource, shutil, socket, subprocess
import sys, tempfile, time
from pathlib import Path
from unittest.mock import patch

def run():
 p=argparse.ArgumentParser()
 p.add_argument('--app',type=Path,required=True,help='dedicated app+native or QEMU wrappers')
 p.add_argument('--mode',choices=['direct','edge'],default='direct')
 p.add_argument('--nginx',type=Path)
 p.add_argument('--bytes',type=int,required=True)
 p.add_argument('--files',type=int,default=1)
 p.add_argument('--buffer',action='store_true',help='stock client sends fixed-length body')
 a=p.parse_args()
 if not 0<=a.bytes<=18*1024*1024 or not 1<=a.files<=96:raise SystemExit('Test fixture limits')
 sys.path.insert(0,str(a.app.resolve()))
 import forge_git
 from test_forge_branches import serve
 from urllib.parse import urlsplit
 def cmd(cwd,*args):
  env={k:v for k,v in os.environ.items() if not k.startswith(('GIT_','CURL_')) and k.upper() not in ('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY')}
  env.update(GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull,GIT_TERMINAL_PROMPT='0')
  c=['git']
  if a.buffer:c+=['-c','http.postBuffer=20000000']
  return subprocess.run(c+list(args),cwd=cwd,env=env,capture_output=True,timeout=100)
 @contextlib.contextmanager
 def edge(directory,url):
  if a.mode=='direct':yield url;return
  if not a.nginx:raise SystemExit('For edge specify --nginx')
  upstream=urlsplit(url)
  with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
  # Exercise the released Forge /git/ proxy directive, including its protocol
  # and buffering choices, without accessing an actual deployment.
  actual=(a.app/'nginx-forge.conf').read_text().split('location ^~ /git/ {',1)[1].split('}',1)[0].replace('http://127.0.0.1:8083',f'http://127.0.0.1:{upstream.port}')
  cfg='pid '+str(directory/'nginx.pid')+'; error_log stderr error; events {} http { access_log off; client_body_temp_path '+str(directory/'body')+'; proxy_temp_path '+str(directory/'proxy')+'; fastcgi_temp_path '+str(directory/'fast')+'; scgi_temp_path '+str(directory/'scgi')+'; uwsgi_temp_path '+str(directory/'uwsgi')+'; server { listen 127.0.0.1:'+str(port)+'; location / {'+actual+'} } }'
  (directory/'nginx.conf').write_text(cfg)
  proc=subprocess.Popen([str(a.nginx.resolve()),'-p',str(directory),' -c'.strip(),str(directory/'nginx.conf'),'-g','daemon off;'],stderr=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
  try:
   for _ in range(50):
    try:
     with socket.create_connection(('127.0.0.1',port),timeout=.1):break
    except OSError:
     if proc.poll() is not None:raise RuntimeError('Fixture Nginx failed')
     time.sleep(.04)
   yield f'http://127.0.0.1:{port}'+upstream.path
  finally:proc.terminate();proc.wait(8)
 counters={'calls':0,'input_bytes':0,'output_bytes':0,'seconds':0.0};calls=forge_git.receive_pack.ReceivePack._native
 def metered(self,exe,args,data,cap,deadline):
  t=time.monotonic();counters['calls']+=1;counters['input_bytes']+=len(data)
  try:
   result=calls(self,exe,args,data,cap,deadline);counters['output_bytes']+=len(result);return result
  finally:counters['seconds']+=time.monotonic()-t
 with tempfile.TemporaryDirectory(prefix='rattle-local-scale-') as name,patch.object(forge_git.receive_pack.ReceivePack,'_native',metered):
  base=Path(name);root=base/'forge';root.mkdir(0o700);repo=forge_git.create(root,'project')
  src=base/'src';src.mkdir();cmd(src,'init','-q','-b','main').check_returncode()
  rng=random.Random(7410)
  for n in range(a.files):
   (src/f'fixture-{n:03}.bin').write_bytes(rng.randbytes(a.bytes//a.files+(n<a.bytes%a.files)))
  cmd(src,'add','.').check_returncode()
  cmd(src,'-c','user.name=Bench','-c','user.email=bench@example.invalid','commit','-qm','Synthetic scale fixture').check_returncode()
  with serve(root) as (local,_),edge(base,local) as url:
   t=time.monotonic();out=cmd(src,'push',url,'main');push=round(time.monotonic()-t,3)
   snap=dict(counters);tip=repo/'refs/heads/main';ok=out.returncode==0
   if ok:
    t=time.monotonic();cmd(base,'clone','-q',url,'clone').check_returncode();clone=round(time.monotonic()-t,3)
    cmd(base/'clone','fsck','--strict').check_returncode();assert cmd(base/'clone','rev-parse','HEAD').stdout==cmd(src,'rev-parse','HEAD').stdout
   else:clone=None;assert not tip.exists()
   reason=out.stderr.decode('utf-8','replace')
   reason=next((x for x in ('HTTP 400','HTTP 413','native validation unavailable','graph budget exceeded','native validation refused','receive work limit','graph work limit','exceeds','unpack','failed') if x in reason),'ok' if ok else 'refused')
   print(json.dumps(dict(mode=a.mode,buffer=a.buffer,bytes=a.bytes,files=a.files,push_ok=ok,reason=reason,push_seconds=push,clone_seconds=clone,native_calls_push=snap['calls'],native_seconds_push=round(snap['seconds'],3),native_input_push=snap['input_bytes'],native_output_push=snap['output_bytes'],python_maxrss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,children_maxrss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)))
if __name__=='__main__':run()
