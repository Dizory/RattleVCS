# SPDX-License-Identifier: MIT
"""Portable stock-Git cases, synthetic only. Both services must be local and disjoint."""
import os, pathlib, shutil, subprocess, hashlib, base64, tempfile, urllib.parse
P=pathlib.Path
BINARY=bytes(range(256))*3 + b'\0Rattle push fixture\xff\r\n'
E={'PATH':os.environ['PATH'],'GIT_CONFIG_GLOBAL':'/dev/null','GIT_CONFIG_NOSYSTEM':'1','GIT_TERMINAL_PROMPT':'0','LANG':'C','GIT_AUTHOR_NAME':'Public Fixture','GIT_AUTHOR_EMAIL':'fixture@example.invalid','GIT_COMMITTER_NAME':'Public Fixture','GIT_COMMITTER_EMAIL':'fixture@example.invalid','GIT_AUTHOR_DATE':'2025-11-20T12:00:00Z','GIT_COMMITTER_DATE':'2025-11-20T12:00:00Z'}
def git(cwd,*args,env=None,b=None,ok=True):
 r=subprocess.run(['git','-C',str(cwd),*args],input=b,env={**E,**(env or {})},stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
 if ok and r.returncode:raise AssertionError('git '+args[0]+' exit '+str(r.returncode))
 return r
def generate(base):
 w=base/'stock-source';w.mkdir(mode=0o700);git(w,'init','-q','-b','main')
 def commit(message):
  git(w,'add','-A');git(w,'commit','-qm',message);return git(w,'rev-parse','HEAD').stdout.decode().strip()
 (w/'README.md').write_text('original fixture\n');old=commit('first')
 (w/'README.md').write_text('updated fixture\n');(w/'model.bin').write_bytes(BINARY);new=commit('second')
 git(w,'switch','-q','-c','other',old);(w/'different.md').write_text('divergent fixture\n');divergent=commit('divergent')
 git(w,'switch','-q','main');(w/'README.md').write_text('third fixture\n');third=commit('third')
 return w,(old,new,divergent,third)
def seed(w,repo,old):
 assert not (repo/'refs/heads/main').exists()
 for line in git(w,'rev-list','--objects',old).stdout.decode().splitlines():
  oid=line.partition(' ')[0];assert len(oid)==40 and all(c in '0123456789abcdef' for c in oid)
  path=P('objects')/oid[:2]/oid[2:];dest=repo/path;dest.parent.mkdir(mode=0o700,exist_ok=True);shutil.copyfile(w/'.git'/path,dest);dest.chmod(0o600)
 git(repo,'update-ref','refs/heads/main',old)
def run_cases(w,repo,url,tips,reader,writer,revoke,certificate=None):
 # Never pass credentials on argv/disk, return only measured behavior and public synthetic OIDs.
 u=urllib.parse.urlsplit(url);assert u.hostname=='127.0.0.1' and u.scheme in ('http','https') and not u.username
 old,new,divergent,third=tips
 def env(pair):
  raw=base64.b64encode((':'.join(pair)).encode()).decode()
  return {'GIT_CONFIG_COUNT':'1','GIT_CONFIG_KEY_0':'http.extraHeader','GIT_CONFIG_VALUE_0':'Authorization: Basic '+raw,**({'GIT_SSL_CAINFO':str(certificate)} if certificate else {})}
 def push(oid,actor,force=False):
  return git(w,'push',url,('+' if force else '')+oid+':refs/heads/main',env=env(actor),ok=False).returncode==0
 def ref():return git(repo,'rev-parse','refs/heads/main').stdout.decode().strip()
 def gitobj(oid):return git(repo,'cat-file','-e',oid,ok=False).returncode==0
 assert ref()==old and not gitobj(new)
 read_accepted=push(new,reader);assert not read_accepted and ref()==old
 first_ok=push(new,writer);assert first_ok and ref()==new and gitobj(new)
 repeated=push(new,writer);assert repeated and ref()==new
 diverged=push(divergent,writer,True);assert not diverged and ref()==new
 clone=w.parent/'stock-afterwards'
 git(w,'clone','-q',url,str(clone),env=env(reader))
 assert (clone/'model.bin').read_bytes()==BINARY and git(clone,'rev-parse','HEAD').stdout.decode().strip()==new
 assert git(repo,'show','main:model.bin').stdout==BINARY
 git(repo,'fsck','--strict','--full','--no-dangling');git(clone,'fsck','--strict','--full')
 revoke();after=push(third,writer);assert not after and ref()==new
 git(clone,'fetch','origin',env=env(reader));assert git(clone,'rev-parse','origin/main').stdout.decode().strip()==new
 return {'initial':old,'accepted_fast_forward':new,'declined_divergence':divergent,'declined_after_revoke':third,'binary_sha256':hashlib.sha256(BINARY).hexdigest(),'strict_fsck':True,'read_pat_cannot_push':True,'duplicate_stock_git_unchanged_success':repeated,'force_divergence_refused':True,'remote_fetch_after_denial_retains_new':True}
