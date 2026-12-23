# SPDX-License-Identifier: MIT
"""Ordinary Git CLI interoperability cases. No private endpoint, identification or fixed secret."""
import base64, concurrent.futures as cf, threading, urllib.parse
from push_cases import git,BINARY
def run(w,repo,url,tips,reader,writer,wrong,revoke,cert=None):
 u=urllib.parse.urlsplit(url);assert u.hostname=='127.0.0.1' and not u.username
 old,new,div,last=tips
 def env(actor):
  return {'GIT_CONFIG_COUNT':'1','GIT_CONFIG_KEY_0':'http.extraHeader','GIT_CONFIG_VALUE_0':'Authorization: Basic '+base64.b64encode((':'.join(actor)).encode()).decode(),**({'GIT_SSL_CAINFO':str(cert)} if cert else {})}
 def snap():
  return dict(line.split(' ',1) for line in git(repo,'for-each-ref','--format=%(refname:strip=2) %(objectname)','refs/heads').stdout.decode().splitlines())
 def push(n,oid,who=writer,flag=''):
  return git(w,'push',url,flag+oid+':refs/heads/'+n,env=env(who),ok=False).returncode==0
 def check(n,a):
  if not a:raise AssertionError(n)
  result.append(n)
 result=[]
 base=snap();assert base=={'main':old}
 check('reader cannot create',not push('feature/test',new,reader) and snap()==base)
 check('other repo PAT cannot create',not push('feature/test',new,wrong) and snap()==base)
 check('create nested at existing tip',push('feature/test',old) and snap()=={**base,'feature/test':old})
 check('update nested FF adds content',push('feature/test',new) and snap()=={**base,'feature/test':new})
 stable=snap()
 check('clone selected branch',not git(w,'clone','-q','--branch','feature/test',url,str(w.parent/'checkout-feature'),env=env(reader)).returncode and (w.parent/'checkout-feature'/'model.bin').read_bytes()==BINARY)
 check('repeat identical push',push('feature/test',new) and snap()==stable)
 check('force divergent refused',not push('feature/test',div,flag='+') and snap()==stable)
 check('delete refused',not push('feature/test','') and snap()==stable)
 for n in ['feature','feature/test/child']:
  check('D/F collision '+n,not push(n,old) and snap()==stable)
 check('create independent sibling',push('feature/other',old) and snap()=={**stable,'feature/other':old})
 # Race two causally independent children of the same old commit against single sibling branch.
 b=threading.Barrier(2)
 def change(oid):b.wait(timeout=10);return push('feature/other',oid)
 with cf.ThreadPoolExecutor(max_workers=2) as ex: accepted=list(ex.map(change,[new,div]))
 check('exactly one sibling update',sum(accepted)==1 and snap()['feature/other']==(new,div)[accepted.index(True)] and snap()['main']==old)
 last_good=snap();revoke()
 check('revocation blocks later FF',not push('feature/test',last) and snap()==last_good)
 clone=w.parent/'checkout-feature';git(clone,'fetch','-q','origin',env=env(reader))
 check('fetch after revoke retains private branch',git(clone,'rev-parse','origin/feature/test').stdout.decode().strip()==new)
 for p in [repo,clone]:git(p,'fsck','--strict','--full','--no-dangling')
 result+=['server strict fsck','cloned branch strict fsck']
 return {'passed':result,'unchanged_main':old,'feature_tip':new,'sibling_winner_validated':True}
