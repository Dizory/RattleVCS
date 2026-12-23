# SPDX-License-Identifier: MIT
from pathlib import Path
import argparse,sys,tempfile,secrets,subprocess,json,struct,hashlib,selectors
from qa_reference import current_server,copy_baseline,exchange
p=argparse.ArgumentParser();p.add_argument('public_source',type=Path);p.add_argument('--guests',type=Path,required=True);p.add_argument('guest',type=Path);p.add_argument('--emulator',type=Path);a=p.parse_args();command=[str(a.guest.resolve(strict=True))];count=0
if a.emulator:command.insert(0,str(a.emulator.resolve(strict=True)))
with tempfile.TemporaryDirectory(prefix='rv-issues-domain-') as d:
 root=Path(d);base=root/'release';base.mkdir(mode=0o700);copy_baseline(a.public_source,a.guests,base);sys.path.insert(0,str(base));import forge_catalogue,forge_agent_identity as identity;from forge_discussions import DiscussionStore
 with current_server(base) as (server,f,g,tls):
  st=server.store;pwd=secrets.token_urlsafe(24);st.bootstrap('owner',pwd);owner=st.login('owner',pwd)
  for slug in ['alpha','beta']:forge_catalogue.create(f,st,slug)
  wd=next(f.rglob('auth.sqlite3')).parent;(wd/'.rv-machine-meta-lab').write_bytes(b'Rattle service metadata isolated fixture v1\n')
  enrollment='Rattle repository views isolated fixture v1\nalpha\n'
  (wd/'.rv-agent-repo-views').write_text(enrollment)
  shutil=__import__('shutil');shutil.copytree(f/'repos'/'alpha.git',wd/'repo.git');(wd/'repo.git'/'.rv-agent-repo-binding').write_text(enrollment)
  # One local process per slug models two different enrolled repositories.
  from contextlib import ExitStack
  import atexit,shutil
  ports={}
  def cleanup(p):
   if p.poll() is None:p.terminate()
   p.communicate(timeout=6)
  for sl in ['alpha']:
   host=subprocess.Popen([*command,'--serve-fixture',sl,'100'],cwd=wd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);atexit.register(cleanup,host)
   with selectors.DefaultSelector() as sel:
    sel.register(host.stdout,selectors.EVENT_READ);assert sel.select(8)
   msg=host.stdout.readline().strip();assert msg.startswith('LISTEN 127.0.0.1:'),msg
   ports[sl]=int(msg.rsplit(':',1)[1])
  def mint(slug,scope,aud='forge-api'):
   with st._connection(write=True) as db:r=identity.issue(db,slug=slug,actor=owner,audience=aud,scopes=[scope],label='Synthetic issue API')
   return r.principal.credential_id,r.take_token()
  ident,token=mint('alpha','discussion.read');_,beta=mint('beta','discussion.read');_,meta=mint('alpha','repo.read');_,merge=mint('alpha','pr.merge');_,sibling=mint('alpha','issue.read');_,write=mint('alpha','discussion.write');_,mcp=mint('alpha','discussion.read','forge-mcp')
  def check(slug,tok,action,number=0,cursor=0,limit=20):
   global count
   rb=slug.encode();tk=tok.encode();op=1 if action=='list' else 2;params={'limit':limit,**({'number':number} if op==2 else {}),**({('after' if op==2 else 'before'):cursor} if cursor else {})}
   path=f'/repos/{slug}/api/v1/discussion_{action}';ref=exchange(server.server_port,path,headers={'Authorization':'Bearer '+tok},body=params,tls=tls)
   actual=exchange(ports[slug],path,headers={'Authorization':'Bearer '+tok},body=params)
   assert actual[0]==ref[0] and json.loads(actual[2])==json.loads(ref[2]),(action,actual[0],ref[0],actual[2][:60])
   assert actual[1].get("WWW-Authenticate")==ref[1].get("WWW-Authenticate") and actual[1].get("Cache-Control")=="no-store"
   count+=1
  check('alpha',token,'list');check('alpha',token,'get',1)
  iss=DiscussionStore(st)
  for name in ('alpha','beta'):
   cat=iss.create_category(name,actor=owner,name='Вопросы α',kind='qa')['number']
   second=iss.create_category(name,actor=owner,name='Другое',kind='discussion')['number']
   for i in range(6):
    key=iss.create_topic(name,actor=owner,category_number=(second if i==5 else cat),title=f'Тема {i} «{name}»',body='SOURCE-DO-NOT-EXPOSE-ON-HIDE')["number"]
    a0=iss.reply(name,key,'CONTENT TO HIDE',actor=owner)['number'];a1=iss.reply(name,key,'Ответ',actor=owner,parent_number=a0)['number']
    if i<5:iss.set_answer(name,key,actor=owner,reply_number=a1)
    iss.hide_reply(name,key,a0,actor=owner,reason='private moderation rationale')
    if i==0:iss.hide_topic(name,key,actor=owner,reason='another private rationale')
    if i==3:iss.set_locked(name,key,actor=owner,locked=True)
  for slug,t in [('alpha',token)]:
   for ed in (0,1,5,2147483647):
    for lim in (1,3,50):check(slug,t,'list',cursor=ed,limit=lim)
   for num in (1,2,999):
    for ed in (0,1,3):check(slug,t,'get',num,ed,2)
  for t in (beta,meta,write,merge,sibling,mcp,'rvp_'+'Z'*43,'rva_api_'+'A'*43):
   check('alpha',t,'list');check('alpha',t,'get',1)
  for lim in (0,51):check('alpha',token,'list',limit=lim)
  check('alpha',token,'get',0)
  path='/repos/alpha/api/v1/discussion_list'
  for params in [{'category_number':1},{'category_number':2},{'category_number':999},{'category_number':None},{'category_number':False},{'limit':'1'},{'limit':True},{'limit':1.0},{'before':False},{'before':None},{'limit':None},{'before':{}},{'before':[]},{'extra':1},{'limit':2**31},{'limit':1,'before':2}]:
   h={'Authorization':'Bearer '+token}
   x=exchange(server.server_port,path,headers=h,body=params,tls=tls);y=exchange(ports['alpha'],path,headers=h,body=params)
   assert x[0]==y[0] and json.loads(x[2])==json.loads(y[2]),(params,x[0],y[0]);count+=1
  with st._connection(write=True) as db:r=identity.rotate(db,actor=owner,slug='alpha',credential_id=ident)
  fresh=r.take_token();check('alpha',token,'list');check('alpha',fresh,'get',1)
  with st._connection(write=True) as db:identity.revoke(db,actor=owner,slug='alpha',credential_id=ident)
  check('alpha',fresh,'list')
  from concurrent.futures import ThreadPoolExecutor
  rid,rtok=mint('alpha','discussion.read');race=subprocess.Popen([*command,'--serve-race-fixture','alpha'],cwd=wd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
  try:
   def line():
    with selectors.DefaultSelector() as sl:
     sl.register(race.stdout,selectors.EVENT_READ);assert sl.select(8)
    return race.stdout.readline().strip()
   ready=line();assert ready.startswith('LISTEN 127.0.0.1:');path='/repos/alpha/api/v1/discussion_get';headers={'Authorization':'Bearer '+rtok}
   with ThreadPoolExecutor() as ex:
    pending=ex.submit(exchange,int(ready.rsplit(':',1)[1]),path,headers=headers,body={'number':1})
    assert line()=='ISSUE READY'
    with st._connection(write=True) as db:assert identity.revoke(db,actor=owner,slug='alpha',credential_id=rid)
    race.stdin.write('G');race.stdin.flush();result=pending.result(timeout=8)
   exp=exchange(server.server_port,path,headers=headers,body={'number':1},tls=tls)
   assert result[0]==exp[0]==401 and json.loads(result[2])==json.loads(exp[2])=={'error':'authentication required'}
   assert race.wait(timeout=5)==0;count+=1
  finally:cleanup(race)
  for what in ['reply','topic']:
   _,moderationtok=mint('alpha','discussion.read')
   race=subprocess.Popen([*command,'--serve-race-fixture','alpha'],cwd=wd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
   try:
    ready=line();assert ready.startswith('LISTEN 127.0.0.1:');headers={'Authorization':'Bearer '+moderationtok};path='/repos/alpha/api/v1/discussion_get'
    with ThreadPoolExecutor() as ex:
     pending=ex.submit(exchange,int(ready.rsplit(':',1)[1]),path,headers=headers,body={'number':3})
     assert line()=='ISSUE READY'
     if what=='reply':iss.hide_reply('alpha',3,2,actor=owner,reason='also private')
     else:iss.hide_topic('alpha',3,actor=owner,reason='strictly private')
     race.stdin.write('G');race.stdin.flush();result=pending.result(timeout=8)
    exp=exchange(server.server_port,path,headers=headers,body={'number':3},tls=tls)
    assert result[0]==exp[0]==200 and json.loads(result[2])==json.loads(exp[2])
    assert ('Ответ'.encode() not in result[2] and b'private' not in result[2])
    if what=='topic':assert b'SOURCE-DO-NOT-EXPOSE-ON-HIDE' not in result[2]
    assert race.wait(timeout=5)==0;count+=1
   finally:cleanup(race)
  print('RATTLE_DISCUSSIONS_HTTP_PARITY_PASS',count)
