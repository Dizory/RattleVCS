# SPDX-License-Identifier: MIT
import argparse,sys,subprocess,secrets,socket,os,time,json,sqlite3,selectors,contextlib
from pathlib import Path
from tempfile import TemporaryDirectory
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"native-agent-read"))
from qa_reference import copy_baseline,current_server,exchange
p=argparse.ArgumentParser();p.add_argument("public_source",type=Path);p.add_argument("--guests",type=Path,required=True);p.add_argument("guest",type=Path);p.add_argument("--emulator",type=Path);a=p.parse_args();cmd=[str(a.guest.resolve(strict=True))];cases=0
if a.emulator:cmd.insert(0,str(a.emulator.resolve(strict=True)))
def ok(v,msg):
 global cases
 if not v:raise AssertionError(msg)
 cases+=1
def norm(d):
 d=d.copy()
 if 'created_at' in d:
  for k in ('created_at','updated_at','closed_at'):
   if k in d and d[k] is not None:
    ok(isinstance(d[k],int) and abs(time.time()-d[k])<120,'real timestamps');d[k]='valid timestamp'
 return d
with TemporaryDirectory() as tmp,TemporaryDirectory(dir="/tmp",prefix="rv-issue-write-lab-") as lab:
 app=Path(tmp)/'ref';app.mkdir(mode=0o700);d=Path(lab);copy_baseline(a.public_source,a.guests,app);sys.path.insert(0,str(app));import forge_catalogue,forge_agent_identity as ident,forge_events
 with current_server(app) as (srv,f,g,tls):
  st=srv.store;pw=secrets.token_urlsafe(20);st.bootstrap("owner",pw);owner=st.login("owner",pw)
  for sl in ("alpha","beta"):forge_catalogue.create(f,st,sl)
  def mint(sl,scope,audience="forge-api"):
   with st._connection(write=True) as c:r=ident.issue(c,slug=sl,actor=owner,audience=audience,scopes=[scope],label="Synthetic HTTP test")
   return r.principal.credential_id,r.take_token()
  uid,token=mint("alpha","issue.write");_,reader=mint("alpha","issue.read");_,other=mint('beta','issue.write');_,wrongaud=mint('alpha','issue.write','forge-mcp');wid,_=mint('alpha','wake.consume')
  with st._connection(write=True) as c:forge_events.subscribe(c,slug='alpha',actor=owner,agent_id=wid,kinds=['issue.opened','issue.reply.created','issue.closed','issue.reopened','pr.reply.created','pr.closed'])
  from forge_pr import PRStore
  import shutil
  work=Path(tmp)/"work";work.mkdir();env=dict(os.environ,GIT_CONFIG_GLOBAL=os.devnull,GIT_CONFIG_NOSYSTEM="1",GIT_AUTHOR_NAME="Synthetic",GIT_AUTHOR_EMAIL="test@invalid.example",GIT_COMMITTER_NAME="Synthetic",GIT_COMMITTER_EMAIL="test@invalid.example")
  def git(w,*v):return subprocess.check_output(["git","-C",str(w),*v],env=env,stderr=subprocess.PIPE).decode().strip()
  git(work,"init","-q","-b","main");(work/"file").write_text("base");git(work,"add","file");git(work,"commit","-qm","base");old=git(work,"rev-parse","HEAD")
  (work/"file").write_text("new");git(work,"commit","-qam","new");new=git(work,"rev-parse","HEAD")
  rr=f/"repos"/"alpha.git";shutil.copytree(work/".git"/"objects",rr/"objects",dirs_exist_ok=True);git(rr,"update-ref","refs/heads/main",old);prs=PRStore(st)
  for i in range(1,4):
   br=f"work/topic-{i}";git(rr,"update-ref","refs/heads/"+br,new)
   assert prs.open("alpha",actor=owner,title=f"PR-{i}",body="detached fixture",source=br,target="main",source_oid=new,target_oid=old)['number']==i
  before_refs=git(rr,"show-ref")
  with st._connection(write=True) as c:
   for i,state in ((2,"pending"),(3,"blocked")):
    c.execute("INSERT INTO pull_request_merges(slug,pr_number,target,attempt,actor_name,started_at,state) VALUES('alpha',?,'main',?,'owner',?,?)",(i,secrets.token_urlsafe(16),int(time.time()),state))
  prid,pt=mint("alpha","pr.write");_,prread=mint("alpha","pr.read");_,pother=mint("beta","pr.write");_,pmcp=mint("alpha","pr.write","forge-mcp")
  ref=next(f.rglob('auth.sqlite3'));cp=d/'issue-copy.sqlite3';m=d/'.rv-fixture-only';m.write_text('Local synthetic disposable issue transaction fixture v1\n');m.chmod(0o600)
  with sqlite3.connect(ref) as x,sqlite3.connect(cp) as y:x.backup(y)
  cp.chmod(0o600)
  with subprocess.Popen([*cmd,'--serve-fixture','alpha','110'],cwd=d,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as proc:
   try:
    with selectors.DefaultSelector() as s:
     s.register(proc.stdout,selectors.EVENT_READ);assert s.select(12),'guest not ready'
    state=proc.stdout.readline();assert state.startswith("LISTEN 127.0.0.1:"),state
    port=int(state.rsplit(':',1)[1]);path='/repos/alpha/api/v1/issue_create'
    def pair(body,t=token,op="issue_create"):
     path=f"/repos/alpha/api/v1/{op}"
     hdr={'Authorization':'Bearer '+t};rr=exchange(srv.server_port,path,headers=hdr,body=body,tls=tls);nr=exchange(port,path,headers=hdr,body=body)
     ok(nr[0]==rr[0] and norm(json.loads(nr[2]))==norm(json.loads(rr[2])),('http',nr[0],rr[0]));ok(nr[1].get('Cache-Control')=='no-store' and nr[1].get('WWW-Authenticate')==rr[1].get('WWW-Authenticate'),'headers')
    for title,body in [('  Отчёт  ','a\r\nб\t<>🎉'),('x'*120,''),('🚀'*60,'body'),('x\u00ad','bad'),(' ','bad'),('x','z'*1001),('Тест №6','x\u2029y'),('x','a\x00b')]:pair({'title':title,'body':body})
    for params in [{},{'title':'ok'},{'title':None,'body':''},{'title':'x','body':1},{'title':'x','body':'y','extra':1}]:pair(params)
    for t in (reader,other,wrongaud,'rvp_'+'A'*43,'rva_api_'+'A'*43):pair({'title':'must not write','body':''},t)
    def query(db,sql):
     with sqlite3.connect(db) as c:return c.execute(sql).fetchall()
    for operation,body in [
     ('issue_comment',{'number':1,'body':'Правка\r\nдо «ответа»'}),
     ('issue_comment',{'number':1,'body':'z'*1000}),
     ('issue_comment',{'number':1,'body':'x'*1001}),
     ('issue_comment',{'number':1,'body':'\u00a0\n\t'}),
     ('issue_comment',{'number':1,'body':'x','mention_agent':wid}),
     ('issue_close',{'number':1}),('issue_close',{'number':1}),
     ('issue_comment',{'number':1,'body':'closed'}),
     ('issue_reopen',{'number':1}),('issue_reopen',{'number':1}),
     ('issue_comment',{'number':1,'body':'после открытия'}),
     ('issue_comment',{'number':20000,'body':'missing'}),
     ('issue_close',{'number':10000}),('issue_reopen',{'number':10000}),
     ('issue_close',{'number':True}),('issue_reopen',{'number':None}),
     ('issue_reopen',{'number':1,'extra':'denied'})]:
     pair(body,op=operation)
    for op in ('issue_comment','issue_close','issue_reopen'):
     v={'number':1,'body':'no'} if op=='issue_comment' else {'number':1}
     pair(v,reader,op);pair(v,other,op)
    for op,params in [('pr_comment',{'number':1,'body':' Ревью\r\n✅ '}),('pr_comment',{'number':1,'body':' '}),('pr_comment',{'number':1,'body':'ok','mention_agent':wid}),('pr_comment',{'number':2,'body':'pending'}),('pr_close',{'number':2}),('pr_comment',{'number':3,'body':'blocked'}),('pr_close',{'number':3}),('pr_close',{'number':1}),('pr_comment',{'number':1,'body':'closed'}),('pr_close',{'number':1}),('pr_close',{'number':20000})]:pair(params,pt,op)
    for t in (token,prread,pother,pmcp):pair({'number':1,'body':'denied'},t,'pr_comment')
    pair({'title':'out of scope','body':''},pt,'issue_create')
    ok(before_refs==git(rr,'show-ref'),'PR metadata never changes branches')
    for sql in ["select slug,number,title,body,author,status from issues order by number","select slug,kind,entity,payload,actor,origin_agent from forge_events order by sequence","select slug,number,status,closed_by,source_oid,target_oid,merged_oid from pull_requests order by number","select slug,pr_number,number,author,body from pull_request_comments order by pr_number,number","select slug,issue_number,number,author,body from issue_comments order by issue_number,number","select j.slug,j.agent_id,j.state,e.kind,e.entity from forge_wake_jobs j join forge_events e using(event_id) order by j.id"]:
     ok(query(ref,sql)==query(cp,sql),'matching rows')
    # Fill a genuine subscribed synthetic queue through the reference's event API.
    # Both services must refuse the next mutation without retaining ANY of its rows.
    for db in (ref,cp):
     with sqlite3.connect(db) as c:
      c.execute('PRAGMA foreign_keys=ON')
      c.execute('PRAGMA trusted_schema=OFF');c.execute('BEGIN IMMEDIATE')
      pending=c.execute("select count(*) from forge_wake_jobs where slug='alpha' and agent_id=? and state in ('pending','leased')",(wid,)).fetchone()[0]
      for _ in range(forge_events.MAX_PENDING_AGENT-pending):
       forge_events.emit(c,slug='alpha',kind='issue.opened',actor='owner',entity='issue:1',payload={'issue':1})
    counts="select (select count(*) from issues),(select count(*) from forge_events),(select count(*) from forge_wake_jobs)"
    before_full=query(ref,counts);ok(before_full==query(cp,counts),'matching full fixture queues')
    for service,target_transport in ((srv.server_port,tls),(port,None)):
     opts={'tls':target_transport} if target_transport is not None else {}
     refused=exchange(service,path,headers={'Authorization':'Bearer '+token},body={'title':'capacity boundary','body':''},**opts)
     ok(refused[0]==409,'full subscriber queue rejects mutation')
    ok(before_full==query(ref,counts)==query(cp,counts),'all three tables unchanged on capacity refusal')
    before=query(cp,"select count(*) from issues")
    # Domain permissions must be revalidated after request bytes arrive.
    body=b'{"title":"stale","body":"x"}'
    with socket.create_connection(('127.0.0.1',port),3) as so:
     hdr=(f'POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nAuthorization: Bearer {token}\r\nContent-Length: {len(body)}\r\n\r\n').encode()
     so.sendall(hdr+body[:2]);time.sleep(.12)
     with sqlite3.connect(cp) as c:c.execute('delete from agent_credentials where id=?',(uid,))
     so.sendall(body[2:]);data=so.makefile('rb').read();ok(data.startswith(b'HTTP/1.1 401'),'revoked before full body')
    ok(query(cp,'select count(*) from issues')==before,'no extra issue')
    ok(exchange(port,path,headers={'Authorization':'Bearer '+reader,'Origin':'https://else.invalid'},body={})[0]==403,'wrong origin')
    ok(exchange(port,'/repos/beta/api/v1/issue_create',headers={'Authorization':'Bearer '+other},body={'title':'other','body':''})[0]==404,'not enabled for beta')
    ok(exchange(port,'/repos/alpha/mcp',headers={'Authorization':'Bearer '+wrongaud},body={})[0]==404,'not MCP')
   finally:proc.terminate();proc.communicate(timeout=10)
 print(f'RATTLE_COLLAB_ISSUE_PR_HTTP_PARITY_PASS checks={cases}')
