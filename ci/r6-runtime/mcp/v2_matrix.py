# SPDX-License-Identifier: MIT
"""Exact 25 MCP calls, semantic expectations and repo-scoped denials."""
import asyncio,json,httpx
from mcp import ClientSession
from mcp.shared.exceptions import McpError
from mcp.client.streamable_http import streamable_http_client
from types import SimpleNamespace
i=SimpleNamespace(READ={"repo_info","repo_branches","repo_browse","repo_search","mention_targets","discussion_list","discussion_get","issue_list","issue_get","pr_list","pr_get"})
CAT={
 'read':set(i.READ),'issue':{'issue_create','issue_comment','issue_close','issue_reopen'},
 'discussion':{'discussion_create','discussion_reply','discussion_answer'},
 'pr':{'pr_open','pr_comment','pr_close'},'merge':{'pr_merge'},
 'wake':{'wake_claim','wake_status','wake_finish'},
 'combined':{'repo_info','repo_branches','repo_browse','repo_search','mention_targets'}
}
ALL=set().union(*(CAT[k] for k in ('read','issue','discussion','pr','merge','wake')))
assert len(ALL)==25
DENIAL='Not permitted, invalid arguments or object unavailable.'
def need(ok,label):
 if not ok:raise AssertionError(label)

def who(tokens,a):return 'agent:'+tokens[a][0]

def has(x,v):return v in json.dumps(x,ensure_ascii=False,sort_keys=True)

class Matrix:
 def __init__(self,url,key,tokens,slug):
  self.origin=url.split("/git/")[0];self.edge=key;self.tokens=tokens;self.slug=slug;self.rows=[];self.discovered={};self.actual=set();self.rest_actual=set()
 def record(self,case,kind,name,alias,**extra):self.rows.append({'case':case,'kind':kind,'operation':name,'profile':alias,**extra})
 async def with_session(self,alias,group,fn,route_alias=False):
  path=('/r/' if route_alias else '/repos/')+self.slug+'/mcp'
  headers={'Authorization':'Bearer '+self.tokens[alias][1]}
  async with httpx.AsyncClient(trust_env=False,timeout=22,headers=headers) as client:
   async with streamable_http_client(self.origin+path,http_client=client) as (r,w,_),ClientSession(r,w) as s:
    init=await s.initialize();need(init.protocolVersion=='2025-11-25' and init.serverInfo.name=='RattleVCS','SDK initialize')
    listed=await s.list_tools();names=[x.name for x in listed.tools];need(set(names)==CAT[group] and len(names)==len(set(names)) and listed.nextCursor is None,'catalogue:'+alias)
    need(all(x.inputSchema.get('type')=='object' for x in listed.tools),'input_schema:'+alias)
    self.discovered[alias]=sorted(names)
    await fn(s)
 async def pos(self,s,a,n,args,check):
  try:
   r=await s.call_tool(n,args)
   need(not r.isError and isinstance(r.structuredContent,dict),'MCP response:'+n)
   value=r.structuredContent
   need(check(value),'semantic:'+n)
  except Exception as exc:
   self.record(n,'mcp_positive_failed',n,a,failure_class=type(exc).__name__);raise
  self.actual.add(n);self.record(n,'mcp_positive',n,a,semantic_checked=True)
  return value
 async def neg(self,s,a,n,args,label,unknown=False):
  try:
   result=await s.call_tool(n,args)
  except McpError as exc:
   # Unknown op is JSON-RPC -32602; a known operation must return normal
   # fail-closed isError (do not count connectivity errors as denial).
   need(unknown and exc.error.code==-32602,'unexpected_rpc_error:'+label)
   self.record(label,'mcp_denial',n,a,error_code=exc.error.code);return
  need(result.isError is True and result.structuredContent is None,'not_denied:'+label)
  self.record(label,'mcp_denial',n,a,isError=True)
async def mcp(matrix,base,tip):
 t=matrix.tokens;slug=matrix.slug;issue_title='Issue '+slug;topic_title='Topic '+slug;pr_title='Inspect '+slug;merge_title='Merge '+slug
 async def issue(s):
  v=await matrix.pos(s,'issue','issue_create',{'title':issue_title,'body':'Synthetic issue'},lambda x:x.get('number')==1 and x.get('title')==issue_title and x.get('author')==who(t,'issue') and x.get('status')=='open')
  await matrix.pos(s,'issue','issue_comment',{'number':1,'body':'Synthetic comment'},lambda x:x.get('number')==1 and x.get('body')=='Synthetic comment' and x.get('author')==who(t,'issue'))
  await matrix.pos(s,'issue','issue_close',{'number':1},lambda x:x.get('status')=='closed' and x.get('closed_by')==who(t,'issue'))
  await matrix.pos(s,'issue','issue_reopen',{'number':1},lambda x:x.get('status')=='open' and x.get('closed_by') is None)
  await matrix.neg(s,'issue','issue_close',{'number':9999},'unknown_issue')
  await matrix.neg(s,'issue','discussion_create',{'category_number':1,'title':'Denied','body':''},'issue_cannot_discuss')
 await matrix.with_session('issue','issue',issue)
 async def wake(s):
  job=(await matrix.pos(s,'wake','wake_claim',{'lease_seconds':60},lambda x:isinstance(x.get('job'),dict) and x['job']['wake']=={'slug':slug,'kind':'issue.opened','entity':'issue:1','event_id':x['job']['wake']['event_id']} and x['job']['attempt']==1))['job']
  await matrix.pos(s,'wake','wake_status',{'job_id':job['job_id']},lambda x:x.get('state')=='leased')
  await matrix.pos(s,'wake','wake_finish',{'job_id':job['job_id'],'lease_token':job['lease_token'],'outcome':'completed'},lambda x:x.get('state')=='completed')
  await matrix.neg(s,'wake','wake_status',{'job_id':9999},'wake_unknown_job')
  await matrix.neg(s,'wake','issue_create',{'title':'Denied','body':''},'wake_cannot_root_write')
 await matrix.with_session('wake','wake',wake)
 async def create(s):
  await matrix.pos(s,'discussion','discussion_create',{'category_number':1,'title':topic_title,'body':'Synthetic question'},lambda x:x.get('number')==1 and x.get('title')==topic_title and x.get('author')==who(t,'discussion'))
 await matrix.with_session('discussion','discussion',create,True)
 async def reply(s):
  await matrix.pos(s,'discussion.peer','discussion_reply',{'number':1,'body':'Synthetic answer','parent_number':None},lambda x:x.get('number')==1 and x.get('body')=='Synthetic answer' and x.get('author')==who(t,'discussion.peer'))
  await matrix.neg(s,'discussion.peer','discussion_answer',{'number':1,'reply_number':1},'reply_author_cannot_accept')
 await matrix.with_session('discussion.peer','discussion',reply)
 async def answer(s):
  await matrix.pos(s,'discussion','discussion_answer',{'number':1,'reply_number':1},lambda x:x.get('accepted_reply')==1)
 await matrix.with_session('discussion','discussion',answer)
 async def pr(s):
  args={'title':pr_title,'body':'Pinned witness','source':'review','target':'main','expected_source':tip,'expected_target':base}
  await matrix.pos(s,'pr','pr_open',args,lambda x:x.get('number')==1 and x.get('source')=='review' and x.get('target')=='main' and x.get('author')==who(t,'pr') and x.get('status')=='open')
  await matrix.pos(s,'pr','pr_comment',{'number':1,'body':'Synthetic PR reply'},lambda x:x.get('number')==1 and x.get('body')=='Synthetic PR reply' and x.get('author')==who(t,'pr'))
  await matrix.neg(s,'pr','pr_merge',{'number':1,'expected_source':tip,'expected_target':base},'pr_write_cannot_merge')
  await matrix.pos(s,'pr','pr_close',{'number':1},lambda x:x.get('status')=='closed' and x.get('closed_by')==who(t,'pr'))
  args['title']=merge_title
  await matrix.pos(s,'pr','pr_open',args,lambda x:x.get('number')==2 and x.get('title')==merge_title and x.get('status')=='open')
 await matrix.with_session('pr','pr',pr)
 async def merge(s):
  await matrix.neg(s,'merge','pr_merge',{'number':2,'expected_source':base,'expected_target':base},'stale_source_pin')
  await matrix.pos(s,'merge','pr_merge',{'number':2,'expected_source':tip,'expected_target':base},lambda x:x=={'number':2,'status':'merged','merged_oid':tip})
 await matrix.with_session('merge','merge',merge)
 async def read(s):
  args={
   'repo_info':({},lambda x:x.get('slug')==slug and x.get('visibility')=='private' and x.get('actor')==who(t,'read')),
   'repo_branches':({},lambda x:x.get('default')=='main' and x.get('branches',{}).get('main')==tip and x.get('branches',{}).get('review')==tip),
   'repo_browse':({'branch':'main','section':'file','path':'review.txt','expected_tip':tip},lambda x:x.get('path')=='review.txt' and x.get('text')=='Private initialized stock witness '+slug+'\n' and x.get('tip')==tip),
   'repo_search':({'branch':'main','query':'Private initialized stock witness','expected_tip':tip},lambda x:has(x,'review.txt') and has(x,tip)),
   'issue_list':({},lambda x:has(x,issue_title)),
   'issue_get':({'number':1},lambda x:x.get('title')==issue_title and x.get('status')=='open' and has(x,'Synthetic comment')),
   'discussion_list':({},lambda x:has(x,topic_title)),
   'discussion_get':({'number':1},lambda x:x.get('title')==topic_title and x.get('accepted_reply')==1 and has(x,'Synthetic answer')),
   'pr_list':({},lambda x:has(x,pr_title) and has(x,merge_title)),
   'pr_get':({'number':2},lambda x:x.get('title')==merge_title and x.get('status')=='merged' and x.get('merged_oid')==tip),
   'mention_targets':({'family':'issue','number':1},lambda x:isinstance(x.get('targets'),list)),
  }
  for n,(a,p) in args.items():await matrix.pos(s,'read',n,a,p)
  await matrix.neg(s,'read','repo_browse',{'branch':'main','section':'file','path':'review.txt','expected_tip':base},'stale_tip')
  await matrix.neg(s,'read','issue_create',{'title':'Denied','body':''},'read_cannot_write')
  await matrix.neg(s,'read','made_up_tool',{},'unknown_tool',unknown=True)
 await matrix.with_session('read','read',read,True)
 async def mixed(s):
  await matrix.neg(s,'combined','issue_create',{'title':'Denied','body':''},'combined_scope_does_not_authorize_write')
 await matrix.with_session('combined','combined',mixed)
 need(matrix.actual==ALL,'all25_actual')
 need(set().union(*(set(v) for v in matrix.discovered.values()))==ALL,'all25_discovery_union')
