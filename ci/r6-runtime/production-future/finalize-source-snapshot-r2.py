#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Separate explicit finalization only. No draft creation, replacement,
asset upload, deletion, tag API write, or stable/latest release.
"""
import hashlib,http.client,json,os,re,runpy,ssl,sys,time
from pathlib import Path
REPO="Dizory/RattleVCS";TAG="v0.30.0-rc.1";BRANCH="refs/heads/release/0.30.0-candidate"
PLAN="ci/r6-release/finalize-plan.json";AUTH="ci/r6-release/authorization-plan.json"
SOURCE="1f0705ad8a6016eb12cc63d848eaac6d2ca2b96d5609f1e4a695ec2da602780c";INVENTORY="c6ca0add873c5eb148cde90c9430f358f795888c999a93bc66d820684a01444f"
EXPECTED={f"RattleVCS-{kind}-0.30.0-linux-{arch}.{suffix}" for kind in ("server","release-check") for arch in ("amd64","arm64") for suffix in ("docker.tar.gz","notices.tar.gz","SHA256SUMS")}
def need(v,l):
 if not v:raise AssertionError(l)
def digest(b):return hashlib.sha256(b).hexdigest()
def sha(v):return isinstance(v,str) and re.fullmatch("[a-f0-9]{40}",v)
def number(v):return isinstance(v,str) and re.fullmatch("[1-9][0-9]{0,18}",v)
def pairs(values):
 out={}
 for k,v in values:
  need(k not in out,"duplicate_plan_key");out[k]=v
 return out
def load(raw):
 need(len(raw)<=16384,"bounded_finalize_plan")
 p=json.loads(raw,object_pairs_hook=pairs)
 required={"format","authorization","repository","branch","tag","source_commit","source_manifest","blob_inventory","delivery_head","delivery_run","delivery_jobs","draft_id","assets"}
 need(isinstance(p,dict) and set(p)==required,"exact_finalize_plan_keys")
 need(p["format"]=="rattlevcs-finalize-plan-v1" and p["authorization"]=="PUBLISH_EXISTING_PRERELEASE_ONLY" and p["repository"]==REPO and p["branch"]==BRANCH and p["tag"]==TAG and p["source_manifest"]==SOURCE and p["blob_inventory"]==INVENTORY and sha(p["source_commit"]) and sha(p["delivery_head"]) and p["source_commit"]!=p["delivery_head"] and number(p["delivery_run"]) and number(p["draft_id"]),"exact_finalize_approval")
 a=p["assets"];need(isinstance(a,list) and len(a)==12,"exact_twelve_assets")
 for r in a:
  need(isinstance(r,dict) and set(r)=={"name","id","size","sha256"} and r["name"] in EXPECTED and type(r["id"]) is int and r["id"]>0 and type(r["size"]) is int and 0<r["size"]<2*1024*1024*1024 and isinstance(r["sha256"],str) and re.fullmatch("[a-f0-9]{64}",r["sha256"]),"exact_asset_receipt")
 need({r["name"] for r in a}==EXPECTED and len({r["id"] for r in a})==12,"unique_complete_asset_list")
 j=p["delivery_jobs"];need(isinstance(j,list) and len(j)==3,"exact_three_delivery_jobs")
 for row in j:need(isinstance(row,dict) and set(row)=={"id","name"} and type(row["id"]) is int and row["id"]>0 and isinstance(row["name"],str) and re.fullmatch(r"[a-zA-Z0-9 _.,()-]{1,120}",row["name"]),"exact_job_receipt")
 names={x["name"] for x in j}
 need(len({x["id"] for x in j})==3 and len(names)==3 and "create" in names and sum(n.startswith("deliver (") and "full-amd64" in n for n in names)==1 and sum(n.startswith("deliver (") and "full-arm64" in n for n in names)==1,"both_native_lane_job_receipts")
 return p
def tools():
 here=Path(__file__).parent
 paths=[("verify-release-snapshot-plan-r3.py","34909de6731bb357d7b04acd383d5329752fb49749587500a0320d5885a73dd8"),("deliver-source-snapshot-r4.py","8c86852b58498192fe5b57bfa8c6996693d3cc469fca282f953758ea446719f9")]
 for n,h in paths:need(digest((here/n).read_bytes())==h,"exact_finalize_helper_pin")
 return tuple(runpy.run_path(str(here/n)) for n,_ in paths)
def verify(repo,head):
 snapshot,api=tools();git=snapshot["git"]
 need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_REPOSITORY")==REPO and os.environ.get("GITHUB_REF")==BRANCH and os.environ.get("GITHUB_EVENT_NAME")=="push" and os.environ.get("GITHUB_SHA")==head and sha(head),"exact_hosted_finalize_context")
 need(git(repo,"rev-parse","HEAD").decode().strip()==head,"exact_finalize_checkout")
 raw=(repo/PLAN).read_bytes();need(raw==git(repo,"show",head+":"+PLAN),"exact_committed_finalize_plan")
 p=load(raw);delivery=p["delivery_head"];source=p["source_commit"]
 need(snapshot["parent"](repo,head)==delivery and snapshot["diff"](repo,delivery,head)==[("A",PLAN)],"single_added_finalize_plan")
 event=Path(os.environ["GITHUB_EVENT_PATH"]);need(event.stat().st_size<=4*1024*1024,"bounded_finalize_push_event")
 e=json.loads(event.read_bytes())
 need(e.get("ref")==BRANCH and e.get("before")==delivery and e.get("after")==head and e.get("created") is False and e.get("deleted") is False and e.get("forced") is False and e.get("repository",{}).get("full_name")==REPO and e["repository"].get("private") is False,"exact_nonforced_finalize_push")
 authorization=snapshot["load"](git(repo,"show",delivery+":"+AUTH))
 need(authorization["source_commit"]==source and snapshot["parent"](repo,delivery)==authorization["automation_parent"] and snapshot["diff"](repo,authorization["automation_parent"],delivery)==[("A",AUTH)] and snapshot["parent"](repo,authorization["automation_parent"])==source and snapshot["parent"](repo,source)==snapshot["BASE"],"exact_original_delivery_authorization")
 need(snapshot["tree"](repo,head,"rust")==snapshot["RUST_TREE"] and snapshot["tree"](repo,source,"rust")==snapshot["RUST_TREE"] and snapshot["tree"](repo,head,"release/0.30.0")==snapshot["DOCS_TREE"] and snapshot["tree"](repo,source,"release/0.30.0")==snapshot["DOCS_TREE"],"exact_candidate_and_release_docs")
 snapshot["source_workflow_unchanged"](repo,source)
 req=api["req"];rid=p["delivery_run"]
 _,r=req("api.github.com","GET",f"/repos/{REPO}/actions/runs/{rid}")
 need(str(r.get("id"))==rid and r.get("head_sha")==delivery and r.get("head_branch")=="release/0.30.0-candidate" and r.get("path")==".github/workflows/rattlevcs-draft-prerelease.yml" and r.get("event")=="push" and r.get("status")=="completed" and r.get("conclusion")=="success","approved_delivery_run_success")
 _,jobs=req("api.github.com","GET",f"/repos/{REPO}/actions/runs/{rid}/jobs?per_page=100&filter=latest")
 need(jobs.get("total_count")==3 and isinstance(jobs.get("jobs"),list) and len(jobs["jobs"])==3 and all(j.get("status")=="completed" and j.get("conclusion")=="success" for j in jobs["jobs"]),"three_actual_delivery_jobs_success")
 need({(j["id"],j["name"]) for j in jobs["jobs"]}=={(j["id"],j["name"]) for j in p["delivery_jobs"]},"exact_delivery_job_ids")
 return p,digest(raw),api
def exact_assets(api,token,p):
 rows=api["asset_records"](token,p["draft_id"])
 need(set(rows)==EXPECTED,"exact_complete_draft_assets_no_extras")
 for w in p["assets"]:need(api["witness_asset"](rows[w["name"]],w["name"],w["size"],w["sha256"])==w,"exact_approved_asset_id_digest_size")
def published(r,p):
 need(str(r.get("id"))==p["draft_id"] and r.get("tag_name")==TAG and r.get("target_commitish")==p["source_commit"] and r.get("draft") is False and r.get("prerelease") is True and isinstance(r.get("published_at"),str) and r["published_at"],"exact_published_prerelease")
def publish(repo,head,expected):
 p,h,api=verify(repo,head)
 need(re.fullmatch("[a-f0-9]{64}",expected) and h==expected,"exact_verified_finalize_plan_hash")
 token=api["final_token"]();rid=p["draft_id"];source=p["source_commit"]
 api["release"](token,rid,source);api["no_existing_tag"](token);exact_assets(api,token,p)
 data=json.dumps({"draft":False,"prerelease":True,"make_latest":"false"},separators=(",",":")).encode()
 c=http.client.HTTPSConnection("api.github.com",timeout=60,context=ssl.create_default_context())
 try:
  c.request("PATCH",f"/repos/{REPO}/releases/{rid}",body=data,headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","User-Agent":"RattleVCS-prerelease-finalize/1","X-GitHub-Api-Version":"2022-11-28","Content-Type":"application/json"})
  response=c.getresponse();need(response.status==200,"finalization_http_"+str(response.status))
  raw=response.read(1024*1024+1);need(len(raw)<=1024*1024,"bounded_finalize_reply")
  published(json.loads(raw),p)
 finally:c.close()
 _,r=api["req"]("api.github.com","GET",f"/repos/{REPO}/releases/{rid}",token);published(r,p);exact_assets(api,token,p)
 # Publishing is never retried. A tag may become visible after the
 # successful PATCH, so only bounded read-only 404 rechecks are allowed.
 for attempt in range(5):
  status,t=api["req"]("api.github.com","GET",f"/repos/{REPO}/git/ref/tags/{TAG}",token,expected=(200,404))
  if status==200:break
  if attempt<4:time.sleep(2)
 else:raise AssertionError("published_tag_not_yet_visible_no_retry")
 need(t.get("ref")=="refs/tags/"+TAG and t.get("object",{}).get("type")=="commit" and t["object"].get("sha")==source,"published_tag_exact_source_commit")
 api["safe_receipt"]({"status":"EXACT_PRERELEASE_PUBLISHED","draft_id":int(rid),"source_commit":source,"tag":TAG,"prerelease":True,"draft":False,"make_latest":False,"assets":p["assets"]})
if __name__=="__main__":
 try:
  if len(sys.argv)==4 and sys.argv[1]=="--verify":
   p,h,_=verify(Path(sys.argv[2]),sys.argv[3]);print(json.dumps({"plan_sha256":h,"draft_id":p["draft_id"],"source_commit":p["source_commit"]},sort_keys=True))
  elif len(sys.argv)==5 and sys.argv[1]=="--publish":publish(Path(sys.argv[2]),sys.argv[3],sys.argv[4])
  else:raise AssertionError("exact_finalize_args")
 except Exception as e:
  print("FAIL finalize "+(str(e) if isinstance(e,AssertionError) else type(e).__name__),file=sys.stderr)
  sys.exit(1)
