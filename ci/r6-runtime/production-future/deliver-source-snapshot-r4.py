#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Explicit final delivery step only, fixed repository, existing draft only.
Explicit draft creation in dedicated final job only; never publish, overwrite, delete, registry or artifact service.
Never print request headers, tokens, response bodies, or raw exceptions.
"""
import gzip,hashlib,http.client,io,json,os,re,runpy,ssl,stat,sys,tarfile
from pathlib import Path
from urllib.parse import quote
REPO="Dizory/RattleVCS";TAG="v0.30.0-rc.1";VERSION="0.30.0";BRANCH="refs/heads/release/0.30.0-candidate"
SOURCE="1f0705ad8a6016eb12cc63d848eaac6d2ca2b96d5609f1e4a695ec2da602780c"
LIMIT=2*1024*1024*1024;MAX_JSON=1024*1024;MAX_RECEIPTS=8*1024*1024
def need(v,l):
 if not v:raise AssertionError(l)
def sha(p):
 with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def valid_sha(v):return isinstance(v,str) and re.fullmatch("[a-f0-9]{40}",v)
def number(v):return isinstance(v,str) and re.fullmatch("[1-9][0-9]{0,18}",v)
def req(host,method,path,token=None,file=None,mime=None,expected=(200,)):
 need(host in ("api.github.com","uploads.github.com") and path.startswith("/repos/"+REPO+"/"),"fixed_github_endpoint")
 need(method=="GET" and file is None or method=="POST" and host=="uploads.github.com" and file is not None and token,"exact_http_method")
 headers={"Accept":"application/vnd.github+json","User-Agent":"RattleVCS-draft-delivery/1","X-GitHub-Api-Version":"2022-11-28"}
 if token:headers["Authorization"]="Bearer "+token
 c=http.client.HTTPSConnection(host,timeout=60,context=ssl.create_default_context())
 try:
  if file is None:c.request(method,path,headers=headers)
  else:
   n=file.stat().st_size;need(0<n<LIMIT,"bounded_asset_size")
   headers.update({"Content-Length":str(n),"Content-Type":mime})
   c.putrequest(method,path)
   for k,v in headers.items():c.putheader(k,v)
   c.endheaders()
   with file.open("rb") as f:
    sent=0
    while chunk:=f.read(1024*1024):
     sent+=len(chunk);need(sent<=n,"stable_asset_size");c.send(chunk)
    need(sent==n,"exact_asset_size")
  r=c.getresponse()
  need(r.status in expected,"github_http_"+str(r.status))
  data=r.read(MAX_JSON+1);need(len(data)<=MAX_JSON,"bounded_github_reply")
  return r.status,json.loads(data)
 finally:c.close()
def prior(run_id,commit):
 need(number(run_id) and valid_sha(commit),"exact_prior_run")
 _,r=req("api.github.com","GET",f"/repos/{REPO}/actions/runs/{run_id}")
 need(str(r.get("id"))==run_id and r.get("head_sha")==commit and r.get("head_branch")=="ci/r6-candidate" and r.get("status")=="completed" and r.get("conclusion")=="success" and r.get("path")==".github/workflows/r6-runtime.yml","prior_production6_success")
 print("PASS exact approved Production6 public workflow run completed successfully")
def simple_file(p):
 m=p.lstat()
 return stat.S_ISREG(m.st_mode) and m.st_nlink==1
def check_bundle(root,arch,kind):
 need(root.is_dir() and not root.is_symlink(),"exact_local_bundle")
 archive=f"RattleVCS-{kind}-{VERSION}-linux-{arch}.docker.tar.gz"
 required={"IMAGE.txt","ARCHIVE-VERIFIED.json","SHA256SUMS",archive,"notices"}
 need({x.name for x in root.iterdir()}==required,"exact_bundle_top_level")
 need((root/"notices").is_dir() and not (root/"notices").is_symlink(),"notice_directory")
 allfiles={}
 for base,dirs,files in os.walk(root,followlinks=False):
  for n in dirs:need(stat.S_ISDIR((Path(base)/n).lstat().st_mode),"no_symlink_notice_dir")
  for n in files:
   p=Path(base)/n;rel=p.relative_to(root).as_posix()
   need(re.fullmatch("[a-zA-Z0-9_./-]{1,256}",rel) and all(t not in ("",".","..") for t in rel.split("/")) and simple_file(p) and rel not in allfiles,"only_regular_receipt")
   allfiles[rel]=p
 need(len(allfiles)<=132,"bounded_notice_count")
 entries={}
 for line in (root/"SHA256SUMS").read_text().splitlines():
  m=re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9_./-]{1,256})",line)
  need(m and m[2] not in entries and m[2] in allfiles,"exact_receipt_manifest_row")
  entries[m[2]]=m[1]
 need(set(entries)==set(allfiles)-{"SHA256SUMS"},"complete_receipt_manifest")
 need(0<(root/archive).stat().st_size<LIMIT,"archive_under_two_gib")
 receipts=[n for n in allfiles if n!=archive]
 need(sum(allfiles[n].stat().st_size for n in receipts)<=MAX_RECEIPTS,"bounded_notice_total")
 for n,h in entries.items():need(sha(allfiles[n])==h,"exact_local_bundle_hash")
 notes=root/"notices"
 for n in ("SOURCE-FILES.sha256","NATIVE-RUNTIME-FILES.sha256","PROJECT-LICENSE","system/packages.txt","system/ca-certificates.copyright"):
  need(n in [x[len("notices/"):] for x in receipts if x.startswith("notices/")] and (notes/n).stat().st_size>0,"complete_native_license_notice")
 full=notes/("SOURCE-FILES.sha256" if kind=="server" else "UNIFIED-SOURCE-FILES.sha256")
 need(full.is_file() and sha(full)==SOURCE,"exact_candidate_in_package")
 if kind=="server":
  need((notes/"system/sqlite-3.55.0.PUBLIC-DOMAIN").is_file() and (notes/"system/sqlite-3.55.0-provenance").is_file(),"sqlite_notice")
 else:need((notes/"system/libcurl.version").is_file() and (notes/"CANDIDATE-VERSION").read_text().strip()==VERSION,"sidecar_notice")
 record={}
 for line in (root/"IMAGE.txt").read_text().splitlines():
  k,v=line.split(" ",1);need(k not in record,"unique_image_receipt");record[k]=v
 need(set(record)=={"image","architecture","version","kind","runtime-manifest","source-manifest","local-only"} and
      re.fullmatch("sha256:[a-f0-9]{64}",record["image"]) and record["architecture"]=="linux/"+arch and record["version"]==VERSION and record["kind"]==kind and record["runtime-manifest"]==sha(notes/"NATIVE-RUNTIME-FILES.sha256") and record["source-manifest"]==SOURCE and record["local-only"]=="yes","exact_image_receipt")
 witness=json.loads((root/"ARCHIVE-VERIFIED.json").read_text())
 need(witness.get("status")=="PASS" and witness.get("image")==record["image"] and witness.get("architecture")=="linux/"+arch and witness.get("kind")==kind and witness.get("config_and_layer_digests_verified") is True and isinstance(witness.get("layers"),int) and 1<=witness["layers"]<=16,"verified_archive_witness")
 return archive,allfiles,receipts,entries[archive]
def assemble(root,out,arch,kind):
 archive,allfiles,receipts,digest=check_bundle(root,arch,kind)
 stem=archive.removesuffix(".docker.tar.gz")
 receipt=out/(stem+".notices.tar.gz")
 with receipt.open("xb") as file,gzip.GzipFile(fileobj=file,mode="wb",filename="",mtime=0) as zipped,tarfile.open(fileobj=zipped,mode="w|") as t:
  for n in sorted(receipts):
   data=allfiles[n].read_bytes();item=tarfile.TarInfo(n)
   item.size=len(data);item.mtime=0;item.uid=item.gid=0;item.mode=0o644
   t.addfile(item,io.BytesIO(data))
 # Verify the generated receipt tar independently before use.
 with tarfile.open(receipt,"r:gz") as t:
  members=t.getmembers();need([i.name for i in members]==sorted(receipts),"exact_receipt_archive_list")
  for i in members:
   f=t.extractfile(i);need(i.isfile() and f is not None and hashlib.sha256(f.read()).hexdigest()==sha(allfiles[i.name]),"exact_receipt_archive_bytes")
 sums=out/(stem+".SHA256SUMS")
 with sums.open("x") as f:f.write(digest+"  "+archive+"\n"+sha(receipt)+"  "+receipt.name+"\n")
 return [(root/archive,"application/gzip",digest),(receipt,"application/gzip",sha(receipt)),(sums,"text/plain",sha(sums))]
def release(token,rid,commit):
 _,r=req("api.github.com","GET",f"/repos/{REPO}/releases/{rid}",token)
 need(str(r.get("id"))==rid and r.get("tag_name")==TAG and r.get("target_commitish")==commit and r.get("draft") is True and r.get("prerelease") is True and r.get("published_at") is None and r.get("upload_url")==f"https://uploads.github.com/repos/{REPO}/releases/{rid}/assets{{?name,label}}","exact_existing_unpublished_draft")
 status,t=req("api.github.com","GET",f"/repos/{REPO}/git/ref/tags/{TAG}",token,expected=(200,404))
 if status==200:need(t.get("ref")=="refs/tags/"+TAG and t.get("object",{}).get("type")=="commit" and t["object"].get("sha")==commit,"existing_tag_exact_commit")
 return r
def asset_records(token,rid):
 result={}
 for page in range(1,5):
  _,rows=req("api.github.com","GET",f"/repos/{REPO}/releases/{rid}/assets?per_page=100&page={page}",token)
  need(isinstance(rows,list) and len(rows)<=100,"bounded_draft_asset_list")
  for r in rows:
   n=r.get("name");need(isinstance(n,str) and n not in result,"unique_existing_asset")
   result[n]=r
  if len(rows)<100:return result
 raise AssertionError("bounded_draft_asset_pages")
def asset_names(token,rid):return set(asset_records(token,rid))
def witness_asset(r,name,size,digest):
 need(r.get("name")==name and r.get("size")==size and r.get("state")=="uploaded" and r.get("digest")=="sha256:"+digest and isinstance(r.get("id"),int) and r["id"]>0,"github_asset_digest_and_size")
 return {"name":name,"id":r["id"],"size":size,"sha256":digest}
def safe_receipt(value):
 line=json.dumps(value,sort_keys=True,separators=(",",":"))
 print(line)
 summary=Path(os.environ["GITHUB_STEP_SUMMARY"])
 with summary.open("a") as f:f.write("\n```json\n"+line+"\n```\n")

def authorized_snapshot(head,plan_sha):
 need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and os.environ.get("GITHUB_REPOSITORY")==REPO and os.environ.get("GITHUB_REF")==BRANCH and os.environ.get("GITHUB_EVENT_NAME")=="push" and os.environ.get("GITHUB_SHA")==head,"explicit_hosted_push_context")
 need(re.fullmatch("[a-f0-9]{64}",plan_sha) and valid_sha(head),"exact_verified_plan_hash")
 checker=Path(__file__).with_name("verify-release-snapshot-plan-r3.py")
 need(sha(checker)=="34909de6731bb357d7b04acd383d5329752fb49749587500a0320d5885a73dd8","exact_snapshot_checker")
 helpers=runpy.run_path(str(checker))
 repo=Path(os.environ["GITHUB_WORKSPACE"])
 plan,actual=helpers["current_plan"](repo,head)
 need(actual==plan_sha and plan["source_commit"]!=head,"exact_committed_authorization")
 # Recheck current default workflow tree immediately before API mutation.
 # The verifier strips release tokens from its anonymous Git subprocesses.
 helpers["source_workflow_unchanged"](repo,plan["source_commit"])
 for row in plan["prior_runs"]:prior(row["id"],row["head"])
 return plan["source_commit"]
def final_token():
 token=os.environ.get("GITHUB_TOKEN","");need(bool(token) and "\n" not in token and "\r" not in token,"final_step_token")
 return token
def no_existing_release(token):
 for page in range(1,5):
  _,rows=req("api.github.com","GET",f"/repos/{REPO}/releases?per_page=100&page={page}",token)
  need(isinstance(rows,list) and len(rows)<=100 and all(r.get("tag_name")!=TAG for r in rows),"no_existing_release_or_draft")
  if len(rows)<100:return
 raise AssertionError("bounded_release_pages")
def no_existing_tag(token):
 status,_=req("api.github.com","GET",f"/repos/{REPO}/git/ref/tags/{TAG}",token,expected=(200,404))
 need(status==404,"no_existing_tag")
def create_draft(head,plan_sha):
 commit=authorized_snapshot(head,plan_sha);token=final_token()
 no_existing_release(token);no_existing_tag(token)
 # No target workflow permission expansion: target is the separately
 # approved source-only snapshot, never this automation workflow commit.
 body={"tag_name":TAG,"target_commitish":commit,"name":"RattleVCS 0.30.0-rc.1","body":"Native Rust release candidate. Isolated native AMD64 and ARM64 build/runtime gates and Docker archives. Not a stable release or physical phone deployment. Draft assets require separate verification and publication approval.","draft":True,"prerelease":True,"generate_release_notes":False,"make_latest":"false"}
 data=json.dumps(body,separators=(",",":")).encode()
 c=http.client.HTTPSConnection("api.github.com",timeout=60,context=ssl.create_default_context())
 try:
  c.request("POST",f"/repos/{REPO}/releases",body=data,headers={"Authorization":"Bearer "+token,"Accept":"application/vnd.github+json","User-Agent":"RattleVCS-draft-delivery/1","X-GitHub-Api-Version":"2022-11-28","Content-Type":"application/json"})
  response=c.getresponse();need(response.status==201,"draft_creation_http_"+str(response.status))
  raw=response.read(MAX_JSON+1);need(len(raw)<=MAX_JSON,"bounded_draft_creation_reply")
  r=json.loads(raw)
 finally:c.close()
 rid=str(r.get("id"));need(number(rid),"created_draft_id")
 release(token,rid,commit);no_existing_tag(token)
 need(not asset_names(token,rid),"new_draft_has_no_assets")
 out=Path(os.environ["GITHUB_OUTPUT"])
 with out.open("a") as f:f.write("draft_id="+rid+"\nsource_commit="+commit+"\n")
 safe_receipt({"status":"DRAFT_CREATED","draft_id":int(rid),"source_commit":commit,"tag":TAG,"draft":True,"prerelease":True})
def deliver(temp,arch,rid,head,plan_sha):
 commit=authorized_snapshot(head,plan_sha)
 need(number(rid) and arch in ("amd64","arm64") and temp.resolve()==temp and str(temp)==os.environ.get("RUNNER_TEMP"),"exact_delivery_target")
 token=final_token()
 out=temp/("rv-prerelease-delivery-"+arch);out.mkdir(mode=0o700)
 assets=[]
 for kind in ("server","release-check"):
  assets+=assemble(temp/("rv-dist-"+kind+"-"+arch),out,arch,kind)
 names={p.name for p,_,_ in assets};need(len(names)==6,"six_unique_approved_assets")
 release(token,rid,commit)
 need(not names&asset_names(token,rid),"no_existing_asset_overwrite")
 receipts=[]
 for file,mime,digest in assets:
  # Reconfirm draft still exists and is not published/repointed before each
  # upload. GitHub rejects duplicate names; we never delete or replace.
  release(token,rid,commit)
  need(file.name not in asset_names(token,rid) and sha(file)==digest and 0<file.stat().st_size<LIMIT,"unchanged_unique_asset")
  _,r=req("uploads.github.com","POST",f"/repos/{REPO}/releases/{rid}/assets?name="+quote(file.name,safe=""),token,file,mime,expected=(201,))
  witness=witness_asset(r,file.name,file.stat().st_size,digest);receipts.append(witness)
  safe_receipt({"status":"ASSET_UPLOADED","draft_id":int(rid),"source_commit":commit,"tag":TAG,"asset":witness})
 actual=asset_records(token,rid)
 need(names<=set(actual),"all_approved_assets_present")
 for w in receipts:need(witness_asset(actual[w["name"]],w["name"],w["size"],w["sha256"])==w,"exact_listed_asset_after_upload")
 release(token,rid,commit)
 safe_receipt({"status":"DRAFT_ASSETS_VERIFIED","draft_id":int(rid),"source_commit":commit,"tag":TAG,"architecture":arch,"assets":receipts,"draft":True,"prerelease":True})

if __name__=="__main__":
 try:
  if len(sys.argv)==4 and sys.argv[1]=="--verify-prior":prior(*sys.argv[2:])
  elif len(sys.argv)==4 and sys.argv[1]=="--create-draft":create_draft(*sys.argv[2:])
  elif len(sys.argv)==7 and sys.argv[1]=="--deliver":deliver(Path(sys.argv[2]),*sys.argv[3:])
  else:raise AssertionError("exact_delivery_args")
 except Exception as e:
  print("FAIL draft delivery "+(str(e) if isinstance(e,AssertionError) else type(e).__name__),file=sys.stderr)
  sys.exit(1)
