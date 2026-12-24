#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Strict source-only release snapshot and separate one-file push approval.
No API mutation; anonymous fixed-origin Git inspection only.
"""
import hashlib,json,os,re,subprocess,sys
from pathlib import Path
REPO="Dizory/RattleVCS";BRANCH="refs/heads/release/0.30.0-candidate";SOURCE_BRANCH="refs/heads/release/0.30.0-source"
BASE="22d9ffda167a86373f1d55cfdaffe9b46722c77c";TAG="v0.30.0-rc.1"
SOURCE="1f0705ad8a6016eb12cc63d848eaac6d2ca2b96d5609f1e4a695ec2da602780c"
INVENTORY="c6ca0add873c5eb148cde90c9430f358f795888c999a93bc66d820684a01444f"
PLAN="ci/r6-release/authorization-plan.json"
RUST_TREE="bac55374e8ba94bca26cb5db4af786e005790568"
DOCS_TREE="8a807e3ee832fcf01957114eecd669a4b23202bc"
DOCS_PATHS=["release/0.30.0/PHYSICAL-ARM-ACCEPTANCE-DRAFT.ru.md","release/0.30.0/README.md","release/0.30.0/bootstrap-fresh-isolated-r3.sh","release/0.30.0/compose.full-v2-draft-r2.yaml"]
PRIOR=[{"id":"51526464410","head":"97199e9f013f1b6d9abf9fecd26677885f37d9c2"},{"id":"51527775898","head":"7c9ca131b9c8083de9dc8791573edd1416dce761"}]
def need(v,l):
 if not v:raise AssertionError(l)
def sha(v):return isinstance(v,str) and re.fullmatch("[a-f0-9]{40}",v)
def sha256(b):return hashlib.sha256(b).hexdigest()
def pairs(values):
 out={}
 for k,v in values:
  need(k not in out,"duplicate_plan_key");out[k]=v
 return out
def load(raw):
 need(len(raw)<=8192,"bounded_plan")
 r=json.loads(raw,object_pairs_hook=pairs)
 required={"format","authorization","repository","branch","source_branch","source_commit","automation_parent","tag","source_manifest","blob_inventory","base_main","prior_runs","rust_tree","release_docs_tree","approved_snapshot_other_paths"}
 need(isinstance(r,dict) and set(r)==required,"exact_plan_keys")
 need(r["format"]=="rattlevcs-draft-authorization-v1" and r["authorization"]=="CREATE_DRAFT_AND_UPLOAD_ONLY" and r["repository"]==REPO and r["branch"]==BRANCH and r["source_branch"]==SOURCE_BRANCH and r["tag"]==TAG and r["source_manifest"]==SOURCE and r["blob_inventory"]==INVENTORY and r["base_main"]==BASE and r["prior_runs"]==PRIOR and r["rust_tree"]==RUST_TREE and r["release_docs_tree"]==DOCS_TREE,"exact_release_authorization")
 need(sha(r["source_commit"]) and sha(r["automation_parent"]) and len({BASE,r["source_commit"],r["automation_parent"]})==3,"distinct_exact_snapshot_and_automation")
 extra=r["approved_snapshot_other_paths"]
 need(extra==DOCS_PATHS,"exact_four_reviewed_snapshot_docs")
 return r
def git(repo,*args):
 env={k:v for k,v in os.environ.items() if k not in ("GITHUB_TOKEN","GH_TOKEN","GIT_CONFIG_COUNT")}
 env.update(GIT_CONFIG_GLOBAL="/dev/null",GIT_CONFIG_NOSYSTEM="1",GIT_TERMINAL_PROMPT="0")
 return subprocess.run(["git","-C",str(repo),"-c","credential.helper=","-c","http.extraHeader=",*args],check=True,capture_output=True,timeout=90,env=env).stdout
def tree(repo,commit,p):
 raw=git(repo,"ls-tree",commit,"--",p).decode().splitlines()
 need(len(raw)<=1,"one_tree_entry")
 if not raw:return None
 mode,kind,oid,name=re.split(r"[ \t]",raw[0],maxsplit=3)
 need(mode=="040000" and kind=="tree" and sha(oid) and name==p,"exact_workflow_tree")
 return oid
def parent(repo,commit):
 rows=git(repo,"rev-list","--parents","-n","1",commit).decode().split()
 need(len(rows)==2 and rows[0]==commit and sha(rows[1]),"one_exact_parent")
 return rows[1]
def diff(repo,old,new):
 r=git(repo,"diff-tree","--no-commit-id","-r","--no-renames","--name-status","-z",old,new).split(b"\0")
 need(r[-1]==b"" and len(r)%2==1,"git_diff_framing")
 return [(r[i].decode("ascii"),r[i+1].decode("ascii")) for i in range(0,len(r)-1,2)]
def current_plan(repo,head):
 need(sha(head) and git(repo,"rev-parse","HEAD").decode().strip()==head,"exact_automation_head")
 raw=(repo/PLAN).read_bytes()
 need(raw==git(repo,"show",head+":"+PLAN),"committed_exact_plan_bytes")
 r=load(raw)
 need(parent(repo,head)==r["automation_parent"] and diff(repo,r["automation_parent"],head)==[("A",PLAN)],"single_added_authorization_plan")
 need(parent(repo,r["automation_parent"])==r["source_commit"] and parent(repo,r["source_commit"])==BASE,"exact_snapshot_commit_chain")
 return r,sha256(raw)
def source_workflow_unchanged(repo,source):
 need(git(repo,"remote","get-url","origin").decode().strip()=="https://github.com/"+REPO+".git","fixed_public_origin")
 # The source snapshot has no workflow changes relative pinned base OR
 # actual current remote default. Refuse rather than try unauthorized API.
 rows=git(repo,"ls-remote","--symref","origin","HEAD").decode().splitlines()
 need(len(rows)==2 and rows[0]=="ref: refs/heads/main\tHEAD","exact_remote_default_branch")
 head,label=rows[1].split("\t");need(sha(head) and label=="HEAD","actual_remote_main_head")
 git(repo,"fetch","--no-tags","--depth=1","origin",head)
 b=tree(repo,BASE,".github/workflows")
 need(tree(repo,source,".github/workflows")==b and tree(repo,head,".github/workflows")==b,"no_target_workflow_delta_vs_actual_default")
 result=git(repo,"ls-remote","origin",SOURCE_BRANCH).decode().splitlines()
 need(result==[source+"\t"+SOURCE_BRANCH],"exact_published_source_snapshot_ref")
def verify(repo,head,inv,helpers):
 r,planhash=current_plan(repo,head);source=r["source_commit"]
 need(repo.resolve()==repo and os.environ.get("GITHUB_REPOSITORY")==REPO and os.environ.get("GITHUB_REF")==BRANCH and os.environ.get("GITHUB_EVENT_NAME")=="push" and os.environ.get("GITHUB_SHA")==head,"exact_push_context")
 event=Path(os.environ["GITHUB_EVENT_PATH"])
 need(event.is_file() and event.stat().st_size<=4*1024*1024,"bounded_push_event")
 e=json.loads(event.read_bytes())
 need(e.get("ref")==BRANCH and e.get("before")==r["automation_parent"] and e.get("after")==head and e.get("created") is False and e.get("deleted") is False and e.get("forced") is False and e.get("repository",{}).get("full_name")==REPO and e["repository"].get("private") is False,"exact_nonforced_single_plan_push")
 need(sha256(inv.read_bytes())==INVENTORY,"exact_snapshot_inventory")
 expected={}
 for line in inv.read_text().splitlines():
  blob,mode,n,name=line.split("\t")
  need(sha(blob) and mode=="100644" and n.isdecimal() and name not in expected,"canonical_inventory")
  expected[name]=(blob,mode,int(n))
 need(len(expected)==377,"complete_snapshot_inventory")
 actual={}
 for row in git(repo,"ls-tree","-r","-l","-z","--full-tree",source,"--","rust/").split(b"\0")[:-1]:
  headrow,name=row.decode("ascii").split("\t");mode,kind,blob,n=headrow.split()
  need(kind=="blob" and name.startswith("rust/") and name[5:] not in actual,"snapshot_regular_git_blob")
  actual[name[5:]]=(blob,mode,int(n))
 need(actual==expected and git(repo,"diff","--name-only",source,head,"--","rust/")==b"","identical_materialized_source_snapshot_and_automation")
 need(tree(repo,source,"rust")==RUST_TREE and tree(repo,head,"rust")==RUST_TREE and tree(repo,source,"release/0.30.0")==DOCS_TREE and tree(repo,head,"release/0.30.0")==DOCS_TREE,"exact_rust_and_release_document_trees")
 paths=diff(repo,BASE,source)
 need(all(status in ("A","M") and path.startswith("rust/") or status=="A" and path in DOCS_PATHS for status,path in paths),"only_approved_snapshot_changes")
 extras={path for status,path in paths if not path.startswith("rust/")}
 need(extras==set(r["approved_snapshot_other_paths"]),"exact_reviewed_snapshot_other_paths")
 # All automation files are pre-pinned; no broader non-source changes.
 allowed={".github/workflows/rattlevcs-draft-prerelease.yml",".github/workflows/rattlevcs-finalize-prerelease.yml","ci/r6-runtime/production-future/release-delivery-push-inputs-r2.sha256"}
 for row in helpers.read_text().splitlines():
  _,path=row.split("  ",1);allowed.add("ci/r6-runtime/"+path)
 changes=diff(repo,source,r["automation_parent"])
 need(all(status in ("A","M") and path in allowed for status,path in changes),"only_pinned_automation_changes")
 source_workflow_unchanged(repo,source)
 print(json.dumps({"source_commit":source,"plan_sha256":planhash},sort_keys=True))
if __name__=="__main__":
 try:
  need(len(sys.argv)==5,"exact_snapshot_args")
  verify(Path(sys.argv[1]),sys.argv[2],Path(sys.argv[3]),Path(sys.argv[4]))
 except Exception as e:
  print("FAIL release snapshot "+(str(e) if isinstance(e,AssertionError) else type(e).__name__),file=sys.stderr)
  sys.exit(1)
