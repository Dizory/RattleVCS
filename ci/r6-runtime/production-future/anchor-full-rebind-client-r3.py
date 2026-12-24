#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Reuses pinned full OCI client; saves single synthetic read PAT for a
second independent namespace. Read-only second phase, no new credentials."""
import hashlib, importlib.util, io,json,os,re,sys
from pathlib import Path
p=Path(__file__).with_name("anchor-full-client-r6.py")
assert hashlib.sha256(p.read_bytes()).hexdigest()=="64058d83a8558135873e69659b59f4da5353130f67c818d19416e07d6baca964"
spec=importlib.util.spec_from_file_location("sealed_full_client",p)
c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
def run(root,net,mnt,lfs,pin,data):
 if data.get("mode")!="rebind":
  original=c.issue_pat
  def capture(h,cookie,scope):
   value=original(h,cookie,scope)
   if scope=="read":
    fd=os.open(root/"rebind-read-pat",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as f:f.write(value);f.flush();os.fsync(f.fileno())
   return value
  c.issue_pat=capture
  sys.stdin=io.StringIO(json.dumps(data))
  return c.run(root,net,mnt,lfs,pin)
 c.PHASE="manual_rebind_read_only"
 c.private(root,net,mnt)
 home=root/"client-home";home.mkdir(mode=0o700);c.ENV["HOME"]=str(home)
 c.need(lfs.is_file() and lfs.name=="git-lfs" and c.sha(lfs)==pin,"pinned_stock_lfs_sha")
 c.ENV["PATH"]=str(lfs.parent)+":"+c.ENV["PATH"]
 c.need(c.cmd("git","lfs","version").decode().split()[0]=="git-lfs/3.6.1","pinned_stock_lfs_version")
 pat=data["pat"];tip=data["tip"];oid=data["oid"]
 c.need(re.fullmatch("rvp_[A-Za-z0-9_-]{43}",pat) and re.fullmatch("[0-9a-f]{40}",tip) and re.fullmatch("[0-9a-f]{64}",oid),"protected_fixture_inputs")
 with c.proxy(root) as (ctx,ca):
  url=c.ORIGIN+"/git/"+c.SLUG+".git"
  c.PHASE="manual_rebind_git_ref_clone"
  c.need(c.git(root,"ls-remote",url,"refs/heads/main",pat=pat,ca=ca,label='rebind_ls_remote').decode().strip()==tip+"\trefs/heads/main","same_existing_pat_and_tip")
  dest=root/"rebound";c.git(root,"clone","-q",url,dest,pat=pat,ca=ca,label='rebind_clone')
  c.need(c.git(dest,"rev-parse","HEAD",label='rebind_cloned_tip').decode().strip()==tip,"same_cloned_tip")
  c.git(dest,"fsck","--strict","--full","--no-dangling",label='rebind_clone_fsck')
  c.PHASE="manual_rebind_stock_lfs"
  pointer=f"version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 65536\n".encode()
  c.need((dest/"fixture.cadbin").read_bytes()==pointer,"same_lfs_pointer")
  c.git(dest,"lfs","install","--local","--skip-smudge",pat=pat,ca=ca,label='rebind_lfs_install')
  cache=dest/".git/lfs/objects"/oid[:2]/oid[2:4]/oid
  c.need(not cache.exists(),"fresh_lfs_cache")
  c.git(dest,"lfs","fetch","--all","origin",pat=pat,ca=ca,label='rebind_lfs_fetch')
  c.need(cache.stat().st_size==65536 and c.sha(cache)==oid,"same_downloaded_lfs")
  c.git(dest,"lfs","checkout",pat=pat,ca=ca,label='rebind_lfs_checkout')
  c.need(c.sha(dest/"fixture.cadbin")==oid,"same_lfs_checkout")
  c.need(c.git(dest,"status","--porcelain","--untracked-files=all",pat=pat,ca=ca,label='rebind_stock_status')==b"","stock_rebind_clean")
 return {"status":"PASS","phase":"manual_readback_complete","existing_read_pat":True,"stock_git_clone_fsck":True,"final_tip":tip,"stock_lfs_sha256":oid,"stock_lfs_bytes":65536}
if __name__=="__main__":
 os.umask(0o077)
 try:
  c.need(len(sys.argv)==6,"exact_client_args")
  print(json.dumps(run(Path(sys.argv[1]),sys.argv[2],sys.argv[3],Path(sys.argv[4]),sys.argv[5],json.loads(sys.stdin.read(2048))),sort_keys=True))
 except Exception as e:
  safe=str(e) if isinstance(e,AssertionError) and re.fullmatch("[A-Za-z0-9_]{1,85}",str(e)) else None
  print(json.dumps({"status":"FAIL","phase":c.PHASE,"check":safe,"error_class":type(e).__name__,"checks":c.RESULT},sort_keys=True));sys.exit(1)
