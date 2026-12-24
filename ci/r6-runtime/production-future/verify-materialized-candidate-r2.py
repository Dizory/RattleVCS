#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exact materialized source /rust tree, Git blobs and working bytes."""
import hashlib,os,re,stat,subprocess,sys
from pathlib import Path
EXPECTED_MANIFEST="1f0705ad8a6016eb12cc63d848eaac6d2ca2b96d5609f1e4a695ec2da602780c"
EXPECTED_INVENTORY="c6ca0add873c5eb148cde90c9430f358f795888c999a93bc66d820684a01444f"
def need(v,l):
 if not v:raise AssertionError(l)
def digest(b):return hashlib.sha256(b).hexdigest()
def valid_path(s):return bool(re.fullmatch(r"[a-zA-Z0-9_./-]{1,240}",s)) and all(x not in ("",".","..") for x in s.split("/"))
def run(repo,commit,inv):
 need(re.fullmatch("[a-f0-9]{40}",commit) is not None,"exact_candidate_commit")
 need(repo.resolve()==repo and repo.is_dir() and not repo.is_symlink(),"exact_checkout")
 src=repo/"rust"
 need(src.is_dir() and not src.is_symlink(),"materialized_source")
 need(digest(inv.read_bytes())==EXPECTED_INVENTORY,"exact_git_inventory")
 expected={}
 for line in inv.read_text().splitlines():
  blob,mode,size,path=line.split("\t")
  need(re.fullmatch("[a-f0-9]{40}",blob) and mode=="100644" and size.isdecimal() and str(int(size))==size and valid_path(path) and path not in expected,"canonical_inventory")
  expected[path]=(blob,mode,int(size))
 need(len(expected)==377,"exact_inventory_count")
 def git(*args):
  return subprocess.run(["git","-C",str(repo),*args],check=True,capture_output=True,timeout=30).stdout
 need(git("rev-parse","HEAD").decode().strip()==commit,"exact_checkout_head")
 rows=git("ls-tree","-r","-l","-z","--full-tree",commit,"--","rust/").split(b"\0")
 need(rows[-1]==b"","git_tree_framing")
 actual={}
 for row in rows[:-1]:
  head,path=row.decode("ascii").split("\t");mode,kind,blob,size=head.split()
  need(kind=="blob" and path.startswith("rust/") and path[5:] not in actual,"git_regular_blob")
  actual[path[5:]]=(blob,mode,int(size))
 need(actual==expected,"exact_git_blob_inventory")
 actual_files=set()
 for root,dirs,files in os.walk(src,followlinks=False):
  for name in dirs:
   p=Path(root)/name;m=p.lstat()
   need(stat.S_ISDIR(m.st_mode),"no_symlink_or_special_directory")
  for name in files:
   p=Path(root)/name;key=p.relative_to(src).as_posix();m=p.lstat()
   need(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and key in expected and key not in actual_files,"only_expected_regular_source")
   need(m.st_size==expected[key][2] and not m.st_mode&0o111,"source_size_and_mode")
   data=p.read_bytes()
   blob=hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()
   need(blob==expected[key][0],"worktree_blob_exact")
   actual_files.add(key)
 need(actual_files==set(expected),"exact_worktree_file_set")
 manifest=src/"SOURCE-FILES.sha256"
 need(digest(manifest.read_bytes())==EXPECTED_MANIFEST,"exact_source_manifest")
 entries={}
 for line in manifest.read_text().splitlines():
  m=re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9_./-]{1,240})",line)
  need(m and valid_path(m[2]) and m[2] not in entries,"exact_source_manifest_row")
  entries[m[2]]=m[1]
 need(set(entries)==set(expected)-{"SOURCE-FILES.sha256"},"manifest_complete")
 for key,h in entries.items():need(digest((src/key).read_bytes())==h,"worktree_sha256_exact")
 need(git("status","--porcelain","--untracked-files=all","--","rust/")==b"","clean_materialized_source")
 print("PASS exact materialized native source: 377 Git blobs, 376 SHA256 source files")
if __name__=="__main__":
 try:
  need(len(sys.argv)==4,"exact_verifier_args")
  run(Path(sys.argv[1]),sys.argv[2],Path(sys.argv[3]))
 except Exception as e:
  print("FAIL materialized source "+(str(e) if isinstance(e,AssertionError) else type(e).__name__),file=sys.stderr)
  sys.exit(1)
