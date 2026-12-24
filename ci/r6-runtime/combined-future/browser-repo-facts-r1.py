#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Complete the optional Rust browser repo-facts QA using fresh local data only.

Run on the already admitted unified R6 source. Git and the pinned public
legacy source are test-only fixtures, not product runtime. No external
network is used here, no live Forge mounts, credentials or user records.
"""
import hashlib,os,re,subprocess,sys,tempfile
from pathlib import Path
sys.dont_write_bytecode=True
PUBLIC_COMMIT="22d9ffda167a86373f1d55cfdaffe9b46722c77c"
MANIFEST_SHA="edd3be4e5f037b5b2ee52ecbb4844594ea82a7d10a124ca3afb6e198b88c8ae3"
PINS={
 "forge_auth.py":"18e7a9073a290249aeaa765c6e28665b0b336c21e3e1fcff76105e86deb4e283",
 "forge_issues.py":"14a4d979987e956876241e4af54e61c6c63cb6a51a108e0bbec6d8de59a0541b",
 "forge_discussions.py":"1737899de2869e5ac5c9b12ee6dc31cfae9fffc89d2def8f34da54062629c689",
}
GIT_ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C.UTF-8","GIT_CONFIG_NOSYSTEM":"1",
 "GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0","GIT_AUTHOR_NAME":"Fixture",
 "GIT_AUTHOR_EMAIL":"fixture@example.invalid","GIT_COMMITTER_NAME":"Fixture",
 "GIT_COMMITTER_EMAIL":"fixture@example.invalid","GIT_AUTHOR_DATE":"2026-01-01T00:00:00Z",
 "GIT_COMMITTER_DATE":"2026-01-01T00:00:00Z"}
def need(ok,name):
 if not ok: raise AssertionError(name)
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def git(*args,cwd=None):
 return subprocess.run(["git",*map(str,args)],cwd=cwd,env=GIT_ENV,check=True,
  stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=25).stdout
def public(app):
 need(git("-C",app,"rev-parse","HEAD").decode().strip()==PUBLIC_COMMIT,"public_commit")
 need(not git("-C",app,"status","--porcelain","--untracked-files=all"),"public_clean")
 for name,h in PINS.items():
  file=app/name
  need(file.resolve(strict=True)==file and file.is_file() and sha(file)==h,"legacy_source_pin_"+name)
def mode_tree(root):
 for p in (root,*root.rglob("*")):
  need(not p.is_symlink() and (p.is_dir() or p.is_file()),"fixture_regular_paths")
  p.chmod(0o700 if p.is_dir() else 0o600)
def seed_db(root,app):
 sys.path.insert(0,str(app))
 from forge_auth import Store
 from forge_issues import IssueStore
 from forge_discussions import DiscussionStore
 dbdir=root/"old-029";dbdir.mkdir(mode=0o700)
 s=Store(dbdir);password="synthetic fixture only password"
 s.bootstrap("owner",password);s.register_repo("sample")
 token,csrf=s.login("owner",password);actor=(token,csrf)
 i=IssueStore(s);d=DiscussionStore(s)
 issue=i.create("sample",actor=actor,title="Rust <test>",body="safe issue")
 i.comment("sample",issue["number"],"test comment",actor=actor)
 cat=d.create_category("sample",actor=actor,name="Test Q&A",kind="qa")
 t=d.create_topic("sample",actor=actor,category_number=cat["number"],title="Visible",body="body")
 d.reply("sample",t["number"],"visible answer",actor=actor)
 reply=d.reply("sample",t["number"],"private hidden payload",actor=actor)
 d.hide_reply("sample",t["number"],reply["number"],actor=actor)
 hidden=d.create_topic("sample",actor=actor,category_number=cat["number"],title="Secret title",body="Secret body")
 d.hide_topic("sample",hidden["number"],actor=actor)
 db=dbdir/"auth.sqlite3"
 need(db.is_file() and not db.is_symlink(),"fresh_schema6_database")
 return db
CONFIG="[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"
def seed_git(root):
 bare=root/"sample.git";work=root/"work"
 git("init","--bare","--initial-branch=main",bare)
 git("init","--initial-branch=main",work)
 (work/"src").mkdir()
 (work/"src"/"деталь.rs").write_text("проверка <script>\n",encoding="utf-8")
 (work/"README.md").write_text("# Test\n\nplain",encoding="utf-8")
 git("add",".",cwd=work)
 git("commit","-m","test commit",cwd=work)
 git("branch","feature/work",cwd=work)
 git("push",bare,"main","feature/work",cwd=work)
 (bare/"config").write_text(CONFIG)
 (bare/".rv-forge-registration").write_text("sample:"+"a"*64)
 mode_tree(bare)
 need(not git("--git-dir="+str(bare),"fsck","--strict","--full","--no-dangling"),"stock_loose_fsck")
 empty=root/"new-repo.git";empty.mkdir(mode=0o700)
 for rel in ("objects","objects/info","objects/pack","refs","refs/heads","refs/tags"):
  (empty/rel).mkdir(mode=0o700)
 for name,value in (("config",CONFIG),("HEAD","ref: refs/heads/main\n"),(".rv-forge-registration","new-repo:"+"b"*64)):
  p=empty/name;p.write_text(value);p.chmod(0o600)
 return bare,empty
def test(name,env,src):
 p=subprocess.run(["cargo","+1.85.1","test","--locked","--offline","-p","rv-browser","--bin","rv-browser",name,"--","--exact","--nocapture"],
    cwd=src,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=120)
 # Only bounded test output is passed through. Its fixture contains no
 # production data and the names of exact tests must appear as executed.
 out=p.stdout.decode("utf-8","replace")
 if p.returncode!=0:
  print(out[-6000:]);raise AssertionError("cargo_fixture_failure")
 need(re.search(r"^test "+re.escape(name)+r" \.\.\. ok$",out,re.M) is not None,"exact_test_executed")
 need(re.search(r"test result: ok\. 1 passed; 0 failed; 0 ignored;",out) is not None,"exact_test_count")
 print("PASS "+name,flush=True)
def main():
 need(len(sys.argv)==2 and os.geteuid()!=0,"public_argument_nonroot")
 if "RUNNER_TEMP" not in os.environ:raise AssertionError("ci_disposable_root")
 staging=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
 src=Path(os.environ["RV_SOURCE"]).resolve(strict=True)
 target=Path(os.environ["CARGO_TARGET_DIR"]).resolve(strict=True)
 sqlite=Path(os.environ["RV_SQLITE_LIB"]).resolve(strict=True)
 app=Path(sys.argv[1]).resolve(strict=True)
 need(all(x.is_relative_to(staging) for x in (src,target,sqlite,app)),"disposable_ci_paths")
 need(sha(src/"SOURCE-FILES.sha256")==MANIFEST_SHA,"unified_source_manifest")
 subprocess.run(["sha256sum","--strict","-c","SOURCE-FILES.sha256","--quiet"],cwd=src,check=True,timeout=20)
 subprocess.run(["sha256sum","--strict","-c","libsqlite3.so.0.sha256","--quiet"],cwd=sqlite.parent,check=True,timeout=20)
 public(app)
 os.umask(0o077)
 with tempfile.TemporaryDirectory(prefix="rv-ui-facts-",dir=staging) as t:
  root=Path(t);db=seed_db(root,app);bare,empty=seed_git(root)
  env=dict(os.environ,**GIT_ENV,RV_REPO_FACTS_QA_DB=str(db),RV_UI_UNBORN_QA_ROOT=str(empty),
   RV_UI_CODE_QA_ROOT=str(bare),LD_LIBRARY_PATH=str(sqlite.parent),RUSTFLAGS="-Lnative="+str(sqlite.parent),
   RV_RELEASE_VERSION="0.30.0",CARGO_NET_OFFLINE="true")
  env["PATH"]=os.environ["PATH"] # retain rustup Cargo while Git uses isolated config
  # The .29 test helpers insert the actual legacy schema using the
  # disposable original Store; each target environment is present and
  # points to a uniquely created, explicit source.
  need(all(Path(env[n]).exists() for n in ("RV_REPO_FACTS_QA_DB","RV_UI_UNBORN_QA_ROOT","RV_UI_CODE_QA_ROOT")),"no_optional_fixture_skip")
  test("repo_facts::tests::actual_old029_fixture",env,src)
  test("repo_facts::git_code_tests::native_unborn_repository",env,src)
  code="repo_facts::git_code_tests::native_git_fixture_code"
  test(code,env,src)
  git("--git-dir="+str(bare),"branch","-m","feature/work","review")
  git("--git-dir="+str(bare),"gc","--aggressive","--prune=now")
  (bare/"config").write_text(CONFIG)
  mode_tree(bare)
  need((bare/"packed-refs").is_file() and any((bare/"objects/pack").glob("*.pack")) and not (bare/"refs/heads/main").exists(),"genuine_packed_repo")
  need(not git("--git-dir="+str(bare),"fsck","--strict","--full","--no-dangling"),"stock_packed_fsck")
  test(code,env,src)
  print("PASS synthetic DB hidden content/owner audit, unborn Git, loose UTF-8 Git, packed UTF-8 Git; 4 explicit invocations, no optional skip")
 public(app)
if __name__=="__main__":main()
