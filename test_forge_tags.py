"""Immutable tag interoperability on synthetic stock Git/Rattle repos."""
from pathlib import Path
import os,subprocess,tempfile,unittest
import forge_tags as tags,forge_git,receive_pack as wire
from test_forge_branches import serve
from test_forge_git import git,commit,TEST_GIT
@unittest.skipUnless(TEST_GIT,"stock Git unavailable")
class Tags(unittest.TestCase):
 def setUp(self):
    tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.d=Path(tmp.name)
    self.root=self.d/"forge";self.root.mkdir(0o700);self.repo=forge_git.create(self.root,"project")
    self.w=self.d/"work";self.w.mkdir();git(self.w,"init","-b","main","-q")
    (self.w/"test.txt").write_text("one");self.a=commit(self.w,"first")
 def test_tag_roundtrip_and_refusal(self):
    with serve(self.root) as (u,guard):
        git(self.w,"push",u,"main");git(self.w,"tag","v1.0")
        git(self.w,"push",u,"refs/tags/v1.0")
        (self.w/"test.txt").write_text("two");b=commit(self.w,"second");git(self.w,"push",u,"main")
        row=git(self.w,"ls-remote","--tags",u);self.assertIn(b"refs/tags/v1.0",row)
        git(self.d,"clone","-q",u,"cloned");cl=self.d/"cloned"
        self.assertEqual(git(cl,"rev-parse","v1.0"),self.a.encode());self.assertEqual(git(cl,"rev-parse","HEAD"),b.encode())
        git(cl,"fsck","--strict")
        for args in [("push","--force",u,"main:refs/tags/v1.0"),("push",u,":refs/tags/v1.0")]:
            p=subprocess.run(["git",*args],cwd=self.w,capture_output=True,timeout=10)
            self.assertNotEqual(p.returncode,0)
        git(self.w,"-c","user.name=Tester","-c","user.email=test@example.invalid","tag","-a","release","-m","annotated")
        p=subprocess.run(["git","push",u,"refs/tags/release"],cwd=self.w,capture_output=True,timeout=10)
        self.assertNotEqual(p.returncode,0)
        self.assertEqual(tags.snapshot(forge_git._ReadRepository(self.repo)),{"v1.0":self.a})
 def test_tag_rejects_unexpected_files_and_non_tip(self):
    with serve(self.root) as (u,_):
        git(self.w,"push",u,"main");(self.w/"unpublished").write_text("unpublished")
        commit(self.w,"unpublished");git(self.w,"tag","not-on-server")
        p=subprocess.run(["git","push",u,"refs/tags/not-on-server"],cwd=self.w,capture_output=True,timeout=10)
        self.assertNotEqual(p.returncode,0);self.assertFalse((self.repo/"refs/tags"/"not-on-server").exists())
        (self.repo/"refs/tags/bad").write_text("0"*39+"1\n")
        with self.assertRaises((ValueError,OSError)):tags.snapshot(forge_git._ReadRepository(self.repo))
 def test_existing_branch_tip_must_be_a_real_commit_on_read_and_create(self):
    # A missing object behind a syntactically valid local fixture ref is not
    # sufficient proof for listing or publishing a lightweight tag.
    oid=b"0"*39+b"1";heads=self.repo/"refs/heads";directory=self.repo/"refs/tags"
    (heads/"main").write_bytes(oid+b"\n")
    repo=forge_git._ReadRepository(self.repo)
    (directory/"existing").write_bytes(oid+b"\n")
    with self.assertRaises((ValueError,OSError)):tags.snapshot(repo)
    (directory/"existing").unlink()
    body=wire.pkt(wire.ZERO+b" "+oid+b" refs/tags/new-tag\0report-status\n")+b"0000"
    with self.assertRaises((ValueError,OSError)):tags.receive(repo,body,{})
    self.assertFalse((directory/"new-tag").exists())
 def test_publication_never_replaces_existing_ref_or_leaves_its_stage(self):
    directory=self.repo/"refs/tags";target=directory/"kept"
    target.write_bytes(self.a.encode()+b"\n")
    with self.assertRaises(FileExistsError):tags._record(forge_git._ReadRepository(self.repo),"kept",b"a"*40)
    self.assertEqual(target.read_bytes(),self.a.encode()+b"\n")
    self.assertEqual(sorted(path.name for path in directory.iterdir()),["kept"])
 def test_name_subset(self):
    for x in ["v2.05","test_10-xy","2026.1"]:self.assertTrue(tags.valid(x))
    for x in [".v","foo.lock","v..1","nested/tag","v.","HEAD","ref@{1}","a"*64]:self.assertFalse(tags.valid(x))
if __name__=="__main__":unittest.main()
