"""Exact old .25 fixtures, offline .27 copy and read-only downgrade proof."""
from contextlib import closing
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from public026_fixture import verify as verify_public_026
from unittest.mock import patch

import forge_auth as auth
import forge_agent_identity as agents
import forge_boot
import forge_discussions
import forge_events as events
import forge_lfs_store
import forge_migrate
import forge_server
import httpx
import private_boot
import schema6_volume as volume

APP=Path(__file__).resolve().parent
ZIP=Path(os.environ.get("RV_TEST_V026_ZIP",str(APP/"fixtures"/"releases"/"RattleVCS-Forge-0.26-Dokploy-ARM64.zip"))).resolve()
SEALED_026="358d3d9cf393442abda2fd9ec6dfe5a2b5dc01a71f1667587e00222e6f9588a3"
SLUG="synthetic-upgrade"
PWD="Synthetic offline fixture owner"
SEED=r"""
import hashlib,io,json,os,subprocess,sys
from pathlib import Path
import domain_boot,forge_auth,forge_boot,forge_catalogue,forge_discussions,forge_server
import forge_lfs_boot,forge_lfs_store,forge_agent_identity as ids,forge_events as events,forge_issues
import forge_webhooks as hooks,forge_pr,pilot
os.umask(0o077)
work=Path(sys.argv[1])
data,forge,lfs=(work/n for n in ("data","old","lfs"))
for root in (data,forge):root.mkdir(mode=0o700)
_,bootstrap=pilot.private_boot.setup(data)
def git(repo,*args,inp=None):
 env={**os.environ,"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null"}
 for author in ("GIT_AUTHOR","GIT_COMMITTER"):
  env[author+"_NAME"]="Synthetic";env[author+"_EMAIL"]="local@example.invalid"
 return subprocess.run(["git"]+(["--git-dir",str(repo)] if repo else [])+list(args),
    env=env,input=inp,capture_output=True,check=True).stdout.strip().decode()
def commit(repo,content,parent=None):
 blob=git(repo,"hash-object","-w","--stdin",inp=content)
 tree=git(repo,"mktree",inp=f"100644 blob {blob}\tREADME.md\n".encode())
 return git(repo,"commit-tree",tree,*([] if parent is None else ["-p",parent]),inp=b"Synthetic\n")
data_fd=pilot.prep_repo(data,lambda p:git(None,"init","--bare","-b","main",str(p)),True)
domain_boot.setup(data,bootstrap)
legacy=commit(data/"repo.git",b"Legacy data")
git(data/"repo.git","update-ref","refs/heads/main",legacy)
lock=forge_boot.prepare(forge,bootstrap["pilot-ca.pem"])
store=forge_auth.Store(forge/"auth")
password="Synthetic offline fixture owner"
slug="synthetic-upgrade"
store.bootstrap("owner",password);store.add_user("writer",password,"writer")
store.add_user("viewer",password,"reader")
forge_catalogue.create(forge,store,slug)
store.grant(slug,"writer","contributor");store.grant(slug,"viewer","viewer")
actor=store.login("owner",password)
pat_id,pat=store.issue_pat("writer",slug,"write",15,"Kept credential")
gone_id,pat_gone=store.issue_pat("writer",slug,"read",15,"Revoked credential")
store.revoke_pat("writer",gone_id)
discussion=forge_discussions.DiscussionStore(store)
category=discussion.create_category(slug,actor=actor,name="Synthetic QA",kind="qa")
repo=forge/"repos"/(slug+".git")
base=commit(repo,b"Private repository fixture\n")
tip=commit(repo,b"Private repository follow-up\n",base)
git(repo,"update-ref","refs/heads/main",base)
git(repo,"update-ref","refs/heads/feature/work",tip)
pull=forge_pr.PRStore(store).open(slug,actor=actor,title="Old PR",body="Private discussion",
                                  source="feature/work",target="main",source_oid=tip,target_oid=base)
with store._connection(write=True) as db:
 kept=ids.issue(db,actor=actor,audience="forge-api",slug=slug,scopes=["wake.consume","pr.merge"],label="Synthetic keep")
 revoked=ids.issue(db,actor=actor,audience="forge-api",slug=slug,scopes=["repo.read"],label="Synthetic expired by revoke")
 old_service=revoked.take_token()
 ids.revoke(db,actor=actor,slug=slug,credential_id=revoked.principal.credential_id)
 service=kept.take_token(); agent=kept.principal.credential_id
 retention=events.subscribe(db,slug=slug,actor=actor,agent_id=agent,kinds=["discussion.topic.created"])
endpoint=hooks.Endpoint("synthetic","https://fixture.example/forge/updates","9.9.9.9")
web=hooks.WebhookStore(store._connection,
    manage=lambda *_:("a"*64,"owner:0"),live=lambda *_:True,targets=(endpoint,),enabled=True,
    signing_key=hooks.SigningKey(bytes(range(32))),open_wire=lambda *_:(_ for _ in ()).throw(AssertionError()))
registration=web.register(slug,"synthetic",actor=actor,kinds=("discussion.topic.created","pr.opened"))
first=discussion.create_topic(slug,actor=actor,category_number=1,title="Preserved topic",body="Existing thread note")
web.stage(registration.hook_id)
with store._connection(write=True) as db:
 job=events.claim(db,slug=slug,agent_id=agent,token=service,audience="forge-api",lease_seconds=120)
 events.finish(db,slug=slug,agent_id=agent,token=service,audience="forge-api",
               job_id=job.job_id,lease_token=job.lease_token,outcome="completed")
second=discussion.create_topic(slug,actor=actor,category_number=1,title="Preserved second",body="Second old note")
web.stage(registration.hook_id)
with store._connection(snapshot=True) as db:
 queued=db.execute("SELECT id FROM forge_wake_jobs WHERE slug=? AND agent_id=? AND state='pending'",(slug,agent)).fetchone()[0]
with store._connection(write=True) as db:
 v2=ids.issue(db,actor=actor,audience="forge-api",slug=slug,scopes=["wake.consume"],label="Dedicated bound runner")
 v2_agent=v2.principal.credential_id
 v2_service=v2.take_token()
 events.subscribe(db,slug=slug,actor=actor,agent_id=v2_agent,kinds=["issue.opened"])
forge_issues.IssueStore(store).create(slug,actor=actor,title="Bound runner fixture",body="Existing task")
with store._connection(snapshot=True) as db:
 v2_job,v2_event=db.execute("SELECT id,event_id FROM forge_wake_jobs WHERE slug=? AND agent_id=? AND state='pending'",
                           (slug,v2_agent)).fetchone()
oid=None
if sys.argv[2]=="lfs":
 lfs.mkdir(mode=0o700)
 loc=forge_lfs_boot.prepare(lfs,forge,"fresh")
 payload=b"Synthetic matching LFS binding\n"*1234
 oid=hashlib.sha256(payload).hexdigest()
 forge_lfs_store.LFSStore(loc).upload(slug,oid,len(payload),io.BytesIO(payload))
print(json.dumps(dict(actor=actor,pat=pat,pat_gone=pat_gone,service=service,revoked=old_service,oid=oid,
 base=base,tip=tip,number=pull["number"],agent=agent,subscription=retention,queued=queued,hook=registration.hook_id,
 v2_job=v2_job,v2_event=v2_event,v2_token=v2_service,v2_agent=v2_agent)))
os.close(lock);os.close(data_fd)
"""


class OfflineV6(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid()==0:
            raise unittest.SkipTest("requires a non-root fixture owner")
        source=os.environ.get("RV_TEST_PUBLIC026_DIR")
        owner=tempfile.TemporaryDirectory(prefix="rv027-old-v5-")
        cls.addClassCleanup(owner.cleanup)
        if source:
            cls.old_app=verify_public_026(Path(source))
        elif not ZIP.is_file():
            raise unittest.SkipTest("provide public 0.26 source with RV_TEST_PUBLIC026_DIR, or exact archive via RV_TEST_V026_ZIP")
        else:
            with ZIP.open("rb") as package:
                if hashlib.file_digest(package,"sha256").hexdigest()!=SEALED_026:
                    raise RuntimeError("exact .26 archive required")
            cls.old_app=Path(owner.name)/"sealed-app"
            with zipfile.ZipFile(ZIP) as archive:
                # Only accept a detached directory if all package files agree
                # exactly, not just the migration file or a manifest subset.
                override=os.environ.get("RV_TEST_V026_APP")
                if override:
                    det=Path(override).resolve(strict=True)
                    names={i.filename for i in archive.infolist() if not i.is_dir()}
                    if {p.relative_to(det).as_posix() for p in det.rglob("*") if p.is_file()} != names:
                        raise RuntimeError("detached predecessor must match complete archive file set")
                    for n in sorted(names):
                        p=det/n
                        if p.is_symlink() or p.read_bytes()!=archive.read(n):
                            raise RuntimeError("detached predecessor file mismatch")
                    cls.old_app=det
                else:
                    archive.extractall(cls.old_app)
        cls.templates={}
        for flavor in ("plain","lfs"):
            root=Path(owner.name)/flavor;root.mkdir(mode=0o700)
            done=subprocess.run([sys.executable,"-B","-c",SEED,str(root),flavor],cwd=cls.old_app,env={**os.environ,"PYTHONPATH":str(cls.old_app)},capture_output=True,timeout=90)
            if done.returncode:
                raise RuntimeError(done.stderr.decode("utf-8","replace"))
            cls.templates[flavor]=(root,json.loads(done.stdout))

    def setup_fixture(self,flavor="lfs"):
        self.uid=os.geteuid()
        self.work=Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv027-copy-")))
        baseline,self.info=self.templates[flavor]
        for f in ("data","old","lfs"):
            if (baseline/f).is_dir():
                shutil.copytree(baseline/f,self.work/f,copy_function=shutil.copy2)
        self.data=self.work/"data";self.old=self.work/"old";self.new=self.work/"candidate"
        self.new.mkdir(mode=0o700)
        self.lfs=self.work/"lfs" if flavor=="lfs" else None
        self.helper=volume.previous._backup()
        self.mounts={self.data:True,self.old:True,self.new:False}
        if self.lfs is not None:self.mounts[self.lfs]=True
        self.immutable=self._originals()
        self.actor=tuple(self.info["actor"])

    def _originals(self):
        return (self.helper.tree(self.data),self.helper.tree(self.old),
                None if self.lfs is None else self.helper.lfs_tree(self.lfs))

    def _mount(self,path,*,readonly):
        if self.mounts.get(path) is not readonly:
            raise volume.Refused("Unexpected fixture mount or permissions")

    def _copy(self):
        volume.copy(self.data,self.old,self.new,source_lfs=self.lfs,uid=self.uid,mount=self._mount,runner_stopped_and_reconciled=True)

    def _preflight(self):
        self.mounts[self.new]=True
        volume.preflight(self.data,self.old,self.new,source_lfs=self.lfs,uid=self.uid,mount=self._mount,runner_stopped_and_reconciled=True)

    def test_exact_registry_repo_lfs_and_stopped_rollback(self):
        self.setup_fixture()
        self._copy()
        self.assertEqual(self._originals(),self.immutable)
        self.assertEqual(volume.verify_database(self.old/"auth",5),volume.verify_database(self.new/"auth",6))
        with self.assertRaises(auth.StoreError):auth.Store(self.old/"auth")
        self._preflight()
        store=auth._prepared_store(self.new)
        self.assertEqual(store.session(self.actor[0])[0],"owner")
        with self.assertRaises(auth.StoreError):
            auth._prepared_store(self.old)
        self.assertEqual(store.access("writer",SLUG),"contributor")
        self.assertEqual(store.access("viewer",SLUG),"viewer")
        self.assertIsNotNone(store.authenticate_git("writer",self.info["pat"],SLUG))
        self.assertIsNone(store.authenticate_git("writer",self.info["pat_gone"],SLUG))
        with store._connection(snapshot=True) as conn:
            self.assertIsNotNone(agents.authenticate(conn,self.info["service"],audience="forge-api",slug=SLUG,scope="pr.merge"))
            self.assertIsNone(agents.authenticate(conn,self.info["revoked"],audience="forge-api",slug=SLUG,scope="repo.read"))
            self.assertEqual(conn.execute("SELECT state FROM forge_wake_jobs ORDER BY id").fetchall(),[("completed",),("pending",),("pending",)])
            self.assertEqual(conn.execute("SELECT kind FROM forge_webhook_filters ORDER BY kind").fetchall(),
                             [("discussion.topic.created",),("pr.opened",)])
            self.assertEqual(conn.execute("SELECT state FROM forge_webhook_deliveries ORDER BY rowid").fetchall(),[("queued",),("queued",)])
            self.assertEqual(conn.execute("SELECT count(*) FROM forge_merge_event_gates").fetchone(),(0,))
        topics=forge_discussions.DiscussionStore(store).list(SLUG,self.actor[0])["items"]
        self.assertEqual({r["title"] for r in topics},{"Preserved topic","Preserved second"})
        with forge_lfs_store.LFSStore(self.lfs/"store").open(SLUG,self.info["oid"]) as (file,size):
            self.assertEqual(hashlib.sha256(file.read()).hexdigest(),self.info["oid"])
        for root in (self.old,self.new):
            repo=root/"repos"/(SLUG+".git")
            result=subprocess.run(["git","--git-dir",str(repo),"fsck","--strict"],capture_output=True)
            self.assertEqual(result.returncode,0)
        self.assertEqual(self._originals(),self.immutable)

    def test_frozen_v026_bound_wake_requires_instance_and_finishes_preserved_lease(self):
        try:
            import forge_wake_proof26 as proof
        except ModuleNotFoundError:
            self.skipTest("bound Wake was introduced in the sealed .26 rebase")
        self.setup_fixture("plain")
        self._copy()
        with forge_server.make_server(self.new,("127.0.0.1",0),"https://rattle.example",
                                      discussions_enabled=True,repo_search_enabled=True) as server:
            server.origin=f"http://127.0.0.1:{server.server_port}"
            self.assertIsNotNone(server.repo_search)
            self.assertFalse(getattr(server,"machine_merges_enabled",False))
            instance_id="f"*32
            proof.attach(server,instance_id=instance_id)
            th=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.03},daemon=True)
            th.start()
            try:
                endpoint=server.origin+f"/repos/{SLUG}/api/v1/wake/v2"
                h={"Authorization":"Bearer "+self.info["v2_token"],proof.INSTANCE_HEADER:instance_id}
                request={"agent_id":self.info["v2_agent"],"job_id":self.info["v2_job"]}
                with httpx.Client(trust_env=False) as client:
                    wrong=client.post(endpoint+"/status",headers=h|{proof.INSTANCE_HEADER:"a"*32},json=request)
                    self.assertEqual(wrong.status_code,403)
                    status=client.post(endpoint+"/status",headers=h,json=request)
                    self.assertEqual(status.status_code,200,status.text)
                    self.assertEqual(status.headers[proof.INSTANCE_HEADER],instance_id)
                    self.assertEqual(status.json()["event_id"],self.info["v2_event"])
                    self.assertEqual(status.json()["state"],"pending")
                    leased=client.post(endpoint+"/claim",headers=h,json={"agent_id":self.info["v2_agent"]})
                    self.assertEqual(leased.status_code,200,leased.text)
                    job=leased.json()["job"]
                    self.assertEqual(job["job_id"],self.info["v2_job"])
                    self.assertEqual(job["wake"]["event_id"],self.info["v2_event"])
                    finish=client.post(endpoint+"/finish",headers=h,json=request|{
                        "lease_token":job["lease_token"],"outcome":"completed"})
                    self.assertEqual((finish.status_code,finish.json()),(200,{"state":"completed"}))
                    self.assertNotIn("lease_token",finish.text)
            finally:
                server.shutdown()
                th.join(2)
        with self.assertRaises(volume.Diverged):self._preflight()
        self.assertEqual(self._originals(),self.immutable)

    def test_exact_copy_boot_and_old_boot_refuses_new_marker(self):
        self.setup_fixture("plain")
        self._copy()
        legacy_identity=self.helper.validate_legacy(self.data)
        fd=forge_boot.prepare(self.new,legacy_identity)
        os.close(fd)
        script="import forge_boot,sys; from pathlib import Path; forge_boot.prepare(Path(sys.argv[1]),sys.stdin.buffer.read())"
        rejected=subprocess.run([sys.executable,"-B","-c",script,str(self.new)],cwd=self.old_app,input=legacy_identity,
                                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.assertNotEqual(rejected.returncode,0)
        fd=subprocess.run([sys.executable,"-B","-c",script,str(self.old)],cwd=self.old_app,input=legacy_identity,
                          capture_output=True)
        self.assertEqual(fd.returncode,0,fd.stderr)
        self._preflight()

    def test_strict_backup_post_change_and_never_allow_stale_rollback(self):
        self.setup_fixture()
        self._copy()
        self._preflight()
        store=auth.Store(self.new/"auth")
        with store._connection(write=True) as conn:
            self.assertTrue(agents.revoke(conn,actor=self.actor,slug=SLUG,credential_id=self.info["agent"]))
        with self.assertRaises(volume.Diverged):self._preflight()
        targets=tuple(self.work/f"snapshot-{x}" for x in ("data","forge","lfs"))
        for target in targets:
            target.mkdir(mode=0o700);self.mounts[target]=False
        volume.backup(self.data,self.new,*targets[:2],source_lfs=self.lfs,dest_lfs=targets[2],
                      uid=self.uid,mount=self._mount)
        self.assertEqual(self.helper.tree(targets[0]),self.helper.tree(self.data))
        self.assertEqual(self.helper.tree(targets[1]),self.helper.tree(self.new))
        self.assertEqual(self.helper.lfs_tree(targets[2]),self.helper.lfs_tree(self.lfs))
        self.assertEqual(self._originals(),self.immutable)
        with self.assertRaises(volume.Refused):
            volume.backup(self.data,self.new,*targets[:2],source_lfs=self.lfs,dest_lfs=targets[2],
                          uid=self.uid,mount=self._mount)

    def test_refusals_old_lease_partial_target_wrong_mount_no_lfs_and_lock(self):
        self.setup_fixture()
        calls=(
          lambda:volume.copy(self.data,self.old,self.new,uid=self.uid,mount=self._mount,runner_stopped_and_reconciled=True),
          lambda:volume.copy(self.data,self.old,self.old,source_lfs=self.lfs,uid=self.uid,mount=lambda *_a,**_k:None,runner_stopped_and_reconciled=True),
        )
        for invoke in calls:
            with self.assertRaises(volume.Refused):invoke()
            self.assertFalse(any(self.new.iterdir()))
        (self.new/volume.COPY_GUARD).mkdir(mode=0o700)
        with self.assertRaises(volume.Refused):self._copy()
        (self.new/volume.COPY_GUARD).rmdir()
        with closing(os.fdopen(os.open(self.old/forge_migrate.LOCK,os.O_RDONLY),"rb")) as lease:
            import fcntl
            fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with self.assertRaises((volume.Refused,OSError)):self._copy()
        lock=self.old/"repos"/(SLUG+".git")/"refs"/"heads"/"main.lock"
        private_boot.write(lock,b"unrelated lock\n")
        with self.assertRaises(volume.Refused):self._copy()
        self.assertFalse(any(self.new.iterdir()))
        self.assertEqual(lock.read_bytes(),b"unrelated lock\n")

    def test_external_fence_attestation_and_outstanding_expired_lease_are_required(self):
        self.setup_fixture("plain")
        # A stopped process lease is not an assertion about actions already
        # performed by a former remote runner or webhook recipient.
        with self.assertRaises(volume.Unacknowledged):
            volume.copy(self.data,self.old,self.new,uid=self.uid,mount=self._mount)
        self._copy()
        self.mounts[self.new]=True
        with self.assertRaises(volume.Unacknowledged):
            volume.preflight(self.data,self.old,self.new,uid=self.uid,mount=self._mount)
        self._preflight()
        self.setup_fixture("plain")
        old=self.old/"auth"/"auth.sqlite3"
        with closing(sqlite3.connect(old)) as conn:
            conn.execute("UPDATE forge_wake_jobs SET state='leased',attempts=1,lease_until=1,"
                         "lease_digest=?,credential_generation=0 WHERE id=?",
                         (b"x"*32,self.info["v2_job"]))
            conn.commit()
        changed=self._originals()
        with self.assertRaises(volume.OutstandingLease):self._copy()
        self.assertFalse(any(self.new.iterdir()))
        self.assertEqual(self._originals(),changed)
        with closing(sqlite3.connect(old)) as conn:
            conn.execute("UPDATE forge_wake_jobs SET lease_until=9999999999 WHERE id=?",(self.info["v2_job"],))
            conn.commit()
        with self.assertRaises(volume.OutstandingLease):self._copy()
        self.assertFalse(any(self.new.iterdir()))

    def test_expired_webhook_delivery_lease_blocks_copy_even_with_operator_ack(self):
        self.setup_fixture("plain")
        old=self.old/"auth"/"auth.sqlite3"
        with closing(sqlite3.connect(old)) as conn:
            conn.execute("UPDATE forge_webhook_deliveries SET state='leased',attempts=1,"
                         "lease='fixture',expires=1 WHERE rowid=(SELECT min(rowid) FROM forge_webhook_deliveries)")
            conn.commit()
        changed=self._originals()
        with self.assertRaises(volume.OutstandingLease):
            self._copy()
        self.assertFalse(any(self.new.iterdir()))
        self.assertEqual(self._originals(),changed)

    def test_coherent_backup_warns_on_external_lease_but_does_not_resume_it(self):
        self.setup_fixture("plain")
        self._copy()
        store=auth.Store(self.new/"auth")
        with store._connection(write=True) as db:
            claim=events.claim(db,slug=SLUG,agent_id=self.info["v2_agent"],token=self.info["v2_token"],audience="forge-api")
        self.assertIsNotNone(claim)
        with self.assertRaises(volume.Diverged):self._preflight()
        targets=tuple(self.work/f"evidence-{x}" for x in ("data","forge"))
        for target in targets:
            target.mkdir(mode=0o700);self.mounts[target]=False
        self.assertTrue(volume.backup(self.data,self.new,*targets,uid=self.uid,mount=self._mount))
        self.assertTrue(volume.verify_database(targets[1]/"auth",6).leased)
        self.assertEqual(self.helper.tree(targets[1]),self.helper.tree(self.new))

    def test_failed_conversion_keeps_guard_and_never_changes_sources(self):
        self.setup_fixture()
        with patch.object(volume,"_convert",side_effect=volume.Refused("Synthetic conversion failure")):
            with self.assertRaises(volume.Refused):self._copy()
        self.assertTrue((self.new/volume.COPY_GUARD).is_dir())
        self.assertEqual(self._originals(),self.immutable)
        with self.assertRaises((volume.Refused,ValueError,FileNotFoundError)):
            forge_boot.prepare(self.new,self.helper.validate_legacy(self.data))
        with self.assertRaises(volume.Refused):self._copy()

    def test_receipt_protects_inherited_marker_and_lfs_mismatch(self):
        self.setup_fixture()
        self._copy()
        receipt=self.new/volume.previous.RECEIPT
        state=receipt.read_bytes()
        receipt.write_bytes(state+b"unexpected\n")
        with self.assertRaises(volume.Diverged):self._preflight()
        self.setup_fixture()
        self._copy()
        payload=b"new LFS block"
        content=hashlib.sha256(payload).hexdigest()
        forge_lfs_store.LFSStore(self.lfs/"store").upload(SLUG,content,len(payload),io.BytesIO(payload))
        with self.assertRaises(volume.Diverged):self._preflight()

    def test_real_leftover_lock_diagnosis_read_only_and_ambiguous_refusal(self):
        self.setup_fixture("plain")
        self._copy()
        script=r"""
import os,sys
from pathlib import Path
from unittest.mock import patch
import forge_compare,forge_server
from forge_agent_domain import Domain
with forge_server.make_server(Path(sys.argv[1]),("127.0.0.1",0),"https://rattle.example",discussions_enabled=True) as svc:
 svc.machine_merges_enabled=True
 original=forge_compare.merge_ff
 def before(*args,before_publish,publication_guard):
  def staged(*receipt):before_publish(*receipt);os._exit(71)
  return original(*args,before_publish=staged,publication_guard=publication_guard)
 with patch.object(forge_compare,"merge_ff",before):
  # Use a manually issued one-purpose agent; the retained wake subscriber is not the merge actor.
  import forge_agent_identity
  owner,csrf=__import__("json").loads(sys.stdin.read())
  with svc.store._connection(write=True) as conn:
   cred=forge_agent_identity.issue(conn,actor=(owner,csrf),audience="forge-api",slug=sys.argv[2],
        scopes=("pr.merge",),label="Synthetic doctor")
  Domain(svc.store,sys.argv[2],server=svc).call("pr_merge",cred.take_token(),"forge-api",
       number=int(sys.argv[3]),expected_source=sys.argv[4],expected_target=sys.argv[5])
"""
        task=subprocess.run([sys.executable,"-B","-c",script,str(self.new),SLUG,str(self.info["number"]),
                             self.info["tip"],self.info["base"]],cwd=APP,input=json.dumps(self.actor),
                            encoding="utf-8",capture_output=True,timeout=20)
        self.assertEqual(task.returncode,71,task.stderr)
        before=self.helper.tree(self.new)
        self.mounts[self.new]=True
        def diagnose():
            return volume.diagnose(self.data,self.new,slug=SLUG,number=self.info["number"],
                                   uid=self.uid,mount=self._mount)
        self.assertEqual(diagnose(),"UNPUBLISHED_LOCK_RECEIPT_MATCH")
        self.assertEqual(self.helper.tree(self.new),before)
        path=self.new/"repos"/(SLUG+".git")/"refs"/"heads"/"main.lock"
        # A different file reusing the exact content does not prove an inode.
        original=path.with_name("quarantined-original-evidence")
        path.rename(original)
        private_boot.write(path,original.read_bytes())
        all_files=self.helper.tree(self.new)
        with self.assertRaises(volume.Refused):diagnose()
        self.assertEqual(self.helper.tree(self.new),all_files)


if __name__=="__main__":unittest.main()
