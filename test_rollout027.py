"""Synthetic .26->.27: prove exact predecessor, coherent triple and safe rollback."""
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from zipfile import ZipFile

import forge_agent_identity as identities
import forge_auth
import forge_boot
import forge_events as events
import forge_lfs_store
import forge_server
import forge_wake_proof26 as proof
import schema6_volume as volume
from test_large_git014 import certpair, Redactor, StockGit
from test_schema5_volume import SEED as ESTABLISHED_GIT_LFS_SEED

HERE=Path(__file__).resolve().parent
APP=Path(volume.__file__).resolve().parent
NAME="RattleVCS-Forge-0.26-Dokploy-ARM64.zip"
SHA="358d3d9cf393442abda2fd9ec6dfe5a2b5dc01a71f1667587e00222e6f9588a3"
SLUG="synthetic-project"
INSTANCE="91b8"*8
PASSWORD="synthetic owner password"

MORE_SEED=r"""
import json,os,sys
from pathlib import Path
import forge_auth,forge_agent_identity as ids
import forge_discussions as discussions,forge_events as events,schema5_volume as volume
root=Path(sys.argv[1])
state=root/'evidence.json'
info=json.loads(state.read_text())
actor=tuple(info['actor'])
store=forge_auth.Store(root/'old'/'auth')
slug='synthetic-project'
with store._connection(write=True) as db:
    search=ids.issue(db,actor=actor,audience='forge-api',slug=slug,
                     scopes=['repo.read','issue.read','pr.merge'],label='Scoped old search')
    work=ids.issue(db,actor=actor,audience='forge-api',slug=slug,
                   scopes=['wake.consume'],label='Bound local receipt only')
    work_id=work.principal.credential_id
    work_token=work.take_token()
    search_token=search.take_token()
    denied=ids.issue(db,actor=actor,audience='forge-api',slug=slug,
                     scopes=['repo.read'],label='Synthetic revoked old scope')
    revoked=denied.take_token()
    ids.revoke(db,actor=actor,slug=slug,credential_id=denied.principal.credential_id)
    events.subscribe(db,slug=slug,actor=actor,agent_id=work_id,kinds=['discussion.topic.created'])
d=discussions.DiscussionStore(store)
category=d.create_category(slug,actor=actor,name='Private release checks',kind='qa')
d.create_topic(slug,actor=actor,category_number=category['number'],title='Preserved completed',body='Private synthetic')
with store._connection(write=True) as db:
    old=events.claim(db,slug=slug,agent_id=work_id,token=work_token,audience='forge-api',lease_seconds=90)
    events.finish(db,slug=slug,job_id=old.job_id,agent_id=work_id,token=work_token,
                  audience='forge-api',lease_token=old.lease_token,outcome='completed')
d.create_topic(slug,actor=actor,category_number=category['number'],title='Preserved pending',body='Local receipt only')
info.update(work_id=work_id,work_token=work_token,search_token=search_token,revoked=revoked)
state.write_text(json.dumps(info))
"""

PRE_BACKUP=r"""
import os,sys
from pathlib import Path
import schema5_volume as volume
root=Path(sys.argv[1])
src=tuple(root/n for n in ('data','old','lfs'))
out=tuple(root/n for n in ('pre-data','pre-forge','pre-lfs'))
def mount(path, *, readonly):
    if path not in (src if readonly else out):
        raise ValueError('wrong mount in fixture')
volume.backup(src[0],src[1],out[0],out[1],source_lfs=src[2],dest_lfs=out[2],uid=os.geteuid(),mount=mount)
"""


def exact_predecessor(path, into):
    with path.open("rb") as f:
        if hashlib.file_digest(f,"sha256").hexdigest()!=SHA:raise ValueError("Expected exact published .26 ZIP")
    names=set()
    with ZipFile(path) as z:
        for item in z.infolist():
            name=item.filename
            p=PurePosixPath(name)
            mode=item.external_attr>>16
            if (name in names or not stat.S_ISREG(mode) or p.is_absolute()
                 or not name or p.as_posix()!=name or ".." in p.parts):
                raise ValueError("Unsafe exact predecessor path")
            target=into/name
            target.parent.mkdir(mode=0o700,exist_ok=True,parents=True)
            with target.open("xb") as f:f.write(z.read(item))
            target.chmod(stat.S_IMODE(mode))
            names.add(name)


def child(app, code, *args):
    command=[sys.executable,"-B","-c",code,*map(str,args)]
    result=subprocess.run(
        command,cwd=app,env={**os.environ,"PYTHONPATH":str(app)},capture_output=True,timeout=65)
    if result.returncode:
        raise AssertionError("Sealed .26 synthetic helper failed (fixture output omitted)")
    return result


@contextlib.contextmanager
def local_tls(root,cert,key,with_proof=False):
    with forge_server.make_server(root,("127.0.0.1",0),"https://127.0.0.1",stream_enabled=True,
                                   branch_enabled=True,history_enabled=True,large_tags_enabled=True,discussions_enabled=True,
                                   repo_search_enabled=True) as server:
        server.origin=f"https://127.0.0.1:{server.server_port}"
        if with_proof: proof.attach(server,instance_id=INSTANCE)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert,key)
        server.socket=tls.wrap_socket(server.socket,server_side=True)
        t=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":.025},daemon=True)
        t.start()
        try:yield server
        finally:server.shutdown();t.join(3)


def request(srv,cert,path,token,*,data=None,instance=None):
    h={"Authorization":"Bearer "+token,"Accept":"application/json"}
    body=None
    if data is not None:
        h["Content-Type"]="application/json"
        body=json.dumps(data).encode()
    if instance is not None:h[proof.INSTANCE_HEADER]=instance
    with contextlib.closing(http.client.HTTPSConnection("127.0.0.1",srv.server_port,
            timeout=12,context=ssl.create_default_context(cafile=str(cert)))) as c:
        c.request("GET" if body is None else "POST",path,body,h)
        with c.getresponse() as r:
            return r.status,r.getheader(proof.INSTANCE_HEADER),json.loads(r.read(1_000_000))


class Rollout027(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid()==0:
            raise RuntimeError("Run as non-root owner of this disposable volume fixture")
        cls.shared=Path(cls.enterClassContext(tempfile.TemporaryDirectory(prefix="rv027-interop-")))
        cls.previous=cls.shared/"sealed-026"
        path=Path(os.environ.get("RV_TEST_V026_ZIP",HERE/"fixtures"/"releases"/NAME)).resolve()
        if not path.is_file(): raise unittest.SkipTest("Optional exact .26 archive: set RV_TEST_V026_ZIP")
        exact_predecessor(path,cls.previous)
        cls.seed=cls.shared/"seed";cls.seed.mkdir(mode=0o700)
        child(cls.previous,ESTABLISHED_GIT_LFS_SEED,cls.seed,"lfs")
        child(cls.previous,MORE_SEED,cls.seed)

    def setUp(self):
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv027-fixture-")))
        self.data,self.old,self.lfs,self.new=[self.root/n for n in ("data","old","lfs","new")]
        shutil.copytree(self.seed,self.root,dirs_exist_ok=True)
        self.new.mkdir(mode=0o700)
        self.info=json.loads((self.root/"evidence.json").read_text())
        self.actor=tuple(self.info["actor"])
        self.h=volume.previous._backup()
        self.roles={self.data:True,self.old:True,self.lfs:True,self.new:False}

    def attest(self,path,*,readonly):
        if self.roles.get(path) is not readonly:
            raise ValueError("Unexpected synthetic mount role")

    def old_tree(self):
        return self.h.tree(self.data),self.h.tree(self.old),self.h.lfs_tree(self.lfs)

    def copy(self,*,fenced=True):
        return volume.copy(self.data,self.old,self.new,source_lfs=self.lfs,uid=os.geteuid(),
                           runner_stopped_and_reconciled=fenced,mount=self.attest)

    def preflight(self,*,fenced=True):
        self.roles[self.new]=True
        return volume.preflight(self.data,self.old,self.new,source_lfs=self.lfs,uid=os.geteuid(),
                                runner_stopped_and_reconciled=fenced,mount=self.attest)

    def test_pre026_to_copy_and_coherent_snapshot(self):
        before=self.old_tree()
        pre=[self.root/("pre-"+n) for n in ("data","forge","lfs")]
        for p in pre:p.mkdir(mode=0o700)
        child(self.previous,PRE_BACKUP,self.root)
        self.assertEqual(before,(self.h.tree(pre[0]),self.h.tree(pre[1]),self.h.lfs_tree(pre[2])))
        self.copy()
        self.preflight()
        fd=forge_boot.prepare(self.new,self.h.validate_legacy(self.data))
        os.close(fd)
        self.assertEqual(self.old_tree(),before)
        auth=forge_auth.Store(self.new/"auth")
        self.assertEqual(auth.session(self.actor[0])[0],"fixture-owner")
        self.assertEqual(auth.access("fixture-writer",SLUG),"contributor")
        writer=("fixture-writer",self.info["pat"])
        self.assertIsNotNone(auth.authenticate_git(*writer,SLUG))
        with auth._connection(snapshot=True) as db:
            old=identities.authenticate(db,self.info["search_token"],audience="forge-api",slug=SLUG,scope="repo.read")
            self.assertEqual(old.scopes,frozenset({"repo.read","issue.read","pr.merge"}))
            self.assertIsNone(identities.authenticate(db,self.info["search_token"],audience="forge-api",slug=SLUG,scope="wake.consume"))
            self.assertIsNone(identities.authenticate(db,self.info["revoked"],audience="forge-api",slug=SLUG,scope="repo.read"))
            self.assertEqual(db.execute("SELECT state FROM forge_wake_jobs ORDER BY id").fetchall(),[("completed",),("pending",)])
            self.assertIsNone(db.execute("PRAGMA foreign_key_check").fetchone())
        oid=self.info["lfs_oid"]
        with forge_lfs_store.LFSStore(self.lfs/"store").open(SLUG,oid) as (f,n):
            digest=hashlib.file_digest(f,"sha256").hexdigest()
            self.assertEqual(digest,oid)
            self.assertGreater(n,0)
        outs=tuple(self.root/("post-"+n) for n in ("data","forge","lfs"))
        for p in outs:
            p.mkdir(mode=0o700);self.roles[p]=False
        volume.backup(self.data,self.new,outs[0],outs[1],source_lfs=self.lfs,dest_lfs=outs[2],
                      uid=os.geteuid(),mount=self.attest)
        self.assertEqual((before[0],self.h.tree(self.new),before[2]),
                         (self.h.tree(outs[0]),self.h.tree(outs[1]),self.h.lfs_tree(outs[2])))

    def test_unacknowledged_and_expired_lease_do_not_produce_convertible_copy(self):
        before=self.old_tree()
        with self.assertRaises(volume.Refused):self.copy(fenced=False)
        self.assertEqual(before,self.old_tree());self.assertFalse(any(self.new.iterdir()))
        child(self.previous,r"""
import os,sys,time
from pathlib import Path
import json,forge_auth,forge_events
root=Path(sys.argv[1])
s=json.loads((root/'evidence.json').read_text())
with forge_auth.Store(root/'old'/'auth')._connection(write=True) as db:
    job=forge_events.claim(db,slug='synthetic-project',agent_id=s['work_id'],token=s['work_token'],
                           audience='forge-api',lease_seconds=90)
    if sys.argv[2]=='expired':
        db.execute('UPDATE forge_wake_jobs SET lease_until=? WHERE id=?',(int(time.time())-2,job.job_id))
""",self.root,"live")
        before=self.old_tree()
        with self.assertRaises(volume.Refused):self.copy()
        self.assertEqual(before,self.old_tree());self.assertFalse(any(self.new.iterdir()))
        with sqlite3.connect(self.old/"auth"/"auth.sqlite3") as db:
            db.execute("UPDATE forge_wake_jobs SET lease_until=? WHERE state='leased'",(int(time.time())-2,))
        before=self.old_tree()
        with self.assertRaises(volume.Refused):self.copy()
        self.assertEqual(before,self.old_tree());self.assertFalse(any(self.new.iterdir()))

    def test_v2_reuses_queued_job_wrong_instance_refuses_and_change_blocks_rollback(self):
        self.copy();self.preflight()
        with self.assertRaises(volume.Refused):self.preflight(fenced=False)
        old=self.old_tree()
        cert,key=certpair(self.root)
        with local_tls(self.new,cert,key,with_proof=True) as srv:
            path=f"/repos/{SLUG}/api/v1/wake/v2"
            token=self.info["work_token"]
            claim={"agent_id":self.info["work_id"],"lease_seconds":60}
            self.assertEqual(request(srv,cert,path+"/claim",token,data=claim,instance="f"*32)[0],403)
            code,inst,out=request(srv,cert,path+"/claim",token,data=claim,instance=INSTANCE)
            self.assertEqual((code,inst),(200,INSTANCE))
            job=out["job"]
            binding={"agent_id":self.info["work_id"],"job_id":job["job_id"]}
            code,inst,status=request(srv,cert,path+"/status",token,data=binding,instance=INSTANCE)
            self.assertEqual((code,inst,status["state"],status["event_id"]),
                             (200,INSTANCE,"leased",job["wake"]["event_id"]))
            code,_,body=request(srv,cert,path+"/finish",token,
                                data={**binding,"lease_token":job["lease_token"],"outcome":"completed"},
                                instance=INSTANCE)
            self.assertEqual((code,body),(200,{"state":"completed"}))
        with self.assertRaises(volume.Diverged):self.preflight()
        self.assertEqual(old,self.old_tree())

    def test_exact_old_nested_branch_search_stock_clone_and_fsck_after_copy(self):
        self.copy()
        cert,key=certpair(self.root)
        account=("fixture-writer",self.info["pat"])
        redact=Redactor();redact.account(account)
        git=StockGit(self.root,cert,redact)
        with local_tls(self.new,cert,key) as srv:
            spec=dict(query="Old Forge files",branch="feature/work",expected_tip=self.info["first"],
                      mode="content",limit=5)
            url=f"/repos/{SLUG}/api/v1/repo_search"
            status,_,out=request(srv,cert,url,self.info["search_token"],data=spec)
            self.assertEqual(status,200)
            self.assertEqual([(x["path"],x["line"]) for x in out["results"]],[("README.md",1)])
            status,_,_=request(srv,cert,url,self.info["revoked"],data=spec)
            self.assertEqual(status,401)
            git.cmd(self.root,"clone","--branch","feature/work",srv.origin+f"/git/{SLUG}.git",
                    "clone",account=account)
            clone=self.root/"clone"
            self.assertEqual((clone/"README.md").read_bytes(),b"Old Forge files\n")
            git.cmd(clone,"fsck","--strict","--full")


if __name__=="__main__":
    unittest.main(verbosity=2)
