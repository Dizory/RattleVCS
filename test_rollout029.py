"""Exact sealed .28, coherent schema6 backup, and same-current-volume downgrade."""
import contextlib
import hashlib
import http.client
import io
import json
import os
from pathlib import Path, PurePosixPath
import sqlite3
import ssl
import stat
import subprocess as sp
import sys
import tempfile
import time
import unittest
from urllib.parse import urlencode
from zipfile import ZipFile

import forge_agent_identity as identities
import forge_auth
import forge_boot
import forge_events as events
import forge_lfs_store
import schema6_volume as volume
import preflight_downgrade029 as guard
from test_large_git014 import Redactor, StockGit, certpair
from test_rollout027 import MORE_SEED, request
from test_schema5_volume import SEED as ESTABLISHED_GIT_LFS_SEED

HERE=Path(__file__).resolve().parent
APP=Path(volume.__file__).resolve().parent
NAME="RattleVCS-Forge-0.28-Dokploy-ARM64.zip"
SHA="fcbd6e43cacdef7a39f6552e9be5ea87e0b9983afb6d2e45e8c50c8ec4200d8f"
SLUG="synthetic-project"
MARK="same schema6 fixture saved in .29"

ADDITIONAL=r"""
import json,sys
from pathlib import Path
import forge_agent_identity as ids,forge_auth
root=Path(sys.argv[1])
state=root/'evidence.json'
info=json.loads(state.read_text())
store=forge_auth.Store(root/'old'/'auth')
with store._connection(write=True) as db:
    key=ids.issue(db,actor=tuple(info['actor']),audience='forge-api',slug='synthetic-project',
                  scopes=['issue.write','issue.read'],label='Test .28 persisted issue scope')
    info['issue_key']=key.take_token()
state.write_text(json.dumps(info))
"""

OLD_BACKUP=r"""
import os,sys
from pathlib import Path
import schema6_volume as volume
root=Path(sys.argv[1])
src=tuple(root/n for n in ('data','old','lfs'))
out=tuple(root/n for n in ('pre-data','pre-forge','pre-lfs'))
def mount(path, *, readonly):
    if path not in (src if readonly else out):
        raise ValueError('unexpected synthetic mount')
assert volume.backup(src[0],src[1],out[0],out[1],source_lfs=src[2],dest_lfs=out[2],uid=os.geteuid(),mount=mount) is False
"""

APP_SERVER=r"""
import ssl,sys
from pathlib import Path
import forge_boot,forge_server
root,cert,key,marker,mode=map(Path,sys.argv[1:])
opts=dict(stream_enabled=True,branch_enabled=True,history_enabled=True,
          large_tags_enabled=True,discussions_enabled=True,repo_search_enabled=True)
opts.update(ui_i18n_enabled=True,ui_default_locale='en')
with forge_server.make_server(root,("127.0.0.1",0),"https://127.0.0.1",**opts) as server:
    server.origin=f"https://127.0.0.1:{server.server_port}"
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert,key)
    server.socket=tls.wrap_socket(server.socket,server_side=True)
    with marker.open('x') as fd:fd.write(str(server.server_port)+'\n')
    server.serve_forever(poll_interval=.03)
"""


def exact_predecessor(path,dest):
    with path.open("rb") as f:
        if hashlib.file_digest(f,"sha256").hexdigest()!=SHA:raise ValueError("Expected exact published .28 ZIP")
    names=set()
    with ZipFile(path) as z:
        for item in z.infolist():
            name=item.filename
            p=PurePosixPath(name)
            mode=item.external_attr>>16
            if (name in names or not stat.S_ISREG(mode) or p.is_absolute() or not name
                 or p.as_posix()!=name or ".." in p.parts):
                raise ValueError("Unsafe exact predecessor member")
            target=dest/name
            target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            with target.open("xb") as f:f.write(z.read(item))
            target.chmod(stat.S_IMODE(mode))
            names.add(name)


def predecessor(target):
    source=os.environ.get("RV_TEST_PUBLIC028_DIR")
    if source:
        from public028_fixture import prepare
        return prepare(Path(source),target,APP)
    release=Path(os.environ.get("RV_TEST_V028_ZIP",HERE/"fixtures"/"releases"/NAME)).resolve()
    if not release.is_file():
        raise unittest.SkipTest("provide verified public .28 source via RV_TEST_PUBLIC028_DIR or optional RV_TEST_V028_ZIP")
    exact_predecessor(release,target)
    return target


def env(app):
    return {**os.environ,"PYTHONPATH":str(app),"PYTHONDONTWRITEBYTECODE":"1"}


def child(app,code,*args):
    proc=sp.run([sys.executable,"-B","-c",code,*map(str,args)],cwd=app,
                env=env(app),capture_output=True,timeout=75)
    if proc.returncode:raise AssertionError("Sealed .28 synthetic fixture command failed (diagnostics omitted)")
    return proc.stdout


@contextlib.contextmanager
def serve(app,root,work,cert,key,mode):
    marker=work/f"port-{mode}"
    with sp.Popen([sys.executable,"-B","-c",APP_SERVER,str(root),str(cert),str(key),str(marker),mode],
                  cwd=app,env=env(app),stdout=sp.DEVNULL,stderr=sp.DEVNULL) as child:
        try:
            until=time.monotonic()+10
            while not marker.exists() and child.poll() is None and time.monotonic()<until:
                time.sleep(.025)
            if child.poll() is not None or not marker.exists():
                raise AssertionError(f"{mode} fixture server did not become ready")
            port=int(marker.read_text())
            from types import SimpleNamespace
            yield SimpleNamespace(origin=f"https://127.0.0.1:{port}",server_port=port)
        finally:
            if child.poll() is None:
                child.terminate()
                try:child.wait(5)
                except sp.TimeoutExpired:child.kill();child.wait(5)


def web(server,cert,path,*,cookie,form=None):
    headings={"Cookie":cookie}
    body=None
    if form is not None:
        headings.update(Origin=server.origin)
        headings["Content-Type"]="application/x-www-form-urlencoded"
        body=urlencode(form).encode()
    with contextlib.closing(http.client.HTTPSConnection("127.0.0.1",server.server_port,timeout=12,
                            context=ssl.create_default_context(cafile=str(cert)))) as c:
        c.request("GET" if form is None else "POST",path,body,headings)
        with c.getresponse() as r:return r.status,r.getheader("Set-Cookie"),r.read(1_000_000)


class Rollout029(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid()==0:raise RuntimeError("Run as nonroot synthetic volume owner")
        cls.root=Path(cls.enterClassContext(tempfile.TemporaryDirectory(prefix="rv029-predecessor-")))
        cls.previous=predecessor(cls.root/"sealed-028")
        for n in ("forge_auth.py","schema6_volume.py","forge_boot.py","forge_wake_proof26.py","forge_merge_outbox.py"):
            if (APP/n).read_bytes()!=(cls.previous/n).read_bytes():raise RuntimeError(f"Unexpected schema/principal/wake drift: {n}")
        cls.seed=cls.root/"seed";cls.seed.mkdir(mode=0o700)
        child(cls.previous,ESTABLISHED_GIT_LFS_SEED,cls.seed,"lfs")
        child(cls.previous,MORE_SEED,cls.seed)
        child(cls.previous,ADDITIONAL,cls.seed)

    def setUp(self):
        import shutil
        self.work=Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv029-rollout-")))
        shutil.copytree(self.seed,self.work,dirs_exist_ok=True)
        self.data,self.forge,self.lfs=[self.work/n for n in ("data","old","lfs")]
        self.info=json.loads((self.work/"evidence.json").read_text())
        self.h=volume.previous._backup()
        self.roles={p:True for p in (self.data,self.forge,self.lfs)}

    def mount(self,path,*,readonly):
        if self.roles.get(path) is not readonly:raise ValueError("unexpected synthetic mount")

    def check(self,fenced=True,lfs=True):
        return guard.check(self.data,self.forge,lfs_root=self.lfs if lfs else None,
                           runner_stopped_and_reconciled=fenced,uid=os.geteuid(),mount=self.mount)

    def inventory(self):
        return self.h.tree(self.data),self.h.tree(self.forge),self.h.lfs_tree(self.lfs)

    def test_exact_stopped_triple_and_no_side_effects(self):
        before=self.inventory()
        pre=[self.work/("pre-"+n) for n in ("data","forge","lfs")]
        for p in pre:p.mkdir(mode=0o700)
        child(self.previous,OLD_BACKUP,self.work)
        self.assertEqual(before,(self.h.tree(pre[0]),self.h.tree(pre[1]),self.h.lfs_tree(pre[2])))
        self.assertEqual(self.inventory(),before)
        first=self.check()
        self.assertEqual(first.slugs,frozenset({SLUG}))
        self.assertFalse(first.leased)
        with self.assertRaises(volume.Unacknowledged): self.check(fenced=False)
        with self.assertRaises(volume.Refused):self.check(lfs=False)
        self.assertEqual(self.inventory(),before)
        with forge_lfs_store.LFSStore(self.lfs/"store").open(SLUG,self.info["lfs_oid"]) as (f,n):
            self.assertEqual(hashlib.file_digest(f,"sha256").hexdigest(),self.info["lfs_oid"])
            self.assertGreater(n,0)

    def test_active_and_expired_lease_refuse_in_place(self):
        store=forge_auth.Store(self.forge/"auth")
        with store._connection(write=True) as db:
            job=events.claim(db,slug=SLUG,agent_id=self.info["work_id"],token=self.info["work_token"],
                             audience="forge-api",lease_seconds=90)
        for status in ("live","expired"):
            if status=="expired":
                with store._connection(write=True) as db:
                    db.execute("UPDATE forge_wake_jobs SET lease_until=? WHERE id=?",(int(time.time())-2,job.job_id))
            before=self.inventory()
            with self.assertRaises(volume.OutstandingLease):self.check()
            self.assertEqual(self.inventory(),before)
        with store._connection(write=True) as db:
            self.assertEqual(events.cancel(db,slug=SLUG,actor=tuple(self.info["actor"]),job_id=job.job_id),"cancelled")
        self.assertFalse(self.check().leased)

    def test_portable_locale_cookie_and_new_029_activity_preserved_in_exact_028(self):
        cert,key=certpair(self.work)
        token,csrf=self.info["actor"]
        cookie="__Host-rvsession="+token
        owner_api=(self.info["issue_key"])
        writer=("fixture-writer",self.info["pat"])
        hide=Redactor();hide.account(writer);hide.secret(owner_api)
        git=StockGit(self.work,cert,hide)
        route=f"/repos/{SLUG}/api/v1"
        before=self.inventory()
        with serve(APP,self.forge,self.work,cert,key,"new") as current:
            status,lang,body=web(current,cert,"/locale",cookie=cookie,
                                 form=dict(locale="en",return_to="/",csrf=csrf))
            self.assertEqual(status,303)
            self.assertEqual(lang.split("; ",1)[0],"__Host-rvlocale=en")
            prefs=cookie+"; "+lang.split("; ",1)[0]
            status,_,body=web(current,cert,"/",cookie=prefs)
            self.assertEqual(status,200)
            self.assertIn(b'<html lang="en">',body)
            status,_,expanded_page=web(current,cert,f"/r/{SLUG}/issues",cookie=prefs)
            self.assertEqual(status,200)
            self.assertNotIn(b"data-ui-partial",expanded_page)
            self.assertEqual(self.inventory(),before,"locale switch must not touch durable state")
            self.assertEqual(request(current,cert,route+"/issue_create",owner_api,
                                     data={"title":MARK,"body":"synthetic authorized issue"})[0],200)
            git.cmd(self.work,"clone","--branch","feature/work",current.origin+f"/git/{SLUG}.git",
                    "working",account=writer)
            clone=self.work/"working"
            (clone/"qa.txt").write_text("synthetic compatibility update\n")
            tip=git.commit(clone,"Synthetic compatible .29 revision")
            git.cmd(clone,"-c","pack.window=0","push","--no-thin",current.origin+f"/git/{SLUG}.git",
                    "HEAD:refs/heads/feature/work",account=writer)
        current=self.inventory()
        self.assertNotEqual(current[1],before[1])
        self.check()  # Explicitly keep current .29 changes, not the pre-.29 snapshot.
        fd=forge_boot.prepare(self.forge,self.h.validate_legacy(self.data))
        os.close(fd)
        with serve(self.previous,self.forge,self.work,cert,key,"old") as old:
            status,_,body=web(old,cert,"/",cookie=prefs)
            self.assertEqual(status,200)
            self.assertIn(b'<html lang="en">',body)
            self.assertIn(b'class="language-picker"',body)
            status,_,historical_page=web(old,cert,f"/r/{SLUG}/issues",cookie=prefs)
            self.assertEqual(status,200)
            self.assertIn(b"data-ui-partial",historical_page)
            status,_,record=request(old,cert,route+"/issue_get",owner_api,data={"number":2})
            self.assertEqual(status,200)
            self.assertEqual(record["title"],MARK)
            git.cmd(self.work,"clone","--branch","feature/work",old.origin+f"/git/{SLUG}.git",
                    "after-rollback",account=writer)
            out=self.work/"after-rollback"
            self.assertEqual(git.tip(out),tip)
            git.cmd(out,"fsck","--strict","--full")
        self.assertEqual(self.inventory(),current)
        with forge_auth.Store(self.forge/"auth")._connection(snapshot=True) as db:
            self.assertEqual(db.execute("SELECT state FROM forge_wake_jobs ORDER BY id").fetchall(),[("completed",),("pending",)])
            self.assertIsNone(identities.authenticate(db,self.info["revoked"],audience="forge-api",slug=SLUG,scope="repo.read"))
            self.assertIsNotNone(identities.authenticate(db,self.info["search_token"],audience="forge-api",slug=SLUG,scope="pr.merge"))


if __name__=="__main__":
    unittest.main(verbosity=2)
