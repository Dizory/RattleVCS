"""Use the exact 0.25 archive, real ext4/local TLS, and synthetic jobs only."""
import contextlib, importlib.util, fcntl, hashlib, http.client, json, os, ssl, sqlite3, subprocess as sp
import sys, tempfile, threading, time, unittest
from pathlib import Path
from zipfile import ZipFile

import forge_auth as auth
import forge_agent_identity as ident
import forge_discussions as discuss
import forge_events as events
import forge_server
import schema5_volume as volume
from test_schema5_volume import SEED

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("local_preflight026",HERE/"preflight-downgrade026.py")
gate=importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
ZIP=Path(os.environ.get("RV_TEST_V025_ZIP",HERE / "fixtures" / "releases" / "RattleVCS-Forge-0.25-Dokploy-ARM64.zip"))
APP=Path(os.environ.get("RV_TEST_V025_APP",HERE / "fixtures" / "releases" / "0.25")).resolve()
SHA="07489166b2d47351e212d3477bc3f40c3eb5337381e276fa6855f209dbddd25c"
SLUG="synthetic-project"


class Rollout026(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.geteuid()==0:raise unittest.SkipTest("requires nonroot stopped fixture")
        assert hashlib.sha256(ZIP.read_bytes()).hexdigest()==SHA
        assert Path(auth.__file__).resolve().parent==APP
        with ZipFile(ZIP) as z:
            assert all(z.read(n)==(APP/n).read_bytes() for n in z.namelist())

    def setUp(self):
        self.home=Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv026-old-")))
        r=sp.run([sys.executable,"-B","-c",SEED,str(self.home),"lfs"],cwd=APP,
                 env={**os.environ,"PYTHONPATH":str(APP)},capture_output=True,timeout=45)
        self.assertEqual(r.returncode,0,r.stderr.decode())
        self.data,self.forge,self.lfs=(self.home/n for n in ("data","old","lfs"))
        self.paths=(self.data,self.forge,self.lfs)
        self.store=auth.Store(self.forge/"auth")
        self.actor=tuple(json.loads((self.home/"evidence.json").read_bytes())["actor"])

    def check(self, ack=True,lfs=True):
        return gate.check(self.data,self.forge,source_lfs=self.lfs if lfs else None,
                          runner_stopped_and_reconciled=ack,uid=os.geteuid(),
                          mount=lambda p,*,readonly:self.assertTrue(readonly and p in self.paths))

    def agent(self):
        with self.store._connection(write=True) as db:
            key=ident.issue(db,actor=self.actor,audience="forge-api",slug=SLUG,
                            scopes=("wake.consume",),label="Disposable v2 fixture")
            agent=key.principal.credential_id
            events.subscribe(db,slug=SLUG,actor=self.actor,agent_id=agent,
                             kinds=("discussion.reply.created",),audience="forge-api")
        svc=discuss.DiscussionStore(self.store)
        cat=svc.create_category(SLUG,actor=self.actor,name="Synthetic unit",kind="discussion")
        t=svc.create_topic(SLUG,actor=self.actor,category_number=cat["number"],title="Fixture",body="No provider")
        svc.reply(SLUG,t["number"],"Create one local wake fixture",actor=self.actor)
        return agent,key.take_token()

    def test_pre026_triple_backup_exact_025(self):
        # Offline fixture checks the actual snapshot, not a site-specific recipe.
        h=volume._backup()
        before=tuple(h.tree(p) for p in self.paths)
        out=tuple(self.home/n for n in ("snap-data","snap-forge","snap-lfs"))
        for p in out:p.mkdir(mode=0o700)
        volume.backup(self.data,self.forge,out[0],out[1],source_lfs=self.lfs,dest_lfs=out[2],
                      uid=os.geteuid(),mount=lambda p,*,readonly:self.assertEqual(readonly,p in self.paths))
        self.assertEqual(before,tuple(h.tree(p) for p in self.paths))
        self.assertEqual(before,tuple(h.tree(p) for p in out))
        self.assertEqual(auth.Store(out[1]/"auth").access("fixture-writer",SLUG),"contributor")

    def test_requires_runner_ack_lfs_identity_and_no_unreconciled_lease(self):
        aid,token=self.agent()
        with self.assertRaises(gate.Unacknowledged):self.check(ack=False)
        with self.assertRaises(volume.Refused):self.check(lfs=False)
        self.check()  # eligible 0.25 pending work stays on the same volume
        with self.store._connection(write=True) as db:
            job=events.claim(db,slug=SLUG,agent_id=aid,token=token,audience="forge-api",lease_seconds=11)
        with self.assertRaises(gate.OutstandingLease):self.check()
        with self.store._connection(write=True) as db:
            db.execute("UPDATE forge_wake_jobs SET lease_until=?", (int(time.time())-1,))
        with self.assertRaises(gate.OutstandingLease):self.check()
        with self.store._connection(write=True) as db:
            self.assertEqual(events.cancel(db,slug=SLUG,actor=self.actor,job_id=job.job_id),"cancelled")
        tree=volume._backup().tree
        before=tuple(tree(p) for p in self.paths)
        self.check()
        self.assertEqual(before,tuple(tree(p) for p in self.paths))

    def test_active_writer_or_catalogue_schema_drift_refuse(self):
        with (self.forge/".rv-forge.lock").open("rb") as fd:
            fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(BlockingIOError):self.check()
        with sqlite3.connect(self.forge/"auth"/"auth.sqlite3") as db:
            db.execute("CREATE TABLE unexpected_version_state(note TEXT)")
        with self.assertRaises(volume.Refused):self.check()

    def test_old_025_live_https_does_not_offer_v2_or_lease(self):
        aid,token=self.agent()
        cert,key=self.home/"cert",self.home/"key"
        sp.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-quiet","-days","1","-subj",
                "/CN=localhost","-addext","subjectAltName=IP:127.0.0.1","-keyout",str(key),"-out",str(cert)],
               capture_output=True,check=True,timeout=15)
        with forge_server.make_server(self.forge,("127.0.0.1",0),"https://127.0.0.1",discussions_enabled=True) as srv:
            srv.origin=f"https://127.0.0.1:{srv.server_port}"
            tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
            srv.socket=tls.wrap_socket(srv.socket,server_side=True)
            loop=threading.Thread(target=srv.serve_forever,args=(.02,),daemon=True);loop.start()
            try:
                with self.store._connection(snapshot=True) as db:
                    before=db.execute("SELECT id,state,attempts FROM forge_wake_jobs").fetchall()
                with contextlib.closing(http.client.HTTPSConnection("127.0.0.1",srv.server_port,
                                                         context=ssl.create_default_context(cafile=str(cert)),timeout=10)) as c:
                    c.request("POST",f"/repos/{SLUG}/api/v1/wake/v2/claim",json.dumps({"agent_id":aid,"lease_seconds":10}),
                              {"Authorization":"Bearer "+token,"Content-Type":"application/json",
                               "X-Rattle-Wake-Instance":"a3b4"*8})
                    with c.getresponse() as r:
                        self.assertEqual(r.status,404)
                        self.assertIsNone(r.headers.get("X-Rattle-Wake-Instance"))
                        r.read(32768)
                with self.store._connection(snapshot=True) as db:
                    self.assertEqual(before,db.execute("SELECT id,state,attempts FROM forge_wake_jobs").fetchall())
            finally:srv.shutdown();loop.join(3)


def load_tests(loader, tests, pattern):
    if Path(auth.__file__).resolve().parent == APP:
        return tests

    def pinned_rollout():
        if not APP.is_dir() or not ZIP.is_file():
            raise unittest.SkipTest("provide RV_TEST_V025_APP and RV_TEST_V025_ZIP to check the exact predecessor")
        child = sp.run([sys.executable,"-B","-c",
                        "import sys,unittest;sys.path.append(sys.argv[1]);unittest.main(module='test_rollout026',argv=['test_rollout026','-q'])",
                        str(HERE)],cwd=APP,env={**os.environ,"PYTHONPATH":str(APP),"RV_TEST_V025_APP":str(APP),
                                              "RV_TEST_V025_ZIP":str(ZIP.resolve())},capture_output=True,timeout=100)
        if child.returncode:
            raise AssertionError(child.stderr.decode("utf-8","replace"))
        print("Archived v0.25 rollout: "+ " ".join(x for x in child.stderr.decode().splitlines() if x.startswith(("Ran ","OK"))))
    return unittest.TestSuite([unittest.FunctionTestCase(pinned_rollout,description="test_rollout026 against exact 0.25")])

if __name__=="__main__":unittest.main()
