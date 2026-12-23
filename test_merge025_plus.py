"""Offline .26 exact-scope native PR publication and durable outbox rehearsal."""
from contextlib import contextmanager
from pathlib import Path
import tempfile
import subprocess
import sys
import json
import os
import ssl
import threading
import unittest
from unittest.mock import patch

import httpx
import forge_auth as auth
import forge_agent_identity as identity
import forge_compare as compare
import forge_catalogue
import forge_events as events
import forge_git
import forge_merge_outbox as outbox
import forge_pr as pr
import forge_server
import forge_webhooks as hooks
from forge_agent_domain import Domain, Denied, BadRequest
from test_forge_git import git, commit


SLUG = "local-merge"
P = "Disposable local merge fixture password"


class MergeBridgeTests(unittest.TestCase):
    def setUp(self):
        work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-agent-merge-")))
        self.root = work / "forge"
        self.root.mkdir(mode=0o700)
        self.server = self._server()
        self.store = self.server.store
        self.store.bootstrap("owner", P)
        self.store.add_user("other-owner", P, "owner")
        self.store.add_user("reader", P, "reader")
        self.owner = self.store.login("owner", P)
        self.other_owner = self.store.login("other-owner", P)
        self.reader = self.store.login("reader", P)
        forge_catalogue.create(self.root,self.store,SLUG)
        forge_catalogue.create(self.root,self.store,"other-repo")
        self.store.grant(SLUG,"reader","viewer")
        self.repo = forge_git.repo_path(self.root,SLUG)
        source = self.work = work / "work"
        source.mkdir()
        git(source,"init","-b","main")
        (source / "source.txt").write_text("fixture main\n")
        self.base = commit(source,"fixture main")
        git(source,"checkout","-b","feature")
        (source / "source.txt").write_text("fixture feature\n")
        self.tip = commit(source,"fixture feature")
        git(source,"push",str(self.repo),"main","feature")
        with self.store._connection(snapshot=True) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(),(6,))
            self.assertIsNone(db.execute("PRAGMA foreign_key_check").fetchone())
        self.pr = self.server.pull.open(SLUG,actor=self.owner,title="Private title",body="Private body",
                                       source="feature",target="main",source_oid=self.tip,target_oid=self.base)
        self.number = self.pr["number"]
        self.merger,self.merger_id = self._issue("forge-api","pr.merge")
        self.writer,_ = self._issue("forge-api","pr.write")
        self.foreign,_ = self._issue("forge-api","pr.merge",slug="other-repo")
        self.consumer,self.consumer_id = self._issue("forge-api","wake.consume")
        with self.store._connection(write=True) as db:
            self.subscription = events.subscribe(db,slug=SLUG,actor=self.owner,agent_id=self.consumer_id,
                                               kinds=["pr.merged"])
        self.params = {"number":self.number,"expected_source":self.tip,"expected_target":self.base}

    def _server(self):
        candidate = forge_server.make_server(self.root,("127.0.0.1",0),"https://rattle.example",discussions_enabled=True)
        self.addCleanup(candidate.server_close)
        candidate.machine_merges_enabled = True
        return candidate

    def _issue(self,audience,*scopes,slug=SLUG):
        with self.store._connection(write=True) as db:
            cred = identity.issue(db,actor=self.owner,slug=slug,audience=audience,scopes=scopes,label="Synthetic agent")
        return cred.take_token(), cred.principal.credential_id

    def _machine(self,token=None,**overrides):
        return Domain(self.server.store,SLUG,server=self.server).call(
            "pr_merge",self.merger if token is None else token,"forge-api",**(self.params | overrides))

    def _tip(self):
        return git(self.root,"--git-dir="+str(self.repo),"rev-parse","refs/heads/main").decode()

    def _journal(self):
        with self.store._connection(snapshot=True) as db:
            return events.read_after(db,slug=SLUG)

    def _gate_count(self):
        with self.store._connection(snapshot=True) as db:
            return db.execute("SELECT count(*) FROM forge_merge_event_gates").fetchone()[0]

    def _claim(self):
        with self.store._connection(write=True) as db:
            return events.claim(db,slug=SLUG,agent_id=self.consumer_id,token=self.consumer,audience="forge-api")

    def _listener(self):
        th=threading.Thread(target=self.server.serve_forever,kwargs={"poll_interval":.03},daemon=True)
        self.server.origin=f"http://127.0.0.1:{self.server.server_port}"
        th.start()
        self.addCleanup(th.join,2)
        self.addCleanup(self.server.shutdown)
        return self.server.origin

    def _hook(self):
        target = hooks.Endpoint("synthetic","https://fixture.example/forge/updates","9.9.9.9")
        def manage(db,slug,actor):
            auth._check_actor(db,actor,owner=True)
            return "a"*64,"owner:0"
        self.mock_webhook_bodies=[]
        @contextmanager
        def in_memory_wire(*args,**kwargs):
            class Wire:
                def send(_,body,headers,deadline):
                    self.mock_webhook_bodies.append(json.loads(body))
                    return 204
            yield Wire()
        store = hooks.WebhookStore(self.store._connection,manage=manage,live=lambda *_:True,
                                   targets=(target,),enabled=True,open_wire=in_memory_wire,
                                   signing_key=hooks.SigningKey(bytes(range(32))))
        return store, store.register(SLUG,"synthetic",actor=self.owner,kinds=["pr.merged"]).hook_id

    def test_exact_minimum_scope_default_off_browser_acl_and_private_result(self):
        url=self._listener()
        with httpx.Client(trust_env=False) as client:
            api=url+f"/repos/{SLUG}/api/v1/pr_merge"
            h={"Authorization":"Bearer "+self.merger}
            self.server.machine_merges_enabled=False
            self.assertEqual(client.post(api,json=self.params,headers=h).status_code,400)
            self.server.machine_merges_enabled=True
            for cred,status in ((self.writer,403),(self.foreign,401)):
                self.assertEqual(client.post(api,json=self.params,headers={"Authorization":"Bearer "+cred}).status_code,status)
            self.assertEqual(client.post(api,json=self.params|{"expected_source":"a"*40},headers=h).status_code,400)
            self.assertEqual(self._tip(),self.base)
            browser={"Origin":url,"Cookie":"__Host-rvsession="+self.reader[0]}
            view=client.get(url+f"/r/{SLUG}/pulls/{self.number}",headers=browser)
            self.assertEqual(view.status_code,200)
            request={"slug":SLUG,"id":str(self.number),"csrf":self.reader[1],
                     "expected_source":self.tip,"expected_target":self.base}
            self.assertEqual(client.post(url+"/pulls/merge",data=request,headers=browser).status_code,403)
            result=client.post(api,json=self.params,headers=h)
            self.assertEqual(result.status_code,200,result.text)
            self.assertEqual(result.json(),{"number":self.number,"status":"merged","merged_oid":self.tip})
            self.assertEqual(client.post(api,json=self.params,headers=h).status_code,400)
        self.assertEqual(self._tip(),self.tip)
        self.assertEqual(git(self.root,"--git-dir="+str(self.repo),"fsck","--strict"),b"")
        event = self._journal()[-1]
        self.assertEqual((event.kind,event.actor,event.payload),("pr.merged","agent:"+self.merger_id,{"pr":self.number}))
        self.assertEqual(self._claim().wake["event_id"],event.event_id)

    def test_human_browser_merge_uses_same_event_and_no_agent_identity(self):
        url=self._listener()
        browser={"Origin":url,"Cookie":"__Host-rvsession="+self.owner[0]}
        request={"slug":SLUG,"id":str(self.number),"csrf":self.owner[1],
                 "expected_source":self.tip,"expected_target":self.base}
        with httpx.Client(trust_env=False) as client:
            self.assertEqual(client.post(url+"/pulls/merge",data=request|{"csrf":"A"*43},headers=browser).status_code,403)
            self.assertEqual(client.post(url+"/pulls/merge",data=request,headers=browser).status_code,303)
        self.assertEqual(self._tip(),self.tip)
        self.assertEqual([(item.kind,item.actor) for item in self._journal()],
                         [("pr.opened","owner"),("pr.merged","owner")])

    def test_chromium_human_owner_merges_reader_has_no_control(self):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self.skipTest("local Playwright is not installed")
        from test_forge_agent_identity_browser import _cert
        default=Path("/usr/bin/chromium")
        chromium=Path(os.environ.get("RV_TEST_CHROMIUM",str(default)))
        if not chromium.is_file():
            self.skipTest("isolated local Chromium executable not staged")
        cert,key=_cert(self.root.parent)
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert,key)
        self.server.socket=tls.wrap_socket(self.server.socket,server_side=True)
        url=self._listener().replace("http:","https:",1)
        self.server.origin=url
        path=url+f"/r/{SLUG}/pulls/{self.number}"
        with sync_playwright() as playwright:
            browser=playwright.chromium.launch(executable_path=str(chromium),args=["--disable-dev-shm-usage"])
            try:
                for user,width in (("reader",360),("owner",1280)):
                    context=browser.new_context(ignore_https_errors=True,viewport={"width":width,"height":810})
                    try:
                        def local_only(route):
                            route.continue_() if route.request.url.startswith(url+"/") else route.abort()
                        context.route("**/*",local_only)
                        page=context.new_page()
                        page.set_default_timeout(5000)
                        page.goto(url)
                        page.get_by_label("Имя пользователя").fill(user)
                        page.get_by_label("Пароль").fill(P)
                        page.get_by_role("button",name="Войти",exact=True).click()
                        page.get_by_role("heading",name="Репозитории",exact=True).wait_for()
                        self.assertEqual(page.goto(path).status,200)
                        self.assertTrue(page.locator("#pull-state.open").is_visible())
                        control=page.locator("#pull-merge")
                        if user=="reader":
                            self.assertEqual(control.count(),0)
                            continue
                        self.assertTrue(control.is_visible())
                        with page.expect_response(lambda resp:resp.request.method=="POST" and
                                                  resp.url==url+"/pulls/merge") as result:
                            control.get_by_role("button",name="Слить изменения").click()
                        self.assertEqual(result.value.status,303)
                        page.locator("#pull-state.merged").wait_for()
                        self.assertIn(self.tip,page.locator(".pull-merged-head").inner_text())
                    finally:
                        context.close()
            finally:
                browser.close()
        self.assertEqual([row.kind for row in self._journal()],["pr.opened","pr.merged"])

    def test_capacity_fails_before_rename_and_leaves_no_receipt(self):
        for limit in ("MAX_EVENTS_REPO","MAX_JOBS_REPO","MAX_PENDING_AGENT"):
            with self.subTest(limit=limit), patch.object(events,limit,1 if limit=="MAX_EVENTS_REPO" else 0):
                with self.assertRaises(BadRequest):
                    self._machine()
                self.assertEqual(self._tip(),self.base)
                self.assertEqual(self._gate_count(),0)
                self.assertEqual(self.server.pull.pending(),[])
                self.assertEqual([item.kind for item in self._journal()],["pr.opened"])

    def test_revoked_after_durable_reservation_cannot_rename_or_notify(self):
        original=compare.merge_ff
        def revoke_late(*args,before_publish,publication_guard,**kw):
            def staged(*receipt):
                before_publish(*receipt)
                self.assertEqual(self._gate_count(),1)
                self.assertIsNone(self._claim())
                with self.store._connection(write=True) as db:
                    identity.revoke(db,actor=self.owner,slug=SLUG,credential_id=self.merger_id)
            return original(*args,before_publish=staged,publication_guard=publication_guard,**kw)
        with patch.object(compare,"merge_ff",revoke_late), self.assertRaises(Denied):
            self._machine()
        self.assertEqual(self._tip(),self.base)
        self.assertEqual(self._gate_count(),1)
        restarted=self._server()
        self.assertEqual(restarted.pull.detail(SLUG,self.number,self.owner[0])["merge_state"],"blocked")
        self.assertEqual(self._gate_count(),0)
        self.assertEqual([r.kind for r in self._journal()],["pr.opened"])
        self.assertIsNone(self._claim())

    def test_ref_advanced_then_commit_interruption_keeps_outbox_and_restarts_once(self):
        hook,hook_id=self._hook()
        hook.queue_test(SLUG,hook_id,actor=self.owner)
        with patch.object(outbox,"resolve",side_effect=RuntimeError("synthetic pre-commit interruption")):
            with self.assertRaises(compare.PublicationUncertain):
                self._machine()
        self.assertEqual(self._tip(),self.tip)
        self.assertEqual(self._gate_count(),1)
        self.assertEqual([r.kind for r in self._journal()],["pr.opened"])
        self.assertEqual(hook.stage(hook_id),0)
        self.assertIsNone(self._claim())
        with self.assertRaises(pr.MergeUncertain):
            with self.server.transaction(SLUG,write=True):
                self.fail("writes must not replace a ref witness while recovery is pending")
        # A newer event must not let either webhook or wake reader skip the
        # already reserved sequence. Recipient capacity stays booked.
        with self.store._connection(write=True) as db:
            events.emit(db,slug=SLUG,kind="issue.opened",actor="owner",entity="issue:1",payload={"issue":1})
            identity.revoke(db,actor=self.owner,slug=SLUG,credential_id=self.merger_id)
        self.assertEqual([r.kind for r in self._journal()],["pr.opened"])
        self.assertEqual(hook.stage(hook_id),0)
        restarted=self._server()
        self.assertEqual(restarted.pull.detail(SLUG,self.number,self.owner[0])["merged_oid"],self.tip)
        self.assertEqual(self._gate_count(),0)
        after = self._journal()
        self.assertEqual([r.kind for r in after],["pr.opened","pr.merged","issue.opened"])
        with patch.object(hooks,"_MAX_QUEUE",1):
            self.assertEqual(hook.stage(hook_id),0)
            self.assertEqual(hook.dispatch_once(hook_id),"delivered")
            self.assertEqual(hook.stage(hook_id),1)
            self.assertEqual(hook.stage(hook_id),0)
            self.assertEqual(hook.dispatch_once(hook_id),"delivered")
        self.assertEqual(self.mock_webhook_bodies[-1],
                         {"event_id":after[1].event_id,"slug":SLUG,"kind":"pr.merged","entity":f"pr:{self.number}"})
        self.assertEqual(self._claim().wake["event_id"],after[1].event_id)
        self._server()
        self.assertEqual([x.event_id for x in self._journal()],[x.event_id for x in after])

    def _exit_child(self,phase):
        fixture = r"""
import os,sys,json
from pathlib import Path
from unittest.mock import patch
import forge_server,forge_merge_outbox,forge_compare
from forge_agent_domain import Domain
secret=sys.stdin.read()
root,slug,args,phase=Path(sys.argv[1]),sys.argv[2],json.loads(sys.argv[3]),sys.argv[4]
native=forge_compare.merge_ff
def before_rename(*args,before_publish,publication_guard):
    def staged(*proof):
        before_publish(*proof)
        os._exit(71)
    return native(*args,before_publish=staged,publication_guard=publication_guard)
with forge_server.make_server(root,("127.0.0.1",0),"https://rattle.example",discussions_enabled=True) as server:
    server.machine_merges_enabled=True
    failure=(patch.object(forge_merge_outbox,"resolve",side_effect=lambda *_a,**_kw:os._exit(72))
             if phase=="after" else patch.object(forge_compare,"merge_ff",before_rename))
    with failure:
        Domain(server.store,slug,server=server).call("pr_merge",secret,"forge-api",**args)
"""
        child=subprocess.run([sys.executable,"-B","-c",fixture,str(self.root),SLUG,json.dumps(self.params),phase],
                             cwd=Path(__file__).parent,input=self.merger,encoding="ascii",
                             stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        self.assertEqual(child.returncode,72 if phase=="after" else 71,"child must reach its publication boundary")

    def test_abrupt_process_death_before_rename_drops_speculative_event_not_ref_lock(self):
        self._exit_child("before")
        self.assertEqual(self._tip(),self.base)
        self.assertEqual(self._gate_count(),1)
        lock=self.repo / "refs" / "heads" / "main.lock"
        self.assertTrue(lock.is_file())
        fresh=self._server()
        self.assertEqual(fresh.pull.detail(SLUG,self.number,self.owner[0])["merge_state"],"blocked")
        self.assertEqual([row.kind for row in self._journal()],["pr.opened"])
        self.assertIsNone(self._claim())
        self.assertEqual(self._gate_count(),0)
        self.assertTrue(lock.is_file(),"recovery must not delete an unreviewed native lock")

    def test_abrupt_process_death_after_actual_fsync_replays_once_without_token(self):
        self._exit_child("after")
        self.assertEqual(self._tip(),self.tip)
        self.assertEqual(self._gate_count(),1)
        self.assertEqual([row.kind for row in self._journal()],["pr.opened"])
        with self.store._connection(write=True) as db:
            identity.revoke(db,actor=self.owner,slug=SLUG,credential_id=self.merger_id)
        fresh=self._server()
        self.assertEqual(fresh.pull.detail(SLUG,self.number,self.owner[0])["merged_oid"],self.tip)
        self.assertEqual([row.kind for row in self._journal()],["pr.opened","pr.merged"])
        self._server()
        self.assertEqual([row.kind for row in self._journal()],["pr.opened","pr.merged"])
        self.assertEqual(git(self.root,"--git-dir="+str(self.repo),"fsck","--strict"),b"")

    def test_live_branch_changed_after_review_rejects_pinned_merge(self):
        git(self.work,"checkout","main")
        (self.work/"target.txt").write_text("new target\n")
        changed=commit(self.work,"move target independently")
        git(self.work,"push",str(self.repo),"main")
        with self.assertRaises(BadRequest):
            self._machine()
        self.assertEqual(self._tip(),changed)
        self.assertEqual(self._gate_count(),0)
        self.assertEqual([e.kind for e in self._journal()],["pr.opened"])

    def test_subscribed_merger_needs_live_wake_bound_to_the_same_pr(self):
        token,aid=self._issue("forge-api","pr.merge","wake.consume")
        with self.store._connection(write=True) as db:
            events.subscribe(db,slug=SLUG,actor=self.owner,agent_id=aid,kinds=["pr.reply.created","pr.merged"])
        self.server.pull.comment(SLUG,self.number,"Synthetic review",actor=self.owner)
        parent=self._journal()[-1].event_id
        with self.store._connection(write=True) as db:
            job=events.claim(db,slug=SLUG,agent_id=aid,token=token,audience="forge-api")
        with self.assertRaises(Denied):
            self._machine(token)
        self.assertEqual(self._tip(),self.base)
        result=self._machine(token,wake_job_id=job.job_id,wake_lease_token=job.lease_token)
        self.assertEqual(result["merged_oid"],self.tip)
        event=self._journal()[-1]
        self.assertEqual((event.causation_id,event.hop,event.origin_agent),(parent,1,aid))
        with self.store._connection(snapshot=True) as db:
            self.assertEqual(db.execute("SELECT agent_id FROM forge_wake_jobs WHERE event_id=?",(event.event_id,)).fetchall(),
                             [(self.consumer_id,)])


if __name__ == "__main__":
    unittest.main()
