"""Authenticated owner-only opt-in, not a feature switch for all repositories."""
import http.client
from pathlib import Path
import tempfile
import threading
from urllib.parse import urlencode
import unittest
from unittest.mock import patch

import forge_auth as auth
import forge_catalogue as catalogue
import forge_git as git
import forge_history_profile as profile
import forge_large_mode as mode
from forge_server import COOKIE, make_server

ORIGIN = "https://git.example.invalid"
PW = "disposable example password for local acceptance"
SLUG = "scope-example"

class HistorySwitch(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-history-switch-")))
        self.root = self.work / "forge"
        self.root.mkdir(mode=0o700)
        (self.root/"repos").mkdir(mode=0o700)
        self.store = auth.Store(self.root/"auth")
        with patch.object(auth, "_KDF_ITERATIONS", 1000):
            self.store.bootstrap("owner", PW)
            self.store.add_user("writer", PW, "writer")
            self.store.add_user("reader", PW, "reader")
            self.sessions = {name: self.store.login(name,PW) for name in ("owner","writer","reader")}
        for slug in (SLUG,"other-scope","ordinary"):
            catalogue.create(self.root,self.store,slug)
        self.repo=git.repo_path(self.root,SLUG)
        self.other=git.repo_path(self.root,"other-scope")
        mode.activate(self.repo);mode.activate(self.other)
        self.store.grant(SLUG,"writer","contributor")
        self.store.grant(SLUG,"reader","viewer")
        self.server = make_server(self.root,("127.0.0.1",0),ORIGIN,stream_enabled=True,branch_enabled=True,history_enabled=True)
        self.addCleanup(self.server.server_close)
        self.thread = threading.Thread(target=self.server.serve_forever,args=(0.03,),daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join,2)
        self.addCleanup(self.server.shutdown)

    def form(self,who="owner",slug=SLUG,confirm="extended",origin=ORIGIN,csrf=None):
        token=self.sessions[who][0]
        if csrf is None: csrf=self.store.session(token)[2]
        form={"csrf":csrf,"slug":slug}
        if confirm is not None: form["confirm"]=confirm
        body=urlencode(form)
        c=http.client.HTTPConnection(*self.server.server_address,timeout=6)
        try:
            c.request("POST","/large/history/enable",body=body,headers={"Cookie":COOKIE+"="+token,"Origin":origin,"Host":"git.example.invalid","Content-Type":"application/x-www-form-urlencoded","Content-Length":str(len(body))})
            r=c.getresponse(); r.read(); return r.status,r.getheader("Location")
        finally:c.close()

    def test_existing_large_is_not_implicitly_upgraded(self):
        self.assertFalse(profile.is_extended(self.repo))
        self.assertFalse(profile.is_extended(self.other))
        self.assertEqual(self.form(),(303,"/r/"+SLUG+"/settings"))
        self.assertTrue(profile.is_extended(self.repo))
        self.assertFalse(profile.is_extended(self.other))
        self.assertEqual(self.form(),(303,"/r/"+SLUG+"/settings"))
        self.assertEqual(self.form(slug="ordinary")[0],409)
        self.assertFalse(mode.mode(git.repo_path(self.root,"ordinary")))

    def test_permission_and_explicit_consent(self):
        for who in ("writer","reader"):
            self.assertEqual(self.form(who=who)[0],403)
        for v in ("1","",None):
            self.assertEqual(self.form(confirm=v)[0],400)
        for k in ({"csrf":"x"},{"origin":"null"},{"origin":"https://other.invalid"}):
            self.assertEqual(self.form(**k)[0],403)
        self.assertFalse(profile.is_extended(self.repo))
        self.server.history_enabled=False
        self.assertEqual(self.form()[0],404)
        self.assertFalse(profile.is_extended(self.repo))

    def test_startup_requires_both_features(self):
        for s,b in ((False,False),(False,True),(True,False)):
            with self.assertRaisesRegex(ValueError,"Extended history"):
                make_server(None,None,None,stream_enabled=s,branch_enabled=b,history_enabled=True)
