"""Actual same-origin preference redirects and advanced partial UI boundaries."""
from pathlib import Path
import ssl
import tempfile
import threading
import unittest

import forge_catalogue
import forge_i18n
import forge_large_mode
import forge_large_tag_profile
import forge_server
from test_i18n_browser028 import call
from test_large_git014 import certpair

SLUG="large-localization-fixture"
PWD="Synthetic QA credentials only"


class LocaleNavigation029(unittest.TestCase):
    def test_safe_owner_landings_bilingual_access_and_advanced_fallback(self):
        work=Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv029-locale-check-")))
        root=work/"forge";root.mkdir(mode=0o700)
        cert,key=certpair(work)
        srv=self.enterContext(forge_server.make_server(root,("127.0.0.1",0),"https://127.0.0.1",
            stream_enabled=True,branch_enabled=True,history_enabled=True,large_tags_enabled=True,
            discussions_enabled=True,ui_i18n_enabled=True,ui_default_locale="en"))
        srv.origin=f"https://127.0.0.1:{srv.server_port}"
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
        srv.socket=tls.wrap_socket(srv.socket,server_side=True)
        store=srv.store
        store.bootstrap("owner",PWD)
        store.add_user("viewer",PWD,"reader")
        forge_catalogue.create(root,store,SLUG)
        store.grant(SLUG,"viewer","viewer")
        forge_large_mode.activate(root/"repos"/(SLUG+".git"))
        forge_large_tag_profile.enable(root/"repos"/(SLUG+".git"))
        owner=store.login("owner",PWD)
        viewer=store.login("viewer",PWD)
        t=threading.Thread(target=srv.serve_forever,kwargs={"poll_interval":.025},daemon=True);t.start()
        self.addCleanup(t.join,3);self.addCleanup(srv.shutdown)
        src=f"/r/{SLUG}"
        db=root/"auth"/"auth.sqlite3"
        previous=db.read_bytes()
        owner_cookie=("__Host-rvsession="+owner[0],)
        viewer_cookie=("__Host-rvsession="+viewer[0],)
        for path in (src+"/settings/wake",src+"/webhooks",src+"/discussions/audit"):
            with self.subTest(path=path):
                case={"locale":"ru","return_to":path+"?ignored=synthetic","csrf":owner[1]}
                code,headers,_=call(srv,cert,"/locale",form=case,cookie=owner_cookie)
                self.assertEqual(code,303)
                self.assertEqual(headers["Location"],path)
                self.assertTrue(headers["Set-Cookie"].startswith("__Host-rvlocale=ru; "))
                self.assertEqual(call(srv,cert,"/locale",form=case,cookie=viewer_cookie)[0],403)
        for suffix in ("/settings/wake/unsubscribe","/webhooks/events","/discussions/1/reply","/settings/wake/"):
            self.assertEqual(forge_i18n.safe_return(src+suffix),"/")
        self.assertEqual(forge_i18n.safe_return(src+"/large?tip=fixture"),src)
        status,_,settings=call(srv,cert,src+"/settings",cookie=owner_cookie)
        self.assertEqual(status,200)
        self.assertIn("Repository settings",settings)
        self.assertIn("data-owner-partial",settings)
        self.assertIn('class="language-fallback" lang="ru"',settings)
        code,_,tags=call(srv,cert,src+"/large-tags",cookie=viewer_cookie)
        self.assertEqual(code,200)
        self.assertIn('data-ui-partial',tags)
        self.assertIn('class="language-fallback" lang="ru"',tags)
        status,_,ru=call(srv,cert,src+"/settings",cookie=owner_cookie+("__Host-rvlocale=ru",))
        self.assertEqual(status,200)
        self.assertIn('<html lang="ru">',ru)
        self.assertNotIn("data-owner-partial",ru)
        self.assertIn(call(srv,cert,src+"/settings",cookie=viewer_cookie)[0],(403,404))
        self.assertIn(call(srv,cert,src+"/settings/wake",cookie=viewer_cookie)[0],(403,404))
        self.assertEqual(db.read_bytes(),previous)
