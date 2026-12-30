"""Model WHATWG append-a-request-Origin-header for navigational same-origin HTTPS forms ONLY.
This fast regression is not a GUI browser; test_login_browser.py is the real browser variant.
"""
import base64,hashlib,http.client,os,re,secrets,tempfile,threading,unittest
from pathlib import Path
from urllib.parse import urlencode
import forge_auth,forge_server
ORIGIN="https://forge.example.invalid"

class LoginPolicy(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.s=forge_server.make_server(self.root,("127.0.0.1",0),ORIGIN);self.t=threading.Thread(target=self.s.serve_forever,daemon=True);self.t.start()
        self.passwd=secrets.token_urlsafe(27);self.s.store.bootstrap("owner",self.passwd)
    def tearDown(self):
        self.s.shutdown();self.s.server_close();self.t.join();self.temp.cleanup()
    def req(self,path,fields=None,extra=()):
        h=dict(extra);body=None
        if fields is not None:h["Content-Type"]="application/x-www-form-urlencoded";body=urlencode(fields)
        c=http.client.HTTPConnection(*self.s.server_address,timeout=5)
        try:
            c.request("POST" if fields is not None else "GET",path,body=body,headers=h)
            with c.getresponse() as r:return r.status,r.read(),dict(r.getheaders())
        finally:c.close()
    def test_password_visibility_is_only_enabled_on_the_login_page(self):
        for path,fields in (("/",None),("/login",None),("/login",dict(username="owner",password="invalid"))):
            status,body,headers=self.req(path,fields,[("Origin",ORIGIN)] if fields else [])
            self.assertEqual(status,401 if fields else 200)
            scripts=re.findall(b"<script>(.*?)</script>",body,re.S)
            self.assertEqual(len(scripts),1)
            digest=base64.b64encode(hashlib.sha256(scripts[0]).digest()).decode("ascii")
            self.assertEqual(headers["Content-Security-Policy"],forge_server.CSP+"; script-src 'sha256-"+digest+"'")
            self.assertNotIn(b".value",scripts[0])
            self.assertNotIn(b"fetch(",scripts[0])
        status,body,headers=self.req("/login",dict(username="owner",password=self.passwd),[("Origin",ORIGIN)])
        self.assertEqual(status,303)
        self.assertEqual(headers["Content-Security-Policy"],forge_server.CSP)
        cookie=headers["Set-Cookie"].split(";",1)[0]
        status,body,headers=self.req("/",extra=[("Cookie",cookie)])
        self.assertEqual(status,200)
        self.assertEqual(headers["Content-Security-Policy"],forge_server.CSP)
        self.assertNotIn(b"<script",body)
        self.assertNotIn(b"signin-reveal",body)

    def test_form_navigation_and_origin_rejections(self):
        _,_,h=self.req("/")
        # Fetch step "append a request Origin header" on a document form navigation:
        # no-referrer -> null; canonical same HTTPS origins under same-origin -> own origin.
        policy=h["Referrer-Policy"];self.assertEqual(policy,"same-origin")
        origin={"no-referrer":"null","same-origin":ORIGIN}[policy]
        data={"username":"owner","password":self.passwd}
        for v in (None,"null",ORIGIN+".invalid"):
            code,body,h=self.req("/login",data,[] if v is None else [("Origin",v)])
            self.assertEqual(code,403);self.assertIn("Доступ запрещён.".encode(),body)
        self.assertEqual(self.req("/login",dict(data,password="random incorrect password"),[("Origin",origin)])[0],401)
        code,_,hdr=self.req("/login",data,[("Origin",origin)]);self.assertEqual(code,303)
        cookie=hdr["Set-Cookie"].split(";",1)[0];csrf=self.s.store.session(cookie.split("=",1)[1])[2]
        hdr=[("Cookie",cookie),("Origin",origin)]
        self.assertEqual(self.req("/repos",{"slug":"fixture","csrf":"incorrect"},hdr)[0],403)
        self.assertEqual(self.req("/repos",{"slug":"fixture","csrf":csrf},hdr)[0],303)
        self.assertEqual(self.req("/logout",{"csrf":csrf},hdr)[0],303)
if __name__=="__main__":unittest.main()
