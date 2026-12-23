"""Desktop Chromium regression for valid session coexisting with an unrelated large cookie."""
from pathlib import Path
from tempfile import TemporaryDirectory
import argparse,ssl,subprocess
from playwright.sync_api import sync_playwright,expect
from test_login_browser import fixture, within_origin, fill_login, click_form

def run(binary,expect_broken=False):
 with TemporaryDirectory(prefix="rv-auth-regression-") as tmp,sync_playwright() as pw:
  work=Path(tmp);cert,key=work/'fixture.pem',work/'fixture.key'
  subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],check=True,capture_output=True)
  tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain(cert,key)
  with fixture(work,tls) as (origin,password,_):
   browser=pw.chromium.launch(headless=True,executable_path=binary,args=['--disable-dev-shm-usage'])
   try:
    for size in (0,2500):
     ctx=within_origin(browser.new_context(ignore_https_errors=True,viewport={'width':1440,'height':900}),origin)
     if size:ctx.add_cookies([{'name':'other-app-fixture','value':'x'*size,'url':origin+'/'}])
     page=ctx.new_page();button=fill_login(page,origin,password,'same-origin');click_form(page,origin,'/login',button,303)
     assert any(x['name']=='__Host-rvsession' for x in ctx.cookies())
     expected='Вход в Forge' if expect_broken and size else 'Репозитории'
     expect(page.get_by_role('heading',name=expected,exact=True)).to_be_visible()
     print(f'PASS: unrelated cookie bytes={size}, valid secure cookie stored; GET after POST 303 -> {expected}')
     ctx.close()
   finally:browser.close()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--chromium',required=True);p.add_argument('--expect-broken',action='store_true');a=p.parse_args();run(a.chromium,a.expect_broken)
