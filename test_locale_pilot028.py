"""Actual pilot -> Nginx -> Forge in disposable loopback, no Docker claim."""
import contextlib
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
import time
import unittest

from test_rollout028 import child,predecessor,ESTABLISHED_GIT_LFS_SEED
from test_v09_upgrade import _check_ports, _http

APP=Path(__file__).resolve().parent
READY=b"RATTLE_PRIVATE_PILOT_READY"
FORGE=b"RATTLE_FORGE_READY version=0.28 accounts=local schema=6"
LOCALE=b"RATTLE_UI_I18N028_READY locales=ru,en default="


class PilotLocale028(unittest.TestCase):
    def test_closed_feature_default_ru_and_explicit_english_ready(self):
        if not os.environ.get("RV_TEST_NGINX"):
            self.skipTest("set RV_TEST_NGINX to a verified local nginx")
        nginx=Path(os.environ["RV_TEST_NGINX"]).resolve(strict=True)
        _check_ports()
        work=Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv028-pilot-")))
        old=predecessor(work/"exact027")
        child(old,ESTABLISHED_GIT_LFS_SEED,work,"plain")
        data,forge=work/"data",work/"old"
        cmd=[sys.executable,"-B",str(APP/"test_v09_upgrade.py"),"--child",str(APP),
             str(data),str(forge),str(work/"not-a-mount"),str(nginx),"0"]
        base={k:v for k,v in os.environ.items() if not k.startswith(("RV_","PYTHON"))}
        base.update(RV_PILOT_BOOTSTRAP="1",RV_DOKPLOY_DOMAIN="1",
                    RV_FORGE="1",RV_FORGE027_INIT="existing",PYTHONDONTWRITEBYTECODE="1",PYTHONUNBUFFERED="1")

        @contextlib.contextmanager
        def live(label,settings):
            log=work/(label+".log")
            with log.open("wb") as out:
                proc=sp.Popen(cmd,cwd=APP,env={**base,**settings},stdout=out,stderr=out,start_new_session=True)
            try:
                limit=time.monotonic()+55
                while READY not in log.read_bytes():
                    if proc.poll() is not None or time.monotonic()>limit:
                        raise AssertionError(f"{label} isolated pilot did not start")
                    time.sleep(.05)
                yield log.read_bytes()
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(12)
                    except sp.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait(5)
                self.assertEqual(proc.returncode,0)
        for name,settings,lang,picker in (("off",{},"ru",False),
            ("russian",{"RV_UI_I18N028":"1"},"ru",True),
            ("english",{"RV_UI_I18N028":"1","RV_UI_LOCALE028":"en"},"en",True)):
            with self.subTest(name=name),live(name,settings) as log:
                self.assertEqual(log.count(FORGE),1)
                self.assertEqual(log.count(LOCALE),int(picker))
                if picker:self.assertIn(LOCALE+lang.encode(),log)
                response=_http("/login")
                self.assertEqual(response.status,200)
                self.assertIn(f'<html lang="{lang}">'.encode(),response.body)
                self.assertEqual(b'action="/locale"' in response.body,picker)
        for bad in ({"RV_UI_I18N028":"1","RV_UI_LOCALE028":"invalid"},{"RV_UI_LOCALE028":"en"}):
            rejected=sp.run(cmd,cwd=APP,env={**base,**bad},capture_output=True,timeout=15)
            self.assertNotEqual(rejected.returncode,0)
            self.assertNotIn(READY,rejected.stdout)
