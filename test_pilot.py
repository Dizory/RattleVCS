"""Portable unit checks. No Docker and no real /data, TLS key or external network needed."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import pilot

def init(p):
    p.mkdir()
    for x in ("HEAD","config"): (p/x).write_text("test")
    for x in ("objects","refs"):(p/x).mkdir()

class PilotTests(unittest.TestCase):
 def setUp(self):
    self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
    self.d=Path(self.t.name)
 def test_boot_restart_and_lock(self):
    fd=pilot.prep_repo(self.d,init)
    try:
        with self.assertRaises(BlockingIOError):pilot.prep_repo(self.d,init)
    finally:os.close(fd)
    (self.d/"repo.git"/"HEAD").write_text("unchanged")
    fd=pilot.prep_repo(self.d,lambda p:self.fail("reinit"))
    os.close(fd);self.assertEqual((self.d/"repo.git"/"HEAD").read_text(),"unchanged")
 def test_unrelated_data_rejected_unchanged(self):
    (self.d/"customers").write_text("untouched")
    with self.assertRaises(ValueError):pilot.prep_repo(self.d,init)
    self.assertEqual(list(self.d.iterdir()),[self.d/"customers"])
 def test_existing_unmarked_repo_not_adopted(self):
    init(self.d/"repo.git")
    with self.assertRaises((ValueError,FileNotFoundError)):pilot.prep_repo(self.d,init)
    self.assertFalse((self.d/pilot.LOCK).exists())
 def test_symlink_refusal(self):
    (self.d/"repo.git").symlink_to("/")
    with self.assertRaises(ValueError):pilot.prep_repo(self.d,init)
 def test_exact_mount(self):
    f=self.d/"table";f.write_text("1 2 3:4 / /other/data rw - ext4 /dev/x rw\n")
    self.assertFalse(pilot.exact_mount(Path("/data"),f))
    f.write_text("1 2 3:4 /sub /data rw - ext4 /dev/x rw\n")
    self.assertTrue(pilot.exact_mount(Path("/data"),f))
    self.assertFalse(pilot.exact_mount(Path("/data"),f,True))
    f.write_text("1 2 3:4 /sub /data ro,relatime - ext4 /dev/x rw\n")
    self.assertTrue(pilot.exact_mount(Path("/data"),f,True))
    f.write_text(f.read_text()+"9 2 3:6 /other /data rw - ext4 /dev/y rw\n")
    self.assertFalse(pilot.exact_mount(Path("/data"),f,True))
    self.assertFalse(pilot.exact_mount(Path("/data"),f))
    f.write_text("1 2 3:4 /sub /data rw,ro - ext4 /dev/x rw\n")
    self.assertFalse(pilot.exact_mount(Path("/data"),f,True))
 def test_token_fail_closed(self):
    f=self.d/"secret"
    with patch.dict(os.environ,{},clear=True):
        with self.assertRaises(ValueError):pilot.token("TEST_RV",f)
        os.environ["TEST_RV"]="a"*32
        self.assertEqual(pilot.token("TEST_RV",f),b"a"*32)
        f.write_bytes(b"b"*32);f.chmod(0o644)
        with self.assertRaises(ValueError):pilot.token("TEST_RV",f)
        f.chmod(0o600);os.environ["TEST_RV"]="a"*32
        with self.assertRaises(ValueError):pilot.token("TEST_RV",f)
 def test_scope_and_sni(self):
    for scope,addr in (("loopback","127.0.0.1:8443"),("ingress","0.0.0.0:8443")):
        s=pilot.config(self.d,scope,Path("/run/rv-tls"))
        self.assertIn("listen "+addr+" ssl default_server; ssl_reject_handshake on;",s)
        self.assertIn("server_name forge.example.invalid;",s)
        self.assertNotIn("server_name alternate.example.invalid;",s)
        self.assertIn("proxy_pass http://127.0.0.1:8080;",s)
        self.assertIn("ssl_ecdh_curve X25519MLKEM768;",s)
    with self.assertRaises(ValueError):pilot.config(self.d,"bad;",self.d)
if __name__=="__main__":unittest.main()
