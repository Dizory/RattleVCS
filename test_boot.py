import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import pilot,private_boot as boot

class BootstrapTests(unittest.TestCase):
 def setUp(self):
    self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup)
    self.d=Path(self.t.name)
 def test_first_boot_then_reuse(self):
    p,values=boot.setup(self.d)
    self.assertEqual(p,self.d/boot.DIR)
    self.assertNotEqual(values["read.token"],values["write.token"])
    before={n:(p/n).stat().st_ino for n in values}
    with patch.object(boot,"openssl",side_effect=AssertionError("unexpected regeneration")):
        self.assertEqual(boot.setup(self.d),(p,values))
    self.assertEqual(before,{n:(p/n).stat().st_ino for n in values})
 def test_lost_token_refused(self):
    p,v=boot.setup(self.d);(p/"read.token").unlink()
    with self.assertRaises(ValueError):boot.setup(self.d)
    self.assertFalse((p/"read.token").exists());self.assertEqual((p/"write.token").read_bytes(),v["write.token"])
 def test_insecure_key_permissions_not_repaired(self):
    p,v=boot.setup(self.d);(p/"server.key").chmod(0o644)
    with self.assertRaises(ValueError):boot.setup(self.d)
    self.assertEqual((p/"server.key").stat().st_mode&0o777,0o644)
 def test_corrupt_ca_not_regenerated(self):
    p,v=boot.setup(self.d);(p/"pilot-ca.pem").write_bytes(b"bad")
    with self.assertRaises(ValueError):boot.setup(self.d)
 def test_interrupted_stage_never_replaced(self):
    p=self.d/boot.STAGE;p.mkdir()
    with self.assertRaises(ValueError):boot.setup(self.d)
    self.assertTrue(p.exists())
 def test_missing_state_on_existing_repo(self):
    (self.d/"repo.git").mkdir()
    with self.assertRaises(ValueError):boot.setup(self.d)
    self.assertFalse((self.d/boot.DIR).exists())
 def test_key_creation_failure_no_start(self):
    with patch.object(boot,"openssl",side_effect=OSError("test")):
        with self.assertRaises(OSError):boot.setup(self.d)
    self.assertEqual(list(self.d.iterdir()),[])
 def test_symlink_and_hardlink_fail(self):
    p,v=boot.setup(self.d)
    (p/"read.token").unlink()
    os.link(p/"write.token",p/"read.token")
    with self.assertRaises(ValueError):boot.setup(self.d)
    (p/"read.token").unlink()
    (p/"read.token").symlink_to(p/"write.token")
    with self.assertRaises(OSError):boot.setup(self.d)
 def test_public_bootstrap_refuses_before_writing(self):
    with patch.object(pilot,"DATA",self.d),patch.object(pilot,"exact_mount",return_value=True),patch.dict(os.environ,{"RV_PILOT_BOOTSTRAP":"1","RV_EDGE_SCOPE":"ingress"},clear=True),patch("os.geteuid",return_value=65532):
        with self.assertRaisesRegex(ValueError,"only permitted on loopback"):pilot.main()
    self.assertEqual(list(self.d.iterdir()),[])
 def test_root_permissions_fail(self):
    self.d.chmod(0o755)
    with self.assertRaises(ValueError):boot.setup(self.d)
    self.assertEqual(list(self.d.iterdir()),[])
if __name__=="__main__":unittest.main()
