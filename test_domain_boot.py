import os
from pathlib import Path
import tempfile
import unittest

import domain_boot


class StateTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.source={"pilot-ca.pem":b"test identity","read.token":b"A"*48+b"\n","write.token":b"B"*48+b"\n"}
        self.domain=self.root/domain_boot.DIR

    def test_roundtrip(self):
        original=domain_boot.setup(self.root,self.source)
        self.assertEqual(original,domain_boot.setup(self.root,self.source))
        self.assertEqual({".rv-dokploy-domain-v1"},{x.name for x in self.root.iterdir()})
        self.assertEqual(0o700,self.domain.stat().st_mode&0o777)
        self.assertEqual({0o600},{x.stat().st_mode&0o777 for x in self.domain.iterdir()})
        self.assertNotEqual(*original)

    def test_interrupted_stage_preserved(self):
        stage=self.root/domain_boot.STAGE
        stage.mkdir(mode=0o700)
        (stage/"partial").write_bytes(b"partial")
        with self.assertRaises(ValueError):domain_boot.setup(self.root,self.source)
        self.assertEqual(b"partial",(stage/"partial").read_bytes())
        self.assertFalse(self.domain.exists())

    def test_foreign_instance_refused(self):
        domain_boot.setup(self.root,self.source)
        with self.assertRaises(ValueError):
            domain_boot.setup(self.root,{**self.source,"pilot-ca.pem":b"another test identity"})

    def test_foreign_directory_refused(self):
        self.domain.mkdir(mode=0o700)
        (self.domain/"keep").write_bytes(b"Keep")
        with self.assertRaises(ValueError):domain_boot.setup(self.root,self.source)
        self.assertEqual(b"Keep",(self.domain/"keep").read_bytes())

    def test_mode_loose_refused(self):
        domain_boot.setup(self.root,self.source)
        path=self.domain/"read.token"
        path.chmod(0o644)
        with self.assertRaises(ValueError):domain_boot.setup(self.root,self.source)
        self.assertEqual(0o644,path.stat().st_mode&0o777)

    def test_hardlink_refused(self):
        domain_boot.setup(self.root,self.source)
        path=self.domain/"read.token"
        os.link(path,self.root/"hardlink")
        with self.assertRaises(ValueError):domain_boot.setup(self.root,self.source)

    def test_duplicate_bootstrap_role_refused(self):
        domain_boot.setup(self.root,self.source)
        (self.domain/"read.token").write_bytes(self.source["write.token"])
        with self.assertRaises(ValueError):domain_boot.setup(self.root,self.source)

    def test_symlink_refused(self):
        good=self.root/"not-state"
        good.mkdir(mode=0o700)
        self.domain.symlink_to(good)
        with self.assertRaises(ValueError):domain_boot.setup(self.root,self.source)
        self.assertTrue(self.domain.is_symlink())

    def test_sibling_domain_state_does_not_remove_repo(self):
        sentinel=self.root/"repo.git"
        sentinel.mkdir()
        (sentinel/"fixture").write_bytes(b"original")
        domain_boot.setup(self.root,self.source)
        self.assertEqual(b"original",(sentinel/"fixture").read_bytes())


if __name__=="__main__":
    unittest.main()
