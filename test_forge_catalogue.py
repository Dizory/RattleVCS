import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import forge_auth
import forge_boot
import forge_catalogue as cat
import secrets

class Transactions(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        os.close(forge_boot.prepare(self.root,b"test identity"))
        self.store=forge_auth.Store(self.root/"auth")
        self.store.bootstrap("owner",secrets.token_urlsafe(27))
    def tearDown(self): self.temp.cleanup()
    def test_published_before_registry_recovers(self):
        with patch.object(self.store,"register_repo",side_effect=RuntimeError("test")):
            with self.assertRaises(RuntimeError):cat.create(self.root,self.store,"alpha")
        self.assertEqual(self.store.repos(),[])
        head=(self.root/"repos/alpha.git/HEAD").read_bytes()
        os.close(forge_boot.prepare(self.root,b"test identity"))
        self.assertEqual(self.store.repos(),["alpha"])
        self.assertEqual((self.root/"repos/alpha.git/HEAD").read_bytes(),head)
    def test_partial_before_ready_fails_closed(self):
        with patch.object(cat.forge_git,"create",side_effect=RuntimeError("test")):
            with self.assertRaises(RuntimeError):cat.create(self.root,self.store,"pending")
        with self.assertRaises(RuntimeError):forge_boot.prepare(self.root,b"test identity")
        self.assertEqual(self.store.repos(),[])
    def test_other_volume_and_nonempty_unknown_refused(self):
        with self.assertRaises(ValueError):forge_boot.prepare(self.root,b"unrelated identity")
        (self.root/"repos/not-registered.git").mkdir(0o700)
        with self.assertRaises(ValueError):forge_boot.prepare(self.root,b"test identity")
        self.assertTrue((self.root/"repos/not-registered.git").is_dir())
    def test_distinct_instances_get_separate_locks(self):
        osfd=forge_boot.prepare(self.root,b"test identity")
        try:
            with self.assertRaises(BlockingIOError):forge_boot.prepare(self.root,b"test identity")
        finally:os.close(osfd)
if __name__=="__main__":unittest.main()
