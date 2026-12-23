"""Private temporary volume binding; no mount table or production names used."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import forge_lfs_boot as boot
import forge_boot
import forge_migrate
import private_boot
import pilot

class LFSBindingTests(unittest.TestCase):
 def setUp(self):
    self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
    b=Path(self.temp.name);self.lfs=b/'lfs';self.forge=b/'forge'
    self.lfs.mkdir(mode=0o700);self.forge.mkdir(mode=0o700);(self.forge/'auth').mkdir(mode=0o700)
    private_boot.write(self.forge/forge_boot.MARKER,b'local synthetic identity\n')
    private_boot.write(self.forge/forge_migrate.ORIGIN,b'fresh-v011\n')
 def test_fresh_must_be_explicit_idempotent_source_bound(self):
    with self.assertRaises(ValueError):boot.prepare(self.lfs,self.forge,'existing')
    self.assertFalse(any(self.lfs.iterdir()))
    loc=boot.prepare(self.lfs,self.forge,'fresh')
    from forge_lfs_store import LFSStore
    self.assertEqual(LFSStore(loc).root,loc)
    self.assertEqual(boot.prepare(self.lfs,self.forge,'existing'),loc)
    self.assertEqual(boot.prepare(self.lfs,self.forge,'fresh'),loc)
    old=(self.lfs/boot.MARKER).read_bytes()
    (self.forge/forge_boot.MARKER).write_bytes(b'different synthetic owner domain\n')
    for policy in ['existing','fresh']:
       with self.assertRaises(ValueError):boot.prepare(self.lfs,self.forge,policy)
    self.assertEqual(old,(self.lfs/boot.MARKER).read_bytes())
 def test_independent_forge_on_same_pilot_and_wiped_lfs_are_not_rebound(self):
    import shutil
    loc=boot.prepare(self.lfs,self.forge,'fresh')
    second=Path(self.temp.name)/'second';shutil.copytree(self.forge,second)
    (second/'auth'/'.rv-lfs-instance-v1').unlink()
    with self.assertRaises(ValueError):boot.prepare(self.lfs,second,'existing')
    empty=Path(self.temp.name)/'other-lfs';empty.mkdir(mode=0o700)
    for policy in ('fresh','existing'):
        with self.assertRaises(ValueError):boot.prepare(empty,self.forge,policy)
    self.assertFalse(any(empty.iterdir()))
 def test_unknown_nonempty_and_partial_store_not_adopted(self):
    flat=self.lfs/'keep';flat.write_bytes(b'untouched')
    with self.assertRaises(ValueError):boot.prepare(self.lfs,self.forge,'fresh')
    self.assertEqual(flat.read_bytes(),b'untouched');flat.unlink()
    (self.lfs/'store').mkdir(mode=0o700)
    with self.assertRaises(ValueError):boot.prepare(self.lfs,self.forge,'fresh')
    self.assertFalse((self.lfs/boot.MARKER).exists())
 def test_ordinary_git_keeps_old_cap_and_optin_object_has_narrow_rule(self):
    before=pilot.forge_edge_config();after=pilot.forge_edge_config(True)
    self.assertIn('location ^~ /git/ {',before);self.assertNotIn('client_max_body_size 64m',before)
    self.assertIn('location /git/ {\n            client_max_body_size 17m;',after)
    self.assertIn('location ^~ /repo.git/ {\n            client_max_body_size 17m;',after)
    self.assertIn('/info/lfs/objects/[0-9a-f]{64}$',after)
    self.assertEqual(after.count('client_max_body_size 64m'),1)
    self.assertIn('proxy_request_buffering off;',after)
if __name__=='__main__':unittest.main()
