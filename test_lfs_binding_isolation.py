"""Two independent same-pilot stores: no cross-binding, exact offline restore."""
import hashlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import domain_boot
import forge_auth
import forge_boot
import forge_catalogue
import forge_lfs_boot as binding
import forge_lfs_store as lfs
import forge_migrate
import pilot
import private_boot
import rv


NONCE = ".rv-lfs-instance-v1"
SLUG = "same-project"
HERE = Path(__file__).resolve().parent


def oid(payload):
    return hashlib.sha256(payload).hexdigest()


class BindingIsolation(unittest.TestCase):
    def setUp(self):
        before = os.umask(0o077)
        self.addCleanup(os.umask, before)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.data = self._dir("legacy")
        _, private = private_boot.setup(self.data)
        self.identity = private["pilot-ca.pem"]
        repo = self.data / "repo.git"
        rv.init("main", repo)
        private_boot.write(repo / pilot.MARKER, pilot.MARK)
        domain_boot.setup(self.data, private)
        (self.data / pilot.LOCK).touch(mode=0o600)
        # Both truly independent Forge roots share this one legacy pilot and
        # each is fully initialized, registered, bound and populated.
        self.shared = b"same LFS content in both independent installations\n"
        self.payload_a = b"unique object from A\n"
        self.payload_b = b"unique object from different installation B\n"
        self.a = self._installation("a", self.payload_a)
        self.b = self._installation("b", self.payload_b)

    def _dir(self, name):
        path = self.root / name
        path.mkdir(mode=0o700)
        return path

    def _installation(self, name, payload):
        forge, volume = self._dir("forge-" + name), self._dir("lfs-" + name)
        held = forge_boot.prepare(forge, self.identity)
        try:
            auth = forge_auth.Store(forge / "auth")
            with patch.object(forge_auth, "_KDF_ITERATIONS", 1000):
                auth.bootstrap("owner-" + name, "synthetic fixture only")
            forge_catalogue.create(forge, auth, SLUG)
            path = binding.prepare(volume, forge, "fresh")
            storage = lfs.LFSStore(path, free_floor=0)
            for data in (payload, self.shared):
                self.assertTrue(storage.upload(SLUG, oid(data), len(data), io.BytesIO(data)))
            return forge, volume, storage
        finally:
            os.close(held)

    def _activate(self, forge, volume, policy="existing"):
        """Same order as pilot+child: reject unmatched mount before Store opens."""
        root = binding.prepare(volume, forge, policy)
        return lfs.LFSStore(root, free_floor=0)

    def test_same_pilot_same_slug_cross_bind_fails_before_store_access(self):
        forge_a, volume_a, store_a = self.a
        forge_b, volume_b, store_b = self.b
        for marker in (forge_boot.MARKER, forge_migrate.ORIGIN):
            self.assertEqual((forge_a / marker).read_bytes(), (forge_b / marker).read_bytes())
        nonces = [(forge / "auth" / NONCE).read_bytes() for forge in (forge_a, forge_b)]
        markers = [(volume / binding.MARKER).read_bytes() for volume in (volume_a, volume_b)]
        self.assertNotEqual(nonces[0], nonces[1])
        self.assertNotEqual(markers[0], markers[1])
        self.assertEqual(forge_auth.Store(forge_a / "auth").repos(), [SLUG])
        self.assertEqual(forge_auth.Store(forge_b / "auth").repos(), [SLUG])

        unique_a, unique_b, common = tuple(map(oid, (self.payload_a, self.payload_b, self.shared)))
        self.assertNotEqual(unique_a, unique_b)
        self.assertEqual(store_a.size(SLUG, unique_a), len(self.payload_a))
        self.assertEqual(store_b.size(SLUG, unique_b), len(self.payload_b))
        self.assertIsNone(store_a.size(SLUG, unique_b))
        self.assertIsNone(store_b.size(SLUG, unique_a))
        self.assertEqual(store_a.size(SLUG, common), len(self.shared))
        self.assertEqual(store_b.size(SLUG, common), len(self.shared))
        first = store_a.root / lfs.REPOS / SLUG / common
        second = store_b.root / lfs.REPOS / SLUG / common
        self.assertFalse(first.samefile(second))

        # A refusal must happen before the child could open, recover, scan,
        # stat or serve any of the wrong namespace's objects, even shared OIDs.
        with patch.object(lfs, "LFSStore", side_effect=AssertionError("unmatched store opened")) as blocked:
            for forge, volume in ((forge_a, volume_b), (forge_b, volume_a)):
                for policy in ("existing", "fresh"):
                    with self.subTest(forge=forge.name, volume=volume.name, policy=policy):
                        with self.assertRaisesRegex(ValueError, "mismatched LFS volume"):
                            self._activate(forge, volume, policy)
            blocked.assert_not_called()
        self.assertEqual(nonces, [(forge / "auth" / NONCE).read_bytes() for forge in (forge_a, forge_b)])
        self.assertEqual(markers, [(volume / binding.MARKER).read_bytes() for volume in (volume_a, volume_b)])

    def test_real_triple_copy_preserves_binding_and_restored_object_identity(self):
        forge_a, volume_a, store_a = self.a
        forge_b, volume_b, _ = self.b
        destination = tuple(self._dir("restored-" + name) for name in ("data", "forge", "lfs"))
        from schema5_volume import backup
        def snapshot(physical_lfs):
            roles = {self.data: True, forge_a: True, physical_lfs: True,
                     **{root: False for root in destination}}
            backup(self.data, forge_a, destination[0], destination[1], source_lfs=physical_lfs,
                   dest_lfs=destination[2], uid=os.geteuid(),
                   mount=lambda path, *, readonly: self.assertEqual(roles[path], readonly))

        # A mismatched physical pairing must not reserve the destinations.
        with self.assertRaises(ValueError):
            snapshot(volume_b)
        self.assertTrue(all(not any(path.iterdir()) for path in destination))
        snapshot(volume_a)

        _, restored_forge, restored_volume = destination
        self.assertFalse(forge_a.samefile(restored_forge))
        self.assertFalse(volume_a.samefile(restored_volume))
        self.assertEqual((forge_a / "auth" / NONCE).read_bytes(), (restored_forge / "auth" / NONCE).read_bytes())
        self.assertEqual((volume_a / binding.MARKER).read_bytes(), (restored_volume / binding.MARKER).read_bytes())
        # Exercise matching restoration via the actual production binding and
        # regular file store, not merely equality of copied marker strings.
        restored = self._activate(restored_forge, restored_volume)
        for payload in (self.shared, self.payload_a):
            key = oid(payload)
            with restored.open(SLUG, key, expected_size=len(payload)) as (body, size):
                self.assertEqual((body.read(), size), (payload, len(payload)))
            original = store_a.root / lfs.REPOS / SLUG / key
            duplicate = restored.root / lfs.REPOS / SLUG / key
            self.assertFalse(original.samefile(duplicate))
        self.assertIsNone(restored.size(SLUG, oid(self.payload_b)))
        self.assertEqual(forge_auth.Store(restored_forge / "auth").users(),
                         [{"username": "owner-a", "role": "owner"}])
        with self.assertRaisesRegex(ValueError, "mismatched LFS volume"):
            self._activate(forge_b, restored_volume)


if __name__ == "__main__":
    unittest.main()
