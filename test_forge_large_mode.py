"""Private temporary fixtures, no listener and no external network."""

import errno
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import forge_catalogue
import forge_git
from forge_auth import Store
from forge_large_mode import (LargeModeDurabilityError, LargeModeError, NORMAL_CONFIG,
                              STREAM_CONFIG, activate, can_activate, mode)
from receive_pack import ReceiveError


class LargeModeTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.repo = forge_git.create(self.root, "pilot")
        self.config = self.repo / "config"

    def test_exact_canonical_marker_and_actual_stock_git_interop(self):
        self.assertEqual(NORMAL_CONFIG, self.config.read_bytes())
        head = self.repo / "HEAD"
        head_info = head.stat()
        self.assertFalse(mode(self.repo))
        self.assertTrue(can_activate(self.repo))
        self.assertTrue(activate(self.repo))
        self.assertTrue(mode(self.repo))
        self.assertFalse(can_activate(self.repo))
        self.assertEqual(self.config.read_bytes(), STREAM_CONFIG)
        self.assertEqual(
            self.config.read_bytes(),
            b"[core]\n\trepositoryformatversion = 1\n\tfilemode = true\n\tbare = true\n"
            b"[extensions]\n\tobjectformat = sha1\n",
        )
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o600)
        self.assertEqual(head.read_bytes(), b"ref: refs/heads/main\n")
        self.assertEqual(head.stat().st_ino, head_info.st_ino)
        self.assertEqual(set(os.listdir(self.repo)), {"HEAD", "config", "refs", "objects"})
        self.assertFalse(activate(self.repo))
        if shutil.which("git"):
            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", str(self.repo), *args],
                    env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull},
                ).strip()
            self.assertEqual(git("rev-parse", "--show-object-format"), b"sha1")
            self.assertEqual(git("rev-parse", "--is-bare-repository"), b"true")
            self.assertEqual(git("symbolic-ref", "HEAD"), b"refs/heads/main")
            self.assertEqual(git("for-each-ref"), b"")
        with self.assertRaises(ReceiveError):
            forge_git._receiver(self.repo)

    def test_after_first_push_idempotent_does_not_change_config_or_data(self):
        self.assertTrue(activate(self.repo))
        ref = self.repo / "refs/heads/main"
        ref.write_bytes(b"1" * 40 + b"\n")
        config_inode = self.config.stat().st_ino
        self.assertFalse(activate(self.repo))
        self.assertEqual(config_inode, self.config.stat().st_ino)
        self.assertEqual(ref.read_bytes(), b"1" * 40 + b"\n")

    def test_never_adopt_unknown_configs(self):
        for raw in (b"", NORMAL_CONFIG + b"# comment\n", NORMAL_CONFIG + b"\n",
                    STREAM_CONFIG.replace(b"sha1", b"sha256"),
                    STREAM_CONFIG.replace(b"\tbare", b"  bare"), b"x" * 1_000):
            with self.subTest(raw=raw):
                self.config.write_bytes(raw)
                self.assertFalse(can_activate(self.repo))
                with self.assertRaises(LargeModeError):
                    mode(self.repo)
                with self.assertRaises(LargeModeError):
                    activate(self.repo)
                self.assertEqual(self.config.read_bytes(), raw)

    def test_actual_catalogue_marker_is_validated_and_preserved(self):
        store = Store(self.root / "auth")
        store.bootstrap("owner", "synthetic-password")
        slug = "a" * 63  # the marker spans 128 bytes at the real slug limit
        forge_catalogue.create(self.root, store, slug)
        registered = forge_git.repo_path(self.root, slug)
        marker = registered / forge_catalogue.MARK
        self.assertIn(slug, store.repos())
        original = marker.read_bytes()
        self.assertEqual(len(original), 128)
        self.assertTrue(can_activate(registered))
        for bad in (b"other:" + b"0" * 64, b"a" * 63 + b":" + b"z" * 64, original + b"\n"):
            marker.write_bytes(bad)
            self.assertFalse(can_activate(registered))
            with self.assertRaises(LargeModeError):
                activate(registered)
            self.assertEqual(marker.read_bytes(), bad)
        marker.write_bytes(original)
        marker.chmod(0o644)
        with self.assertRaises(LargeModeError):
            activate(registered)
        marker.chmod(0o600)
        inode = marker.stat().st_ino
        self.assertTrue(activate(registered))
        self.assertTrue(mode(registered))
        self.assertEqual(marker.read_bytes(), original)
        self.assertEqual(marker.stat().st_ino, inode)
        self.assertIn(slug, store.repos())

    def test_ref_object_and_metadata_preserved_on_refusal(self):
        paths = ("refs/heads/main", "refs/heads/main.lock", "refs/tags/v1", "refs/tags/v1.lock",
                 "objects/ab/123", "objects/pack/pack-0.pack", "objects/pack/pack-0.idx",
                 "objects/info/alternates", "objects/info/http-alternates", "packed-refs",
                 "config.lock", "HEAD.lock", "logs/HEAD", ".incoming", "odd-file")
        for path in paths:
            with self.subTest(path=path):
                target = self.repo / path
                parent = target.parent
                parent_already = parent.exists()
                parent.mkdir(exist_ok=True, parents=True)
                target.write_bytes(b"unaltered")
                self.assertFalse(can_activate(self.repo))
                with self.assertRaises(LargeModeError):
                    activate(self.repo)
                self.assertEqual(self.config.read_bytes(), NORMAL_CONFIG)
                self.assertEqual(target.read_bytes(), b"unaltered")
                target.unlink()
                if not parent_already:
                    parent.rmdir()
        self.assertTrue(can_activate(self.repo))

    def test_reject_incomplete_layout_and_alternate_head(self):
        head = self.repo / "HEAD"
        head.write_bytes(b"ref: refs/heads/another\n")
        for path in (head, self.repo / "objects/info", self.repo / "refs/tags"):
            with self.subTest(path=path):
                if path.is_dir():
                    path.rmdir()
                self.assertFalse(can_activate(self.repo))
                with self.assertRaises(LargeModeError):
                    activate(self.repo)
                self.assertEqual(self.config.read_bytes(), NORMAL_CONFIG)
                if path == head:
                    path.write_bytes(b"ref: refs/heads/main\n")
                else:
                    path.mkdir(mode=0o700)

    def test_refuse_linked_unsafe_or_unexpected_types(self):
        original = self.root / "other-config"
        self.config.rename(original)
        self.config.symlink_to(original)
        with self.assertRaises(LargeModeError):
            mode(self.repo)
        self.config.unlink()
        self.config.hardlink_to(original)
        with self.assertRaises(LargeModeError):
            activate(self.repo)
        self.config.unlink()
        original.rename(self.config)
        self.config.chmod(0o666)
        self.assertFalse(can_activate(self.repo))
        with self.assertRaises(LargeModeError):
            activate(self.repo)
        self.config.chmod(0o600)
        heads = self.repo / "refs/heads"
        heads.rmdir()
        heads.symlink_to(self.repo / "refs/tags", target_is_directory=True)
        self.assertFalse(can_activate(self.repo))
        with self.assertRaises(LargeModeError):
            activate(self.repo)
        heads.unlink()
        os.mkfifo(heads)
        with self.assertRaises(LargeModeError):
            activate(self.repo)
        self.assertEqual(self.config.read_bytes(), NORMAL_CONFIG)

    def test_rename_failure_removes_only_own_lock(self):
        with patch("forge_large_mode.os.replace", side_effect=OSError(errno.EIO, "simulated rename")):
            with self.assertRaises(LargeModeError):
                activate(self.repo)
        self.assertEqual(self.config.read_bytes(), NORMAL_CONFIG)
        self.assertFalse((self.repo / "config.lock").exists())
        self.assertTrue(can_activate(self.repo))

    def test_post_rename_sync_failure_is_not_reported_as_refusal(self):
        real_fsync = os.fsync

        def fail_dir_sync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, "simulated directory fsync")
            real_fsync(fd)

        with patch("forge_large_mode.os.fsync", side_effect=fail_dir_sync):
            with self.assertRaises(LargeModeDurabilityError):
                activate(self.repo)
        self.assertTrue(mode(self.repo))
        self.assertFalse((self.repo / "config.lock").exists())


if __name__ == "__main__":
    unittest.main()
