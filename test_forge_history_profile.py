"""One-way Large Git profile activation on disposable Forge/Git repositories."""
from contextlib import contextmanager, closing
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import forge_auth
import forge_catalogue
import forge_git
import forge_history_profile as profile
import forge_large_graph as graph
import forge_large_mode as mode
import forge_large_multi as multi
import forge_large_objects as objects
from test_forge_large_graph import STOCK_GIT, _deadline, _git


HERE = Path(__file__).resolve().parent
OLD = Path(os.environ.get("RV_TEST_V019_APP", str(HERE / "fixtures" / "releases" / "0.19"))).resolve()
RELEASE = HERE / "fixtures" / "releases" / "RattleVCS-Forge-0.19-Dokploy-ARM64.zip"
CONTENT = b"Ordinary source already committed in Forge 0.19.\n"


@unittest.skipUnless(STOCK_GIT, "stock Git needed to independently verify local Git fixtures")
class HistoryProfileTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-test-history-profile-"))).resolve()
        self.root = self.home / "forge"
        self.root.mkdir(mode=0o700)
        (self.root / "repos").mkdir(mode=0o700)
        self.store = forge_auth.Store(self.root / "auth")
        with patch.object(forge_auth, "_KDF_ITERATIONS", 1000):
            self.store.bootstrap("owner", "Synthetic profile-switch fixture password")
        for slug in ("alpha", "beta", "ordinary"):
            forge_catalogue.create(self.root, self.store, slug)
        self.alpha, self.beta, self.ordinary = (forge_git.repo_path(self.root, x) for x in ("alpha", "beta", "ordinary"))
        for repo in (self.alpha, self.beta):
            self.assertTrue(mode.activate(repo))
        self.stock = self.home / "local"
        self.stock.mkdir(mode=0o700)
        _git(self.stock, "init", "--object-format=sha1", "-b", "main", "-q")
        (self.stock / "source.txt").write_bytes(CONTENT)
        _git(self.stock, "add", "source.txt")
        _git(self.stock, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "commit", "-qm", "Synthetic classic Large Git repo")
        self.tip = _git(self.stock, "rev-parse", "HEAD").decode("ascii")
        with tempfile.TemporaryDirectory(dir=self.home) as area, tempfile.TemporaryFile(mode="w+b") as incoming:
            _git(self.stock, "pack-objects", "--stdout", "--revs", "--window=0",
                 data=(self.tip+"\n").encode("ascii"), out=incoming)
            incoming.seek(0)
            stage = objects.stage_pack(incoming, Path(area), deadline=_deadline())
            for repo in (self.alpha, self.beta):
                graph.receive(repo, graph.ZERO, self.tip, stage, deadline=_deadline(), authorize=lambda: True)

    def _contents(self, repo):
        results = {}
        for file in sorted(repo.rglob("*")):
            if file == repo / "config":
                continue
            stat = file.lstat()
            data = hashlib.sha256(file.read_bytes()).digest() if file.is_file() else None
            results[file.relative_to(repo)] = (stat.st_dev, stat.st_ino, stat.st_nlink, stat.st_mode,
                                               stat.st_mtime_ns, stat.st_ctime_ns, data)
        return results

    def _assert_classic(self, repo):
        self.assertEqual((repo / "config").read_bytes(), mode.STREAM_CONFIG)
        self.assertFalse(profile.is_extended(repo))
        self.assertTrue(mode.mode(repo))
        self.assertFalse((repo / "config.lock").exists())

    def test_scoped_one_way_stock_git_compatible_two_repos_data_unchanged(self):
        initial = self._contents(self.alpha)
        beta = self._contents(self.beta)
        self.assertFalse(profile.is_extended(self.alpha))
        self.assertFalse(profile.is_extended(self.ordinary))
        self.assertTrue(profile.enable(self.alpha))
        self.assertTrue(profile.is_extended(self.alpha))
        self.assertFalse(profile.enable(self.alpha))   # Idempotence is not a reverse path.
        self.assertFalse(mode.activate(self.alpha))   # Old UI opt-in cannot reset the extended profile.
        self.assertTrue(mode.mode(self.alpha))
        self._assert_classic(self.beta)
        self.assertFalse(mode.mode(self.ordinary))
        self.assertEqual((self.ordinary/"config").read_bytes(), mode.NORMAL_CONFIG)
        self.assertEqual((self.alpha/"config").read_bytes(), mode.STREAM_CONFIG + b"[rattlevcs]\n\thistoryprofile = 1\n")
        self.assertEqual(self._contents(self.alpha), initial)
        self.assertEqual(self._contents(self.beta), beta)
        self.assertEqual(graph.tip(self.alpha), self.tip)
        self.assertEqual(graph.tip(self.beta), self.tip)
        self.assertEqual(_git(self.alpha, "rev-parse", "--show-object-format"), b"sha1")
        self.assertEqual(_git(self.alpha, "config", "--local", "--get", "rattlevcs.historyprofile"), b"1")
        _git(self.alpha, "fsck", "--strict")
        _git(self.home, "clone", "--no-local", "-q", str(self.alpha), "stock-clone")
        self.assertEqual((self.home/"stock-clone"/"source.txt").read_bytes(), CONTENT)

    def test_ordinary_unregistered_stale_locks_and_bad_layout_refused(self):
        clean_normal = (self.ordinary / "config").read_bytes()
        with self.assertRaises(profile.ProfileError):
            profile.enable(self.ordinary)
        self.assertEqual((self.ordinary / "config").read_bytes(), clean_normal)
        unregistered = forge_git.create(self.root, "no-registration")
        mode.activate(unregistered)
        with self.assertRaises(profile.ProfileError):
            profile.enable(unregistered)
        self._assert_classic(unregistered)
        for relative in (
            "config.lock", "refs/heads/main.lock", "refs/tags/unexpected", "objects/pack/test.pack",
            "objects/info/alternates", "packed-refs",
        ):
            foreign = self.alpha / relative
            foreign.write_bytes(b"fixture bytes")
            original = foreign.stat().st_ino
            with self.subTest(relative=relative), self.assertRaises(profile.ProfileError):
                profile.enable(self.alpha)
            self.assertEqual(foreign.read_bytes(), b"fixture bytes")
            self.assertEqual(foreign.stat().st_ino, original)
            foreign.unlink()
            self._assert_classic(self.alpha)
        marker = self.alpha / ".rv-forge-registration"
        original = marker.read_bytes()
        marker.write_bytes(b"beta:" + b"a"*64)
        with self.assertRaisesRegex(profile.ProfileError, "registration"):
            profile.enable(self.alpha)
        self._assert_classic(self.alpha)
        marker.write_bytes(original)
        blocked = self.alpha / "objects" / "aa"
        blocked.mkdir(exist_ok=True, mode=0o700)
        stage = blocked / (".rvlarge-" + "0"*32 + ".part")
        stage.write_bytes(b"fixture bytes")
        with self.assertRaisesRegex(profile.ProfileError, "object staging"):
            profile.enable(self.alpha)
        self.assertEqual(stage.read_bytes(), b"fixture bytes")

    def test_invalid_noncanonical_markers_and_a_symlink_config_fail_closed(self):
        config = self.alpha / "config"
        for value in (profile.EXTENDED_CONFIG + b"\n", mode.STREAM_CONFIG + b"[rattlevcs]\n\thistoryprofile=1\n",
                      mode.STREAM_CONFIG + b"[extensions]\n\thistoryprofile = 1\n"):
            config.write_bytes(value)
            with self.subTest(value=value), self.assertRaises(profile.ProfileError):
                profile.enable(self.alpha)
            with self.assertRaises(mode.LargeModeError):
                mode.mode(self.alpha)
            self.assertEqual(config.read_bytes(), value)
        config.unlink()
        config.symlink_to(self.beta / "config")
        with self.assertRaises(profile.ProfileError):
            profile.enable(self.alpha)
        self.assertTrue(config.is_symlink())
        self._assert_classic(self.beta)

    def test_failed_intent_fsync_and_acl_leave_previous_config_intact(self):
        path = self.alpha / "config"
        before = path.stat().st_ino
        real_sync = os.fsync

        def fail_file(fd):
            if os.readlink(f"/proc/self/fd/{fd}") == str(self.alpha/"config.lock"):
                raise OSError("synthetic intent sync refusal")
            return real_sync(fd)

        with patch.object(profile.os, "fsync", side_effect=fail_file), self.assertRaises(profile.ProfileError):
            profile.enable(self.alpha)
        self.assertEqual(path.stat().st_ino, before)
        self._assert_classic(self.alpha)

        @contextmanager
        def revoked_owner():
            self.assertEqual((self.alpha/"config.lock").read_bytes(), profile.EXTENDED_CONFIG)
            raise PermissionError("fixture owner session expired")
            yield

        with self.assertRaises(PermissionError):
            profile.enable(self.alpha, publication_guard=revoked_owner)
        self.assertEqual(path.stat().st_ino, before)
        self._assert_classic(self.alpha)

    def test_guard_pins_config_both_bytes_and_inode_before_publication(self):
        config = self.alpha / "config"
        staged = self.home/"different-classic-inode"
        staged.write_bytes(mode.STREAM_CONFIG)

        @contextmanager
        def replace_before_commit():
            os.replace(staged, config)
            yield

        with self.assertRaisesRegex(profile.ProfileError, "layout or config changed"):
            profile.enable(self.alpha, publication_guard=replace_before_commit)
        self._assert_classic(self.alpha)
        self.assertFalse(staged.exists())

    def test_visible_commit_is_uncertain_on_failed_final_sync_or_guard_commit(self):
        real_sync = os.fsync
        synchronized = []

        def fail_after_rename(fd):
            if os.readlink(f"/proc/self/fd/{fd}") == str(self.alpha) and (self.alpha/"config").read_bytes() == profile.EXTENDED_CONFIG:
                synchronized.append(True)
                raise OSError("synthetic final directory sync failure")
            return real_sync(fd)

        with patch.object(profile.os, "fsync", side_effect=fail_after_rename), self.assertRaises(profile.PublicationUncertain):
            profile.enable(self.alpha)
        self.assertEqual(synchronized, [True])
        self.assertTrue(profile.is_extended(self.alpha))
        self.assertFalse((self.alpha/"config.lock").exists())
        self.assertFalse(profile.enable(self.alpha))

        @contextmanager
        def failed_guard_commit():
            yield
            raise OSError("synthetic DB transaction commit uncertainty")

        with self.assertRaises(profile.PublicationUncertain):
            profile.enable(self.beta, publication_guard=failed_guard_commit)
        self.assertTrue(profile.is_extended(self.beta))
        self.assertFalse((self.beta/"config.lock").exists())

    def test_anonymous_export_spool_refusal_cannot_activate(self):
        with patch.object(graph, "check_extended_spool", side_effect=OSError("unsupported fixture filesystem")):
            with self.assertRaises(profile.ProfileError):
                profile.enable(self.alpha)
        self._assert_classic(self.alpha)

    def test_bounded_existing_named_refs_are_not_modified(self):
        branch = "team/nested"
        multi.receive_branch(self.alpha, branch, graph.ZERO, self.tip, {},
                             deadline=_deadline(), authorize=lambda: True)
        before = self._contents(self.alpha)
        self.assertTrue(profile.enable(self.alpha))
        self.assertEqual(multi.heads(self.alpha), {"main": self.tip, branch: self.tip})
        self.assertEqual(self._contents(self.alpha), before)
        _git(self.alpha, "fsck", "--strict")
        pack, _ = multi.export_wants(self.alpha, {"main": self.tip, branch: self.tip}, (self.tip,),
                                     deadline=_deadline())
        with closing(pack):
            self.assertEqual(pack.read(4), b"PACK")

    @unittest.skipUnless(OLD.is_dir(), "set RV_TEST_V019_APP to the extracted previous release")
    def test_previous_release_refuses_activated_repo_and_keeps_classic_neighbor(self):
        if RELEASE.is_file():
            with zipfile.ZipFile(RELEASE) as published:
                for name in ("forge_large_mode.py", "forge_large_graph.py", "forge_large_download.py"):
                    self.assertEqual((OLD/name).read_bytes(), published.read(name))
        script = r'''
import sys, time
from pathlib import Path
import forge_large_mode as mode
import forge_large_graph as graph
import forge_large_download as dl
assert Path(mode.__file__).resolve().parent == Path.cwd()
alpha,beta = (Path(arg) for arg in sys.argv[1:3])
tip, extended = sys.argv[3:]
for repo in (alpha,beta):
    deadline=time.monotonic()+15
    with_old=(repo==beta or extended=="0")
    checks=(
       (lambda: mode.mode(repo), (mode.LargeModeError,)),
       (lambda: graph.tip(repo), (graph.GraphError,)),
       (lambda: graph.export(repo,tip,deadline=deadline)[0].close(), (graph.GraphError,)),
       (lambda: dl.prepare_raw(repo,slug=repo.name[:-4],branch="main",expected_tip=tip,path=("source.txt",),
                               multiref=False,deadline=deadline).close(), (dl.ArchiveError,)),
    )
    for check, expected in checks:
       try:
           check()
       except expected:
           assert not with_old
       else:
           assert with_old
'''
        def old_run(phase):
            env = {**os.environ, "PYTHONPATH": str(OLD), "PYTHONDONTWRITEBYTECODE": "1"}
            result = subprocess.run([sys.executable, "-B", "-c", script, str(self.alpha), str(self.beta),
                                     self.tip, str(phase)], cwd=OLD, env=env,
                                    capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

        old_run(0)
        self.assertTrue(profile.enable(self.alpha))
        old_run(1)
        self.assertTrue(profile.is_extended(self.alpha))
        self._assert_classic(self.beta)


if __name__ == "__main__":
    unittest.main()
