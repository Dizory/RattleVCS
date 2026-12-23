"""Offline-only checks for the pre-0.15 offline backup recipes."""

import os
from pathlib import Path
import subprocess
import sys
import unittest

import yaml
from test_backup_lfs012 import DRIVER as TRIPLE_DRIVER
from test_backup_pre012 import DRIVER as PAIR_DRIVER

HERE = Path(__file__).resolve().parent
OLD = Path(os.environ.get("RV_TEST_V014_FOR_BACKUP",
                          str(HERE / "fixtures" / "releases" / "0.14"))).resolve()
VOLUME_PREFIX = "synthetic-fixture-"

# This runs after the original pair-driver's successful quiesced copy. An
# unrelated pair of *empty* destinations makes refusal specific to binding.
PAIR_DRIVER += r'''
    import forge_lfs_boot
    lfs = root / "lfs"
    lfs.mkdir(mode=0o700)
    forge_lfs_boot.prepare(lfs, forge, "fresh")
    fresh = tuple(root / name for name in ("fresh-data", "fresh-forge"))
    for d in fresh:
        d.mkdir(mode=0o700)
    def verify_bound(path, readonly):
        assert path in ((data, forge) if readonly else fresh)
    ns["verify_mount"] = verify_bound
    try:
        ns["snapshot"]((data, forge), fresh, uid=os.geteuid())
    except ValueError:
        pass
    else:
        raise AssertionError("an LFS-bound Forge entered a two-volume backup")
    assert all(not any(d.iterdir()) for d in fresh)
'''

# Include a real ordinary 20-MiB blob in a marked stock-compatible repository,
# in addition to the inherited LFS fixture, and exercise the restored Git graph.
TRIPLE_DRIVER = TRIPLE_DRIVER.replace("    lfsroot = ", r'''    import forge_large_mode
    import forge_large_graph
    import subprocess
    import time
    repo = forge / "repos" / "fixture.git"
    forge_large_mode.activate(repo)
    large_bytes = b"fixture-stock-git\x00" * (20 * 1024 * 1024 // 18 + 1)
    large_bytes = large_bytes[:20 * 1024 * 1024]
    env = {k:v for k,v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
               GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid")
    def git(repo, args, data=None):
        return subprocess.run(["git", "--git-dir", str(repo), *args], input=data, env=env,
                              check=True, capture_output=True, timeout=20).stdout
    large_oid = git(repo, ["hash-object", "-w", "--stdin"], large_bytes).strip()
    tree_oid = git(repo, ["mktree"], b"100644 blob " + large_oid + b"\tmodel.step\n").strip()
    large_tip = git(repo, ["commit-tree", tree_oid.decode()], b"Backup fixture\n").strip()
    git(repo, ["update-ref", "refs/heads/main", large_tip.decode()])
    git(repo, ["fsck", "--strict"])
    need(forge_large_graph.tip(repo) == large_tip.decode())
    lfsroot = ''', 1)
TRIPLE_DRIVER += r'''
    restored_repo = restored[1] / "repos" / "fixture.git"
    need(forge_large_mode.mode(restored_repo))
    need(forge_large_graph.tip(restored_repo) == large_tip.decode())
    need(git(restored_repo, ["cat-file", "blob", large_oid.decode()]) == large_bytes)
    git(restored_repo, ["fsck", "--strict"])
    with forge_large_graph.export(restored_repo, large_tip.decode(),
                                  deadline=time.monotonic() + 30)[0] as exported:
        need(exported.read(4) == b"PACK")
'''


class Pre015Backup(unittest.TestCase):
    def config(self, kinds):
        self.skipTest("Operator-specific Compose recipe intentionally omitted from the public source export")

    def test_exact_triple_config(self):
        app = self.config(("data", "forge", "lfs"))
        self.assertNotIn("command", app)
        self.assertEqual(app["entrypoint"], ["python3", "-B", "/opt/rv/backup-lfs012.snapshot.py"])

    def test_exact_pair_config(self):
        app = self.config(("data", "forge"))
        self.assertEqual(app["entrypoint"], ["python3", "-B", "-c"])
        self.assertEqual(len(app["command"]), 1)
        code = app["command"][0]
        self.assertNotIn(chr(36), code)
        decode = code.replace("exec(p)", "", 1)
        ns = {}
        exec(decode, ns)
        self.assertEqual(ns["p"], (HERE / "backup-pre012.snapshot.py").read_bytes())
        with self.assertRaises(SystemExit) as failed:
            exec(decode.replace('hexdigest()!="', 'hexdigest()!="0', 1), {})
        self.assertEqual(failed.exception.code, 1)

    def verify_014(self):
        if not (OLD / "pilot.py").is_file(): self.skipTest("Set RV_TEST_V014_FOR_BACKUP to exact extracted v0.14")
        self.assertIn("RATTLE_FORGE_READY version=0.14 ", (OLD / "pilot.py").read_text())

    def run_driver(self, driver, source):
        self.verify_014()
        result = subprocess.run([sys.executable, "-B", "-c", driver, str(source)], cwd=OLD,
                                env={**os.environ, "PYTHONPATH": str(OLD),
                                     "PYTHONDONTWRITEBYTECODE": "1"},
                                capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    @unittest.skipIf(os.geteuid() == 0, "use a non-root synthetic fixture owner")
    def test_triple_on_exact_014_release(self):
        self.verify_014()
        helper = OLD / "backup-lfs012.snapshot.py"
        self.assertEqual(helper.read_bytes(), (HERE / helper.name).read_bytes())
        self.assertIn("COPY backup-lfs012.snapshot.py /opt/rv/backup-lfs012.snapshot.py",
                      (OLD / "Dockerfile").read_text().splitlines())
        self.run_driver(TRIPLE_DRIVER, helper)

    @unittest.skipIf(os.geteuid() == 0, "use a non-root synthetic fixture owner")
    def test_pair_refuses_bound_lfs_on_exact_014_release(self):
        self.verify_014()
        helper = HERE / "backup-pre012.snapshot.py"
        self.assertEqual(helper.read_bytes(), (OLD / helper.name).read_bytes())
        self.run_driver(PAIR_DRIVER, helper)


if __name__ == "__main__":
    unittest.main()
