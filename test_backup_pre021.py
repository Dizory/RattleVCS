"""Offline-only checks for the pre-0.21 backup recipes and exact 0.20 helper."""

import os
from pathlib import Path
import subprocess
import sys
import unittest

import yaml
from test_backup_pre015 import PAIR_DRIVER, TRIPLE_DRIVER

HERE = Path(__file__).resolve().parent
OLD = Path(os.environ.get("RV_TEST_V020_FOR_BACKUP",
                          str(HERE / "fixtures" / "releases" / "0.20"))).resolve()
VOLUME_PREFIX = "synthetic-fixture-"


# Extend the audited original 20 MiB Large Git + 32 MiB LFS restore
# fixture with a second, genuinely nested branch from the exact 0.20 store.
TRIPLE_DRIVER = TRIPLE_DRIVER.replace("    lfsroot = ", r'''    import forge_large_multi
    nested_name = "fixture/cam/finish"
    nested_tip = git(repo, ["commit-tree", tree_oid.decode(), "-p", large_tip.decode()],
                     b"Nested backup fixture\n").strip()
    git(repo, ["update-ref", "refs/heads/" + nested_name, nested_tip.decode()])
    expect_heads = {"main": large_tip.decode(), nested_name: nested_tip.decode()}
    need(forge_large_multi.heads(repo) == expect_heads)
    lfsroot = ''', 1)
TRIPLE_DRIVER = TRIPLE_DRIVER.replace(
    "need(forge_large_graph.tip(restored_repo) == large_tip.decode())",
    "need(forge_large_multi.heads(restored_repo) == expect_heads)")
TRIPLE_DRIVER = TRIPLE_DRIVER.replace(
    "forge_large_graph.export(restored_repo, large_tip.decode(),",
    "forge_large_multi.export_wants(restored_repo, expect_heads, (large_tip.decode(), nested_tip.decode()),")


# Activate the real stock-readable extended profile on the source fixture.
# The same ordinary two branches and 20 MiB model must open after restore.
TRIPLE_DRIVER = TRIPLE_DRIVER.replace(
    "    need(forge_large_multi.heads(repo) == expect_heads)",
    "    need(forge_large_multi.heads(repo) == expect_heads)\n"
    "    import forge_history_profile\n"
    "    need(forge_history_profile.enable(repo))\n"
    "    need(forge_history_profile.is_extended(repo))")
TRIPLE_DRIVER = TRIPLE_DRIVER.replace(
    "    need(forge_large_mode.mode(restored_repo))",
    "    need(forge_large_mode.mode(restored_repo))\n"
    "    need(forge_history_profile.is_extended(restored_repo))\n"
    "    need((restored_repo / 'config').read_bytes() == (repo / 'config').read_bytes())\n"
    "    need(forge_large_graph.profile_limits(restored_repo, multiref=True).extended)")


class Pre021Backup(unittest.TestCase):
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

    def verify_020(self):
        if not (OLD / "pilot.py").is_file(): self.skipTest("Set RV_TEST_V020_FOR_BACKUP to exact extracted v0.20")
        self.assertIn("RATTLE_FORGE_READY version=0.20 ", (OLD / "pilot.py").read_text())

    def run_driver(self, driver, source):
        self.verify_020()
        result = subprocess.run([sys.executable, "-B", "-c", driver, str(source)], cwd=OLD,
                                env={**os.environ, "PYTHONPATH": str(OLD),
                                     "PYTHONDONTWRITEBYTECODE": "1"},
                                capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    @unittest.skipIf(os.geteuid() == 0, "use a non-root synthetic fixture owner")
    def test_triple_on_exact_020_release(self):
        self.verify_020()
        helper = OLD / "backup-lfs012.snapshot.py"
        self.assertEqual(helper.read_bytes(), (HERE / helper.name).read_bytes())
        self.assertIn("COPY backup-lfs012.snapshot.py /opt/rv/backup-lfs012.snapshot.py",
                      (OLD / "Dockerfile").read_text().splitlines())
        self.run_driver(TRIPLE_DRIVER, helper)

    @unittest.skipIf(os.geteuid() == 0, "use a non-root synthetic fixture owner")
    def test_pair_refuses_bound_lfs_on_exact_020_release(self):
        self.verify_020()
        helper = HERE / "backup-pre012.snapshot.py"
        self.assertEqual(helper.read_bytes(), (OLD / helper.name).read_bytes())
        self.run_driver(PAIR_DRIVER, helper)


if __name__ == "__main__":
    unittest.main()
