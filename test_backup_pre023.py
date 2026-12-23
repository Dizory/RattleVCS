"""Offline-only checks for the pre-0.23 backup recipes and exact 0.22 helper."""

import os
from pathlib import Path
import subprocess
import sys
import unittest

import yaml
from test_backup_pre015 import PAIR_DRIVER, TRIPLE_DRIVER

HERE = Path(__file__).resolve().parent
OLD = Path(os.environ.get("RV_TEST_V022_FOR_BACKUP",
                          str(HERE / "fixtures" / "releases" / "0.22"))).resolve()
VOLUME_PREFIX = "synthetic-fixture-"


# Extend the audited original 20 MiB Large Git + 32 MiB LFS restore
# fixture with a second, genuinely nested branch from the exact 0.22 store.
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


# Verify a real scoped PR row/comment alongside the exact .22 extended
# profile, refs, large Git blob and bound LFS in the same source triple.
TRIPLE_DRIVER = TRIPLE_DRIVER.replace("    lfsroot = ", r'''    from forge_pr import PRStore
    with patch.object(forge_auth, "_KDF_ITERATIONS", 1000):
        proposal_actor = auth.login("writer", "synthetic validation password")
        proposal = PRStore(auth).open("fixture", actor=proposal_actor, source=nested_name,
                                      target="main", source_oid=nested_tip.decode(),
                                      target_oid=large_tip.decode(), title="Retained .22 Large PR",
                                      body="Synthetic scoped proposal")
        PRStore(auth).comment("fixture", proposal["number"], "Retained scoped comment", actor=proposal_actor)
    lfsroot = ''', 1)
TRIPLE_DRIVER += r'''
    retained = PRStore(restored_auth).detail("fixture", proposal["number"], proposal_actor[0])
    need(retained["title"] == "Retained .22 Large PR" and retained["source_oid"] == nested_tip.decode())
    need(retained["comments"][0]["body"] == "Retained scoped comment")
'''

# The exact 0.22 source may already have the immutable-tag profile and a
# published ancestor tag; validate both survive a full triple restore.
TRIPLE_DRIVER = TRIPLE_DRIVER.replace("    lfsroot = ", r'''    import forge_large_tag_profile
    import forge_large_tags
    need(forge_large_tag_profile.enable(repo))
    forge_large_tags.create(repo, "release-1", large_tip.decode(),
                            deadline=time.monotonic() + 10, authorize=lambda: True)
    needed_tags = {"release-1": large_tip.decode()}
    need(forge_large_tags.snapshot(repo) == needed_tags)
    lfsroot = ''', 1)
TRIPLE_DRIVER = TRIPLE_DRIVER.replace(
    "forge_large_multi.export_wants(restored_repo, expect_heads, (large_tip.decode(), nested_tip.decode()),",
    "forge_large_multi.export_wants(restored_repo, expect_heads, (large_tip.decode(), nested_tip.decode()),"
    " expected_tags=needed_tags,")
TRIPLE_DRIVER += r'''
    need(forge_large_tags.snapshot(restored_repo) == needed_tags)
    need(git(restored_repo, ["rev-parse", "refs/tags/release-1"]).strip() == large_tip)
    need(git(restored_repo, ["cat-file", "-t", "refs/tags/release-1"]).strip() == b"commit")
'''

class Pre023Backup(unittest.TestCase):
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

    def verify_022(self):
        if not (OLD / "pilot.py").is_file(): self.skipTest("Set RV_TEST_V022_FOR_BACKUP to exact extracted v0.22")
        self.assertIn("RATTLE_FORGE_READY version=0.22 ", (OLD / "pilot.py").read_text())

    def run_driver(self, driver, source):
        self.verify_022()
        result = subprocess.run([sys.executable, "-B", "-c", driver, str(source)], cwd=OLD,
                                env={**os.environ, "PYTHONPATH": str(OLD),
                                     "PYTHONDONTWRITEBYTECODE": "1"},
                                capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    @unittest.skipIf(os.geteuid() == 0, "use a non-root synthetic fixture owner")
    def test_triple_on_exact_022_release(self):
        self.verify_022()
        helper = OLD / "backup-lfs012.snapshot.py"
        self.assertEqual(helper.read_bytes(), (HERE / helper.name).read_bytes())
        copies = [line.split()[1:] for line in (OLD / "Dockerfile").read_text().splitlines()
                  if line.startswith("COPY ")]
        self.assertTrue(any("backup-lfs012.snapshot.py" in row[:-1] and row[-1] in
                            ("/opt/rv/", "/opt/rv/backup-lfs012.snapshot.py") for row in copies))
        self.run_driver(TRIPLE_DRIVER, helper)

    @unittest.skipIf(os.geteuid() == 0, "use a non-root synthetic fixture owner")
    def test_pair_refuses_bound_lfs_on_exact_022_release(self):
        self.verify_022()
        helper = HERE / "backup-pre012.snapshot.py"
        self.assertEqual(helper.read_bytes(), (OLD / helper.name).read_bytes())
        self.run_driver(PAIR_DRIVER, helper)


if __name__ == "__main__":
    unittest.main()
