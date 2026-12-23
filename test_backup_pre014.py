"""Offline-only checks for the pre-0.14 offline backup recipes."""

import os
from pathlib import Path
import subprocess
import sys
import unittest

import yaml
from test_backup_lfs012 import DRIVER as TRIPLE_DRIVER
from test_backup_pre012 import DRIVER as PAIR_DRIVER

HERE = Path(__file__).resolve().parent
OLD = Path(os.environ.get("RV_TEST_V013_FOR_BACKUP",
                          str(HERE / "fixtures" / "releases" / "0.13"))).resolve()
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


class Pre013Backup(unittest.TestCase):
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

    def verify_012(self):
        if not (OLD / "pilot.py").is_file(): self.skipTest("Set RV_TEST_V013_FOR_BACKUP to exact extracted v0.13")
        self.assertIn("RATTLE_FORGE_READY version=0.13 ", (OLD / "pilot.py").read_text())

    def run_driver(self, driver, source):
        self.verify_012()
        result = subprocess.run([sys.executable, "-B", "-c", driver, str(source)], cwd=OLD,
                                env={**os.environ, "PYTHONPATH": str(OLD),
                                     "PYTHONDONTWRITEBYTECODE": "1"},
                                capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    @unittest.skipIf(os.geteuid() == 0, "use a non-root synthetic fixture owner")
    def test_triple_on_exact_012_release(self):
        self.verify_012()
        helper = OLD / "backup-lfs012.snapshot.py"
        self.assertEqual(helper.read_bytes(), (HERE / helper.name).read_bytes())
        self.assertIn("COPY backup-lfs012.snapshot.py /opt/rv/backup-lfs012.snapshot.py",
                      (OLD / "Dockerfile").read_text().splitlines())
        self.run_driver(TRIPLE_DRIVER, helper)

    @unittest.skipIf(os.geteuid() == 0, "use a non-root synthetic fixture owner")
    def test_pair_refuses_bound_lfs_on_exact_012_release(self):
        self.verify_012()
        helper = HERE / "backup-pre012.snapshot.py"
        self.assertEqual(helper.read_bytes(), (OLD / helper.name).read_bytes())
        self.run_driver(PAIR_DRIVER, helper)


if __name__ == "__main__":
    unittest.main()
