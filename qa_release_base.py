"""Exact previous release resolver for historically version-specific release QA."""
import functools
import hashlib
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile

CURRENT = Path(__file__).resolve().parent
OLD_NAME = "RattleVCS-Forge-0.24-Dokploy-ARM64.zip"
BASE_HASH = "7120445d100c4c963dee9063b3e74bbb2dde7fd5b8a982321e3dca81661ba563"
_HOLDERS = []


@functools.lru_cache(maxsize=1)
def exact_schema4():
    candidate = Path(os.environ.get("RV_TEST_V024_ZIP", CURRENT / "fixtures" / "releases" / OLD_NAME)).resolve()
    if not candidate.is_file():
        raise unittest.SkipTest("Historical snapshot/upgrade tests require exact release 0.24: set RV_TEST_V024_ZIP")
    if hashlib.sha256(candidate.read_bytes()).hexdigest() != BASE_HASH:
        raise AssertionError("Previous ZIP did not match the exact released 0.24 hash")
    holder = tempfile.TemporaryDirectory(prefix="rv024-pinned-")
    _HOLDERS.append(holder)
    stage = Path(holder.name)
    with ZipFile(candidate) as archive:
        unique = set()
        for item in archive.infolist():
            file = PurePosixPath(item.filename)
            if (item.is_dir() or item.filename in unique or "\\" in item.filename or
                    file.is_absolute() or ".." in file.parts or
                    not stat.S_ISREG(item.external_attr >> 16)):
                raise AssertionError("Invalid path or file type in the pinned 0.24 archive")
            unique.add(item.filename)
            final = stage / file
            final.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with archive.open(item) as source, final.open("xb") as target:
                shutil.copyfileobj(source, target)
            final.chmod(stat.S_IMODE(item.external_attr >> 16))
    return stage


def legacy_suite(module, original):
    """Run unchanged historical generation-specific tests with their actual runtime."""
    import forge_auth

    if forge_auth._SCHEMA_VERSION == 4:
        return original

    def pinned():
        old = exact_schema4()
        env = {**os.environ, "PYTHONPATH": str(old), "PYTHONDONTWRITEBYTECODE": "1"}
        run = subprocess.run([sys.executable, "-B", "-m", "unittest", "-q", module],
                             cwd=old, env=env, capture_output=True, timeout=100)
        diagnostic = run.stderr.decode("utf-8", "replace")
        if run.returncode:
            raise AssertionError(f"Exact archived 0.24 test {module} failed:\n{diagnostic}")
        print(f"Archived v0.24 {module}: " + " ".join(line for line in diagnostic.splitlines()
                                                     if line.startswith(("Ran ", "OK"))))

    return unittest.TestSuite([unittest.FunctionTestCase(pinned, description=module + " against exact 0.24")])
