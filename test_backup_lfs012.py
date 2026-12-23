"""Offline-only local backup and restore checks against actual Forge 0.12 stores."""
from pathlib import Path
import os
import subprocess
import sys
import unittest

import yaml


HERE = Path(__file__).resolve().parent

DRIVER = r'''
import fcntl
import hashlib
import io
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
from unittest.mock import patch

import domain_boot
import forge_auth
import forge_boot
import forge_catalogue
import forge_lfs_boot
import forge_lfs_store
import private_boot
import pilot
import rv

ns = {"__name__": "not_the_deployed_job"}
exec(Path(sys.argv[1]).read_text(), ns)

def need(x):
    if not x:
        raise AssertionError("restore fixture mismatch")

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    os.umask(0o077)

    def layout(prefix):
        triple = tuple(root / (prefix + "-" + n) for n in ("data", "forge", "lfs"))
        for path in triple:
            path.mkdir(mode=0o700)
        return triple

    source, backup, restored = layout("source"), layout("backup"), layout("restored")
    data, forge, lfs = source
    _, private = private_boot.setup(data)
    repo = data / "repo.git"
    rv.init("main", repo)
    private_boot.write(repo / pilot.MARKER, pilot.MARK)
    domain_boot.setup(data, private)
    (data / pilot.LOCK).touch(mode=0o600)
    with patch.object(forge_auth, "_KDF_ITERATIONS", 1000):
        held = forge_boot.prepare(forge, private["pilot-ca.pem"])
        try:
            auth = forge_auth.Store(forge / "auth")
            auth.bootstrap("owner", "synthetic validation password")
            auth.add_user("writer", "synthetic validation password", "writer")
            forge_catalogue.create(forge, auth, "fixture")
            auth.grant("fixture", "writer", "contributor")
            auth.issue_pat("writer", "fixture", "write", 1, "fixture")
        finally:
            os.close(held)

    lfsroot = forge_lfs_boot.prepare(lfs, forge, "fresh")
    storage = forge_lfs_store.LFSStore(lfsroot)
    payload = (b"\x00\x17 synthetic LFS\n" * 523 * 4096)[:32*1024*1024]
    need(len(payload) == 32*1024*1024)
    oid = hashlib.sha256(payload).hexdigest()
    need(storage.upload("fixture", oid, len(payload), io.BytesIO(payload)))
    empty = hashlib.sha256(b"").hexdigest()
    need(storage.upload("fixture", empty, 0, io.BytesIO(b"")))
    record = lfsroot / "repos" / "fixture" / oid
    stage = lfsroot / "staging"
    db = forge / "auth" / "auth.sqlite3"
    expected_sources, expected_dests = source, backup

    def safe_mount(path, readonly):
        need(path in (expected_sources if readonly else expected_dests))
    ns["verify_mount"] = safe_mount

    def run(src=source, dst=backup):
        ns["snapshot"](src, dst, uid=os.geteuid())

    def rejected(exc):
        try:
            run()
        except exc:
            pass
        else:
            raise AssertionError("unsafe source unexpectedly accepted")
        need(all(not any(path.iterdir()) for path in backup))

    for locked in (data / pilot.LOCK, forge / forge_boot.LOCK, lfsroot / forge_lfs_store.LOCK):
        with locked.open("rb") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            rejected(BlockingIOError)

    part = stage / ("fixture." + oid + ".part")
    part.write_bytes(b"unfinished; never repair the source")
    rejected(ValueError)
    need(part.read_bytes() == b"unfinished; never repair the source")
    part.unlink()
    stage.rmdir()
    outside = root / "outside"
    outside.mkdir(mode=0o700)
    stage.symlink_to(outside, target_is_directory=True)
    rejected(ValueError)
    stage.unlink()
    stage.mkdir(mode=0o700)

    binding = lfs / forge_lfs_boot.MARKER
    marker = binding.read_bytes()
    other = b"0" if marker[-2:-1] != b"0" else b"1"
    binding.write_bytes(marker[:-2] + other + b"\n")
    rejected(ValueError)
    binding.write_bytes(marker)
    nonce = forge / "auth" / ".rv-lfs-instance-v1"
    original_nonce = nonce.read_bytes()
    other = b"0" if original_nonce[:1] != b"0" else b"1"
    nonce.write_bytes(other + original_nonce[1:])
    rejected(ValueError)
    nonce.write_bytes(original_nonce)
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE unrelated (value TEXT)")
    rejected(ValueError)
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TABLE unrelated")

    # Exact same size with an invalid digest cannot enter a backup.
    record.chmod(0o600)
    with record.open("r+b") as f:
        f.write(b"x")
    record.chmod(0o400)
    rejected(ValueError)
    record.chmod(0o600)
    with record.open("r+b") as f:
        f.write(payload[:1])
    record.chmod(0o400)

    alien = lfsroot / "repos" / "not-registered"
    alien.mkdir(mode=0o700)
    rejected(ValueError)
    alien.rmdir()
    (lfsroot / "repos" / "fixture" / ("a"*64)).symlink_to(record)
    rejected(ValueError)
    (lfsroot / "repos" / "fixture" / ("a"*64)).unlink()

    guard_file = backup[0] / "do-not-replace"
    guard_file.write_text("untouched")
    try:
        run()
    except ValueError:
        pass
    else:
        raise AssertionError("nonempty destination reused")
    need(guard_file.read_text() == "untouched")
    guard_file.unlink()

    walkers = (ns["tree"], ns["tree"], ns["lfs_tree"])
    def inventory(triple):
        return tuple(walk(path) for walk, path in zip(walkers, triple))

    before = inventory(source)
    with patch.object(forge_lfs_store.LFSStore, "recover", side_effect=AssertionError("RO source recovery used")):
        run()
        need(inventory(source) == before == inventory(backup))
        expected_sources, expected_dests = backup, restored
        run(backup, restored)
        need(inventory(backup) == before == inventory(restored))

    # Actual 0.12 code reopens/readchecks the restored writable copies, not the originals.
    restored_auth = forge_auth.Store(restored[1] / "auth")
    need(restored_auth.access("writer", "fixture") == "contributor")
    need(len(restored_auth.list_pats("writer")) == 1)
    restored_store = forge_lfs_store.LFSStore(forge_lfs_boot.prepare(restored[2], restored[1], "existing"))
    with restored_store.open("fixture", oid, len(payload)) as (f, size):
        need(size == len(payload) and hashlib.file_digest(f, "sha256").hexdigest() == oid)
    need(restored_store.size("fixture", empty) == 0)
    need(restored_store.size("not-registered", oid) is None)
    need(inventory(source) == before)
'''


class TripleBackupTests(unittest.TestCase):
    def test_compose_uses_the_built_helper_without_network_or_secrets(self):
        self.skipTest("Operator-specific Compose recipe intentionally omitted from the public source export")

    @unittest.skipIf(os.geteuid() == 0, "use the non-root fixture owner")
    def test_backup_restore_actual_store_and_fail_closed_sources(self):
        from qa_release_base import exact_schema4
        old = exact_schema4()
        p = subprocess.run(
            [sys.executable, "-B", "-c", DRIVER, str(old / "backup-lfs012.snapshot.py")],
            cwd=old, env={**os.environ, "PYTHONPATH": str(old)}, capture_output=True, timeout=60,
        )
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))


if __name__ == "__main__":
    unittest.main()
