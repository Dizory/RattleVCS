"""Run against the prior app modules; all volumes here are synthetic fixtures.

Set RV_TEST_V011_FOR_BACKUP to the extracted v0.11 tree when not alongside rv-v09.
"""
from pathlib import Path
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest

import yaml


HERE = Path(__file__).resolve().parent
OLD = Path(os.environ.get("RV_TEST_V011_FOR_BACKUP", str(HERE / "fixtures" / "releases" / "0.11"))).resolve()

DRIVER = r'''
import fcntl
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
import forge_migrate
from forge_pr import PRStore
from forge_issues import IssueStore
import pilot
import private_boot
import rv

assert forge_auth._SCHEMA_VERSION == 4
ns = {"__name__": "not_the_deployed_job"}
exec(Path(sys.argv[1]).read_text(), ns)
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    os.umask(0o077)
    data, forge, copy_data, copy_forge = [root / n for n in ("data", "forge", "copy-data", "copy-forge")]
    for path in (data, forge, copy_data, copy_forge):
        path.mkdir(mode=0o700)
    _, private = private_boot.setup(data)
    repo = data / "repo.git"
    rv.init("main", repo)
    private_boot.write(repo / pilot.MARKER, pilot.MARK)
    domain_boot.setup(data, private)
    (data / pilot.LOCK).touch(mode=0o600)
    with patch.object(forge_auth, "_KDF_ITERATIONS", 1000):
        fd = forge_boot.prepare(forge, private["pilot-ca.pem"])
        try:
            s = forge_auth.Store(forge / "auth")
            s.bootstrap("owner", "synthetic validation password")
            s.add_user("writer", "synthetic validation password", "writer")
            forge_catalogue.create(forge, s, "fixture")
            s.grant("fixture", "writer", "contributor")
            s.issue_pat("writer", "fixture", "write", 1, "fixture")
            actor = s.login("writer", "synthetic validation password")
            issue = IssueStore(s).create("fixture", actor=actor, title="Task", body="Preserved")
            IssueStore(s).comment("fixture", issue["number"], "Discussion", actor=actor)
            pr = PRStore(s).open("fixture", actor=actor, title="PR", body="Preserved", source="topic",
                                 target="main", source_oid="a"*40, target_oid="b"*40)
            PRStore(s).comment("fixture", pr["number"], "Review", actor=actor)
        finally:
            os.close(fd)

    def verify(path, readonly):
        assert path in (data, forge, copy_data, copy_forge)
        assert readonly == (path in (data, forge))
    ns["verify_mount"] = verify

    def snapshot():
        ns["snapshot"]((data, forge), (copy_data, copy_forge), uid=os.geteuid())

    for path in (data / pilot.LOCK, forge / forge_boot.LOCK):
        with path.open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                snapshot()
            except BlockingIOError:
                pass
            else:
                raise AssertionError("running source accepted")
        assert not any(copy_data.iterdir()) and not any(copy_forge.iterdir())

    db = forge / "auth" / "auth.sqlite3"
    with sqlite3.connect(db) as conn:
        conn.execute("CREATE TABLE unrelated (value TEXT)")
    try:
        snapshot()
    except ValueError:
        pass
    else:
        raise AssertionError("unknown source schema accepted")
    assert not any(copy_data.iterdir()) and not any(copy_forge.iterdir())
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TABLE unrelated")

    before = [ns["tree"](d) for d in (data, forge)]
    snapshot()
    assert before == [ns["tree"](d) for d in (data, forge)]
    assert before == [ns["tree"](d) for d in (copy_data, copy_forge)]
    verified = forge_auth.Store(copy_forge / "auth")
    assert verified.access("writer", "fixture") == "contributor"
    assert len(verified.list_pats("writer")) == 1
    assert IssueStore(verified).detail("fixture", 1, actor[0])["comments"][0]["body"] == "Discussion"
    assert PRStore(verified).detail("fixture", 1, actor[0])["comments"][0]["body"] == "Review"
    try:
        snapshot()
    except ValueError:
        pass
    else:
        raise AssertionError("nonempty destination reused")
'''


class BackupTemplate(unittest.TestCase):
    def test_exact_payload_and_compose_hardening(self):
        self.skipTest("Operator-specific Compose recipe intentionally omitted from the public source export")

    @unittest.skipUnless((OLD / "forge_auth.py").is_file(), "needs the extracted v0.11 image modules")
    def test_quiesced_pair_with_actual_prior_layout(self):
        process = subprocess.run(
            [sys.executable, "-B", "-c", DRIVER, str(HERE / "backup-pre012.snapshot.py")],
            cwd=OLD, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(OLD)},
            capture_output=True, timeout=30,
        )
        self.assertEqual(process.returncode, 0, process.stderr.decode("utf-8", "replace"))


if __name__ == "__main__":
    unittest.main()
