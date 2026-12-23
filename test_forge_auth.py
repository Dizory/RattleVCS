import concurrent.futures
from contextlib import closing
import errno
import hashlib
import os
from pathlib import Path
import pty
import select
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import forge_auth as auth
import forge_boot


PASSWORD = "a rather long password : в"
WRONG = "another long but wrong password"


class AuthTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "auth"

    def test_unbootstrapped_state_fails_closed(self):
        store = auth.Store(self.path)
        self.assertEqual(store.users(), [])
        self.assertEqual(store.repos(), [])
        self.assertIsNone(store.verify("admin", PASSWORD))
        self.assertIsNone(store.login("root", PASSWORD))
        self.assertIsNone(store.session("x" * 43))
        with self.assertRaises(auth.InputError):
            store.add_user("admin", PASSWORD, "owner")
        with self.assertRaises(auth.InputError):
            store.register_repo("repo")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(store.path.stat().st_mode), 0o600)

    def test_bootstrap_registration_and_verification_across_reopen(self):
        initial = auth.Store(self.path)
        initial.bootstrap("fixture-owner", PASSWORD)
        with self.assertRaises(auth.InputError):
            initial.bootstrap("another", PASSWORD)
        with self.assertRaises(auth.InputError):
            initial.set_role("fixture-owner", "writer")
        initial.add_user("bob", PASSWORD, "writer")
        initial.add_user("alice", WRONG, "reader")
        with self.assertRaises(auth.InputError):
            initial.add_user("alice", PASSWORD, "owner")
        initial.register_repo("beta-2")
        initial.register_repo("alpha")
        with self.assertRaises(auth.InputError):
            initial.register_repo("alpha")
        store = auth.Store(self.path)
        self.assertEqual(store.users(), [
            {"username": "alice", "role": "reader"},
            {"username": "bob", "role": "writer"},
            {"username": "fixture-owner", "role": "owner"},
        ])
        self.assertEqual(store.repos(), ["alpha", "beta-2"])
        self.assertEqual(store.verify("fixture-owner", PASSWORD), "owner")
        self.assertEqual(store.verify("bob", PASSWORD), "writer")
        self.assertEqual(store.verify("alice", WRONG), "reader")
        self.assertIsNone(store.verify("alice", PASSWORD))
        self.assertIsNone(store.verify("unknown", PASSWORD))
        with closing(sqlite3.connect(store.path)) as conn:
            values = conn.execute("SELECT salt, password_digest FROM users WHERE role IN ('writer','owner')").fetchall()
        self.assertEqual(len(values), 2)
        self.assertNotEqual(values[0][0], values[1][0])
        self.assertNotEqual(values[0][1], values[1][1])
        self.assertNotIn(PASSWORD.encode(), store.path.read_bytes())

    def test_session_hash_persistence_logout_expiry_and_role_change(self):
        store = auth.Store(self.path)
        store.bootstrap("owner", PASSWORD)
        store.add_user("work", PASSWORD, "writer")
        with patch.object(auth.time, "time", return_value=1000):
            token_a, csrf_a = store.login("work", PASSWORD)
            token_b, csrf_b = store.login("work", PASSWORD)
            self.assertNotEqual(token_a, token_b)
            self.assertNotEqual(csrf_a, csrf_b)
            self.assertNotEqual(token_a, csrf_a)
            self.assertNotIn(token_a.encode(), store.path.read_bytes())
            with closing(sqlite3.connect(store.path)) as conn:
                self.assertIn((hashlib.sha256(token_a.encode()).digest(),),
                              conn.execute("SELECT digest FROM sessions").fetchall())
            restarted = auth.Store(self.path)
            self.assertEqual(restarted.session(token_a), ("work", "writer", csrf_a))
            restarted.logout(token_b)
            self.assertIsNone(store.session(token_b))
            self.assertEqual(store.session(token_a), ("work", "writer", csrf_a))
            store.set_role("work", "writer")  # no change, no revocation
            self.assertEqual(store.session(token_a), ("work", "writer", csrf_a))
            store.set_role("work", "reader")
            self.assertIsNone(restarted.session(token_a))
            token_c, csrf_c = restarted.login("work", PASSWORD)
            self.assertEqual(restarted.session(token_c), ("work", "reader", csrf_c))
        with patch.object(auth.time, "time", return_value=1000 + auth.SESSION_SECONDS):
            self.assertIsNone(store.session(token_c))
        self.assertIsNone(store.session("a" * 8192))
        store.logout(None)

    def test_queries_role_live_and_rejects_stale_login(self):
        store = auth.Store(self.path)
        store.bootstrap("owner", PASSWORD)
        store.add_user("work", PASSWORD, "writer")
        token, csrf = store.login("work", PASSWORD)
        with closing(sqlite3.connect(store.path)) as conn:
            with conn:
                conn.execute("UPDATE users SET role='reader' WHERE username='work'")
        self.assertEqual(store.session(token), ("work", "reader", csrf))
        verified = store._verified
        def promote(*args):
            result = verified(*args)
            store.set_role("work", "writer")
            return result
        with patch.object(store, "_verified", side_effect=promote):
            self.assertIsNone(store.login("work", PASSWORD))
        self.assertIsNone(store.session(token))

    def test_session_count_is_bounded(self):
        store = auth.Store(self.path)
        store.bootstrap("owner", PASSWORD)
        # Exercise eviction deterministically without making the unit test run sixteen KDFs.
        with patch.object(auth, "MAX_SESSIONS_PER_USER", 2):
            tokens = [store.login("owner", PASSWORD)[0] for _ in range(3)]
        self.assertIsNone(store.session(tokens[0]))
        self.assertIsNotNone(store.session(tokens[1]))
        self.assertIsNotNone(store.session(tokens[2]))

    def test_concurrent_initialization_and_bootstrap(self):
        lockstep = threading.Barrier(2)
        def race(username):
            store = auth.Store(self.path)
            lockstep.wait(timeout=10)
            try:
                store.bootstrap(username, PASSWORD)
                return True
            except auth.InputError:
                return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as workers:
            self.assertEqual(sorted(workers.map(race, ["left", "right"])), [False, True])
        self.assertEqual(len(auth.Store(self.path).users()), 1)
        self.assertEqual({name.name for name in self.path.iterdir()}, {"auth.sqlite3"})

    def test_untrusted_files_permissions_and_versions_are_refused(self):
        store = auth.Store(self.path)
        store.path.chmod(0o644)
        with self.assertRaises(auth.StoreError):
            auth.Store(self.path)
        with self.assertRaises(auth.StoreError):
            store.users()
        store.path.chmod(0o600)
        self.path.chmod(0o750)
        with self.assertRaises(auth.StoreError):
            auth.Store(self.path)
        self.path.chmod(0o700)
        with closing(sqlite3.connect(store.path)) as conn:
            conn.execute("PRAGMA user_version=9")
        with self.assertRaises(auth.StoreError):
            auth.Store(self.path)
        with closing(sqlite3.connect(store.path)) as conn:
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], 9)
        link = self.root / "link"
        link.symlink_to(self.path, target_is_directory=True)
        with self.assertRaises(auth.StoreError):
            auth.Store(link)
        real = self.root / "real.sqlite3"
        store.path.rename(real)
        store.path.symlink_to(real)
        with self.assertRaises(auth.StoreError):
            auth.Store(self.path)
        store.path.unlink()
        store.path.touch(mode=0o600)
        with self.assertRaises(auth.StoreError):
            auth.Store(self.path)

    def test_invalid_names_and_bounded_passwords(self):
        store = auth.Store(self.path)
        for name in ("", "Nice", "../test", "bad:name", "x" * 33, "ю", "ab\nx"):
            with self.subTest(name=name), self.assertRaises(auth.InputError):
                store.bootstrap(name, PASSWORD)
        for password in ("too short", "x" * 513, "Ю" * 257, "newline at end\n", "nul in the password\0"):
            with self.subTest(size=len(password)), self.assertRaises(auth.InputError):
                store.bootstrap("owner", password)
        for slug in ("", "bad/name", "../root", "..", "%2e", "-first", "last-", "UP", "z" * 64):
            with self.subTest(slug=slug):
                self.assertFalse(auth.good_slug(slug))
                with self.assertRaises(auth.InputError):
                    store.register_repo(slug)
        self.assertTrue(auth.good_slug("x"))
        self.assertTrue(auth.good_slug("a" + "-" * 61 + "z"))
        store.bootstrap("owner", PASSWORD)
        with self.assertRaises(auth.InputError):
            store.add_user("example", PASSWORD, "admin")
        self.assertIsNone(store.verify("owner", "x" * 1_000_000))

    def test_non_interactive_bootstrap_refuses_without_creating_state(self):
        proc = subprocess.run(
            [sys.executable, Path(auth.__file__).resolve(), "bootstrap", "--root", self.root, "--username", "owner"],
            input=f"{PASSWORD}\n{PASSWORD}\n", capture_output=True, text=True, timeout=5,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("TTY", proc.stderr)
        self.assertFalse(self.path.exists())
        self.assertNotIn(PASSWORD, proc.stderr + proc.stdout)

    def test_unprepared_root_refused_before_prompt(self):
        with patch.object(auth.sys.stdin, "isatty", return_value=True), patch.object(auth.getpass, "getpass") as prompt:
            self.assertEqual(auth.main(["bootstrap", "--root", str(self.root), "--username", "owner"]), 1)
        prompt.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def _run_cli_on_pty(self, command, username, prompts):
        master, slave = pty.openpty()
        try:
            with subprocess.Popen(
                [sys.executable, Path(auth.__file__).resolve(), command, "--root", self.root, "--username", username],
                stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
            ) as child:
                os.close(slave)
                slave = None
                captured = bytearray()
                prompts = list(prompts)
                deadline = time.monotonic() + 10
                try:
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
                            self.fail("interactive account command did not finish")
                        try:
                            chunk = os.read(master, 4096)
                        except OSError as exc:
                            if exc.errno != errno.EIO:
                                raise
                            break
                        if not chunk:
                            break
                        captured.extend(chunk)
                        if prompts and prompts[0][0] in captured:
                            _, response = prompts.pop(0)
                            os.write(master, response + b"\n")
                    self.assertFalse(prompts)
                    return child.wait(timeout=2), captured
                finally:
                    if child.poll() is None:
                        child.kill()
        finally:
            os.close(master)
            if slave is not None:
                os.close(slave)

    def test_prepared_volume_bootstrap_on_pty_without_password_echo(self):
        # Holding the pilot lock demonstrates bootstrap works locally while the pilot owns the volume.
        self.addCleanup(os.close, forge_boot.prepare(self.root, b"unit-test pilot CA"))
        password = PASSWORD.encode()
        code, output = self._run_cli_on_pty("bootstrap", "owner", [
            (b"Owner password: ", password), (b"Repeat password: ", password),
        ])
        self.assertEqual(code, 0)
        self.assertNotIn(password, output)
        self.assertIn(b"Forge owner created.", output)
        self.assertEqual(auth.Store(self.path).verify("owner", PASSWORD), "owner")

    def test_lifecycle_rejects_stale_credentials_even_if_account_recreated(self):
        store = auth.Store(self.path)
        store.bootstrap("owner", PASSWORD)
        store.add_user("worker", PASSWORD, "writer")
        web_token, _ = store.login("worker", PASSWORD)
        verified = store._verified

        def replace(*args):
            result = verified(*args)
            store.revoke("worker")
            store.add_user("worker", WRONG, "writer")
            return result

        with patch.object(store, "_verified", side_effect=replace):
            self.assertIsNone(store.login("worker", PASSWORD))
        self.assertIsNone(store.session(web_token))
        self.assertIsNone(store.verify("worker", PASSWORD))
        self.assertEqual(store.verify("worker", WRONG), "writer")

    def test_basic_witness_rejects_pending_reset_revoke_and_role_change(self):
        store = auth.Store(self.path)
        store.bootstrap("owner", PASSWORD)
        store.add_user("worker", PASSWORD, "writer")
        _, witness = store.verify_identity("worker", PASSWORD)
        self.assertEqual(store.role_if_current("worker", witness), "writer")
        self.assertIsNone(store.role_if_current("owner", witness))
        self.assertIsNone(store.role_if_current("worker", witness.hex()))
        store.reset_password("worker", WRONG)
        self.assertIsNone(store.role_if_current("worker", witness))
        self.assertIsNone(store.verify_identity("worker", PASSWORD))
        _, witness = store.verify_identity("worker", WRONG)
        store.revoke("worker")
        self.assertIsNone(store.role_if_current("worker", witness))
        store.add_user("worker", WRONG, "writer")
        self.assertIsNone(store.role_if_current("worker", witness))
        _, witness = store.verify_identity("worker", WRONG)
        store.set_role("worker", "reader")
        self.assertIsNone(store.role_if_current("worker", witness))
        role, witness = store.verify_identity("worker", WRONG)
        self.assertEqual(role, "reader")
        self.assertEqual(store.role_if_current("worker", witness), "reader")

    def test_cli_password_and_revoke_with_confirmation(self):
        self.addCleanup(os.close, forge_boot.prepare(self.root, b"unit-test pilot CA"))
        store = auth.Store(self.path)
        store.bootstrap("owner", PASSWORD)
        store.add_user("worker", PASSWORD, "writer")
        store.register_repo("example")
        repo_file = self.root / "repos" / "example.git"
        repo_file.mkdir()
        (repo_file / "sentinel").write_bytes(b"untouched")
        old_owner_token, _ = store.login("owner", PASSWORD)
        worker_token, _ = store.login("worker", PASSWORD)
        new_password = WRONG.encode()
        code, output = self._run_cli_on_pty("password", "owner", [
            (b"New password: ", new_password), (b"Repeat password: ", new_password),
        ])
        self.assertEqual(code, 0)
        self.assertNotIn(new_password, output)
        self.assertIsNone(store.session(old_owner_token))
        self.assertIsNone(store.verify("owner", PASSWORD))
        self.assertEqual(store.verify("owner", WRONG), "owner")
        self.assertIsNotNone(store.session(worker_token))

        code, _ = self._run_cli_on_pty("revoke", "owner", [])
        self.assertNotEqual(code, 0)
        with self.assertRaises(auth.InputError):
            store.revoke("owner")

        prompt = b"Type worker to revoke this account and its sessions: "
        code, _ = self._run_cli_on_pty("revoke", "worker", [(prompt, b"other")])
        self.assertNotEqual(code, 0)
        self.assertIsNotNone(store.session(worker_token))
        code, _ = self._run_cli_on_pty("revoke", "worker", [(prompt, b"worker")])
        self.assertEqual(code, 0)
        self.assertIsNone(store.session(worker_token))
        self.assertIsNone(store.verify("worker", PASSWORD))
        with closing(sqlite3.connect(store.path)) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM sessions WHERE username='worker'").fetchone()[0], 0)
        self.assertEqual(store.users(), [{"username": "owner", "role": "owner"}])
        self.assertEqual(store.repos(), ["example"])
        self.assertEqual((repo_file / "sentinel").read_bytes(), b"untouched")


if __name__ == "__main__":
    unittest.main()
