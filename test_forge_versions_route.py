"""Pinned ordinary file-history dispatch with local repositories and live grants."""

from email.message import Message
import os
from pathlib import Path
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

import forge_auth as auth
import forge_catalogue as catalogue
import forge_git as git
import forge_large_browse_routes as browse_routes
import forge_large_mode as large_mode
from forge_repo_search import SearchStale
from forge_server import COOKIE, Handler, Server


SLUG = "versions-fixture"
HIDDEN = "hidden-versions"
LARGE = "large-versions"
BRANCH = "feature/history"
FILE = "узел/план + 2.txt"
PASSWORD = "disposable local history fixture secret"
STALE = "Ветка изменилась. Откройте файл заново."


class FileHistoryRouteTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (self.root / "repos").mkdir(mode=0o700)
        self.store = auth.Store(self.root / "auth")
        with patch.object(auth, "_KDF_ITERATIONS", 1000):
            self.store.bootstrap("owner", PASSWORD)
            self.store.add_user("reader", PASSWORD, "writer")
            self.token = self.store.login("reader", PASSWORD)[0]
        self.store_session = self.store.session(self.token)
        for slug in (SLUG, HIDDEN, LARGE):
            catalogue.create(self.root, self.store, slug)
        self.store.grant(SLUG, "reader", "viewer")
        self.store.grant(LARGE, "reader", "viewer")
        large_mode.activate(git.repo_path(self.root, LARGE))
        self.repo = git.repo_path(self.root, SLUG)
        self.before = self.commit("First version", b"first body\n")
        self.tip = self.commit("Second version", b"second body\n", parent=self.before)
        self.outside = self.commit("Outside the selected history", b"different history\n")
        self.stock("update-ref", "refs/heads/main", self.tip)
        self.stock("update-ref", f"refs/heads/{BRANCH}", self.tip)
        self.stock("update-ref", "refs/heads/outside", self.outside)
        self.stock("fsck", "--strict")

        # Exercise the real dispatcher and transaction guard without a socket.
        self.server = SimpleNamespace(
            root=self.root, store=self.store, io=threading.RLock(),
            repo_locks={}, native=threading.BoundedSemaphore(2),
            lfs=None, repo_search=None, stream_enabled=True,
        )
        self.server.transaction = Server.transaction.__get__(self.server)
        self.responses = []

    def stock(self, *args, data=None):
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_AUTHOR_NAME": "History Fixture",
            "GIT_AUTHOR_EMAIL": "author@example.invalid",
            "GIT_COMMITTER_NAME": "History Fixture",
            "GIT_COMMITTER_EMAIL": "committer@example.invalid",
        }
        return subprocess.run(
            ["git", "-C", str(self.repo), *args], input=data, capture_output=True,
            env=env, check=True, timeout=10,
        ).stdout.decode("ascii").strip()

    def commit(self, subject, body, *, parent=None):
        blob = self.stock("hash-object", "-w", "--stdin", data=body)
        folder, name = FILE.split("/")
        sub = self.stock("mktree", data=f"100644 blob {blob}\t{name}\n".encode())
        tree = self.stock("mktree", data=f"040000 tree {sub}\t{folder}\n".encode())
        args = ("-p", parent) if parent else ()
        return self.stock("commit-tree", tree, *args, "-m", subject)

    def args(self, **overrides):
        return dict(branch=BRANCH, path=FILE, expected_tip=self.tip, **overrides)

    def page(self, name, session=None, status=200, **values):
        self.assertFalse(any(lock.locked() for lock in self.server.repo_locks.values()))
        self.responses.append((name, session, status, values))

    def request(self, fields=None, *, slug=SLUG, raw_query=None, token=None, method="GET", route="history"):
        self.responses.clear()
        if raw_query is None:
            raw_query = urlencode(self.args() if fields is None else fields)
        handler = Handler.__new__(Handler)
        handler.server = self.server
        handler.command = method
        handler.headers = Message()
        handler.headers["Cookie"] = f"{COOKIE}={self.token if token is None else token}"
        handler.path = f"/r/{slug}/{route}?{raw_query}"
        handler.requestline = f"{method} {handler.path} HTTP/1.1"
        handler.page = self.page
        handler._dispatch_localized()
        self.assertEqual(len(self.responses), 1)
        return self.responses[0]

    def test_renders_pinned_history_and_preview_without_search(self):
        view, session, status, values = self.request()
        self.assertEqual((view, session, status), ("file_history", self.store_session, 200))
        self.assertEqual(set(values), {"slug", "branch", "path", "versions", "permission"})
        self.assertEqual((values["slug"], values["branch"], values["path"], values["permission"]),
                         (SLUG, BRANCH, FILE, "viewer"))
        answer = values["versions"]
        self.assertEqual(answer["tip"], self.tip)
        self.assertEqual([row["oid"] for row in answer["changes"]], [self.tip, self.before])
        self.assertTrue(answer["at_tip"])
        self.assertFalse(answer["limited"])
        self.assertIsNone(answer["version"])

        view, _, status, values = self.request(self.args(rev=self.before))
        self.assertEqual((view, status), ("file_history", 200))
        self.assertEqual(values["versions"]["version"]["oid"], self.before)
        self.assertEqual(values["versions"]["version"]["text"], "first body\n")

    def test_comparison_pins_both_sides_in_user_selected_order(self):
        for base, rev in ((self.before, self.tip), (self.tip, self.before), (self.tip, self.tip)):
            view, _, status, values = self.request(self.args(base=base, rev=rev))
            self.assertEqual((view, status), ("file_history", 200))
            result = values["versions"]
            self.assertEqual((result["base"]["oid"], result["version"]["oid"]), (base, rev))
        for base, rev in ((self.outside, self.tip), (self.before, self.outside)):
            view, _, status, values = self.request(self.args(base=base, rev=rev))
            self.assertEqual((view, status), ("error", 404))
            self.assertNotIn("versions", values)

    def test_blame_is_pinned_to_the_requested_commit(self):
        for rev, n in ((self.before, 1), (self.tip, 4096)):
            view, _, status, values = self.request(self.args(rev=rev, blame=n))
            self.assertEqual((view, status), ("file_history", 200))
            data = values["versions"]
            self.assertEqual(data["blame_start"], n)
            self.assertEqual(data["blame"], [{"oid": rev, "line": 1}])
            self.assertEqual(data["version"]["oid"], rev)
        for fields, expected in ((self.args(rev=self.outside, blame=1), 404),
                                 ({**self.args(rev=self.tip, blame=1), "expected_tip": self.before}, 409)):
            view, _, status, values = self.request(fields)
            self.assertEqual((view, status), ("error", expected))
            self.assertNotIn("versions", values)

    def test_blame_never_renders_missing_or_unsolicited_results(self):
        answer = {"tip": self.tip, "version": {"oid": self.tip}}
        requested = self.args(rev=self.tip, blame=1)
        for fields, invalid in ((requested, answer),
                                (requested, {**answer, "blame": None, "blame_start": 3}),
                                (requested, {**answer, "blame": [{"oid": self.tip, "line": 0}]}),
                                (self.args(rev=self.tip), {**answer, "blame": []})):
            with patch.object(git, "file_versions", return_value=invalid):
                view, _, status, values = self.request(fields)
            self.assertEqual((view, status), ("error", 400))
            self.assertNotIn("versions", values)

    def test_comparison_never_renders_mismatched_results(self):
        answer = {"tip": self.tip, "version": {"oid": self.tip}}
        pair = self.args(base=self.before, rev=self.tip)
        for fields, invalid in ((pair, answer), (pair, {**answer, "base": {"oid": self.outside}}),
                                (self.args(rev=self.tip), {**answer, "base": {"oid": self.before}})):
            with patch.object(git, "file_versions", return_value=invalid):
                view, _, status, values = self.request(fields)
            self.assertEqual((view, status), ("error", 400))
            self.assertNotIn("versions", values)

    def test_rejects_malformed_query_fields_pins_and_paths_before_repository_io(self):
        bad = []
        for field in ("path", "branch", "expected_tip"):
            args = self.args()
            del args[field]
            bad.append(urlencode(args))
        bad.append(urlencode(self.args(base=self.before)))
        bad.append(urlencode(self.args(blame=1)))
        bad.append(urlencode(self.args(rev=self.tip, base=self.before, blame=1)))
        bad.append(urlencode(self.args(rev=self.tip, blame=1)) + "&%62lame=1")
        for value in ("", "0", "01", " 2", "+2", "1.5", "-1", "4097", "١", "10000", "true"):
            bad.append(urlencode(self.args(rev=self.tip, blame=value)))
        bad.append(urlencode(self.args(base=self.before, rev=self.tip)) + "&%62ase=" + self.before)
        for field in ("expected_tip", "rev", "base"):
            for value in ("", "a" * 39, "0" * 40, "A" * 40, "1" * 41, "HEAD"):
                bad.append(urlencode({**self.args(rev=self.tip), field: value}))
        for path in ("", "/file", "x//file", ".git/config", "x/../y", "x\\file",
                     "file\x00.txt", "я" * 128, "/".join(["a"] * 65), "a" * 4095):
            bad.append(urlencode({**self.args(), "path": path}))
        for branch in ("", "HEAD", "refs/heads/../test", "nested//branch", "a" * 65):
            bad.append(urlencode({**self.args(), "branch": branch}))
        query = urlencode(self.args())
        bad.extend((query + "&extra=1", query + "&%70ath=duplicate", query + "&rev=%",
                    query + "&rev=%ff", query + "&rev=" + "a" * 12737))
        with patch.object(git, "repo_path", side_effect=AssertionError("invalid input read a repository")), \
                patch.object(git, "file_versions", side_effect=AssertionError("invalid input read history")):
            for raw in bad:
                with self.subTest(raw=raw[:110]):
                    view, _, status, values = self.request(raw_query=raw)
                    self.assertEqual((view, status), ("error", 400))
                    self.assertNotIn("versions", values)

    def test_missing_or_unavailable_data_produces_generic_errors(self):
        for fields in (self.args(rev=self.outside), {**self.args(), "path": "missing.txt"},
                       {**self.args(), "path": FILE.split("/")[0]}):
            view, _, status, values = self.request(fields)
            self.assertEqual((view, status), ("error", 404))
            self.assertNotIn("versions", values)
        with patch.object(git, "file_versions", side_effect=ValueError("private diagnostic")):
            view, _, status, values = self.request()
        self.assertEqual((view, status), ("error", 400))
        self.assertNotIn("private diagnostic", str(values))

    def test_stale_tip_precedes_any_history_payload(self):
        view, _, status, values = self.request({**self.args(), "expected_tip": self.before})
        self.assertEqual((view, status, values), ("error", 409, {"message": STALE}))

        def move_after_read(*args, **kw):
            self.stock("update-ref", f"refs/heads/{BRANCH}", self.before)
            return {"tip": self.tip, "version": None, "changes": ["discard this result"]}

        with patch.object(git, "file_versions", side_effect=move_after_read):
            view, _, status, values = self.request()
        self.assertEqual((view, status, values), ("error", 409, {"message": STALE}))
        self.assertEqual(self.stock("rev-parse", "refs/heads/main"), self.tip)

    def test_denies_unauthorized_profiles_and_rechecks_revoked_access_and_session(self):
        with patch.object(git, "file_versions", side_effect=AssertionError("unauthorized history read")):
            for kwargs, status in (
                ({"slug": HIDDEN}, 404), ({"slug": LARGE}, 404), ({"token": ""}, 403),
                ({"method": "POST"}, 404), ({"method": "HEAD"}, 404),
            ):
                view, _, actual, values = self.request(**kwargs)
                self.assertEqual((view, actual), ("error", status))
                self.assertNotIn("versions", values)

        for result in ("success", "stale", "missing", "invalid", "logout"):
            with self.subTest(result=result):
                self.store.grant(SLUG, "reader", "viewer")

                def revoke(*args, **kw):
                    if result == "logout":
                        self.store.logout(self.token)
                    else:
                        self.store.grant(SLUG, "reader", "none")
                    if result == "stale":
                        raise SearchStale("private branch result")
                    if result == "missing":
                        raise FileNotFoundError("private missing result")
                    if result == "invalid":
                        raise ValueError("private diagnostic")
                    return {"tip": self.tip, "version": None, "changes": ["private history"]}

                with patch.object(git, "file_versions", side_effect=revoke):
                    view, _, status, values = self.request()
                self.assertEqual(view, "error")
                self.assertIn(status, (403, 404))
                self.assertNotIn("versions", values)
                self.assertNotIn("private", str(values))
                self.assertNotEqual(values.get("message"), STALE)

    def test_final_ref_read_reloads_current_access_and_session(self):
        real_reader = git._ReadRepository
        answer = {"tip": self.tip, "version": None, "changes": [],
                  "at_tip": True, "limited": False}

        def refresh_permission(path):
            self.store.grant(SLUG, "reader", "contributor")
            return real_reader(path)

        with patch.object(git, "file_versions", return_value=answer), \
                patch.object(git, "_ReadRepository", side_effect=refresh_permission):
            view, _, status, values = self.request()
        self.assertEqual((view, status, values["permission"]), ("file_history", 200, "contributor"))

        def end_session(path):
            self.store.logout(self.token)
            return real_reader(path)

        with patch.object(git, "file_versions", return_value=answer), \
                patch.object(git, "_ReadRepository", side_effect=end_session):
            view, _, status, values = self.request()
        self.assertEqual((view, status), ("error", 403))
        self.assertNotIn("versions", values)

    def test_large_browse_dispatch_accepts_six_fields_for_comparison(self):
        fields = dict(view="versions", branch=BRANCH, tip=self.tip, path=FILE, base=self.before, rev=self.tip)
        with patch.object(browse_routes, "get", side_effect=lambda *args: self.page("large-fixture")) as view:
            self.assertEqual(self.request(fields, slug=LARGE, route="large")[0], "large-fixture")
        self.assertEqual(view.call_args.args[1:], (LARGE, fields, self.store_session, self.token))

        with patch.object(browse_routes, "get", side_effect=AssertionError("extra field accepted")):
            view, _, status, _ = self.request({**fields, "extra": "1"}, slug=LARGE, route="large")
        self.assertEqual((view, status), ("error", 400))
