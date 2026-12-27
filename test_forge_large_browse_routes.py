"""Defensive controller contract checks using only synthetic local Forge repos."""

from contextlib import ExitStack
from pathlib import Path
import tempfile
import time
from urllib.parse import urlencode
import unittest
from unittest.mock import patch

import forge_auth as auth
import forge_catalogue as catalogue
import forge_git as git
import forge_large_browse as browse
import forge_large_browse_routes as routes
import forge_large_graph as graph
import forge_large_mode as mode
import forge_large_objects as objects
from forge_server import arguments, make_server
from test_forge_large_graph import STOCK_GIT, _deadline, _git

PIN = "a" * 40
OTHER = "b" * 40
SLUG = "synthetic-project"
HIDDEN = "second-project"
NORMAL = "normal-project"
PASSWORD = "disposable local browser fixture secret"
ORIGIN = "https://git.example.invalid"


class Capture:
    def __init__(self, server):
        self.server = server
        self.responses = []

    def page(self, name, session, status=200, **values):
        event = (name, session, status, values)
        # Pages are never sent under the repo/native guard, or while consuming
        # this request's costliest semaphored browsing slot.
        assert not any(lock.locked() for lock in self.server.repo_locks.values())
        self.responses.append(event)
        return event

    def reply(self, status, payload, **kw):
        event = ("plain", None, status, {**kw, "payload": payload})
        assert not any(lock.locked() for lock in self.server.repo_locks.values())
        self.responses.append(event)
        return event


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = self.work / "forge"
        self.root.mkdir(mode=0o700)
        (self.root / "repos").mkdir(mode=0o700)
        self.store = auth.Store(self.root / "auth")
        with patch.object(auth, "_KDF_ITERATIONS", 1000):
            self.store.bootstrap("owner", PASSWORD)
            self.store.add_user("reader", PASSWORD, "reader")
            self.store.add_user("other", PASSWORD, "reader")
            self.tokens = {name: self.store.login(name, PASSWORD)[0] for name in ("owner", "reader", "other")}
        for slug in (SLUG, HIDDEN, NORMAL):
            catalogue.create(self.root, self.store, slug)
        for slug in (SLUG, HIDDEN):
            mode.activate(git.repo_path(self.root, slug))
        self.store.grant(SLUG, "reader", "viewer")
        self.store.grant(NORMAL, "reader", "viewer")
        self.store.grant(HIDDEN, "other", "viewer")
        self.sessions = {name: self.store.session(token) for name, token in self.tokens.items()}
        self.repo = git.repo_path(self.root, SLUG)
        # An ephemeral loopback socket is constructed but never started; calls
        # are direct controller invocations with the true auth/registry store.
        self.server = make_server(self.root, ("127.0.0.1", 0), ORIGIN, stream_enabled=True)
        self.addCleanup(self.server.server_close)
        self.handler = Capture(self.server)

    def get(self, *, slug=SLUG, who="reader", token=None, **query):
        return routes.get(self.handler, slug, query or {"view": "tree", "tip": PIN},
                          self.sessions[who], self.tokens[who] if token is None else token)

    def landing(self, *, slug=SLUG, who="reader"):
        return routes.landing(self.handler, slug, self.sessions[who], self.tokens[who])

    def payload(self, path=(), view="tree", pin=PIN, **more):
        return {"tip": pin, "section": view, "path": path, **more}

    def assert_slot_free(self):
        self.assertTrue(self.server.stream_slots.acquire(False))
        self.server.stream_slots.release()

    def test_exact_decoded_path_scope_and_render_context(self):
        query = arguments(urlencode({"view": "file", "tip": PIN, "path": "узел/план + 2.txt"}), 3)
        response = self.payload(("узел", "план + 2.txt"), "file", kind="text", text="<synth>", size=7)
        with patch.object(graph, "tip", return_value=PIN), patch.object(browse, "view", return_value=response) as build:
            name, current, code, values = self.get(**query)
        self.assertEqual((name, current, code), ("large_repo", self.sessions["reader"], 200))
        self.assertEqual(values, {"tip": PIN, "slug": SLUG, "browse": response, "permission": "viewer",
                                  "large_mode_enabled": True, "large_mode_issues": True, "large_downloads_enabled": True, "large_delta_enabled": False, "origin": ORIGIN,
                                  "clone_url": ORIGIN + "/git/" + SLUG + ".git"})
        call = build.call_args
        self.assertEqual(call.args, (self.repo,))
        self.assertEqual(call.kwargs["path"], ("узел", "план + 2.txt"))
        self.assertEqual(call.kwargs["section"], "file")
        self.assertEqual(call.kwargs["expected_tip"], PIN)
        self.assertLessEqual(call.kwargs["deadline"] - time.monotonic(), browse.READ_SECONDS)
        self.assert_slot_free()

    def test_other_repo_wrong_session_and_invalid_token_cannot_open_store_or_view(self):
        with patch.object(git, "repo_path", side_effect=AssertionError("unauthorized repo inspected")), \
                patch.object(browse, "view", side_effect=AssertionError("unauthorized tree inspected")):
            with self.assertRaises(FileNotFoundError):
                self.get(slug=HIDDEN)
            with self.assertRaises(FileNotFoundError):
                self.get(who="other")
            with self.assertRaises(PermissionError):
                self.get(token=self.tokens["other"])
            with self.assertRaises(PermissionError):
                self.get(token="not-a-valid-session")
        self.assertEqual(self.handler.responses, [])
        self.assert_slot_free()

    def test_versions_preserves_branch_pin_and_passes_optional_revision(self):
        branch = "topic"
        query = arguments(urlencode({"view": "versions", "tip": PIN, "path": "узел/план + 2.txt",
                                     "branch": branch, "rev": OTHER}), 5)
        path = ("узел", "план + 2.txt")
        response = self.payload(path, "versions", changes=[], limited=False, at_tip=True, version={"oid": OTHER})
        heads = {"main": OTHER, branch: PIN}
        with patch.object(self.server, "branch_enabled", True), \
                patch.object(routes.multi, "heads", return_value=heads) as read_heads, \
                patch.object(browse, "view", return_value=response) as build:
            name, current, code, values = self.get(**query)
        self.assertEqual((name, current, code), ("large_repo", self.sessions["reader"], 200))
        self.assertEqual((values["branch"], values["branch_heads"], values["browse"]), (branch, heads, response))
        self.assertEqual(read_heads.call_count, 2)
        self.assertEqual(build.call_args.args, (self.repo,))
        args = build.call_args.kwargs
        self.assertEqual((args["expected_tip"], args["section"], args["path"], args["revision"],
                          args["branch"], args["multiref"]),
                         (PIN, "versions", path, OTHER, branch, True))
        self.assertLessEqual(args["deadline"] - time.monotonic(), browse.READ_SECONDS)
        response = {**response, "version": None}
        with patch.object(graph, "tip", return_value=PIN), patch.object(browse, "view", return_value=response) as build:
            self.assertEqual(self.get(view="versions", tip=PIN, path="узел/план + 2.txt")[2], 200)
        self.assertNotIn("revision", build.call_args.kwargs)
        self.assertNotIn("base", build.call_args.kwargs)
        self.assertNotIn("blame", build.call_args.kwargs)
        self.assert_slot_free()

    def test_comparison_forwards_both_revisions_on_the_selected_branch(self):
        branch, path = "topic", "узел/план + 2.txt"
        query = arguments(urlencode(dict(view="versions", tip=PIN, path=path, branch=branch,
                                         rev=OTHER, base=PIN)), 6)
        response = self.payload(("узел", "план + 2.txt"), "versions",
                                version={"oid": OTHER}, base={"oid": PIN})
        heads = {"main": OTHER, branch: PIN}
        with patch.object(self.server, "branch_enabled", True), \
                patch.object(routes.multi, "heads", return_value=heads) as read_heads, \
                patch.object(browse, "view", return_value=response) as build:
            name, current, code, values = self.get(**query)
        self.assertEqual((name, current, code), ("large_repo", self.sessions["reader"], 200))
        self.assertEqual((values["branch"], values["tip"], values["browse"]), (branch, PIN, response))
        self.assertEqual(read_heads.call_count, 2)
        self.assertEqual(build.call_args.args, (self.repo,))
        kwargs = build.call_args.kwargs
        self.assertEqual((kwargs["expected_tip"], kwargs["revision"], kwargs["base"],
                          kwargs["branch"], kwargs["multiref"]), (PIN, OTHER, PIN, branch, True))
        self.assert_slot_free()

    def test_wrong_version_is_never_rendered(self):
        response = self.payload(("file",), "versions", version={"oid": PIN, "text": "old preview"})
        with patch.object(graph, "tip", return_value=PIN), patch.object(browse, "view", return_value=response):
            for selection in ({}, {"rev": OTHER}):
                page = self.get(view="versions", tip=PIN, path="file", **selection)
                self.assertEqual(page[2], 503)
                self.assertNotIn("old preview", str(page[3]))
        self.assert_slot_free()

    def test_missing_or_unexpected_comparison_base_is_never_rendered(self):
        response = self.payload(("file",), "versions", version={"oid": OTHER, "text": "private preview"})
        mismatches = (
            ({"rev": OTHER, "base": PIN}, response),
            ({"rev": OTHER, "base": PIN}, {**response, "base": {"oid": OTHER}}),
            ({"rev": OTHER}, {**response, "base": {"oid": PIN}}),
        )
        for selection, payload in mismatches:
            with self.subTest(selection=selection, payload=payload), \
                    patch.object(graph, "tip", return_value=PIN), patch.object(browse, "view", return_value=payload):
                page = self.get(view="versions", tip=PIN, path="file", **selection)
                self.assertEqual(page[2], 503)
                self.assertNotIn("private preview", str(page[3]))
                self.assert_slot_free()

    def test_blame_is_bound_to_the_requested_branch_revision_and_start(self):
        branch, path = "topic", "узел/файл"
        query = arguments(urlencode(dict(view="versions", tip=PIN, path=path, branch=branch,
                                         rev=OTHER, blame="4096")), 6)
        version = dict(oid=OTHER, kind="text", text="first\nsecond")
        full = [dict(oid=OTHER, line=4), None]
        response = self.payload(("узел", "файл"), "versions", version=version,
                                blame_start=4096, blame=full)
        with patch.object(self.server, "branch_enabled", True), \
                patch.object(routes.multi, "heads", return_value={"main": OTHER, branch: PIN}) as heads, \
                patch.object(browse, "view", return_value=response) as build:
            name, current, code, values = self.get(**query)
        self.assertEqual((name, current, code), ("large_repo", self.sessions["reader"], 200))
        self.assertEqual((values["branch"], values["tip"], values["browse"]), (branch, PIN, response))
        self.assertEqual(heads.call_count, 2)
        args = build.call_args.kwargs
        self.assertEqual((args["expected_tip"], args["revision"], args["blame"], args["branch"], args["multiref"]),
                         (PIN, OTHER, 4096, branch, True))
        self.assertNotIn("base", args)
        self.assert_slot_free()

        with patch.object(self.server, "branch_enabled", True), \
                patch.object(routes.multi, "heads", side_effect=[{branch: PIN}, {branch: OTHER}]), \
                patch.object(browse, "view", return_value=response):
            self.assertEqual(self.get(**query)[2], 409)
        self.handler.responses.clear()

        query = {key: value for key, value in query.items() if key != "branch"}
        with patch.object(mode, "mode", side_effect=[True, False]), \
                patch.object(graph, "tip", return_value=PIN), patch.object(browse, "view", return_value=response):
            with self.assertRaises(FileNotFoundError):
                self.get(**query)

        def revoke(*args, **kwargs):
            self.store.grant(SLUG, "reader", "none")
            return response

        with patch.object(graph, "tip", return_value=PIN), patch.object(browse, "view", side_effect=revoke):
            with self.assertRaises(FileNotFoundError):
                self.get(**query)
        self.assertEqual(self.handler.responses, [])
        self.assert_slot_free()

    def test_blame_response_requires_matching_start_and_complete_valid_rows(self):
        version = dict(oid=OTHER, kind="text", text="private preview")
        response = self.payload(("file",), "versions", version=version)
        correct = dict(blame_start=1, blame=[dict(oid=OTHER, line=1)])
        failures = (
            ({"blame": "1"}, {}),
            ({"blame": "1"}, {"blame_start": 1}),
            ({"blame": "1"}, {**correct, "blame_start": True}),
            ({"blame": "1"}, {**correct, "blame_start": 2}),
            ({"blame": "1"}, {**correct, "blame": []}),
            ({"blame": "1"}, {**correct, "blame": [{"oid": "z" * 40, "line": 1}]}),
            ({}, correct),
        )
        with patch.object(graph, "tip", return_value=PIN), patch.object(browse, "view") as build:
            for selection, returned in failures:
                build.return_value = {**response, **returned}
                with self.subTest(selection=selection, returned=returned):
                    page = self.get(view="versions", tip=PIN, path="file", rev=OTHER, **selection)
                    self.assertEqual(page[2], 503)
                    self.assertNotIn("private preview", str(page[3]))
            build.return_value = {**response, "blame_start": 1, "blame": None}
            page = self.get(view="versions", tip=PIN, path="file", rev=OTHER, blame="1")
            self.assertEqual((page[2], page[3]["browse"]["blame"]), (200, None))
        self.assert_slot_free()

    def test_versions_drops_preview_on_changed_branch_or_marker_and_revoked_access(self):
        query = {"view": "versions", "tip": PIN, "path": "file", "rev": OTHER, "base": PIN}
        response = self.payload(("file",), "versions", version={"oid": OTHER, "text": "private preview"},
                                base={"oid": PIN, "text": "private base"})
        with patch.object(self.server, "branch_enabled", True), \
                patch.object(routes.multi, "heads", side_effect=[{"topic": PIN}, {"topic": OTHER}]), \
                patch.object(browse, "view", return_value=response):
            page = self.get(branch="topic", **query)
        self.assertEqual(page[2], 409)
        self.assertNotIn("private preview", str(page[3]))
        self.assertNotIn("private base", str(page[3]))
        self.handler.responses.clear()

        with patch.object(mode, "mode", side_effect=[True, False]), \
                patch.object(graph, "tip", return_value=PIN), patch.object(browse, "view", return_value=response):
            with self.assertRaises(FileNotFoundError):
                self.get(**query)
        self.assertEqual(self.handler.responses, [])

        def revoke(*args, **kw):
            self.store.grant(SLUG, "reader", "none")
            return response

        with patch.object(graph, "tip", return_value=PIN), patch.object(browse, "view", side_effect=revoke):
            with self.assertRaises(FileNotFoundError):
                self.get(**query)
        self.assertEqual(self.handler.responses, [])
        self.assert_slot_free()

    def test_path_component_limits_and_illegal_query_never_reach_backend(self):
        failures = (
            {"view": "tree", "tip": "0"*40},
            {"view": "tree", "tip": PIN.upper()},
            {"view": "blob", "tip": PIN},
            {"view": "tree", "tip": PIN, "oid": OTHER},
            {"view": "tree", "tip": PIN, "path": "x//file"},
            {"view": "tree", "tip": PIN, "path": "x/.git"},
            {"view": "tree", "tip": PIN, "path": "/x"},
            {"view": "file", "tip": PIN, "path": ""},
            {"view": "file", "tip": PIN, "path": "x\x00.txt"},
            {"view": "file", "tip": PIN, "path": "x\u200d.txt"},
            {"view": "file", "tip": PIN, "path": "x\\file"},
            {"view": "history", "tip": PIN, "path": "x"},
            {"view": "history", "tip": PIN, "path": ""},
            {"view": "tree", "tip": PIN, "path": "а" * 128},
            {"view": "tree", "tip": PIN, "path": "/".join(["a"] * 65)},
            {"view": "tree", "tip": PIN, "path": "/".join(["a" * 255] * 16)},
            {"view": "versions", "path": "file"},
            {"view": "versions", "tip": PIN},
            {"view": "versions", "tip": PIN, "path": ""},
            {"view": "versions", "tip": PIN, "path": "bad/.git", "rev": OTHER},
            {"view": "versions", "tip": PIN, "path": "file", "rev": "0" * 40},
            {"view": "versions", "tip": PIN, "path": "file", "rev": OTHER.upper()},
            {"view": "versions", "tip": PIN, "path": "file", "rev": ""},
            {"view": "versions", "tip": PIN, "path": "file", "rev": None},
            {"view": "versions", "tip": PIN, "path": "file", "rev": OTHER, "branch": "main"},
            {"view": "tree", "tip": PIN, "rev": OTHER},
            {"view": "file", "tip": PIN, "path": "file", "rev": OTHER},
            {"view": "history", "tip": PIN, "rev": OTHER},
            {"view": "versions", "tip": PIN, "path": "file", "base": OTHER},
            {"view": "versions", "tip": PIN, "path": "file", "rev": OTHER, "base": None},
            {"view": "versions", "tip": PIN, "path": "file", "rev": OTHER, "base": ""},
            {"view": "versions", "tip": PIN, "path": "file", "rev": OTHER, "base": "0" * 40},
            {"view": "versions", "tip": PIN, "path": "file", "rev": OTHER, "base": PIN.upper()},
            {"view": "versions", "tip": PIN, "path": "file", "rev": OTHER, "base": PIN[:-1]},
            {"view": "file", "tip": PIN, "path": "file", "rev": OTHER, "base": PIN},
            {"view": "history", "tip": PIN, "base": OTHER},
            {"view": "tree", "tip": PIN, "base": OTHER},
            {"view": "versions", "tip": PIN, "path": "file", "blame": "1"},
            {"view": "versions", "tip": PIN, "path": "file", "rev": OTHER, "base": PIN, "blame": "1"},
            {"view": "file", "tip": PIN, "path": "file", "rev": OTHER, "blame": "1"},
            *({"view": "versions", "tip": PIN, "path": "file", "rev": OTHER, "blame": value}
              for value in ("", "0", "01", "+1", "-1", " 1", "1\n", "١", "１", "1.5", "4097", "10000", 1, None)),
        )
        with patch.object(graph, "tip", side_effect=AssertionError("invalid query read graph")), \
                patch.object(browse, "view", side_effect=AssertionError("invalid query built view")):
            for query in failures:
                with self.subTest(section=query.get("view"), keys=list(query)):
                    with self.assertRaises(ValueError):
                        self.get(**query)
        with self.assertRaises(ValueError):
            arguments(f"view=tree&tip={PIN}&%74ip={OTHER}", 3)
        with self.assertRaises(ValueError):
            arguments(f"view=versions&tip={PIN}&path=file&rev={OTHER}&%72ev={PIN}", 5)
        with self.assertRaises(ValueError):
            arguments(f"view=versions&tip={PIN}&path=file&rev={OTHER}&base={OTHER}&b%61se={PIN}", 6)
        with self.assertRaises(ValueError):
            arguments(f"view=versions&tip={PIN}&path=file&rev={OTHER}&blame=1&b%6came=2", 6)
        self.assertEqual(self.handler.responses, [])
        self.assert_slot_free()

    def test_unborn_normal_disabled_stale_and_busy(self):
        with patch.object(browse, "view", side_effect=AssertionError("no view needed")):
            page = self.landing()
            self.assertEqual((page[0], page[2], page[3]["tip"], page[3]["browse"]),
                             ("large_repo", 200, None, None))
            self.assertEqual(self.get()[2], 409)
            with self.assertRaises(FileNotFoundError):
                self.get(slug=NORMAL)
            with patch.object(self.server, "stream_enabled", False):
                with self.assertRaises(FileNotFoundError):
                    self.get()
            self.assertTrue(self.server.stream_slots.acquire(False))
            try:
                with patch.object(graph, "tip", return_value=PIN):
                    self.assertEqual(self.get()[2], 429)
            finally:
                self.server.stream_slots.release()
        self.assert_slot_free()

    def test_post_work_tip_and_reauthorization_frame_no_preview_on_revocation(self):
        with patch.object(graph, "tip", side_effect=[PIN, OTHER]), \
                patch.object(browse, "view", return_value=self.payload(text="stale view body")):
            page = self.get()
        self.assertEqual((page[0], page[2]), ("error", 409))
        self.assertNotIn("stale view body", str(page[3]))
        self.handler.responses.clear()

        def revoke(*args, **kw):
            self.store.grant(SLUG, "reader", "none")
            return self.payload(text="revoked view body")

        with patch.object(graph, "tip", return_value=PIN), patch.object(browse, "view", side_effect=revoke):
            with self.assertRaises(FileNotFoundError):
                self.get()
        self.assertEqual(self.handler.responses, [])
        self.assert_slot_free()
        self.store.grant(SLUG, "reader", "viewer")

        def expire(*args, **kw):
            self.store.logout(self.tokens["reader"])
            raise browse.BrowseMissing("view error should not be shown after logout")

        with patch.object(graph, "tip", return_value=PIN), patch.object(browse, "view", side_effect=expire):
            with self.assertRaises((PermissionError, FileNotFoundError)):
                self.get()
        self.assertEqual(self.handler.responses, [])
        self.assert_slot_free()

    def test_missing_and_failure_release_slot_without_disclosing_backend_details(self):
        with patch.object(graph, "tip", return_value=PIN), \
                patch.object(browse, "view", side_effect=browse.BrowseMissing("private path")):
            with self.assertRaises(FileNotFoundError):
                self.get()
        works = self.payload(path=("somewhere",), text="inadmissible")
        for backend in ({"side_effect": browse.BrowseError("private path")}, {"return_value": works}):
            with patch.object(graph, "tip", return_value=PIN), patch.object(browse, "view", **backend):
                page = self.get()
            self.assertEqual(page[2], 503)
            self.assertNotIn("private path", str(page[3]))
            self.assertNotIn("inadmissible", str(page[3]))
            self.assert_slot_free()

    @unittest.skipUnless(STOCK_GIT, "stock Git needed to prepare the offline synthetic repository")
    def test_real_rattle_backed_root_nested_files_and_history(self):
        worktree = self.work / "source"
        worktree.mkdir()
        _git(worktree, "init", "--object-format=sha1", "-b", "main", "-q")
        (worktree / "папка").mkdir()
        (worktree / "папка" / "тест.txt").write_text("exact fixture body\n", encoding="utf-8")
        (worktree / "папка" / "proof.bin").write_bytes(b"\x00\xff\xfe")
        (worktree / "large.txt").write_bytes(b"z" * (browse.MAX_PREVIEW_BYTES + 1))
        _git(worktree, "add", ".")
        _git(worktree, "-c", "user.name=Local Fixture", "-c", "user.email=fixture@example.invalid",
             "commit", "-qm", "Synthetic first commit")
        tip = _git(worktree, "rev-parse", "HEAD").decode("ascii")
        with ExitStack() as cleanup:
            staged = Path(cleanup.enter_context(tempfile.TemporaryDirectory(dir=self.work)))
            file = cleanup.enter_context(tempfile.TemporaryFile(mode="w+b", buffering=0))
            _git(worktree, "pack-objects", "--stdout", "--revs", "--window=0",
                 data=(tip + "\n").encode("ascii"), out=file)
            file.seek(0)
            incoming = objects.stage_pack(file, staged, deadline=_deadline())
            graph.receive(self.repo, graph.ZERO, tip, incoming, deadline=_deadline(), authorize=lambda: True)
        root = self.landing()[3]["browse"]
        self.assertEqual(root["tip"], tip)
        self.assertEqual({row["name"] for row in root["entries"]}, {"папка", "large.txt"})
        text = self.get(view="file", tip=tip, path="папка/тест.txt")[3]["browse"]
        self.assertEqual((text["kind"], text["text"]), ("text", "exact fixture body\n"))
        binary = self.get(view="file", tip=tip, path="папка/proof.bin")[3]["browse"]
        self.assertEqual((binary["kind"], binary["size"], binary["text"]), ("binary", 3, None))
        large = self.get(view="file", tip=tip, path="large.txt")[3]["browse"]
        self.assertEqual((large["kind"], large["size"], large["text"]),
                         ("large", browse.MAX_PREVIEW_BYTES + 1, None))
        self.assertEqual(self.get(view="history", tip=tip)[3]["browse"]["commits"],
                         [{"oid": tip, "subject": "Synthetic first commit"}])
        versions = self.get(view="versions", tip=tip, path="папка/тест.txt", rev=tip)[3]["browse"]
        self.assertEqual(versions["changes"], [{"oid": tip, "subject": "Synthetic first commit",
                                                "before": None, "after": "100644"}])
        self.assertEqual((versions["version"]["kind"], versions["version"]["text"]),
                         ("text", "exact fixture body\n"))
        self.assertNotIn("base", versions)
        self.assertNotIn("blame", versions)
        self.assertNotIn("blame_start", versions)
        attributed = self.get(view="versions", tip=tip, path="папка/тест.txt", rev=tip, blame="4096")[3]["browse"]
        self.assertEqual((attributed["blame_start"], attributed["blame"]),
                         (4096, [dict(oid=tip, line=1)]))
        compared = self.get(view="versions", tip=tip, path="папка/тест.txt", rev=tip, base=tip)[3]["browse"]
        self.assertEqual(compared["base"], compared["version"])
        with self.assertRaises(FileNotFoundError):
            self.get(view="versions", tip=tip, path="папка/тест.txt", rev=OTHER)
        with self.assertRaises(FileNotFoundError):
            self.get(view="versions", tip=tip, path="папка/тест.txt", rev=tip, base=OTHER)
        self.assertEqual(self.get(view="tree", tip=OTHER)[2], 409)
        self.assert_slot_free()


if __name__ == "__main__":
    unittest.main()
