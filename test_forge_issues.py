"""Synthetic auth, SQLite state and escaped HTML tests for private issue pages."""
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import forge_auth as auth
import forge_issues as issues
import forge_ui

PASSWORD = "disposable issue account password"


class Markup(HTMLParser):
    def __init__(self, value):
        super().__init__()
        self.forms = []
        self.hrefs = []
        self.feed(value)

    def handle_starttag(self, tag, attributes):
        attributes = dict(attributes)
        if tag == "form":
            self.forms.append(attributes.get("action"))
        if tag == "a":
            self.hrefs.append(attributes.get("href"))


class IssueTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name) / "auth"
        self.store = auth.Store(self.directory)
        self.store.bootstrap("owner", PASSWORD)
        self.store.add_user("writer", PASSWORD, "writer")
        self.store.add_user("reader", PASSWORD, "reader")
        self.store.add_user("unrelated", PASSWORD, "writer")
        for slug in ("paper", "other"):
            self.store.register_repo(slug)
        self.store.grant("paper", "writer", "contributor")
        self.store.grant("paper", "reader", "contributor")  # global reader still viewer
        self.store.grant("other", "unrelated", "contributor")
        self.owner = self.store.login("owner", PASSWORD)
        self.writer = self.store.login("writer", PASSWORD)
        self.reader = self.store.login("reader", PASSWORD)
        self.unrelated = self.store.login("unrelated", PASSWORD)
        self.issues = issues.IssueStore(self.store)

    def create(self, slug="paper", *, actor=None, title="Проверить пример", body="Описание задачи"):
        return self.issues.create(slug, actor=self.writer if actor is None else actor, title=title, body=body)

    def test_scoped_visibility_viewer_comment_and_nonwriter_manage_denial(self):
        row = self.create(title="Приватная задача")
        self.assertEqual((row["number"], row["status"], row["author"]), (1, "open", "writer"))
        self.assertEqual(self.issues.counts("paper", self.reader[0]), {"open": 1, "closed": 0})
        self.assertEqual(self.issues.detail("paper", 1, self.reader[0])["title"], "Приватная задача")
        for token in (None, self.unrelated[0], "w" * 43):
            with self.assertRaises(FileNotFoundError):
                self.issues.list("paper", token)
            with self.assertRaises(FileNotFoundError):
                self.issues.detail("paper", 1, token)
            with self.assertRaises(FileNotFoundError):
                self.issues.counts("paper", token)
        with self.assertRaises(FileNotFoundError):
            self.issues.detail("other", 1, self.owner[0])
        with self.assertRaises(auth.ActorDenied):
            self.create(actor=self.reader)
        with self.assertRaises(auth.ActorDenied):
            self.issues.close("paper", 1, actor=self.reader)
        with self.assertRaises(auth.ActorDenied):
            self.issues.reopen("paper", 1, actor=self.reader)
        with self.assertRaises(auth.ActorDenied):
            self.issues.comment("paper", 1, "Can't see this repo", actor=self.unrelated)
        posted = self.issues.comment("paper", 1, "Проверено\r\nна примере.", actor=self.reader)
        self.assertEqual((posted["author"], posted["body"]), ("reader", "Проверено\nна примере."))

    def test_real_state_changes_preserve_discussion_and_use_live_csrf(self):
        self.create()
        posted = self.issues.comment("paper", 1, "First comment", actor=self.reader)
        for actor in (None, (self.writer[0], self.owner[1]), (self.writer[0], ""), (True, "b" * 43)):
            with self.assertRaises(auth.ActorDenied):
                self.issues.close("paper", 1, actor=actor)
        close = self.issues.close("paper", 1, actor=self.owner)
        self.assertEqual((close["status"], close["closed_by"]), ("closed", "owner"))
        self.assertIsInstance(close["closed_at"], int)
        with self.assertRaises(issues.IssueConflict):
            self.issues.close("paper", 1, actor=self.writer)
        with self.assertRaises(issues.IssueConflict):
            self.issues.comment("paper", 1, "closed", actor=self.reader)

        self.store.grant("paper", "writer", "viewer")
        with self.assertRaises(auth.ActorDenied):
            self.issues.reopen("paper", 1, actor=self.writer)
        self.store.grant("paper", "writer", "contributor")
        reopened = self.issues.reopen("paper", 1, actor=self.writer)
        self.assertEqual((reopened["status"], reopened["closed_by"], reopened["closed_at"]), ("open", None, None))
        with self.assertRaises(issues.IssueConflict):
            self.issues.reopen("paper", 1, actor=self.owner)
        reopened_store = issues.IssueStore(auth.Store(self.directory))
        self.assertEqual(reopened_store.detail("paper", 1, self.reader[0])["comments"], [posted])
        self.assertEqual(reopened_store.counts("paper", self.owner[0]), {"open": 1, "closed": 0})
        self.store.revoke("writer")
        self.assertEqual(reopened_store.detail("paper", 1, self.owner[0])["author"], "writer")
        with self.assertRaises(FileNotFoundError):
            reopened_store.list("paper", self.writer[0])
        self.store.logout(self.reader[0])
        with self.assertRaises(auth.ActorDenied):
            reopened_store.comment("paper", 1, "session ended", actor=self.reader)

    def test_pagination_local_numbers_and_timestamp_bounds(self):
        local = [self.create(title=f"Задача {i}") for i in range(3)]
        other = self.create("other", actor=self.unrelated)
        self.assertEqual([x["number"] for x in local], [1, 2, 3])
        self.assertEqual((other["number"], other["author"]), (1, "unrelated"))
        first = self.issues.list("paper", self.reader[0], limit=2)
        self.assertEqual([x["number"] for x in first["items"]], [3, 2])
        self.assertEqual(first["next_before"], 2)
        second = self.issues.list("paper", self.reader[0], limit=2, before=2)
        self.assertEqual([x["number"] for x in second["items"]], [1])
        self.assertIsNone(second["next_before"])
        for i in range(3):
            self.issues.comment("paper", 3, f"Note {i}", actor=self.reader)
        page = self.issues.detail("paper", 3, self.reader[0], limit=2)
        self.assertEqual(page["comment_count"], 3)
        self.assertEqual(page["next_after"], 2)
        last = self.issues.detail("paper", 3, self.reader[0], after=2)
        self.assertEqual([x["number"] for x in last["comments"]], [3])
        with patch.object(issues.time, "time", return_value=local[0]["created_at"] - 30):
            # Session lookup allows the server clock to move backwards, but an
            # old timestamp cannot replace a newer persisted update time.
            result = self.issues.close("paper", 1, actor=self.owner)
        self.assertGreaterEqual(result["updated_at"], local[0]["created_at"])
        with patch.object(issues.time, "time", return_value=local[0]["created_at"] + auth.SESSION_SECONDS + 1):
            with self.assertRaises(auth.ActorDenied):
                self.issues.reopen("paper", 1, actor=self.owner)
            with self.assertRaises(FileNotFoundError):
                self.issues.list("paper", self.reader[0])

    def test_validation_and_global_and_local_capacity(self):
        for title in ("", " ", "line\nbreak", "a" * 121, "😀" * 61, "\ud800"):
            with self.assertRaises(ValueError):
                self.create(title=title)
        with self.assertRaises(ValueError):
            self.create(body="a" * 1001)
        self.create(title="Я" * 120, body="😀" * 1000)
        for body in ("", " ", "a" * 1001, "😀" * 513, "NUL\0"):
            with self.assertRaises(ValueError):
                self.issues.comment("paper", 1, body, actor=self.reader)
        for cursor in (0, True, 2 ** 31, "1"):
            with self.assertRaises(ValueError):
                self.issues.detail("paper", 1, self.reader[0], after=cursor)
        with self.assertRaises(ValueError):
            self.issues.list("paper", self.reader[0], limit=51)
        with patch.object(issues, "MAX_ISSUES_PER_REPO", 1):
            with self.assertRaises(issues.IssueConflict):
                self.create()
        with patch.object(issues, "MAX_ISSUES_TOTAL", 1):
            with self.assertRaises(issues.IssueConflict):
                self.create("other", actor=self.unrelated)
        self.create("other", actor=self.unrelated)
        self.issues.comment("paper", 1, "😀" * 512, actor=self.reader)
        with patch.object(issues, "MAX_COMMENTS_PER_ISSUE", 1):
            with self.assertRaises(issues.IssueConflict):
                self.issues.comment("paper", 1, "One too many", actor=self.reader)
        with patch.object(issues, "MAX_ISSUE_COMMENTS_TOTAL", 1):
            with self.assertRaises(issues.IssueConflict):
                self.issues.comment("other", 1, "Global cap", actor=self.unrelated)

    def test_atomic_close_race_with_one_winner(self):
        self.create()
        barrier = threading.Barrier(2)

        def close(actor):
            barrier.wait(timeout=5)
            try:
                return self.issues.close("paper", 1, actor=actor)["closed_by"]
            except issues.IssueConflict:
                return "conflict"

        with ThreadPoolExecutor(max_workers=2) as workers:
            outcomes = list(workers.map(close, (self.writer, self.owner)))
        self.assertEqual(outcomes.count("conflict"), 1)
        self.assertIn(self.issues.detail("paper", 1, self.reader[0])["closed_by"],
                      [entry for entry in outcomes if entry != "conflict"])


class IssueUITests(unittest.TestCase):
    def setUp(self):
        self.record = {
            "number": 7, "status": "open", "title": '<script>alert("title")</script>',
            "body": '<b onclick="bad()">Description</b>', "author": "<img>", "created_at": 1800000000,
            "comments": [{"number": 1, "body": "<iframe>comment</iframe>", "author": "&reader"}],
            "next_after": 1, "comment_count": 1,
        }
        self.ctx = {"slug": "paper", "username": "writer", "role": "writer", "permission": "contributor",
                    "csrf": 'csrf<tag>"', "issue": self.record, "issues": [self.record], "next_before": 7}

    def test_shared_shell_issue_links_and_html_escaping(self):
        listing = forge_ui.render("issues", self.ctx)
        detail = forge_ui.render("issue", self.ctx)
        for page in (listing, detail):
            self.assertNotIn("<script>", page)
            self.assertNotIn("<img>", page)
            self.assertIn("&lt;script&gt;", page)
            self.assertIn('href="/r/paper/issues"', page)
            self.assertIn('name="csrf" value="csrf&lt;tag&gt;&quot;"', page)
        self.assertNotIn('<b onclick="bad()">', detail)
        self.assertNotIn("<iframe>", detail)
        self.assertIn("&lt;iframe&gt;comment&lt;/iframe&gt;", detail)
        self.assertIn("&amp;reader", detail)
        self.assertIn("/r/paper/issues/7", Markup(listing).hrefs)
        self.assertIn("/r/paper/issues?before=7", Markup(listing).hrefs)
        self.assertIn("/r/paper/issues/7?after=1#issue-comments-title", Markup(detail).hrefs)

    def test_open_closed_form_matrix(self):
        contributor = self.ctx
        viewer = {**self.ctx, "permission": "viewer"}
        listing = Markup(forge_ui.render("issues", contributor))
        self.assertIn("/issues/create", listing.forms)
        self.assertNotIn("/issues/create", Markup(forge_ui.render("issues", viewer)).forms)
        detail = Markup(forge_ui.render("issue", contributor))
        self.assertIn("/issues/comment", detail.forms)
        self.assertIn("/issues/close", detail.forms)
        self.assertNotIn("/issues/reopen", detail.forms)
        viewer_open = Markup(forge_ui.render("issue", viewer))
        self.assertIn("/issues/comment", viewer_open.forms)
        self.assertNotIn("/issues/close", viewer_open.forms)
        closed = {**self.record, "status": "closed", "closed_by": "<owner>", "closed_at": 1800000001}
        owner_closed = forge_ui.render("issue", {**self.ctx, "permission": "owner", "issue": closed})
        self.assertIn("/issues/reopen", Markup(owner_closed).forms)
        self.assertNotIn("/issues/comment", Markup(owner_closed).forms)
        self.assertIn("&lt;owner&gt;", owner_closed)
        viewer_closed = Markup(forge_ui.render("issue", {**viewer, "issue": closed}))
        self.assertTrue(all(not path.startswith("/issues/") for path in viewer_closed.forms))


if __name__ == "__main__":
    unittest.main()
