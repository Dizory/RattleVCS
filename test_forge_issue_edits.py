"""Edits use the same permission checks and Markdown parser as the visible issue."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import forge_auth as auth
from forge_comment_markdown import task_progress, toggle_task
from forge_issues import IssueChanged, IssueStore, revision
from forge_ui import render


class Checklist(unittest.TestCase):
    def test_selected_marker_only_in_rendered_lists(self):
        text = (
            "Text [ ] and `- [ ]`\r\n\r\n"
            "```md\r\n- [ ] example\r\n```\r\n\r\n"
            "- [ ] Parent with [ ] literal\r\n  - [x] Child\r\n\r\n"
            "  > 1. [ ] Nested quote\r\n\r\n"
            "      - [x] indented code\r\n\r\n"
            "> + [X] Задача\r\n\r\n"
            "| A | B |\r\n|---|---|\r\n| - [ ] | [x] |\r\n\r\n"
            "1) [ ] Last"
        )
        self.assertEqual(task_progress(text), (2, 5))
        for index, (old, new) in enumerate((
            ("[ ] Parent", "[x] Parent"), ("[x] Child", "[ ] Child"),
            ("[ ] Nested", "[x] Nested"), ("[X] Задача", "[ ] Задача"), ("[ ] Last", "[x] Last"),
        ), 1):
            self.assertEqual(toggle_task(text, "fixture", index), text.replace(old, new))
        for invalid in (False, None, "1", 0, -1, 6, 100000):
            with self.assertRaises(ValueError):
                toggle_task(text, "fixture", invalid)

    def test_repeated_text_distinguishes_line_and_preserves_surrounding_whitespace(self):
        text = "\n\n- [ ] Повтор\n- [ ] Повтор\n\n> - [ ] Повтор\n"
        self.assertEqual(toggle_task(text, "fixture", 2),
                         "\n\n- [ ] Повтор\n- [x] Повтор\n\n> - [ ] Повтор\n")
        for empty in ("plain [ ]", "```\n- [x] text\n```", "    - [ ] preformatted", "\n" * 2049 + "- [ ] item"):
            with self.assertRaises(ValueError):
                toggle_task(empty, "fixture", 1)


class IssueEdits(unittest.TestCase):
    def setUp(self):
        kdf = patch.object(auth, "_KDF_ITERATIONS", 1200)
        kdf.start()
        self.addCleanup(kdf.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        s = self.store = auth.Store(Path(temp.name) / "auth")
        password = "temporary checklist exercise only"
        s.bootstrap("owner", password)
        s.register_repo("paper")
        self.owner = s.login("owner", password)
        for name, role in (("writer", "writer"), ("another", "writer"), ("reader", "reader")):
            s.add_user(name, password, role)
            s.grant("paper", name, "contributor")
            setattr(self, name, s.login(name, password))
        self.issues = IssueStore(s)
        self.row = self.issues.create("paper", actor=self.writer, title="Original", body="- [ ] Item\n- [x] Next")
        self.start = revision(self.row)

    def current(self):
        return self.issues.detail("paper", 1, self.owner[0])

    def test_owner_and_current_author_only(self):
        for other in (self.reader, self.another, (self.writer[0], self.reader[1])):
            with self.assertRaises(auth.ActorDenied):
                self.issues.revise("paper", 1, actor=other, expected=self.start, task=1)
        self.store.grant("paper", "writer", "viewer")
        with self.assertRaises(auth.ActorDenied):
            self.issues.revise("paper", 1, actor=self.writer, expected=self.start, title="Draft", body="")
        self.assertEqual(revision(self.current()), self.start)
        updated = self.issues.revise("paper", 1, actor=self.owner, expected=self.start, task=1)
        self.assertEqual(updated["author"], "writer")
        self.assertEqual(updated["body"], "- [x] Item\n- [x] Next")
        with self.assertRaises(IssueChanged):
            self.issues.revise("paper", 1, actor=self.owner, expected=self.start, task=1)
        self.assertEqual(revision(self.current()), revision(updated))

    def test_comments_preserved_and_closed_issues_reject_edits(self):
        self.issues.comment("paper", 1, "Existing reply", actor=self.reader)
        updated = self.issues.revise("paper", 1, actor=self.writer, expected=self.start, title="Edited", body="")
        self.assertEqual((updated["number"], updated["author"], updated["comment_count"]), (1, "writer", 1))
        self.assertEqual(self.current()["comments"][0]["body"], "Existing reply")
        self.issues.close("paper", 1, actor=self.owner)
        with self.assertRaises(IssueChanged):
            self.issues.revise("paper", 1, actor=self.writer, expected=revision(updated), title="Late", body="")
        self.assertEqual(self.current()["title"], "Edited")

    def test_limits_and_different_records(self):
        for fields in ({"title": "", "body": "ok"}, {"title": "a" * 121, "body": ""},
                       {"title": "T", "body": "x" * 1001}, {"task": 3},
                       {"task": 1, "body": "another"}, {"task": 1, "title": "another"}):
            with self.assertRaises(ValueError):
                self.issues.revise("paper", 1, actor=self.writer, expected=self.start, **fields)
        other = self.issues.create("paper", actor=self.writer, title=self.row["title"], body=self.row["body"])
        self.assertNotEqual(self.start, revision(other))
        with self.assertRaises(IssueChanged):
            self.issues.revise("paper", 2, actor=self.writer, expected=self.start, task=1)
        self.assertEqual(revision(self.current()), self.start)

    def test_two_writers_from_same_page_only_one_change(self):
        gate = threading.Barrier(2)

        def save(actor, fields):
            gate.wait(timeout=5)
            try:
                self.issues.revise("paper", 1, actor=actor, expected=self.start, **fields)
                return "saved"
            except IssueChanged:
                return "stale"

        with ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(save, self.writer, {"title": "Winner", "body": "New"})
            b = pool.submit(save, self.owner, {"task": 2})
            self.assertCountEqual([a.result(timeout=10), b.result(timeout=10)], ["saved", "stale"])
        current = self.current()
        self.assertIn((current["title"], current["body"]), [
            ("Winner", "New"), ("Original", "- [ ] Item\n- [ ] Next")])

    def test_empty_or_private_draft_remains_inert(self):
        draft = "draft </textarea><img src=x>"
        html = render("issue_changed", {"username": "writer", "role": "writer", "slug": "paper",
                      "issue_number": 1, "draft_title": "Title", "draft_body": draft, "csrf": "synthetic"})
        self.assertIn("draft &lt;/textarea&gt;&lt;img src=x&gt;", html)
        self.assertNotIn("<img src=x>", html)
        self.assertNotIn('action="/issues/edit"', html)
        self.assertIn('href="/r/paper/issues/1"', html)
