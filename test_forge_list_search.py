"""Shared private HTTP list search over the pilot collaboration stores."""
from contextlib import nullcontext
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
from urllib.parse import urlencode

import forge_auth as auth
import forge_discussion_routes as discussion_routes
from forge_discussions import DiscussionStore
import forge_git
import forge_issue_routes as issue_routes
from forge_issues import IssueStore
from forge_list_search import Query, excerpt
from forge_pr import PRStore
from forge_server import list_arguments
import forge_pull_routes as pull_routes


PASSWORD = "disposable list search fixture"


def record(number, *, title="", body="", author="writer", status="open", comments=0, **extra):
    return dict(number=number, title=title, body=body, author=author,
                status=status, comment_count=comments, **extra)


def numbers(rows):
    return [row["number"] for row in rows]


class QueryTests(unittest.TestCase):
    def test_visible_excerpt_keeps_match_without_surrounding_markup(self):
        text = "Я" * 250 + "\nİ Пример <текст>\n\n| Status |"
        selected, (start, end) = excerpt(text, "пример")
        self.assertEqual(selected, "…İ Пример <текст>…")
        self.assertEqual(selected[start:end], "Пример")
        selected, span = excerpt("İ " + "ж" * 777, "ж" * 200)
        self.assertEqual(selected, "…" + "ж" * 160 + "…")
        self.assertEqual(span, (1, 161))

    def test_literal_words_phrases_and_last_operator(self):
        rows = [
            record(1, title="РАСЧЁТ is:closed", body="Одна точная ФРАЗА в теле"),
            record(2, title="расчёт", body="точная фраза", author="another", status="closed"),
            record(3, title='Кавычка "незакрытая', body="Пустой author: и неизвестный is:merged"),
        ]
        raw = '  РАСЧЁТ  "точная ФРАЗА" is:closed is:open author:another author:@me  '
        matches, search = Query("issues", raw, "").page(rows, "writer", None)
        self.assertEqual(numbers(matches), [1])
        self.assertEqual(search["q"], raw.strip(" "))
        self.assertEqual((search["sort"], search["state"], search["mine"]), ("newest", "open", True))
        self.assertEqual(search["counts"], {"all": 1, "open": 1, "closed": 0})
        keep = 'РАСЧЁТ "точная ФРАЗА" author:another author:@me'
        self.assertEqual(search["state_q"], {
            "all": keep, "open": keep + " is:open", "closed": keep + " is:closed",
        })
        self.assertEqual(search["mine_q"], 'РАСЧЁТ "точная ФРАЗА" is:closed is:open')

        for query, expected in [('"is:closed"', [1]), ('"точная  фраза"', []), ("#2 #1", []),
                                ("#2 #2", [2]), ("author: is:merged", [3]),
                                ('"незакрытая неизвестный', [3]), ("Author:writer", [])]:
            with self.subTest(query=query):
                matches, state = Query("issues", query).page(rows, "writer", None)
                self.assertEqual(numbers(matches), expected)
                self.assertEqual(state["state"], "all")
        _, state = Query("issues", "author:another").page(rows, "writer", None)
        self.assertFalse(state["mine"])
        self.assertEqual(state["mine_q"], "author:@me")
        _, state = Query("issues", "расчёт is:open").page(rows, "writer", None)
        self.assertEqual(state["counts"], {"all": 2, "open": 1, "closed": 1})

    def test_text_fields_numeric_bounds_and_literal_operators(self):
        rows = [
            record(1, title="ALPHA", body="Beta", comments=1),
            record(2, title="ALPHA BETA", body="Elsewhere", comments=2),
            record(3, title="in:TITLE comments:>1 comments:2147483648", comments=0),
            record(4, title="Alpha", body="ALPHA BETA", comments=3),
        ]
        cases = [
            ("alpha beta", [4, 2, 1]),
            ('in:title "alpha beta"', [2]),
            ('in:title in:body "alpha beta"', [4]),
            ('in:title "alpha beta" in:invalid', []),
            ("in:TITLE", [3]),
            ('"comments:>1"', [3]),
            ("comments:2147483648", [3]),
            ("comments:0000000000", [3]),
            ("comments:>0 comments:<=0000000002", [2, 1]),
            ("comments:>=1 comments:<3 comments:2", [2]),
            ("comments:>=2147483647", []),
        ]
        comment_rows = Mock(side_effect=AssertionError("a count or text-field filter requested comments"))
        for query, expected in cases:
            with self.subTest(query=query):
                matches, search = Query("issues", query).page(rows, "writer", None, comments=comment_rows)
                self.assertEqual(numbers(matches), expected)
                self.assertEqual(search["comment_hits"], {})
        comment_rows.assert_not_called()

    def test_exclusion_predicates_and_literal_minuses(self):
        rows = [
            record(1, author="writer", comments=0, source="Feature/One", target="main"),
            record(2, author="owner", comments=2, source="feature/two", target="main"),
            record(3, author="agent:AbCdEfGhIjKlMnOpQrStUv", comments=3,
                   source="Feature/One", target="release"),
            record(4, author="reader", comments=1, source="hotfix", target="release",
                   title="-ordinary -exact phrase -is:answered -in:comments --#4 "
                         "-#2147483648 -comments:2147483648 -comments:00000000000 "
                         "-comments: -author: -#4 -head: -commenter:"),
        ]
        cases = [
            ("-author:@me -author:OwNeR", [4, 3]),
            ("-author:agent:AbCdEfGhIjKlMnOpQrStUv", [4, 2, 1]),
            ("-head:Feature/One -base:release", [2]),
            ("-head:feature/One", [4, 3, 2, 1]),
            ("head:Feature/One -head:Feature/One", []),
            ("-#2 -#3 -#2", [4, 1]),
            ("-comments:>=0000000002 -comments:0", [4]),
            ("-comments:<1 -comments:>2", [4, 2]),
            ("-comments:<=2", [3]),
            ("-comments:2147483647", [4, 3, 2, 1]),
            ('-ordinary -"exact phrase" -is:answered -in:comments --#4', [4]),
            ('"-#4" -#2147483648 -comments:2147483648 -comments:00000000000', [4]),
            ("-comments: -author: -head: -commenter:", [4]),
        ]
        comment_rows = Mock(side_effect=AssertionError("a non-commenter exclusion requested comments"))
        for q, expected in cases:
            with self.subTest(q=q):
                matches, search = Query("pulls", q).page(rows, "writer", None, comments=comment_rows)
                self.assertEqual(numbers(matches), expected)
                self.assertEqual(search["comment_hits"], {})
        q = "-base:main -head:fix -is:merged"
        matches, search = Query("issues", q).page([record(1, title=q), record(2)], "writer", None)
        self.assertEqual(numbers(matches), [1])
        self.assertEqual(search["state_q"]["all"], q)
        comment_rows.assert_not_called()

    def test_excluded_states_rewrite_tab_and_mine_queries(self):
        rows = [
            record(1, title="marker"),
            record(2, title="marker", status="closed"),
            record(3, title="marker", author="owner", status="merged"),
            record(4, title="marker", author="reader"),
        ]
        q = '"marker" -is:open is:closed -author:owner author:@me -#4'
        matches, search = Query("pulls", q).page(rows, "writer", None)
        self.assertEqual(numbers(matches), [2])
        self.assertEqual(search["state"], "")
        self.assertEqual(search["counts"], {"all": 2, "open": 1, "closed": 1, "merged": 0})
        base = '"marker" -author:owner author:@me -#4'
        self.assertEqual(search["state_q"], {
            "all": base, "open": base + " is:open", "closed": base + " is:closed",
            "merged": base + " is:merged",
        })
        self.assertFalse(search["mine"])
        self.assertEqual(search["mine_q"], '"marker" -is:open is:closed -#4 author:@me')
        for q, expected in (("-is:open -is:closed", [3]), ("-is:open is:open", [])):
            with self.subTest(q=q):
                matches, search = Query("pulls", q).page(rows, "writer", None)
                self.assertEqual(numbers(matches), expected)
                self.assertEqual(search["state"], "")
                self.assertEqual(search["counts"], {"all": 4, "open": 2, "closed": 1, "merged": 1})

    def test_query_and_rewrite_budgets(self):
        for q in ("я" * 257, " ".join(["x"] * 25), "line\nbreak", "tab\tseparator", "bad\u202eformat"):
            with self.subTest(q=q), self.assertRaises(ValueError):
                Query("issues", q)
        with self.assertRaises(ValueError):
            Query("issues", "", "comments DESC")
        for q in ("я" * 256, " ".join(["x"] * 24)):
            with self.subTest(q=q):
                _, state = Query("issues", q).page([], "writer", None)
                self.assertEqual(state["state_q"]["all"], q)
                self.assertIsNone(state["state_q"]["open"])
                self.assertIsNone(state["mine_q"])
        q = " ".join(["-is:open", "-author:writer"] + ["x"] * 22)
        _, state = Query("issues", q).page([], "writer", None)
        self.assertEqual(len(state["state_q"]["closed"].split()), 24)
        self.assertEqual(len(state["mine_q"].split()), 24)
        with self.assertRaises(ValueError):
            Query("issues", q + " -#2")

    def test_sort_cursor_backward_pages_and_missing_cursors(self):
        rows = [record(i, comments=i % 3) for i in range(1, 48) if i != 25]
        keys = {
            "newest": lambda row: (-row["number"],),
            "oldest": lambda row: (row["number"],),
            "comments": lambda row: (-row["comment_count"], -row["number"]),
            "fewest": lambda row: (row["comment_count"], -row["number"]),
        }
        for sort, key in keys.items():
            with self.subTest(sort=sort):
                lookup = Query("pulls", "", sort)
                expected = numbers(sorted(rows, key=key))
                first, state = lookup.page(rows, "writer", None)
                self.assertFalse(state["has_previous"])
                self.assertEqual(state["next_before"], expected[19])
                self.assertEqual(numbers(first), expected[:20])
                second, state = lookup.page(rows, "writer", state["next_before"])
                self.assertTrue(state["has_previous"])
                self.assertIsNone(state["prev_before"])
                self.assertEqual(numbers(second), expected[20:40])
                last, state = lookup.page(rows, "writer", state["next_before"])
                self.assertTrue(state["has_previous"])
                self.assertEqual(state["prev_before"], expected[19])
                self.assertIsNone(state["next_before"])
                self.assertEqual(numbers(last), expected[40:])

                missing, state = lookup.page(rows, "writer", 25)
                self.assertTrue(state["has_previous"])
                if sort == "newest":
                    self.assertEqual(numbers(missing), list(range(24, 4, -1)))
                    self.assertEqual(state["prev_before"], 46)
                else:
                    self.assertEqual(missing, [])
                    self.assertIsNone(state["prev_before"])
                    self.assertIsNone(state["next_before"])


class Handler:
    def __init__(self, server):
        self.server = server

    def page(self, view, session, **context):
        return view, context


class HTTPListTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv-search-lists-"))).resolve()
        auth_store = auth.Store(self.root / "auth")
        auth_store.bootstrap("owner", PASSWORD)
        auth_store.add_user("writer", PASSWORD, "writer")
        auth_store.add_user("outsider", PASSWORD, "reader")
        for slug in ("paper", "private"):
            auth_store.register_repo(slug)
            forge_git.create(self.root, slug)
        auth_store.grant("paper", "writer", "contributor")
        auth_store.grant("private", "outsider", "viewer")
        self.owner = auth_store.login("owner", PASSWORD)
        self.writer = auth_store.login("writer", PASSWORD)
        self.outsider = auth_store.login("outsider", PASSWORD)
        self.svc = SimpleNamespace(root=self.root, store=auth_store, issues=IssueStore(auth_store),
                                   pull=PRStore(auth_store), discussions=DiscussionStore(auth_store),
                                   discussions_enabled=True, transaction=lambda *_, **__: nullcontext())
        self.handler = Handler(self.svc)

    def get(self, adapter, endpoint, query):
        return adapter.get(self.handler, adapter.ROUTE.fullmatch(endpoint), query,
                           ("writer", "writer", self.writer[1]), self.writer[0])

    def test_list_contexts_and_legacy_keys_without_mcp_changes(self):
        issue = self.svc.issues.create("paper", actor=self.writer, title="Проверить РАСЧЁТ", body="- [ ] работа")
        self.svc.issues.create("paper", actor=self.owner, title="Owner only", body="")
        view, ctx = self.get(issue_routes, "/r/paper/issues", {"q": "расчёт author:@me", "sort": "oldest"})
        self.assertEqual(view, "issues")
        self.assertEqual(numbers(ctx["issues"]), [issue["number"]])
        self.assertEqual(ctx["issues"][0]["body"], "- [ ] работа")
        self.assertEqual(ctx["counts"], {"open": 2, "closed": 0})
        self.assertEqual(ctx["list_search"]["counts"], {"all": 1, "open": 1, "closed": 0})

        def pull(source):
            return self.svc.pull.open("paper", actor=self.writer, title="Pull " + source,
                                      body="- [x] change", source=source, target="main",
                                      source_oid="a" * 40, target_oid="b" * 40)

        pending = pull("Feature/One")
        self.svc.pull.comment("paper", pending["number"], "note", actor=self.owner)
        closed = pull("feature/closed")
        self.svc.pull.close("paper", closed["number"], actor=self.owner)
        merged = pull("feature/merged")
        # Use the actual stored merged state without invoking a Git publication.
        with self.svc.store._connection(write=True) as conn:
            conn.execute("""UPDATE pull_requests SET status='merged',merged_oid=source_oid,merged_by='owner'
                            WHERE slug='paper' AND number=?""", (merged["number"],))
        _, ctx = self.get(pull_routes, "/r/paper/pulls", {"q": "head:Feature/One base:main", "sort": "comments"})
        self.assertEqual(numbers(ctx["pulls"]), [pending["number"]])
        self.assertEqual(ctx["pulls"][0]["description"], "- [x] change")
        self.assertEqual(ctx["pulls"][0]["comment_count"], 1)
        _, ctx = self.get(pull_routes, "/r/paper/pulls", {"q": "is:closed"})
        self.assertEqual(numbers(ctx["pulls"]), [closed["number"]])
        self.assertEqual(ctx["list_search"]["counts"], {"all": 3, "open": 1, "closed": 1, "merged": 1})
        for q in ("head:feature/One", "head:Feature/One head:feature/closed", "base:Main"):
            _, ctx = self.get(pull_routes, "/r/paper/pulls", {"q": q})
            self.assertEqual(ctx["pulls"], [])

        self.assertNotIn("list_search", self.svc.issues.list("paper", self.writer[0]))
        self.assertNotIn("list_search", self.svc.pull.list("paper", self.writer[0]))
        for adapter, endpoint in ((issue_routes, "/r/paper/issues/1"),
                                  (pull_routes, "/r/paper/pulls/1"),
                                  (discussion_routes, "/r/paper/discussions/1"),
                                  (discussion_routes, "/r/paper/discussions/audit")):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                self.get(adapter, endpoint, {"sort": "newest", "q": "secret"})

    def test_issue_comment_hits_paginate_and_decode_form_comparisons(self):
        issues = self.svc.issues
        long_body = "\u0416" * 170 + " ALPHA beta"
        for number in range(1, 22):
            row = issues.create("paper", actor=self.writer, title=f"Issue {number}", body="parent marker")
            self.assertEqual(row["number"], number)
            if number == 1:
                for _ in range(20):
                    issues.comment("paper", number, "Unrelated note", actor=self.writer)
            issues.comment("paper", number, long_body if number == 1 else "Alpha BETA", actor=self.writer)
        split = issues.create("paper", actor=self.writer, title="Split issue", body="parent marker")["number"]
        issues.comment("paper", split, "alpha alone", actor=self.writer)
        issues.comment("paper", split, "beta alone", actor=self.writer)
        other = issues.create("paper", actor=self.writer, title="Other author", body="parent marker")["number"]
        issues.comment("paper", other, "Alpha BETA", actor=self.owner)
        issues.comment("paper", other, "alpha alone", actor=self.writer)

        endpoint = "/r/paper/issues"
        url_query = urlencode({"q": "alpha beta in:comments commenter:owner commenter:@me comments:>0"})
        self.assertIn("%3E0", url_query)
        query = list_arguments(url_query, 3)
        self.assertIn("comments:>0", query["q"])
        _, ctx = self.get(issue_routes, endpoint, query)
        self.assertEqual(numbers(ctx["issues"]), list(range(21, 1, -1)))
        state = ctx["list_search"]
        self.assertEqual(state["counts"], {"all": 21, "open": 21, "closed": 0})
        self.assertEqual(state["comment_hits"], {n: (1, "writer", "Alpha BETA") for n in range(2, 22)})
        _, ctx = self.get(issue_routes, endpoint, {**query, "before": str(state["next_before"])})
        self.assertEqual(numbers(ctx["issues"]), [1])
        self.assertEqual(ctx["list_search"]["comment_hits"], {1: (21, "writer", "\u2026" + long_body[-160:])})
        a, b = ctx["list_search"]["comment_marks"][1]
        self.assertEqual(ctx["list_search"]["comment_hits"][1][2][a:b].lower(), "alpha")
        self.assertEqual(issues.detail("paper", 1, self.writer[0], after=20)["comments"][0]["number"], 21)
        url_query = urlencode({"q": "-comments:>=2 -#21"})
        self.assertIn("%3E%3D2", url_query)
        _, ctx = self.get(issue_routes, endpoint, list_arguments(url_query, 3))
        self.assertEqual(numbers(ctx["issues"]), list(range(20, 1, -1)))
        self.assertEqual(ctx["list_search"]["comment_hits"], {})
        # Quoted operators stay literal text, even when in:comments is active.
        _, ctx = self.get(issue_routes, endpoint, {"q": 'in:comments "commenter:@me"'})
        self.assertEqual(ctx["issues"], [])

    def test_pull_commenter_is_independent_of_default_parent_text(self):
        pull = self.svc.pull
        number = pull.open("paper", actor=self.writer, title="Review tests", body="Parent BODY",
                           source="feature/comments", target="main",
                           source_oid="a" * 40, target_oid="b" * 40)["number"]
        pull.comment("paper", number, "Alpha only", actor=self.writer)
        pull.comment("paper", number, "ALPHA BETA", actor=self.owner)
        endpoint = "/r/paper/pulls"
        for q, matches, hit in [
            ("commenter:WRITER body", [number], {number: (1, "writer", "Alpha only")}),
            ("commenter:@me alpha", [], {}),
            ("in:comments commenter:@me alpha beta", [], {}),
            ("in:comments commenter:owner alpha beta", [number], {number: (2, "owner", "ALPHA BETA")}),
            ("in:comments", [number], {number: (1, "writer", "Alpha only")}),
            ("comments:2", [number], {}),
            ("-commenter:absent", [number], {}),
            ("-commenter:@me -commenter:absent", [], {}),
            ("-commenter:OWNER", [], {}),
            ("in:comments commenter:@me -commenter:owner alpha", [], {}),
            ("in:comments commenter:owner -commenter:@me alpha beta", [], {}),
            ("in:comments commenter:owner -commenter:absent alpha beta",
             [number], {number: (2, "owner", "ALPHA BETA")}),
        ]:
            with self.subTest(q=q):
                _, ctx = self.get(pull_routes, endpoint, {"q": q})
                self.assertEqual(numbers(ctx["pulls"]), matches)
                self.assertEqual(ctx["list_search"]["comment_hits"], hit)

    def test_discussion_comment_matches_skip_hidden_text_but_count_tombstones(self):
        discussions = self.svc.discussions
        category = discussions.create_category("paper", actor=self.owner, name="Reply search", kind="qa")["number"]
        topic = discussions.create_topic("paper", actor=self.writer, category_number=category,
                                         title="Visible topic", body="Parent")["number"]
        hidden = discussions.create_topic("paper", actor=self.writer, category_number=category,
                                          title="Hidden topic", body="Parent")["number"]
        discussions.reply("paper", topic, "alpha beta hidden", actor=self.writer)
        discussions.reply("paper", topic, "alpha beta visible", actor=self.owner)
        discussions.reply("paper", topic, "Writer only alpha", actor=self.writer)
        discussions.hide_reply("paper", topic, 1, actor=self.owner)
        discussions.reply("paper", hidden, "alpha beta hidden topic", actor=self.writer)
        discussions.hide_topic("paper", hidden, actor=self.owner)

        endpoint = "/r/paper/discussions"
        for q, matches, hit in [
            ("comments:3", [topic], {}),
            ("in:comments comments:>=3 alpha beta", [topic], {topic: (2, "owner", "alpha beta visible")}),
            ("in:comments commenter:@me alpha beta", [], {}),
            ("in:comments hidden", [], {}),
            ("commenter:@me", [topic], {topic: (3, "writer", "Writer only alpha")}),
        ]:
            with self.subTest(q=q):
                _, ctx = self.get(discussion_routes, endpoint, {"q": q})
                self.assertEqual(numbers(ctx["items"]), matches)
                self.assertEqual(ctx["list_search"]["comment_hits"], hit)
                if matches:
                    self.assertEqual(ctx["items"][0]["reply_count"], 3)
        discussions.hide_reply("paper", topic, 3, actor=self.owner)
        for q, matches, hit in [
            ("-commenter:@me -comments:>3", [topic], {}),
            ("in:comments alpha -commenter:@me", [topic], {topic: (2, "owner", "alpha beta visible")}),
            ("-commenter:@me -commenter:owner", [], {}),
            ("-commenter:@me -comments:3", [], {}),
        ]:
            with self.subTest(q=q):
                _, ctx = self.get(discussion_routes, endpoint, {"q": q})
                self.assertEqual(numbers(ctx["items"]), matches)
                self.assertEqual(ctx["list_search"]["comment_hits"], hit)
                self.assertEqual(bool(ctx["list_search"]["comment_marks"]), bool(hit))
        self.svc.store.grant("paper", "writer", "none")
        with self.assertRaises(FileNotFoundError):
            discussions.browser_list("paper", self.writer[0], q="-commenter:@me")

    def test_discussion_facets_and_hidden_content_under_browser_acl(self):
        discussions = self.svc.discussions
        qa = discussions.create_category("paper", actor=self.owner, name="Q&A", kind="qa")["number"]
        general = discussions.create_category("paper", actor=self.owner, name="General", kind="discussion")["number"]

        def topic(category, title):
            return discussions.create_topic("paper", actor=self.writer, category_number=category,
                                            title=title, body="private fixture words")["number"]

        answered = topic(qa, "Answered")
        reply = discussions.reply("paper", answered, "answer", actor=self.owner)["number"]
        discussions.set_answer("paper", answered, actor=self.owner, reply_number=reply)
        discussions.set_locked("paper", answered, actor=self.owner, locked=True)
        unanswered = topic(qa, "Unanswered")
        normal = topic(general, "General topic")
        hidden = topic(qa, "Hidden secret")
        discussions.hide_topic("paper", hidden, actor=self.owner)

        endpoint = "/r/paper/discussions"
        _, plain = self.get(discussion_routes, endpoint, {"q": "", "sort": ""})
        self.assertEqual(numbers(plain["items"]), [hidden, normal, unanswered, answered])
        placeholder = plain["items"][0]
        self.assertTrue(placeholder["hidden"])
        self.assertEqual((placeholder["title"], placeholder["body"], placeholder["author"]), (None, None, None))
        self.assertEqual(plain["list_search"]["counts"], {"all": 4, "answered": 1, "unanswered": 1, "locked": 1})
        _, category_only = self.get(discussion_routes, endpoint, {"category": str(qa)})
        self.assertEqual(numbers(category_only["items"]), [unanswered, answered])
        _, ctx = self.get(discussion_routes, endpoint, {"category": str(qa), "q": "is:unanswered"})
        self.assertEqual(numbers(ctx["items"]), [unanswered])
        self.assertEqual(ctx["selected_category"], qa)
        self.assertEqual(ctx["items"][0]["body"], "private fixture words")
        self.assertEqual(ctx["list_search"]["counts"], {"all": 2, "answered": 1, "unanswered": 1, "locked": 1})
        for q, expected in (("-is:answered -is:unanswered", [normal]),
                            ("is:answered -is:locked", []), ("-is:locked", [normal, unanswered])):
            with self.subTest(q=q):
                _, ctx = self.get(discussion_routes, endpoint, {"q": q})
                self.assertEqual(numbers(ctx["items"]), expected)
                self.assertEqual(ctx["list_search"]["state"], "")
                self.assertEqual(ctx["list_search"]["counts"], {
                    "all": 3, "answered": 1, "unanswered": 1, "locked": 1,
                })
        for q in (f"#{hidden}", "secret", "author:@me"):
            _, ctx = self.get(discussion_routes, endpoint, {"q": q, "sort": "fewest"})
            self.assertNotIn(hidden, numbers(ctx["items"]))
        self.assertNotIn("list_search", discussions.list("paper", self.writer[0]))
        for store in (self.svc.issues, self.svc.pull, discussions):
            with self.subTest(store=type(store).__name__), self.assertRaises(FileNotFoundError):
                store.browser_list("paper", self.outsider[0], q="author:@me")


if __name__ == "__main__":
    unittest.main()
