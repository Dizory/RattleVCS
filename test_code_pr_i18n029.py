"""Complete catalogue and individual view contracts, including negative permissions."""
import ast
from email.message import Message
from html.parser import HTMLParser
from pathlib import Path
import re
import unittest
from urllib.parse import parse_qs, urlsplit

import forge_i18n as locale
from forge_ui import render
from forge_ui_i18n_notes import _KNOWN_MESSAGES

HERE = Path(__file__).resolve().parent
CYRILLIC = re.compile("[А-Яа-яЁё]")
SOURCE, TARGET, OLD = (char * 40 for char in "abc")
BASE = {
    "slug": "synthetic", "username": "operator", "role": "owner", "permission": "owner",
    "csrf": "generated&placeholder", "repo_search_enabled": True,
    "clone_url": "https://forge.example.invalid/git/synthetic.git",
}
PULL = {"id": 36, "state": "open", "source_oid": SOURCE, "target_oid": TARGET,
        "source": "feature/example", "target": "main", "title": "Synthetic change",
        "author": "operator", "description": 'Note <img src="local-invalid">'}
LARGE = {
    **BASE, "large_mode_enabled": True, "large_delta_enabled": True, "large_thin_enabled": True,
    "large_branches_enabled": True, "large_downloads_enabled": True, "large_pr_enabled": True,
    "large_history_extended": True, "import_512_enabled": True, "large_tags_enabled": True,
    "branch": "feature/example", "branch_heads": {"feature/example": SOURCE, "main": TARGET}, "tip": SOURCE,
}


class Markup(HTMLParser):
    def __init__(self, value):
        super().__init__()
        self.tags = []
        self.feed(value)

    def handle_starttag(self, name, attrs):
        self.tags.append((name, dict(attrs)))

    def first(self, key):
        return next(fields for _, fields in self.tags if fields.get("id") == key)


def render_in(lang, view, values):
    with locale.request(Message(), active=True, default=lang, path="/r/synthetic"):
        return render(view, values)


def assert_english(test, result):
    test.assertIn('<html lang="en">', result)
    test.assertNotIn("data-ui-partial", result)
    test.assertIsNone(CYRILLIC.search(result.replace("Русский", "")))


class CodePRLocales(unittest.TestCase):
    def test_exact_component_key_parity_and_usage(self):
        catalogs, slots = locale.catalogs()
        live = {"code.limits_profile_standard", "code.limits_profile_extended"}
        live |= {key for key in _KNOWN_MESSAGES.values() if key.startswith(("code.", "pull."))}
        for src in ("forge_ui.py", "forge_large_ui.py"):
            root = ast.parse((HERE / src).read_text())
            live |= {node.value for node in ast.walk(root) if isinstance(node, ast.Constant)
                     and isinstance(node.value, str) and re.fullmatch(r"(?:code|pull)\.[a-z][a-z0-9_]*", node.value)
                     and node.value != "code.limits_profile_"}
        self.assertGreater(len(live), 280)
        for lang, catalog in catalogs.items():
            self.assertEqual(live, {k for k in catalog if k.startswith(("code.", "pull."))}, lang)
        self.assertEqual(slots["code.limits_closure"], {"objects", "size"})
        self.assertEqual(slots["code.limits_outbound"], {"cap"})
        self.assertEqual(slots["code.limits_push_incoming"], {"objects"})

    def test_regular_code_and_lfs_source_states(self):
        pin = {"branch":"feature/example", "branches":["main","feature/example"],
               "commits":[{"oid":SOURCE,"subject":"first"}], "path":"", "kind":"tree",
               "entries":[{"kind":"blob", "path":"<svg>",
                           "name":"<svg>"}], "entries_omitted":True}
        empty = render_in("en", "repo", {**BASE, "snap": {"branches":[]}, "tags":[]})
        assert_english(self, empty)
        self.assertIn("No branches yet", empty)
        self.assertIn("Import an existing branch", empty)
        for overrides in ({}, {"binary":True,"path":"model.bin","kind":"blob"},
                          {"text":"<svg><tag>Hi</tag></svg>", "path":"src/Test.cs","kind":"blob"},
                          {"preview_limited":True,"path":"heavy.bin","kind":"blob"},
                          {"text":"version https://git-lfs.github.com/spec/v1\noid sha256:" + "f"*64+"\nsize 7000\n",
                           "path":"piece.step","kind":"blob"}):
            ctx = {**BASE, "snap":{**pin, **overrides}, "tags":[("v1",SOURCE)],
                   "readme":{"kind":"text", "path":"README.md","text":"# Example\n<svg>"},
                   "lfs_enabled":True, "source_archive":True, "named_branches":True}
            page = render_in("en", "repo", ctx)
            assert_english(self, page)
            markup = Markup(page)
            self.assertNotIn("<tag>", page)
            self.assertNotIn("<svg><tag>", page)
            query = parse_qs(urlsplit(markup.first("source-archive-link")["href"]).query)
            self.assertEqual(query, {"branch":["feature/example"], "oid":[SOURCE]})
            if overrides.get("path")=="piece.step":
                self.assertIn("Git LFS pointer", page)
            for ident in ("clone-url","branch","files-title"):
                markup.first(ident)
        self.assertIn("Веток пока нет", render_in("ru", "repo", {**BASE,"snap":{"branches":[]}}))

    def test_large_code_snapshot_readonly_views_are_identical_targets(self):
        for section, path in (("tree", ()), ("file",("src","post.cs")), ("history",())):
            snapshot = {"tip": SOURCE,"branch":"feature/example","section":section,"path":path,
                        "entries":[{"name":"a.cs","kind":"blob"}], "commits":[{"oid":TARGET,"subject":"first"}],
                        "kind":"text", "text":"Text fixture", "size":12,"readme":{"name":"README.md","kind":"text","text":"# Doc"}}
            readonly = {**LARGE,"role":"reader","permission":"viewer","browse":snapshot}
            page = render_in("en","large_repo", readonly)
            assert_english(self, page)
            markup = Markup(page)
            self.assertNotIn('id="large-branch-form"', page)
            self.assertIn("1,024 files", page)
            self.assertIn("incremental negotiation", page)
            self.assertEqual(parse_qs(urlsplit(markup.first("large-archive-link")["href"]).query),
                             {"branch":["feature/example"], "tip":[SOURCE]})
            if section == "file":
                self.assertEqual(parse_qs(urlsplit(markup.first("large-raw-link")["href"]).query),
                                 {"branch":["feature/example"],"tip":[SOURCE],"path":["src/post.cs"]})
            self.assertEqual(markup.first("stream-incoming-limits")["data-objects"],"512")
            stale = render_in("en","large_repo", {**readonly,"browse":{**snapshot,"tip": OLD}})
            self.assertIn("Snapshot unavailable", stale)
            self.assertNotIn('id="large-archive-link"',stale)

    def test_locale_switch_never_opens_query_required_bare_large_view(self):
        self.assertEqual(locale.safe_return("/r/synthetic/large?view=file&tip=" + SOURCE), "/r/synthetic")
        self.assertEqual(locale.safe_return("/r/large"), "/r/large")
        self.assertEqual(locale.safe_return("/r/synthetic/large/raw?tip=" + SOURCE), "/")
        self.assertEqual(locale.safe_return("/r/synthetic/issues/2?private=omitted"), "/r/synthetic/issues/2")
        self.assertEqual(locale.safe_return("/r/synthetic/settings/wake"), "/r/synthetic/settings/wake")
        self.assertEqual(locale.safe_return("/r/synthetic/webhooks?history=1"), "/r/synthetic/webhooks")
        self.assertEqual(locale.safe_return("/r/synthetic/settings/wake/subscribe"), "/")

    def test_pr_states_and_pins_do_not_depend_on_language(self):
        for language, come in (("en","Ready to merge"),("ru","Готов к слиянию")):
            common = {**BASE,"pull": PULL,"current_source_oid": SOURCE,"current_target_oid":TARGET}
            ready = render_in(language,"pull", {**common,"merge_state":"ready",
                      "changes":[{"path":"<b>", "status":"modified","diff_kind":"text","diff":"@@\n+<i>hello</i>"}]})
            self.assertIn(come,ready)
            self.assertIn("&lt;i&gt;hello&lt;/i&gt;",ready)
            self.assertNotIn('<img src="local-invalid">',ready)
            markup = Markup(ready)
            self.assertEqual(markup.first("pull-merge")["action"],"/pulls/merge")
            self.assertIn({"name":"expected_source","type":"hidden","value":SOURCE}, [a for t,a in markup.tags if t=="input"])
            if language == "en":
                assert_english(self, ready)
            for data in ({"merge_state":"diverged"}, {"merge_state":"ready","current_source_oid":OLD},
                         {"merge_state":"conflicted","conflicts":[{"path":"src/b.cs","reason":"binary"}]},
                         {"merge_state":"ready","pull":{**PULL,"merge_state":"pending"}},
                         {"merge_state":"ready","permission":"viewer"},
                         {"merge_state":"ready","pull":{**PULL,"state":"closed"}},
                         {"merge_state":"mergeable3","large_mode_enabled":True,"large_pr_enabled":True}):
                result = render_in(language,"pull",{**common, **data})
                self.assertNotIn('id="pull-merge"', result)
        for page, caption in (("pulls","No pull requests yet"),("pull","Ready to merge")):
            result = render_in("en",page,{**BASE,"pull":PULL,"branches":["main","feature/example"],"merge_state":"ready"})
            assert_english(self,result)
            self.assertIn(caption,result)

    def test_known_route_errors_are_translated_without_changing_unknown_copy(self):
        for phrase, key in _KNOWN_MESSAGES.items():
            if key.startswith(("code.", "pull.")):
                page = render_in("en","error",{**BASE, "message":phrase})
                assert_english(self,page)
                self.assertNotIn(phrase,page)
                original = render_in("ru","error",{**BASE,"message":phrase})
                self.assertIn(phrase,original)
        self.assertIn('lang="ru"',render_in("en","error",{"message":"Произошла ошибка внешнего компонента."}))

    def test_optional_mention_picker_is_localized_or_marked_per_component(self):
        targets = [{"agent_id":"public-id", "alias":"<img>", "audience":"forge-api"}]
        html = render_in("en","pull",{**BASE,"pull":PULL,"merge_state":"ready","mention_targets":targets,
                         "reply_mentions":{1:"<svg>"},"comments":[{"number":1,"author":"owner","body":"Hi"}]})
        self.assertIn('name="mention_agent"',html)
        self.assertNotIn("<img>",html)
        if "issue.mention.picker" in locale.catalogs()[0]["en"]:
            self.assertIn(locale.catalogs()[0]["en"]["issue.mention.picker"],html)
            assert_english(self,html)
        else:
            self.assertIn('class="pr-wide" lang="ru"',html)
            self.assertIn('<span lang="ru" class="state-chip">',html)
            self.assertIn("Позвать агента",html)


if __name__ == "__main__":
    unittest.main()
