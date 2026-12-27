"""Permission-driven workbench HTML without a web or JavaScript runtime."""
from html.parser import HTMLParser
from email.message import Message
from pathlib import Path
import unittest
from urllib.parse import parse_qs, urlsplit

import forge_i18n as i18n
from forge_ui import render


class Document(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.tags = []
        self.feed(source)

    def handle_starttag(self, tag, attrs): self.tags.append((tag, dict(attrs)))

    def nodes(self, tag): return [attrs for name, attrs in self.tags if name == tag]


STATE = {"username": "viewer", "role": "reader", "permission": "viewer",
    "slug": "demo", "csrf": "fixture-only", "workspace_repos": ["demo","library", "https://untrusted.invalid"],
    "discussions_enabled": True, "repo_search_enabled": True,
    "snap": {"branch": "feature/tool", "branches": ["main", "feature/tool"],
        "commits": [{"oid": "1"*40, "subject": "<script>not HTML</script>"}], "entries": [
          {"name": "README.md", "kind": "blob", "path": "README.md"},
          {"name": "src", "kind": "tree", "path": "src"},
          {"name": "plain<bad>", "kind": "blob", "path": "plain<bad>"}
        ]},
    "tags": []
}


class Workbench(unittest.TestCase):
    def test_shell_has_natural_navigation_no_fake_state_and_escapes_repo_content(self):
        html = render("repo", STATE)
        doc = Document(html)
        self.assertEqual(len([h for h in doc.nodes("header")
                              if "forge-appbar" in h.get("class", "").split()]), 1)
        self.assertTrue(any(x.get("popovertarget") == "workspace-drawer" for x in doc.nodes("button")))
        self.assertTrue(any(x.get("id") == "workspace-drawer" and x.get("popover") == "auto"
                            for x in doc.nodes("aside")))
        self.assertNotIn('class="sidebar"', html)
        self.assertEqual(len(doc.nodes("h1")), 1)
        self.assertFalse(doc.nodes("script"))
        self.assertNotIn("https://untrusted.invalid", html)
        self.assertIn("/r/library", html)
        self.assertNotIn("/r/demo/settings", html)
        self.assertIn("/r/demo/discussions", html)
        self.assertIn("Клонировать", html)
        self.assertIn("&lt;script&gt;not HTML&lt;/script&gt;", html)
        self.assertNotIn("plain<bad>", html)
        self.assertTrue(any(x.get("href") == "#repo-tags" for x in doc.nodes("a")))
        self.assertTrue(any(x.get("id") == "repo-tags" and x.get("aria-labelledby") == "repo-tags-title"
                            for x in doc.nodes("section")))

    def test_tree_uses_real_branch_names_and_limited_useful_type_not_fake_dates(self):
        html = render("repo", STATE)
        doc = Document(html)
        files = [a["href"] for a in doc.nodes("a") if a.get("class") == "file-row"]
        self.assertEqual([parse_qs(urlsplit(link).query)["path"][0] for link in files], ["src", "README.md", "plain<bad>"])
        branch = next(a for a in doc.nodes("a") if "branch=feature%2Ftool" in a.get("href", "") and "path=" not in a["href"])
        self.assertEqual(branch.get("aria-current"), "location")
        self.assertIn("Каталог", html)
        self.assertIn('<code translate="no">.md</code>', html)
        self.assertFalse(doc.nodes("time"))

    def test_locale_and_feature_coverage_with_navigation_controls(self):
        with i18n.request(Message(), active=True, default="en", path="/r/demo"):
            html = render("repo", {**STATE, "permission":"owner", "role":"owner"})
        doc = Document(html)
        self.assertIn("Clone", html)
        self.assertIn('href="/r/demo/settings"', html)
        self.assertIn("Search code", html)
        self.assertEqual(len([f for f in doc.nodes("form") if f.get("action") == "/locale"]), 1)
        off = render("repo", {**STATE, "discussions_enabled":False, "repo_search_enabled":False})
        self.assertNotIn('href="/r/demo/discussions"', off)
        self.assertNotIn('href="/r/demo/search', off)

    def test_actual_large_renderer_has_single_search_in_toolbar_for_validated_branch(self):
        tip = "1" * 40
        view = {**STATE, "large_mode_enabled": True, "large_branches_enabled": True,
                "tip": tip, "branch": "feature/tool", "branch_heads": {"main": "2" * 40, "feature/tool": tip},
                "browse": {"tip": tip, "branch": "feature/tool", "section": "tree", "path": (), "entries": []}}
        html = render("large_repo", view)
        self.assertIn('class="code-toolbar large-code-tools"', html)
        self.assertEqual(html.count('<nav class="repo-subnav'), 1)
        tabs = html.split('<nav class="repo-subnav', 1)[1].split('</nav>', 1)[0].split('>', 1)[1]
        current = [a["href"] for a in Document(tabs).nodes("a") if a.get("aria-current") == "location"]
        self.assertEqual(current, ["/r/demo/large?branch=feature%2Ftool&view=tree&tip=" + tip])
        self.assertEqual(html.count('class="gh-repo-identity"'), 1)
        search = [a["href"] for a in Document(html).nodes("a") if a.get("href", "").startswith("/r/demo/search")]
        self.assertEqual(search, ["/r/demo/search?branch=feature%2Ftool"])
        disabled = render("large_repo", {**view, "repo_search_enabled": False})
        self.assertNotIn('href="/r/demo/search', disabled)

    def test_assets_are_local_static_and_branch_chooser_has_no_fake_javascript(self):
        here = Path(__file__).resolve().parent
        vendor = (here/"forge-primer.css").read_text()
        self.assertIn("@primer/css@22.3.5", vendor)
        self.assertIn("@primer/primitives@11.10.1", vendor)
        self.assertNotRegex(vendor, r"@import\b|\burl\s*\(")
        doc = Document(render("repo", STATE))
        self.assertFalse(doc.nodes("script"))
        self.assertTrue(any(node.get("id") == "branch" for node in doc.nodes("details")))


if __name__ == "__main__":
    unittest.main()
