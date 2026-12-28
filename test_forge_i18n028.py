"""Bilingual catalog format, template coverage, and request-local locale."""
import ast
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
import json
from pathlib import Path
import re
import tempfile
from threading import Barrier
import unittest

import forge_i18n as i18n
import forge_repo_search_ui as search_ui
import forge_ui as ui
from forge_ui_i18n_notes import _KNOWN_MESSAGES, _SECTION_TITLES

HERE = Path(__file__).resolve().parent
CTX = {"slug": "fixture", "username": "reader", "role": "reader", "csrf": "fixture",
       "permission": "viewer", "repo_search_enabled": True, "branch": "main",
       "heads": {"main": "f" * 40}}
CYRILLIC = re.compile("[А-Яа-яЁё]")


def headers(*cookies):
    result = Message()
    for cookie in cookies:
        result.add_header("Cookie", cookie)
    result.add_header("Accept-Language", "fr-FR,ru;q=0.9,en;q=0.8")
    return result


class I18n(unittest.TestCase):
    def test_catalog_keys_are_used_and_covered(self):
        catalogs, _ = i18n.catalogs()
        expected = set(_KNOWN_MESSAGES.values()) | set(_SECTION_TITLES.values())
        expected |= {"repo." + name for name in ui._REPO_SECTIONS}
        expected |= {"wb.filter." + state for state in ("all", "open", "closed", "merged")}
        expected |= set(search_ui._REASONS.values()) | set(search_ui._SKIPPED.values())
        for name in ("forge_ui.py", "forge_repo_search_ui.py", "forge_large_ui.py", "forge_issue_ui.py",
                     "forge_agent_mention_ui.py", "forge_discussion_ui.py", "forge_list_ui.py"):
            module = ast.parse((HERE / name).read_text())
            for node in ast.walk(module):
                # Also covers explicit membership choices such as roles instead
                # of silently overlooking them because they use a map.
                if (isinstance(node, ast.Constant) and isinstance(node.value, str)
                        and re.fullmatch(r"(?:chrome|nav|login|repos|repo|search|history|error|issue|discussion|wb)(?:\.[a-z_]+)+", node.value)):
                    expected.add(node.value)
        from test_owner_i18n029 import owner_catalog_keys
        expected |= owner_catalog_keys()
        self.assertEqual({key for key in expected if not key.startswith(("code.", "pull."))}, {key for key in catalogs['en'] if not key.startswith(("code.", "pull."))})
        self.assertEqual({key for key in expected if not key.startswith(("code.", "pull."))}, {key for key in catalogs['ru'] if not key.startswith(("code.", "pull."))})
        self.assertGreater(len(expected), 90)
        self.assertTrue(all(not CYRILLIC.search(s) for s in catalogs["en"].values()))

    def test_ship_only_local_supported_language_files(self):
        source = (HERE / "Dockerfile").read_text()
        context = (HERE / ".dockerignore").read_text().splitlines()
        self.assertIn("COPY ui-locales/en.json ui-locales/ru.json ./ui-locales/", source)
        self.assertEqual([line for line in context if "ui-locales" in line],
                         ["!ui-locales/", "ui-locales/*", "!ui-locales/en.json", "!ui-locales/ru.json"])
        self.assertNotIn("!*.json", context)

    def test_catalog_validation_fails_closed_for_mismatch_duplicate_and_bad_format(self):
        defects = (
            '{"search.line":"Line {line}", "search.line":"Line {line}"}',
            '{"search.line":"Line {line} {line}"}',
            '{"search.line":"Line {other}"}',
            '{"search.line":"Line {line.real}"}',
            '{"search.line":"Line {line[secret]}"}',
            '{"search.line":"Line {line:20s}"}',
            '{"search.line":"Line {line!r}"}',
            '{"search.line":"Line {"}',
            '{"search.line":"Line"}',
            '{"search.line":"   \\ud800"}',
            '{"search.other":"Line {line}"}',
            '{"search.line":["Line {line}"]}',
        )
        with tempfile.TemporaryDirectory() as tree:
            root = Path(tree)
            (root / "ru.json").write_text(json.dumps({"search.line":"Строка {line}"}))
            for raw in defects:
                with self.subTest(case=raw):
                    (root / "en.json").write_text(raw)
                    with self.assertRaises(ValueError):
                        i18n.load_catalogs(root)
            (root / "en.json").write_text('{"search.line":"{line} is the line"}')
            i18n.load_catalogs(root)
        with self.assertRaises(ValueError):
            i18n.translate("search.line")
        with self.assertRaises(ValueError):
            i18n.translate("search.line", line=4, secret="unexpected")

    def test_explicit_preference_and_allowlisted_return(self):
        self.assertEqual(i18n.from_headers(headers(), "en"), "en")
        self.assertEqual(i18n.from_headers(headers(), "ru"), "ru")
        self.assertEqual(i18n.from_headers(headers("other=123; __Host-rvlocale=en"), "ru"), "en")
        for cookies in (("__Host-rvlocale=en; __Host-rvlocale=ru",),
                        ("__Host-rvlocale",), ("__Host-rvlocale=En",),
                        ("__Host-rvlocale=en", "__Host-rvlocale=en"),
                        ("__Host-rvlocale=\"en\"",), ("abc=" + "a"*33000, "__Host-rvlocale=en")):
            self.assertEqual(i18n.from_headers(headers(*cookies), "ru"), "ru")
        self.assertEqual(i18n.safe_return("/r/fixture/search?query=sensitive"), "/r/fixture/search")
        self.assertEqual(i18n.safe_return("/r/fixture/history?path=sensitive"), "/r/fixture")
        self.assertEqual(i18n.safe_return("/r/history"), "/r/history")
        self.assertEqual(i18n.safe_return("/r/fixture/issues/45"), "/r/fixture/issues/45")
        for unsafe in ("/\\external.invalid", "//outside.invalid", "https://outside.invalid",
                       "/%2Foutside.invalid", "/r/foo/%2e%2e", "/r/foo.git", "/login\r\nLocation: x",
                       "/r/foo/archive.zip", "/locale", "/logout", "/repos/foo/mcp", "/tokens/issue", None):
            self.assertEqual(i18n.safe_return(unsafe), "/")

    def test_locale_is_per_request_and_restored_even_on_error(self):
        barrier = Barrier(2)
        def check(value):
            with i18n.request(headers(i18n.COOKIE + "=" + value), active=True, default="ru", path="/login"):
                barrier.wait(timeout=3)
                language = i18n.locale()
                label = i18n.translate("nav.repos")
            return language, label, i18n.locale()
        with ThreadPoolExecutor(2) as pool:
            ru, en = list(pool.map(check, ("ru", "en")))
        self.assertEqual((ru, en), (("ru", "Репозитории", "ru"), ("en", "Repositories", "ru")))
        with self.assertRaises(RuntimeError):
            with i18n.request(headers(), active=True, default="en", path="/r/fixture"):
                raise RuntimeError()
        self.assertEqual(i18n.locale(), "ru")
        self.assertFalse(i18n.enabled())

    def test_html_escaping_language_and_fallback_boundary(self):
        with i18n.request(headers(), active=True, default="en", path="/r/fixture/search"):
            login = ui.render("login", {"message": "Не удалось войти. Проверьте имя и пароль."})
            repos = ui.render("repos", {**CTX, "q": '\"<b>tag', "repos": []})
            result = {"stats": {"entries": 2, "text_files": 1},
                      "skipped": {"lfs": 1}, "truncated": True, "mode": "content",
                      "stop_reason": "text-bytes", "tip": "f" * 40,
                      "results": [{"snippet": "<i>text</i>", "span": [3, 7], "path":"a.cs", "line": 2}]}
            search = search_ui.render({**CTX, "large_mode_enabled": False}, result=result)
            fallback = ui.repo_document(CTX, "Репозиторий", "test", "<h1>Исходники</h1>")
            escaped = ui._tr("search.line", line='<img src="x">&')
            for page in login, repos, search:
                self.assertIn('<html lang="en">', page)
                self.assertNotIn("data-ui-partial", page)
                self.assertIsNone(CYRILLIC.search(page.replace("Русский", "")))
            self.assertIn("Check your username and password.", login)
            self.assertIn('&quot;&lt;b&gt;tag', repos)
            self.assertIn("Paths checked: 2", search)
            self.assertIn("Skipped: Git LFS pointers: 1.", search)
            self.assertIn("&lt;i&gt;<mark class=", search)
            self.assertIn('lang="ru"><h1>Исходники</h1>', fallback)
            self.assertIn("This section is currently available in Russian.", fallback)
            self.assertEqual(escaped, "Line &lt;img src=&quot;x&quot;&gt;&amp;")
        with i18n.request(headers("__Host-rvlocale=en"), active=False, default="en", path="/login"):
            login = ui.render("login", {})
            self.assertIn('<html lang="ru">', login)
            self.assertIn("Вход в Forge", login)
            self.assertNotIn('action="/locale"', login)


if __name__ == "__main__":
    unittest.main()
