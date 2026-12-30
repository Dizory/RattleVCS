"""Contract tests for the server-rendered Forge markup."""

from html import escape
from html.parser import HTMLParser
import re
import unittest
from urllib.parse import parse_qs, urlsplit

from forge_ui import SIGNIN_SCRIPT, _repo_section_url, render


class Markup(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.tags = []
        self.feed(source)

    def start(self, tag):
        return [attrs for name, attrs in self.tags if name == tag]

    def handle_starttag(self, name, attrs):
        self.tags.append((name, dict(attrs)))


OWNER = {"username": 'владелец<&"', "role": "owner", "csrf": 'opaque&"token'}
READER = {"username": "reader", "role": "reader", "csrf": "reader-token"}


class ForgeMarkupTests(unittest.TestCase):
    def test_login_has_only_its_form_and_safe_message(self):
        html = render("login", {"message": '<img src=x onerror="bad">', "password": "do-not-render"})
        doc = Markup(html)
        self.assertIn('<html lang="ru">', html)
        self.assertIn('/assets/forge.css', html)
        self.assertEqual([(x["method"], x["action"]) for x in doc.start("form")], [("post", "/login")])
        fields = [x for x in doc.start("input") if x.get("name") == "password"]
        self.assertEqual(len(fields), 1)
        self.assertEqual(fields[0]["type"], "password")
        self.assertEqual(fields[0]["autocomplete"], "current-password")
        self.assertIn("required", fields[0])
        self.assertNotIn("value", fields[0])
        controls = [x for x in doc.start("button") if x.get("id") == "signin-reveal"]
        self.assertEqual(len(controls), 1)
        self.assertEqual(controls[0]["type"], "button")
        self.assertEqual(controls[0]["aria-controls"], fields[0]["id"])
        self.assertEqual(controls[0]["aria-label"], "Показать пароль")
        self.assertEqual(controls[0]["data-hide"], "Скрыть пароль")
        self.assertIn("hidden", controls[0])
        self.assertFalse(doc.start("img"))
        self.assertEqual(doc.start("script"), [{}])
        self.assertIn(f"<script>{SIGNIN_SCRIPT}</script>", html)
        self.assertNotIn("do-not-render", html)

    def test_repo_creation_and_csrf_roles(self):
        data = {"repos": ["empty-repo"]}
        for role in ("owner", "writer", "reader"):
            with self.subTest(role=role):
                doc = Markup(render("repos", {**OWNER, **data, "role": role}))
                forms = [item["action"] for item in doc.start("form")]
                self.assertIn("/logout", forms)
                self.assertEqual("/repos" in forms, role == "owner")
                self.assertEqual(any(x.get("href") == "/settings" for x in doc.start("a")), role == "owner")
                tokens = [x["value"] for x in doc.start("input") if x.get("name") == "csrf"]
                self.assertTrue(tokens)
                self.assertTrue(all(x == OWNER["csrf"] for x in tokens))
                self.assertIn({"href": "/r/empty-repo", "class": "repo-row"}, doc.start("a"))

    def test_paths_and_branches_are_escaped_and_encoded(self):
        slug = 'one/?#"'
        branch = 'test&path=<x>'
        path = 'folder/A & B.html'
        data = {
            "slug": slug,
            "snap": {
                "branch": branch, "branches": ["main", branch],
                "path": "folder", "entries": [{"name": 'A & B.html<img src=x>', "kind": "blob", "path": path}],
                "commits": [{"oid": '0123456789ab" onclick="bad', "subject": "<script>bad()</script>"}],
            },
        }
        html = render("repo", {**READER, **data})
        doc = Markup(html)
        self.assertFalse(doc.start("img"))
        self.assertFalse(doc.start("script"))
        file_link = next(x["href"] for x in doc.start("a") if x.get("class") == "file-row")
        self.assertEqual(urlsplit(file_link).path, "/r/one%2F%3F%23%22")
        self.assertEqual(parse_qs(urlsplit(file_link).query), {"branch": [branch], "path": [path]})
        active_branch = next(a for a in doc.start("a")
                             if a.get("aria-current") == "location" and "?branch=" in a.get("href", ""))
        self.assertEqual(parse_qs(urlsplit(active_branch["href"]).query), {"branch": [branch]})
        self.assertIn("/git/one%2F%3F%23%22.git", html)
        self.assertIn('title="0123456789ab&quot; onclick=&quot;bad"', html)

    def test_file_preview_distinguishes_empty_text_binary_and_empty_repo(self):
        base = {**READER, "slug": "one"}
        empty = render("repo", {**base, "snap": {"branches": [], "branch": "main"}})
        self.assertIn("Веток пока нет", empty)
        binary = render("repo", {**base, "snap": {"branch": "main", "path": "a.bin", "binary": True}})
        self.assertIn("Бинарный файл", binary)
        self.assertFalse(Markup(binary).start("pre"))
        text = render("repo", {**base, "snap": {"branch": "main", "path": "empty.txt", "text": ""}})
        self.assertIn("Файл пуст.", text)
        self.assertIn("0 строк · 0 Б", text)
        self.assertFalse(Markup(text).start("pre"))
        unsafe_text = render("repo", {**base, "snap": {
            "branch": "main", "path": "source", "text": "</code></pre><img src=x>\n<&"}})
        self.assertEqual(len(Markup(unsafe_text).start("pre")), 1)
        self.assertIn("&lt;/code&gt;&lt;/pre&gt;&lt;img src=x&gt;\n&lt;&amp;", unsafe_text)
        self.assertFalse(Markup(unsafe_text).start("img"))

    def test_limited_previews_and_unsupported_paths_are_not_empty_folders(self):
        base = {**READER, "slug": "one"}
        for flags, marker in (({"preview_limited": True}, "Файл слишком большой"),
                              ({"entries_omitted": True}, "Некоторые имена")):
            with self.subTest(flags=flags):
                html = render("repo", {**base, "snap": {
                    "branch": "main", "branches": ["main"], "path": "nested", **flags,
                }})
                self.assertIn(marker, html)
                self.assertNotIn("Нет файлов", html)

    def test_owner_role_is_not_editable_and_nonowner_has_no_controls(self):
        data = {"users": [{"username": "root", "role": "owner"}, {"username": 'user"<', "role": "reader"}]}
        owner = Markup(render("settings", {**OWNER, **data}))
        forms = [x["action"] for x in owner.start("form")]
        self.assertEqual(forms.count("/roles"), 1)
        self.assertEqual(forms.count("/users"), 1)
        self.assertFalse(any(x.get("value") == "owner" for x in owner.start("option")))
        self.assertIn({"type": "hidden", "name": "username", "value": 'user"<'}, owner.start("input"))
        for role in ("reader", "writer"):
            doc = Markup(render("settings", {**READER, **data, "role": role}))
            self.assertTrue(all(x["action"] == "/logout" for x in doc.start("form") if x["method"] == "post"))

    def test_owner_repo_grants_and_role_caps_are_in_repo_settings(self):
        slug = 'one"&'
        username = 'user"<'
        data = {
            "slug": slug, "snap": {"branch": "main", "branches": []},
            "users": [{"username": "keeper", "role": "owner"},
                      {"username": username, "role": "reader"}],
            "grants": [{"username": username, "level": "contributor"}],
        }
        ctx = {**OWNER, **data, "permission": "owner"}
        code = render("repo", ctx)
        self.assertIn("Веток пока нет", code)
        self.assertNotIn('action="/access"', code)
        self.assertEqual(_repo_section_url(slug, "settings"), "/r/one%22%26/settings")
        self.assertNotIn("/r/one%22%26/settings", code)
        self.assertIn('href="/r/one/settings"', render("repo", {**ctx, "slug": "one"}))
        html = render("repo_settings", ctx)
        self.assertIn("Участник (только чтение)", html)
        self.assertIn("Роль «Чтение» не разрешает отправлять изменения.", html)
        doc = Markup(html)
        actions = [item["action"] for item in doc.start("form")]
        self.assertEqual(actions.count("/access"), 2)
        self.assertTrue(all(f["method"] == "post" for f in doc.start("form") if f["action"] == "/access"))
        self.assertIn({"name": "level", "type": "hidden", "value": "none"}, doc.start("input"))
        self.assertIn({"name": "slug", "type": "hidden", "value": slug}, doc.start("input"))
        self.assertIn({"name": "username", "type": "hidden", "value": username}, doc.start("input"))
        self.assertIn({"value": username}, doc.start("option"))
        for role in ("reader", "writer"):
            html = render("repo_settings", {**READER, **data, "role": role, "permission": "viewer"})
            self.assertNotIn("Доступ к репозиторию", html)
            self.assertNotIn('action="/access"', html)
            self.assertNotIn("keeper", html)

    def test_roster_empty_states_and_token_navigation_for_all_roles(self):
        for role in ("owner", "writer", "reader"):
            ctx = {**READER, "role": role}
            doc = Markup(render("repos", ctx))
            self.assertTrue(any(x.get("href") == "/tokens" for x in doc.start("a")))
            empty = render("tokens", ctx)
            self.assertIn("Токенов пока нет", empty)
            self.assertIn("Нет доступных репозиториев для выпуска токена.", empty)
            self.assertNotIn('action="/tokens/issue"', empty)
        owner = render("repo_settings", {**OWNER, "slug": "one", "permission": "owner"})
        self.assertIn("Выданных доступов нет", owner)
        self.assertIn("добавьте пользователя", owner)
        self.assertNotIn('action="/access"', owner)

    def test_token_issue_revoke_metadata_and_scope_options(self):
        data = {
            "repos": ['some<&'], "writable_repos": ['some<&'],
            "tokens": [{
                "id": 'id"1', "label": "<img src=x>", "slug": 'some<&', "scope": "read",
                "expires_at": 1767225600, "created_at": 1767000000, "digest": "must-not-render",
            }],
        }
        for role in ("reader", "writer", "owner"):
            html = render("tokens", {**OWNER, **data, "role": role})
            doc = Markup(html)
            actions = {x["action"]: x["method"] for x in doc.start("form")}
            self.assertEqual(actions["/tokens/issue"], "post")
            self.assertEqual(actions["/tokens/revoke"], "post")
            self.assertIn({"name": "id", "type": "hidden", "value": 'id"1'}, doc.start("input"))
            self.assertIn({"value": 'some<&'}, doc.start("option"))
            if role == "reader":
                self.assertIn({"type": "hidden", "name": "scope", "value": "read"}, doc.start("input"))
            else:
                self.assertIn({"value": "read"}, doc.start("option"))
            self.assertEqual({"value": "write"} in doc.start("option"), role != "reader")
            period = next(x for x in doc.start("input") if x.get("name") == "days")
            self.assertEqual((period["min"], period["max"]), ("1", "90"))
            label = next(x for x in doc.start("input") if x.get("name") == "label")
            self.assertIn("required", label)
            self.assertEqual(label["maxlength"], "64")
            self.assertEqual(doc.start("time"), [{"datetime": "2026-01-01T00:00:00+00:00"}])
            self.assertIn("01.01.2026, 00:00 UTC", html)
            self.assertFalse(doc.start("img"))
            self.assertFalse(doc.start("script"))
            self.assertNotIn("must-not-render", html)

    def test_named_branch_form_is_flag_and_permission_gated(self):
        slug = 'one"&'
        branch = 'topic<&"'
        ctx = {**OWNER, "slug": slug, "named_branches": True,
               "snap": {"branch": branch, "branches": ["main", branch]}}
        for permission in ("owner", "contributor", "viewer", "none", None):
            with self.subTest(permission=permission):
                html = render("repo", {**ctx, "permission": permission})
                doc = Markup(html)
                self.assertFalse(doc.start("img"))
                self.assertFalse(doc.start("script"))
                forms = [form for form in doc.start("form") if form["action"] == "/branches"]
                self.assertEqual(len(forms), int(permission in ("owner", "contributor")))
                if forms:
                    self.assertEqual(forms[0]["method"], "post")
                    self.assertIn({"name": "slug", "type": "hidden", "value": slug}, doc.start("input"))
                    self.assertIn({"value": branch, "selected": None}, doc.start("option"))
                    self.assertTrue(any(x.get("name") == "source" for x in doc.start("select")))
                    field = next(x for x in doc.start("input") if x.get("name") == "new")
                    self.assertEqual(field["maxlength"], "192")
                    self.assertIn("required", field)
        for disabled in (False, None, "false"):
            self.assertNotIn('action="/branches"', render("repo", {
                **ctx, "permission": "owner", "named_branches": disabled,
            }))
        self.assertNotIn('action="/branches"', render("repo", {
            **ctx, "permission": "owner", "snap": {"branch": "main", "branches": []},
        }))

    def test_writer_can_select_only_writable_repos_for_write_tokens(self):
        ctx = {**READER, "role": "writer", "repos": ["view-only", "write-ok"]}
        html = render("tokens", {**ctx, "writable_repos": ["write-ok", "not-visible"]})
        bodies = [part.split("</form>", 1)[0] for part in html.split('action="/tokens/issue"')[1:]]
        self.assertEqual(len(bodies), 2)
        read, write = map(lambda part: Markup("<form" + part + "</form>"), bodies)
        self.assertIn({"type": "hidden", "name": "scope", "value": "read"}, read.start("input"))
        self.assertIn({"type": "hidden", "name": "scope", "value": "write"}, write.start("input"))
        self.assertIn({"value": "view-only"}, read.start("option"))
        self.assertIn({"value": "write-ok"}, read.start("option"))
        self.assertIn({"value": "write-ok"}, write.start("option"))
        self.assertNotIn({"value": "view-only"}, write.start("option"))
        self.assertNotIn("not-visible", html)
        self.assertNotIn('value="write"', render("tokens", ctx))

    def test_issued_secret_only_in_token_text_and_escaped(self):
        raw = 'test-secret<>&"'
        html = render("tokens", {**READER, "issued": raw, "repos": ["one"]})
        escaped = "test-secret&lt;&gt;&amp;&quot;"
        self.assertEqual(html.count(escaped), 1)
        self.assertIn('aria-describedby="secret-note">' + escaped + "</code>", html)
        self.assertTrue(all(raw not in (v or "") for _, attrs in Markup(html).tags for v in attrs.values()))
        self.assertIn("Вернуться к токенам", html)
        self.assertNotIn(escaped, render("tokens", {**READER, "repos": ["one"]}))
        for page in ("login", "repo", "repos", "settings", "error"):
            self.assertNotIn(escaped, render(page, {**OWNER, "issued": raw}))

    def test_repo_pr_breadcrumb_and_route_are_local(self):
        slug = 'one/q?"'
        html = render("repo", {**READER, "slug": slug})
        doc = Markup(html)
        self.assertEqual(_repo_section_url(slug, "pulls"), "/r/one%2Fq%3F%22/pulls")
        self.assertNotIn("/r/one%2Fq%3F%22/pulls", [a.get("href") for a in doc.start("a")])
        doc = Markup(render("repo", {**READER, "slug": "machine"}))
        self.assertIn("/r/machine/pulls", [a.get("href") for a in doc.start("a")])
        self.assertTrue(any(x.get("aria-label") == "Разделы репозитория" for x in doc.start("nav")))
        self.assertNotIn("/pulls", render("repos", {**READER, "repos": [slug]}))

    def test_pr_list_selects_distinct_defaults_and_hides_create_from_viewers(self):
        slug = 'alpha&"'
        ctx = {**OWNER, "slug": slug, "branches": ["main", "topic"], "permission": "owner"}
        empty = render("pulls", ctx)
        doc = Markup(empty)
        self.assertIn("Запросов пока нет", empty)
        self.assertIn({"id": "pull-create", "class": "pr-create-form", "action": "/pulls/create", "method": "post"},
                      doc.start("form"))
        self.assertIn({"type": "hidden", "name": "slug", "value": slug}, doc.start("input"))
        self.assertIn({"type": "hidden", "name": "csrf", "value": OWNER["csrf"]}, doc.start("input"))
        self.assertIn({"value": "topic", "selected": None}, doc.start("option"))
        self.assertIn({"value": "main", "selected": None}, doc.start("option"))
        self.assertEqual({x["name"] for x in doc.start("select")}, {"source", "target"})
        self.assertIn("description", {x["name"] for x in doc.start("textarea")})
        self.assertNotIn('action="/pulls/create"', render("pulls", {**ctx, "permission": "viewer"}))
        for branches in (["main"], [], ["main", "main"]):
            empty = render("pulls", {**ctx, "branches": branches})
            self.assertNotIn('action="/pulls/create"', empty)
            self.assertIn("нужны две разные ветки", empty)
        listing = render("pulls", {**ctx, "pulls": [{
            "id": 29, "title": "<img src=x>", "author": 'not-html<script>', "state": "open",
            "source": "topic", "target": "main",
        }]})
        doc = Markup(listing)
        self.assertTrue(any(x.get("href") == "/r/alpha%26%22/pulls/29" for x in doc.start("a")))
        self.assertFalse(doc.start("img"))
        self.assertFalse(doc.start("script"))

    def test_pr_detail_authorized_mutations_and_comparison_rendering(self):
        source, target = "a" * 40, "b" * 40
        pull = {"id": 6, "title": "Feature", "state": "open", "source": 'topic<&"', "target": "main",
                "source_oid": source, "target_oid": target, "description": 'Before\n</p><img src=x>',
                "author": "owner", "created_at": 1767225600}
        ctx = {**OWNER, "slug": "one", "pull": pull, "permission": "owner", "merge_state": "ready",
               "changes": [{"path": '<script>bad</script>', "status": "modified"},
                           {"path": "delete-me", "status": "deleted"}, {"path": "new", "status": "added"}],
               "changes_truncated": True, "ahead": 2, "behind": 0,
               "comments": [{"id": 12, "author": "<img src=x>", "body": "Hello\n<svg onload='bad'>",
                             "created_at": 1767225600}]}
        html = render("pull", ctx)
        doc = Markup(html)
        forms = {x["action"]: x for x in doc.start("form")}
        self.assertEqual(forms["/pulls/merge"]["id"], "pull-merge")
        self.assertEqual(forms["/pulls/close"]["id"], "pull-close")
        self.assertEqual(forms["/pulls/comment"]["id"], "pull-comment")
        self.assertIn({"type": "hidden", "name": "expected_source", "value": source}, doc.start("input"))
        self.assertIn({"type": "hidden", "name": "expected_target", "value": target}, doc.start("input"))
        self.assertIn({"type": "hidden", "name": "id", "value": "6"}, doc.start("input"))
        for key in ("pull-source", "pull-target", "pull-source-oid", "pull-target-oid"):
            self.assertTrue(any(x.get("id") == key for x in doc.start("code")))
        self.assertIn("Готов к слиянию", html)
        self.assertIn("без построчного сравнения", html)
        self.assertIn("Показана только часть файлов.", html)
        self.assertIn("Изменён", html)
        self.assertIn("Удалён", html)
        self.assertIn("Добавлен", html)
        self.assertIn("Hello<br>&lt;svg onload=&#x27;bad&#x27;&gt;", html)
        self.assertIn("Before<br>&lt;/p&gt;&lt;img src=x&gt;", html)
        self.assertFalse(doc.start("img"))
        self.assertFalse(doc.start("script"))
        self.assertFalse(any("onload" in x for x in doc.start("svg")))
        viewer = render("pull", {**ctx, "permission": "viewer"})
        self.assertIn('action="/pulls/comment"', viewer)
        self.assertNotIn('action="/pulls/close"', viewer)
        self.assertNotIn('action="/pulls/merge"', viewer)

    def test_pr_stale_diverged_and_terminal_states_never_offer_merge(self):
        pull = {"id": 7, "title": "Feature", "state": "open", "source": "topic", "target": "main",
                "source_oid": "c" * 40, "target_oid": "d" * 40}
        ctx = {**OWNER, "slug": "one", "permission": "contributor", "pull": pull}
        for state, copy in (
            ("stale", "Сравнение устарело"), ("diverged", "Ветки разошлись"),
            ("already_merged", "Изменения уже в целевой ветке"), ("unavailable", "Слияние недоступно"),
        ):
            with self.subTest(state=state):
                html = render("pull", {**ctx, "merge_state": state, "current_source_oid": "e" * 40})
                self.assertIn(copy, html)
                self.assertIn("Сейчас:", html)
                self.assertNotIn('action="/pulls/merge"', html)
                self.assertIn('action="/pulls/close"', html)
        for state, chip in (("merged", "Слит"), ("closed", "Закрыт")):
            html = render("pull", {**ctx, "merge_state": "ready", "pull": {**pull, "state": state}})
            self.assertIn(f'id="pull-state">{chip}', html)
            self.assertTrue(all(f'action="/pulls/{path}"' not in html for path in ("merge", "comment", "close")))
        html = render("pull", {**ctx, "merge_state": "ready", "pull": {**pull, "source_oid": "invalid"}})
        self.assertNotIn('action="/pulls/merge"', html)

    def test_pr_inflight_publication_obeys_backend_form_policy(self):
        pull = {"id": 8, "state": "open", "source_oid": "c" * 40, "target_oid": "d" * 40}
        ctx = {**OWNER, "slug": "one", "permission": "owner", "merge_state": "ready"}
        for state, headline in (("pending", "Слияние подтверждается"), ("blocked", "Результат слияния не подтверждён")):
            html = render("pull", {**ctx, "pull": {**pull, "merge_state": state}})
            self.assertIn(headline, html)
            self.assertNotIn('action="/pulls/merge"', html)
            self.assertNotIn('action="/pulls/comment"', html)
            self.assertEqual('action="/pulls/close"' in html, state == "blocked")

    def test_pr_pagination_uses_positive_exact_cursors(self):
        slug = 'one/q'
        listed = Markup(render("pulls", {**OWNER, "slug": slug, "next_before": 5}))
        hrefs = [x.get("href") for x in listed.start("a")]
        self.assertIn("/r/one%2Fq/pulls?before=5", hrefs)
        pull = {"id": 8, "state": "open"}
        detail = Markup(render("pull", {**OWNER, "slug": slug, "pull": pull, "next_after": 6}))
        self.assertIn("/r/one%2Fq/pulls/8?after=6#pull-comments-title", [x.get("href") for x in detail.start("a")])
        for bad in (0, -1, True, '1&bad=2'):
            self.assertNotIn("?before=", render("pulls", {**OWNER, "slug": slug, "next_before": bad}))
            self.assertNotIn("?after=", render("pull", {**OWNER, "slug": slug, "pull": pull, "next_after": bad}))

    def test_global_search_get_and_result_state_escapes_query(self):
        query = '"<img src=x>'
        html = render("repos", {**READER, "q": query, "repos": []})
        doc = Markup(html)
        self.assertIn({"class": "global-search", "role": "search", "method": "get", "action": "/"}, doc.start("form"))
        self.assertEqual(next(x for x in doc.start("input") if x.get("name") == "q")["value"], query)
        self.assertFalse(doc.start("img"))
        self.assertIn("Ничего не найдено", html)
        self.assertIn("Сбросить поиск", html)
        self.assertNotIn("Репозиториев пока нет", html)
        filtered = render("repos", {**READER, "q": "machine", "repos": ["machine-tools"]})
        self.assertIn("/r/machine-tools", filtered)

    def test_repo_tabs_authorization_and_safe_readme_in_root_only(self):
        ctx = {**OWNER, "slug": "machines", "permission": "owner",
               "clone_url": "https://git.example.test/git/machines.git",
               "snap": {"branch": "main", "branches": ["main"]},
               "readme": {"path": "README & docs.md", "kind": "text", "text": '<img src=x>\n# Source'}}
        html = render("repo", ctx)
        doc = Markup(html)
        hrefs = {x.get("href") for x in doc.start("a")}
        self.assertTrue({"/r/machines", "/r/machines/issues", "/r/machines/pulls", "/r/machines/settings"}.issubset(hrefs))
        self.assertIn("/r/machines?branch=main&path=README+%26+docs.md", hrefs)
        self.assertIn("Приватный", html)
        self.assertIn('id="readme"', html)
        self.assertIn('id="clone-url" class="sr-only">https://git.example.test/git/machines.git', html)
        self.assertTrue(any(x.get("value") == ctx["clone_url"] and "readonly" in x
                            for x in doc.start("input")))
        self.assertIn("<p>&lt;img src=x&gt;</p><h3>Source</h3>", html)
        self.assertFalse(doc.start("img"))
        self.assertFalse(doc.start("script"))
        viewer = render("repo", {**ctx, **READER, "permission": "viewer"})
        self.assertNotIn('href="/r/machines/settings"', viewer)
        self.assertNotIn('action="/access"', viewer)
        self.assertNotIn('id="readme"', render("repo", {**ctx, "snap": {**ctx["snap"], "path": "src"}}))
        for kind in ("binary", "too-large"):
            limited = render("repo", {**ctx, "readme": {"path": "README", "kind": kind}})
            self.assertIn('id="readme"', limited)
            self.assertFalse(Markup(limited).start("pre"))
        self.assertIn("В корне этой ветки нет README", render("repo", {**ctx, "readme": None}))
        unsafe = render("repo", {**ctx, "clone_url": "https://secret:password@git.example.test/git/machines.git"})
        self.assertNotIn("password@git", unsafe)
        self.assertIn('id="clone-url" class="sr-only">/git/machines.git', unsafe)
        self.assertTrue(any(x.get("value") == "/git/machines.git" and "readonly" in x
                            for x in Markup(unsafe).start("input")))

    def test_pr_unified_diff_is_escaped_and_its_limits_are_explicit(self):
        data = {**OWNER, "slug": "one", "permission": "owner", "pull": {"id": 7, "state": "open"},
                "changes": [
                    {"path": 'file"<.cs', "status": "modified", "diff_kind": "text",
                     "diff": "--- before\n+++ after\n@@ -1 +1 @@\n-<img src=x>\n+<script>bad</script>\n"},
                    {"path": "file.bin", "status": "modified", "diff_kind": "binary"},
                    {"path": "large.cs", "status": "modified", "diff_kind": "too-large"},
                    {"path": "mode.cs", "status": "modified", "diff_kind": "mode-only"},
                    {"path": "later.cs", "status": "modified", "diff_kind": "not-previewed"}],
                "patches_truncated": True}
        html = render("pull", data)
        doc = Markup(html)
        self.assertFalse(doc.start("img"))
        self.assertFalse(doc.start("script"))
        self.assertIn({"class": "pr-diff"}, doc.start("details"))
        self.assertIn('<span class="diff-line metadata">--- before</span>', html)
        self.assertIn('<span class="diff-line hunk">@@ -1 +1 @@</span>', html)
        self.assertIn('<span class="diff-line deletion">-&lt;img src=x&gt;</span>', html)
        self.assertIn('<span class="diff-line addition">+&lt;script&gt;bad&lt;/script&gt;</span>', html)
        self.assertIn("Бинарный файл:", html)
        self.assertIn("Файл слишком большой", html)
        self.assertIn("Изменился режим файла", html)
        self.assertIn("из-за ограничения объёма", html)
        self.assertIn("Построчное сравнение показано не для всех файлов", html)

    def test_nested_branch_pattern_and_branch_links(self):
        branch = "feature/turn-setup/axis_4"
        snap = {"branch": branch, "branches": ["main", branch],
                "entries": [{"kind": "tree", "name": "lorem", "path": "lorem"}]}
        html = render("repo", {**OWNER, "slug": "one", "named_branches": True,
                               "permission": "owner", "snap": snap})
        doc = Markup(html)
        field = next(x for x in doc.start("input") if x.get("name") == "new")
        compiled = re.compile(field["pattern"])
        self.assertEqual(field["maxlength"], "192")
        for good in (branch, "A" * 64, "a/b/c/d/e/f/g/h", "topic/HEAD"):
            self.assertTrue(compiled.fullmatch(good), good)
        for bad in ("HEAD", "A" * 65, "a/b/c/d/e/f/g/h/i", "/a", "a/", "a//b", "a/.b", "a/_b"):
            self.assertFalse(compiled.fullmatch(bad), bad)
        href = next(x["href"] for x in doc.start("a") if x.get("class") == "file-row")
        self.assertIn("branch=feature%2Fturn-setup%2Faxis_4", href)
        self.assertIn('class="branch-form branch-switcher"', html)
        self.assertIn(f'<code translate="no">{branch}</code>', html)
        branch_links = [x["href"] for x in doc.start("a") if x.get("aria-current") == "location"]
        self.assertIn("/r/one?branch=feature%2Fturn-setup%2Faxis_4", branch_links)
        self.assertEqual(parse_qs(urlsplit(href).query), {"branch": [branch], "path": ["lorem"]})

    def test_three_way_merge_button_different_from_fast_forward_and_ref_checked(self):
        target, source, base = "d" * 40, "a" * 40, "b" * 40
        record = {"id": 9, "state": "open", "source": "feature/setup", "target": "main",
                  "source_oid": source, "target_oid": target}
        ctx = {**OWNER, "slug": "one", "permission": "owner", "pull": record,
               "merge_state": "mergeable3", "merge_base": base, "current_source_oid": source,
               "current_target_oid": target}
        html = render("pull", ctx)
        doc = Markup(html)
        self.assertIn('id="pull-comparison-state">Можно создать коммит слияния', html)
        self.assertIn("двумя родителями", html)
        self.assertIn("Создать коммит слияния</button>", html)
        self.assertIn(f"Общий предок: <code>{base}</code>", html)
        self.assertIn({"type": "hidden", "name": "expected_source", "value": source}, doc.start("input"))
        self.assertIn({"type": "hidden", "name": "expected_target", "value": target}, doc.start("input"))
        self.assertNotIn('id="pull-merge"', render("pull", {**ctx, "permission": "viewer"}))
        self.assertNotIn('id="pull-merge"', render("pull", {**ctx, "current_target_oid": "c" * 40}))
        ff = render("pull", {**ctx, "merge_state": "ready"})
        self.assertIn("Слить изменения</button>", ff)
        self.assertNotIn("Создать коммит слияния</button>", ff)
        for landed, did_three_way in ((source, False), ("e" * 40, True)):
            merged = render("pull", {**ctx, "pull": {**record, "state": "merged", "merged_oid": landed}})
            self.assertEqual("Forge создал коммит слияния с двумя родителями" in merged, did_three_way)
            self.assertNotIn('id="pull-merge"', merged)

    def test_conflicted_and_ambiguous_never_offer_merge_and_hide_raw_reasons(self):
        pull = {"id": 9, "state": "open", "source_oid": "a" * 40, "target_oid": "b" * 40}
        ctx = {**OWNER, "slug": "one", "permission": "contributor", "pull": pull}
        conflict = render("pull", {**ctx, "merge_state": "conflicted", "conflict_count": 40,
            "conflicts": [{"path": '<img src=x>', "reason": "modify-delete"},
                          {"path": "common.txt", "reason": "untrusted<raw>"}],
            "conflicts_truncated": True})
        html = Markup(conflict)
        self.assertFalse(html.start("img"))
        self.assertIn("&lt;img src=x&gt;", conflict)
        self.assertIn("Файл изменён в одной ветке и удалён в другой", conflict)
        self.assertNotIn("untrusted", conflict)
        self.assertIn("Конфликтующих путей: 40", conflict)
        self.assertIn("Показаны не все конфликтующие пути.", conflict)
        self.assertNotIn('id="pull-merge"', conflict)
        for state, copy in (("ambiguous", "Общий предок неоднозначен"),
                            ("unrelated", "Нет общего предка"),
                            ("unsupported", "Автоматическое слияние недоступно")):
            blocked = render("pull", {**ctx, "merge_state": state, "conflict_reason": "<internal>"})
            self.assertIn(copy, blocked)
            self.assertNotIn('id="pull-merge"', blocked)
            self.assertNotIn("internal", blocked)

    def test_tags_are_actual_records_and_markdown_falls_back_to_bounded_source(self):
        ctx = {**OWNER, "slug": "one", "permission": "owner",
               "snap": {"branch": "main", "branches": ["main"]}}
        self.assertNotIn('id="repo-tags"', render("repo", ctx))
        tags = [("v1.0<script>", "a" * 40)]
        html = render("repo", {**ctx, "tags": tags})
        self.assertIn('id="repo-tags"', html)
        self.assertIn("v1.0&lt;script&gt;", html)
        self.assertFalse(Markup(html).start("script"))
        self.assertIn("git push origin refs/tags/v1.0", html)
        viewer = render("repo", {**ctx, **READER, "permission": "viewer", "tags": tags})
        self.assertIn('id="repo-tags"', viewer)
        self.assertNotIn("git push origin refs/tags/v1.0", viewer)
        self.assertIn("В репозитории пока нет тегов.", render("repo", {**ctx, "tags": []}))
        text = "<b>line</b>\n" * 2049
        readme = render("repo", {**ctx, "readme": {"path": "README.md", "kind": "text", "text": text}})
        self.assertIn("README показан как исходный текст.", readme)
        self.assertIn("&lt;b&gt;line&lt;/b&gt;", readme)
        self.assertFalse(Markup(readme).start("b"))

    def test_lfs_setup_is_opt_in_and_does_not_offer_web_mutations(self):
        base = {**OWNER, "slug": "one", "permission": "owner"}
        for off in (False, None, "true", 1):
            html = render("repo", {**base, "lfs_enabled": off})
            self.assertNotIn('id="lfs-help"', html)
            self.assertNotIn("git lfs install", html)
        self.assertNotIn("git lfs install", render("repo", base))
        enabled = render("repo", {**base, "lfs_enabled": True})
        doc = Markup(enabled)
        self.assertIn('id="lfs-help"', enabled)
        self.assertIn('class="lfs-clone-note"', enabled)
        self.assertIn("git lfs install", enabled)
        self.assertIn("git lfs track '*.step'\ngit add .gitattributes", enabled)
        self.assertTrue(all("lfs" not in form["action"] for form in doc.start("form")))
        self.assertFalse(any("download" in link for link in doc.start("a")))
        viewer = render("repo", {**base, **READER, "permission": "viewer", "lfs_enabled": True})
        self.assertIn('id="lfs-help"', viewer)
        self.assertIn("git lfs pull", viewer)
        self.assertNotIn("git lfs track '*.step'", viewer)

    def test_lfs_pointer_displays_unverified_metadata_and_preserves_original(self):
        oid = "3a" * 32
        raw = f"version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 23456789\n"
        snap = {"branch": "main", "branches": ["main"], "path": "fixture/shape.step",
                "kind": "blob", "text": raw}
        ctx = {**READER, "slug": "one", "permission": "viewer", "lfs_enabled": True, "snap": snap}
        html = render("repo", ctx)
        doc = Markup(html)
        self.assertIn('id="lfs-pointer"', html)
        self.assertIn('id="lfs-pointer-size">23\u202f456\u202f789 байт', html)
        self.assertIn(f'id="lfs-pointer-oid">{oid}', html)
        self.assertIn("Наличие объекта в хранилище не проверялось.", html)
        self.assertIn("git lfs pull", html)
        self.assertIn("Исходный указатель", html)
        self.assertIn('<code>' + raw + '</code>', html)
        self.assertFalse(any("lfs/objects" in link.get("href", "") for link in doc.start("a")))
        self.assertFalse(any("download" in link for link in doc.start("a")))
        disabled = render("repo", {**ctx, "lfs_enabled": False})
        self.assertNotIn('id="lfs-pointer"', disabled)
        self.assertIn('<code>' + raw + '<br aria-hidden="true"></code>', disabled)
        self.assertEqual(disabled.count('<span id="L'), 3)
        self.assertNotIn('id="lfs-pointer"', render("repo", {**ctx, "snap": {**snap, "preview_limited": True}}))

    def test_lfs_pointer_rejects_noncanonical_and_unrecognized_text_without_hiding_source(self):
        oid = "af" * 32
        raw = f"version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize 9\n"
        ctx = {**READER, "slug": "one", "permission": "viewer", "lfs_enabled": True}
        for bad in (
            raw[:-1], raw.replace("\n", "\r\n"), raw.replace(oid, oid.upper()),
            raw.replace("size 9", "size 09"), raw.replace("size 9", "size 0"),
            raw.replace("size 9", "size -9"), raw.replace("size 9", "size +9"),
            raw.replace("size 9", "size 9223372036854775808"), raw.replace("sha256", "sha1"),
            raw + "\n", raw + "<img src=x>", raw.replace("github.com", "example.test"),
            raw.replace("oid sha256:", f"ext-0-new sha256:{oid}\noid sha256:"),
        ):
            with self.subTest(raw=bad):
                html = render("repo", {**ctx, "snap": {
                    "branch": "main", "path": "normal.txt", "kind": "blob", "text": bad,
                }})
                doc = Markup(html)
                self.assertNotIn('id="lfs-pointer"', html)
                self.assertIn({"class": "source numbered", "tabindex": "0", "aria-label": "Содержимое файла"}, doc.start("pre"))
                self.assertIn("<code>" + escape(bad), html)
                self.assertFalse(doc.start("img"))

    def test_tracked_readme_pointer_is_not_treated_as_markdown(self):
        raw = f"version https://git-lfs.github.com/spec/v1\noid sha256:{'a' * 64}\nsize 72\n"
        ctx = {**READER, "slug": "one", "lfs_enabled": True, "snap": {"branch": "main", "branches": ["main"]},
               "readme": {"kind": "text", "path": "README.md", "text": raw}}
        html = render("repo", ctx)
        self.assertIn('id="readme"', html)
        self.assertIn('id="lfs-pointer"', html)
        self.assertNotIn("class=\"readme-markdown\"", html)
        self.assertIn('<code>' + raw + '</code>', html)

    def test_empty_repository_import_help_uses_authorized_clone_url_only(self):
        url = "https://git.example.test/git/one.git"
        ctx = {**OWNER, "slug": "one", "permission": "owner", "clone_url": url,
               "snap": {"branch": "main", "branches": []}}
        for granted in ("owner", "contributor"):
            html = render("repo", {**ctx, "permission": granted})
            self.assertIn("Перенести существующую ветку", html)
            self.assertIn(f"git remote add rattle {url}\ngit push rattle HEAD:refs/heads/main", html)
            self.assertIn("не меняют <code>origin</code>", html)
            self.assertIn("Остальные поддерживаемые ветки отправляйте по одной.", html)
            self.assertNotIn("--force", html)
            self.assertNotIn("--mirror", html)
        self.assertNotIn('id="git-import-help"', render("repo", {**ctx, "permission": "viewer"}))
        self.assertNotIn('id="git-import-help"', render("repo", {
            **ctx, "snap": {"branch": "main", "branches": ["main"]},
        }))
        for invalid in ("https://u:pw@git.example.test/git/one.git",
                        "https://git.example.test/git/other.git",
                        "https://bad;name.test/git/one.git"):
            html = render("repo", {**ctx, "clone_url": invalid})
            self.assertIn('id="git-import-help"', html)
            self.assertNotIn("git remote add rattle https", html)
            self.assertNotIn("git remote add rattle /git", html)
            self.assertIn("git push rattle HEAD:refs/heads/main", html)

    def test_archive_zip_has_exact_branch_and_displayed_tip_without_lfs_expansion(self):
        tip = "ab" * 20
        old = "cd" * 20
        branch = "feature/cam-model"
        ctx = {**READER, "slug": "one", "permission": "viewer", "source_archive": True,
               "snap": {"branches": ["main", branch], "branch": branch,
                        "commits": [{"oid": tip}, {"oid": old}]}}
        html = render("repo", ctx)
        doc = Markup(html)
        self.assertIn('id="source-archive"', html)
        self.assertIn("Файлы Git LFS остаются указателями.", html)
        self.assertIn("без истории Git", html)
        link = next(a for a in doc.start("a") if a.get("id") == "source-archive-link")
        self.assertEqual(urlsplit(link["href"]).path, "/r/one/archive.zip")
        self.assertIn("branch=feature%2Fcam-model", link["href"])
        self.assertEqual(parse_qs(urlsplit(link["href"]).query), {"branch": [branch], "oid": [tip]})
        self.assertNotIn("download", link)
        for changes in ({"source_archive": False}, {"source_archive": "true"}, {"permission": "none"}):
            self.assertNotIn('id="source-archive"', render("repo", {**ctx, **changes}))
        for invalid in ("0" * 40, "invalid"):
            snap = {**ctx["snap"], "commits": [{"oid": invalid}]}
            self.assertNotIn('id="source-archive"', render("repo", {**ctx, "snap": snap}))
        self.assertNotIn('id="source-archive"', render("repo", {
            **ctx, "snap": {"branches": [], "branch": "main", "commits": []},
        }))

    def test_main_fragment_unique_on_every_page(self):
        for page in ("login", "repo", "repo_settings", "repos", "pulls", "pull", "settings", "tokens", "error"):
            doc = Markup(render(page, OWNER))
            self.assertEqual(sum(x.get("id") == "content" for x in doc.start("main")), 1)
            self.assertIn({"class": "skip", "href": "#content"}, doc.start("a"))


if __name__ == "__main__":
    unittest.main()
