"""Rendering assertions for the dedicated private repository pilot mode."""

import re
import unittest
from html import unescape
from urllib.parse import parse_qs, urlsplit

from forge_large_ui import render_repo, settings_panel
from forge_ui import render


OWNER = {
    "role": "owner", "permission": "owner", "username": "own<script>", "slug": "fixture",
    "csrf": 'csrf"><x>',
    "clone_url": "https://forge.example.invalid/git/fixture.git",
}
VIEWER = {**OWNER, "role": "reader", "permission": "viewer", "username": "reader"}


class LargeModeUITests(unittest.TestCase):
    def test_empty_pilot_shows_actual_stock_git_command_for_owner(self):
        html = render_repo({**OWNER, "tip": None})
        self.assertIn("Пилотный режим Git для крупных файлов без LFS.", html)
        self.assertIn("Ветка main пока пуста", html)
        self.assertIn("git -c pack.window=0 push origin HEAD:main", html)
        self.assertIn("не переиспользует", html)
        self.assertIn('<code id="clone-url">https://forge.example.invalid/git/fixture.git</code>', html)
        self.assertIn('href="/r/fixture/settings"', html)
        self.assertIn("own&lt;script&gt;", html)
        for size in ("32 МиБ", "40 МиБ", "48 МиБ", "56 МиБ", "128 объектов"):
            self.assertIn(size, html)
        for option in ("/r/fixture/pulls", "/r/fixture/archive.zip", 'id="branch"', "/branches",
                       '<h2 id="files-title">', "/r/fixture/issues"):
            self.assertNotIn(option, html)

    def test_viewer_sees_tip_and_usable_clone_but_no_mutations(self):
        oid = "1234567890ab" + "0" * 28
        html = render_repo({**VIEWER, "tip": oid, "large_mode_issues": True})
        self.assertIn('title="' + oid + '">1234567890ab</code>', html)
        self.assertIn('href="/r/fixture/issues"', html)
        self.assertIn('id="clone-url"', html)
        self.assertNotIn('href="/r/fixture/settings"', html)
        self.assertNotIn("git -c pack.window", html)
        self.assertNotIn("Ветка main пока пуста", html)
        self.assertNotIn("stream-enable-form", html)
        self.assertNotIn("git -c pack.window", render_repo({**VIEWER, "tip": None}))

    def test_invalid_or_absent_data_never_echoed_as_tip_or_command(self):
        html = render_repo({**OWNER, "tip": '<script>', "clone_url": 'https://secret@invalid/git/fixture.git'})
        self.assertIn("Не удалось определить текущий коммит.", html)
        self.assertNotIn('id="stream-main-oid"', html)
        self.assertNotIn("<script>", html)
        self.assertIn('<code id="clone-url">/git/fixture.git</code>', html)
        self.assertNotIn("secret", html)
        forbidden = render_repo({**VIEWER, "permission": None})
        self.assertNotIn('id="clone-url"', forbidden)
        self.assertNotIn('id="clone-url"', render_repo({**OWNER, "slug": ".."}))

    def test_settings_offer_requires_owner_and_current_eligibility(self):
        eligible = {**OWNER, "large_mode_eligible": True}
        html = settings_panel(eligible)
        self.assertIn('id="stream-enable-form" method="post" action="/stream/enable"', html)
        self.assertIn('name="slug" value="fixture"', html)
        self.assertIn('name="csrf" value="csrf&quot;&gt;&lt;x&gt;"', html)
        self.assertIn('aria-describedby="stream-enable-note"', html)
        self.assertIn("Включить пилотный режим", html)
        self.assertIn("Только для пустого репозитория", html)
        self.assertEqual(settings_panel(OWNER), "")
        self.assertEqual(settings_panel({**VIEWER, "large_mode_eligible": True}), "")
        self.assertEqual(settings_panel({**eligible, "permission": "contributor"}), "")
        self.assertEqual(settings_panel({**eligible, "slug": "../another"}), "")
        done = settings_panel({**eligible, "large_mode_enabled": True})
        self.assertIn("Режим включён.", done)
        self.assertNotIn("stream-enable-form", done)

    def test_delta_status_defaults_off_and_only_true_enables_pilot_help(self):
        for flag in (None, False, "true", 1):
            with self.subTest(flag=flag):
                html = render_repo({**OWNER, "tip": None, "large_delta_enabled": flag})
                self.assertIn('id="stream-delta-status" data-mode="full-only"', html)
                self.assertIn("Дельты выключены", html)
                self.assertIn("git -c pack.window=0 push origin HEAD:main", html)
                self.assertNotIn("OFS_DELTA", html)
                self.assertNotIn("REF_DELTA", html)
        self.assertIn('data-mode="full-only"', render_repo(OWNER))
        for tip in (None, "ab89" * 10):
            html = render_repo({**OWNER, "tip": tip, "large_delta_enabled": True})
            self.assertIn('id="stream-delta-status" data-mode="pack-local"', html)
            self.assertIn("<code>OFS_DELTA</code>", html)
            self.assertIn("<code>REF_DELTA</code>", html)
            self.assertIn("Длина цепочки до 8 дельт.", html)
            self.assertIn("с базой вне пакета не принимаются", html)
            self.assertIn("git push origin HEAD:main", html)
            self.assertIn('<details class="repo-disclosure" id="large-delta-fallback">', html)
            self.assertIn("pack.window=0", html)
            self.assertIn("может переиспользовать дельты", html)
            self.assertNotIn("Дельты выключены", html)
            self.assertIn("Только <code>main</code>. Теги и другие ветки не принимаются.", html)
        viewer = render_repo({**VIEWER, "tip": "ab89" * 10, "large_delta_enabled": True})
        self.assertIn('data-mode="pack-local"', viewer)
        self.assertNotIn("push origin HEAD", viewer)

    def test_normal_repo_template_unchanged(self):
        html = render("repo", OWNER)
        self.assertIn('<h2 id="files-title">Файлы</h2>', html)
        self.assertIn('href="/r/fixture/pulls"', html)
        self.assertNotIn("Пилотный режим", html)


TIP = "55ab" * 10
PARENT = "321a" * 10


def render_browse(section="tree", path=(), **data):
    return render_repo({**VIEWER, "tip": TIP, "browse": {
        "tip": TIP, "section": section, "path": path, **data,
    }})


def linked_queries(html):
    return [parse_qs(urlsplit(unescape(href)).query)
            for href in re.findall(r'href="(/r/fixture/large\?[^"]*)"', html)]


class BrowseUITests(unittest.TestCase):
    def test_root_listing_links_are_pinned_to_real_tree_and_files(self):
        html = render_browse(entries=[
            {"kind": "blob", "name": 'Настройка & <test>.txt', "mode": "100644"},
            {"kind": "tree", "name": "CAM & детали", "mode": "40000"},
            {"kind": "tree", "name": "..", "mode": "40000"},
            {"kind": "tree", "name": ".git", "mode": "40000"},
            {"kind": "tree", "name": "bad\\name", "mode": "40000"},
            {"kind": "blob", "name": "bad\u202ename", "mode": "100644"},
        ])
        self.assertIn('id="large-tree"', html)
        self.assertIn('id="large-breadcrumbs"', html)
        self.assertIn("Настройка &amp; &lt;test&gt;.txt", html)
        self.assertNotIn("<test>", html)
        self.assertIn("Некоторые записи не показаны", html)
        self.assertNotIn('id="large-readme"', html)
        self.assertEqual(linked_queries(html), [
            {"view": ["history"], "tip": [TIP]},
            {"view": ["tree"], "tip": [TIP], "path": ["CAM & детали"]},
            {"view": ["file"], "tip": [TIP], "path": ['Настройка & <test>.txt']},
        ])

    def test_generated_maximum_utf8_path_fits_transport_budget(self):
        path = ("Я" * 127,) * 16
        leaf = "абвгдеж"
        expected = "/".join((*path, leaf))
        self.assertEqual(len(expected.encode()), 4094)
        html = render_browse(path=path, entries=[{"kind": "blob", "name": leaf}])
        file_link = re.search(r'href="([^"]+view=file[^"]+)"', html)
        self.assertIsNotNone(file_link)
        parsed = urlsplit(unescape(file_link[1]))
        self.assertLessEqual(len(parsed.query.encode("ascii")), 12544)
        self.assertEqual(parse_qs(parsed.query)["path"], [expected])

    def test_nested_text_escaped_and_breadcrumbs_link_each_ancestor(self):
        shown = '<script>never run</script>\nG1 X12 & inspect\n'
        html = render_browse("file", ("детали", "резцы & углы", "Файл %.txt"),
                             kind="text", size=len(shown.encode()), text=shown)
        self.assertIn('id="large-file-preview"', html)
        self.assertIn("&lt;script&gt;never run&lt;/script&gt;", html)
        self.assertIn("G1 X12 &amp; inspect", html)
        self.assertNotIn("<script>", html)
        self.assertIn('<span aria-current="page">Файл %.txt</span>', html)
        self.assertEqual(linked_queries(html), [
            {"view": ["versions"], "tip": [TIP], "path": ["детали/резцы & углы/Файл %.txt"],
             "rev": [TIP], "blame": ["1"]},
            {"view": ["versions"], "tip": [TIP], "path": ["детали/резцы & углы/Файл %.txt"]},
            {"view": ["history"], "tip": [TIP]},
            {"view": ["tree"], "tip": [TIP]},
            {"view": ["tree"], "tip": [TIP], "path": ["детали"]},
            {"view": ["tree"], "tip": [TIP], "path": ["детали/резцы & углы"]},
        ])

    def test_binary_and_large_only_metadata_no_blob_download_or_bytes(self):
        for kind, size in (("binary", 7), ("large", 2_097_152)):
            with self.subTest(kind=kind):
                html = render_browse("file", ("fixture.bin",), kind=kind, size=size, text="ignored body bytes")
                self.assertIn('id="large-file-size">' + format(size, ",").replace(",", " ") + ' байт', html)
                self.assertNotIn("ignored body bytes", html)
                self.assertNotIn('id="large-file-preview"', html)
                self.assertNotIn("archive.zip", html)
                self.assertNotIn(" download=", html)
                self.assertIn("локальную копию Git", html)

    def test_text_preview_has_defensive_utf8_boundary_and_explicit_limit(self):
        html = render_browse("file", ("preview.txt",), kind="text",
                             size=120000, text="Я" * 60_000 + "must_not_be_here")
        match = re.search(r'<code>([^<]+)</code></pre>', html)
        self.assertEqual(len(match[1].encode("utf-8")), 16 * 1024)
        self.assertIn("только первые 16 КиБ", html)
        self.assertNotIn("must_not_be_here", html)

    def test_history_subjects_bounded_and_no_historical_oid_href(self):
        items = [{"oid": TIP, "subject": "<b>Отправка</b>"},
                 {"oid": PARENT, "subject": "До обновления"}]
        html = render_browse("history", commits=items, commits_truncated=True)
        self.assertIn('id="large-history"', html)
        self.assertIn("&lt;b&gt;Отправка&lt;/b&gt;", html)
        self.assertIn(f'<code title="{PARENT}">{PARENT[:12]}</code>', html)
        self.assertIn("часть истории по первому родителю", html)
        self.assertEqual(linked_queries(html), [{"view": ["tree"], "tip": [TIP]}])

    def test_readme_only_if_provided_escapes_markup_and_has_file_link(self):
        html = render_browse(entries=[{"kind": "blob", "name": "README.md"}], readme={
            "path": "README.md", "kind": "text",
            "text": "# Заголовок\n\n<strong>Авторский текст</strong>\n\n[Подсказка](https://example.invalid)",
        })
        self.assertIn('id="large-readme"', html)
        self.assertIn("<h3>Заголовок</h3>", html)
        self.assertIn("&lt;strong&gt;Авторский текст&lt;/strong&gt;", html)
        self.assertNotIn("https://example.invalid", html)
        self.assertIn({"view": ["file"], "tip": [TIP], "path": ["README.md"]}, linked_queries(html))

    def test_empty_incomplete_and_inconsistent_data_not_fabricated(self):
        empty = render_repo({**VIEWER, "tip": None, "browse": {
            "tip": None, "section": "tree", "path": (), "entries": [],
        }})
        self.assertIn("Ветка main пока пуста", empty)
        self.assertNotIn('id="large-history-link"', empty)
        self.assertNotIn('id="large-file-preview"', empty)
        refused = render_repo({**VIEWER, "tip": TIP, "browse": {
            "tip": PARENT, "section": "tree", "path": (), "entries": [],
        }})
        self.assertIn("Снимок недоступен", refused)
        self.assertNotIn(PARENT, refused)
        self.assertIn("Некоторые записи не показаны", render_browse(entries=[], entries_truncated=True))
        self.assertNotIn("Эта папка пуста", render_browse(entries=[], entries_truncated=True))


class MultiBranchUITests(unittest.TestCase):
    branch = "feature/cam-tests"

    def context(self, who=OWNER, **kwargs):
        return {
            **who, "tip": TIP, "large_branches_enabled": True, "branch": self.branch,
            "branch_heads": {"main": PARENT, self.branch: TIP}, **kwargs,
        }

    def test_owner_links_branch_pin_and_selected_form(self):
        html = render_repo(self.context(browse={
            "tip": TIP, "section": "tree", "path": (), "entries": [{"kind": "tree", "name": "models"}],
            "readme": {"name": "README.md", "kind": "text", "text": "# Main branch? No."},
        }))
        self.assertIn('id="large-branch-picker"', html)
        self.assertIn('id="large-branch-form" class="inline-create" method="post" action="/large/branches"', html)
        self.assertIn('name="source" value="' + self.branch + '"', html)
        self.assertIn('name="tip" value="' + TIP + '"', html)
        self.assertIn('name="csrf" value="csrf&quot;&gt;&lt;x&gt;"', html)
        self.assertIn('name="name" required maxlength="192"', html)
        self.assertIn('href="/r/fixture/large?branch=feature%2Fcam-tests', html)
        self.assertIn('id="large-snapshot-branch">' + self.branch + '</code>', html)
        self.assertIn("До 16 веток", html)
        self.assertIn("HEAD:refs/heads/" + self.branch, html)
        for query in linked_queries(html):
            self.assertEqual(query["tip"], [PARENT if query["branch"] == ["main"] else TIP])
        self.assertIn({"branch": [self.branch], "view": ["file"], "tip": [TIP],
                       "path": ["README.md"]}, linked_queries(html))

    def test_viewer_chooser_without_create_and_contributor_form(self):
        browse = {"tip": TIP, "section": "file", "path": ("models", "model.txt"),
                  "kind": "text", "size": 6, "text": "source"}
        viewer = render_repo(self.context(VIEWER, browse=browse))
        self.assertIn('id="large-branch-picker"', viewer)
        self.assertNotIn('id="large-branch-form"', viewer)
        self.assertNotIn('href="/r/fixture/settings"', viewer)
        self.assertIn({"branch": [self.branch], "view": ["tree"], "tip": [TIP],
                       "path": ["models"]}, linked_queries(viewer))
        contributor = render_repo(self.context({**VIEWER, "permission": "contributor", "role": "writer"}, browse=browse))
        self.assertIn('id="large-branch-form"', contributor)

    def test_disabled_default_keeps_branch_free_urls_and_no_controls(self):
        html = render_repo(self.context(large_branches_enabled=False, browse={
            "tip": TIP, "section": "tree", "path": (), "entries": [{"kind": "tree", "name": "models"}],
        }))
        self.assertNotIn('id="large-branch-picker"', html)
        self.assertNotIn('id="large-branch-form"', html)
        self.assertNotIn("branch=", html)
        self.assertIn("HEAD:main", html)
        self.assertIn("Только <code>main</code>", html)

    def test_invalid_branch_ref_not_turned_into_link_or_command(self):
        browse = {"tip": TIP, "section": "tree", "path": (), "entries": [{"kind": "blob", "name": "file.txt"}]}
        for overrides in ({"branch": "evil; curl"}, {"branch": "feature/absent"},
                          {"branch_heads": {"main": PARENT, self.branch: PARENT}}):
            html = render_repo(self.context(**overrides, browse=browse))
            self.assertIn("Снимок недоступен", html)
            self.assertNotIn("file.txt", html)
            self.assertNotIn('id="large-branch-picker"', html)
            self.assertNotIn('id="large-branch-form"', html)
            self.assertNotIn("curl", html)

    def test_unborn_and_cap_have_no_creation_until_available(self):
        unborn = render_repo(self.context(tip=None, branch="main", branch_heads={}, browse=None))
        self.assertIn("Ветка main пока пуста", unborn)
        self.assertNotIn('id="large-branch-form"', unborn)
        heads = {"main": PARENT, self.branch: TIP, **{"feature/f" + str(i): TIP for i in range(14)}}
        full = render_repo(self.context(branch_heads=heads, browse={"tip": TIP, "section": "tree", "path": (), "entries": []}))
        self.assertIn("Достигнут лимит в 16 веток", full)
        self.assertNotIn('id="large-branch-form"', full)


class ThinPackUITests(unittest.TestCase):
    def context(self, **args):
        return {**OWNER, "tip": TIP, "large_mode_enabled": True, "large_thin_enabled": True,
                "large_delta_enabled": True, **args}

    def test_explicit_thin_mode_separates_incoming_and_outgoing(self):
        html = render_repo(self.context())
        self.assertIn('id="stream-delta-status" data-mode="reachable-thin"', html)
        self.assertIn("Входящий <code>push</code>", html)
        self.assertIn("должна быть достижима из текущей истории этого репозитория", html)
        self.assertIn("Базы из другого репозитория не используются", html)
        self.assertIn("до 40 МиБ на входящий Git-пакет", html)
        self.assertIn("до 16 внешних баз, до 64 МиБ уникальных данных", html)
        self.assertIn("до 128 МиБ с учётом повторных чтений", html)
        self.assertIn('id="stream-export-status"', html)
        self.assertIn("<code>git clone</code> и <code>git fetch</code>", html)
        self.assertIn("полный пакет объектов, до 57 МиБ", html)
        self.assertIn("Сервер не отправляет тонкие пакеты", html)
        self.assertNotIn("с базой вне пакета не принимаются", html)
        self.assertIn("Только <code>main</code>", html)

    def test_off_OR_prerequisite_failure_keeps_previous_language(self):
        for config, mode in (
                ({"large_thin_enabled": False}, "pack-local"),
                ({"large_thin_enabled": "true"}, "pack-local"),
                ({"large_mode_enabled": False}, "pack-local"),
                ({"large_delta_enabled": False}, "full-only"),
        ):
            with self.subTest(config=config):
                html = render_repo(self.context(**config))
                self.assertIn('data-mode="' + mode + '"', html)
                self.assertIn("с базой вне пакета не принимаются", html)
                self.assertNotIn('id="stream-export-status"', html)
                self.assertNotIn('data-mode="reachable-thin"', html)

    def test_thin_mode_independent_of_real_branch_switch(self):
        html = render_repo(self.context(large_branches_enabled=True, branch="main",
                                       branch_heads={"main": TIP, "feature/cam": PARENT}))
        self.assertIn('data-mode="reachable-thin"', html)
        self.assertIn('id="large-branch-picker"', html)
        self.assertIn("До 16 веток", html)


class AttachmentUITests(unittest.TestCase):
    def context(self, **args):
        return {**VIEWER, "tip": TIP, "large_downloads_enabled": True, **args}

    @staticmethod
    def action(html, name):
        href = re.search(r'id="large-' + name + r'-link"[^>]+href="([^"]+)"', html)
        return urlsplit(unescape(href[1])) if href else None

    def test_tree_and_history_offer_full_branch_zip_not_file(self):
        for section in ("tree", "history"):
            with self.subTest(section=section):
                html = render_repo(self.context(browse={"tip": TIP, "section": section, "path": (), "entries": []}))
                archive = self.action(html, "archive")
                self.assertEqual(archive.path, "/r/fixture/large/archive.zip")
                self.assertEqual(parse_qs(archive.query), {"branch": ["main"], "tip": [TIP]})
                self.assertIsNone(self.action(html, "raw"))
                self.assertIn("ZIP всей ветки на показанном коммите, без истории Git.", html)
                self.assertIn("Указатели Git LFS остаются указателями.", html)
                self.assertNotIn("ZIP и скачивание отдельных файлов из браузера недоступны.", html)

    def test_exact_file_download_for_all_preview_types_with_pinned_utf8_path(self):
        files = ("CAM & детали", "контур+50%.bin")
        branch = "feature/cam/setup"
        for kind in ("text", "large", "binary"):
            with self.subTest(kind=kind):
                html = render_repo(self.context(large_branches_enabled=True, branch=branch,
                    branch_heads={"main": PARENT, branch: TIP}, browse={
                        "tip": TIP, "section": "file", "path": files, "kind": kind, "size": 6,
                        "text": "source" if kind == "text" else None,
                    }))
                raw, archive = self.action(html, "raw"), self.action(html, "archive")
                self.assertEqual(raw.path, "/r/fixture/large/raw")
                self.assertEqual(parse_qs(raw.query), {"branch": [branch], "tip": [TIP], "path": ["/".join(files)]})
                self.assertEqual(parse_qs(archive.query), {"branch": [branch], "tip": [TIP]})
                self.assertIn('aria-describedby="large-raw-note"', html)
                self.assertIn('aria-describedby="large-archive-note"', html)
                self.assertNotIn(" download=", html)  # Only an actual server attachment should be downloaded.
                if kind != "text":
                    self.assertIn("Скачайте файл или откройте его в локальной копии Git.", html)

    def test_no_fake_link_when_unborn_flagoff_or_snapshot_invalid(self):
        views = (
            self.context(tip=None, browse=None),
            self.context(browse={"tip": PARENT, "section": "tree", "path": ()}),
            self.context(large_downloads_enabled=False, browse={"tip": TIP, "section": "file",
                         "path": ("ok.txt",), "kind": "text", "text": "ok"}),
            self.context(browse={"tip": TIP, "section": "file", "path": ("..",), "kind": "binary"}),
            self.context(permission="none", browse={"tip": TIP, "section": "tree", "path": ()}),
        )
        for ctx in views:
            with self.subTest(ctx=ctx):
                html = render_repo(ctx)
                self.assertIsNone(self.action(html, "raw"))
                self.assertIsNone(self.action(html, "archive"))


class HistoryProfileUITests(unittest.TestCase):
    def owner(self, **args):
        return {**OWNER, "large_mode_enabled": True, **args}

    def test_owner_opt_in_has_explicit_unchecked_required_consent(self):
        html = settings_panel(self.owner(large_history_available=True, large_history_extended=False))
        self.assertIn('id="large-history-settings" data-profile="standard"', html)
        self.assertIn('id="large-history-form" method="post" action="/large/history/enable"', html)
        self.assertIn('name="confirm" value="extended" required', html)
        self.assertNotIn(" checked", html)
        self.assertIn('name="csrf" value="csrf&quot;&gt;&lt;x&gt;"', html)
        self.assertIn('name="slug" value="fixture"', html)
        self.assertIn("старые версии Forge не смогут обслуживать этот репозиторий", html)
        self.assertIn("Ограничения на один push, файл и ZIP не меняются.", html)

    def test_opt_in_not_for_readers_or_non_large_repos_or_disabled_server(self):
        self.assertEqual(settings_panel({**VIEWER, "large_mode_enabled": True, "large_history_available": True}), "")
        for ctx in (self.owner(large_history_available=False),
                    self.owner(large_mode_enabled=False, large_history_available=True, large_mode_eligible=True),
                    self.owner(large_history_available="true")):
            self.assertNotIn('id="large-history-form"', settings_panel(ctx))

    def test_extended_status_not_a_downgrade_and_paused_has_exact_service_advice(self):
        active = settings_panel(self.owner(large_history_available=True, large_history_extended=True))
        self.assertIn('data-profile="extended"', active)
        self.assertIn("196 МиБ", active)
        self.assertNotIn('id="large-history-form"', active)
        paused = settings_panel(self.owner(large_history_available=False, large_history_extended=True))
        self.assertIn('data-profile="paused"', paused)
        self.assertIn("Данные не удалены", paused)
        self.assertIn("<code>RV_HISTORY020=1</code>", paused)
        self.assertIn("<code>--history-large</code>", paused)
        self.assertNotIn('id="large-history-form"', paused)
        self.assertNotIn("/large/history/disable", paused)

    def test_paused_error_settings_link_is_owner_only_and_slug_validated(self):
        html = render("error", self.owner(history_paused_settings="fixture"))
        self.assertIn('id="history-paused-settings" href="/r/fixture/settings"', html)
        invalid = (
            {**VIEWER, "history_paused_settings": "fixture"},
            self.owner(username="", history_paused_settings="fixture"),
            self.owner(history_paused_settings="../fixture"),
            self.owner(history_paused_settings='x"><script>'),
            self.owner(),
        )
        for ctx in invalid:
            out = render("error", ctx)
            self.assertNotIn('id="history-paused-settings"', out)
            self.assertNotIn("<script>", out)

    def test_browse_limits_incoming_archive_and_history_are_distinct(self):
        common = dict(tip=TIP, large_downloads_enabled=True, browse={
            "tip": TIP, "section": "tree", "path": (), "entries": [],
        })
        standard = render_repo(self.owner(**common))
        self.assertIn('data-profile="standard"', standard)
        self.assertIn("до 128 уникальных объектов и 56 МиБ", standard)
        self.assertNotIn("512 уникальных", standard)
        self.assertNotIn("196 МиБ", standard)
        extended = render_repo(self.owner(**common, large_history_extended=True))
        self.assertIn('data-profile="extended"', extended)
        self.assertIn("до 512 уникальных объектов и 192 МиБ", extended)
        self.assertIn("полный пакет объектов, до 196 МиБ", extended)
        self.assertIn("128 объектов и 48 МиБ распакованных данных", extended)
        self.assertIn("До 32 МиБ на один файл, до 40 МиБ на входящий Git-пакет", extended)
        self.assertIn("до 56 МиБ содержимого, 64 МиБ на архив", extended)

    def test_import_budget_requires_both_extended_profile_and_explicit_flag(self):
        for extended in (False, True):
            for flag in (None, False, "true", 1, True):
                with self.subTest(extended=extended, flag=flag):
                    expected = 512 if extended and flag is True else 128
                    common = self.owner(large_history_extended=extended, import_512_enabled=flag,
                                        large_history_available=True, large_downloads_enabled=True)
                    landing = render_repo({**common, "tip": None})
                    self.assertIn(f'id="stream-incoming-limits" data-objects="{expected}"', landing)
                    self.assertIn(f"не более {expected} объектов и 48 МиБ", landing)
                    self.assertIn("до 40 МиБ", landing)
                    self.assertIn("до 56 МиБ содержимого, 64 МиБ на архив", landing)

                    settings = settings_panel(common)
                    self.assertIn(f'id="large-history-incoming-limit" data-objects="{expected}"', settings)
                    self.assertIn(f"До {expected} объектов во входящем пакете", settings)
                    self.assertEqual("входящий пакет сможет содержать до 512 объектов" in settings,
                                     not extended and flag is True)
                    self.assertEqual('id="large-history-form"' in settings, not extended)

        paused = settings_panel(self.owner(large_history_extended=True, import_512_enabled=True))
        self.assertNotIn('id="large-history-incoming-limit"', paused)


class LargePullUITests(unittest.TestCase):
    def detail(self, role=OWNER, **values):
        context = dict(role, large_mode_enabled=True, large_pr_enabled=True, merge_state="ready",
                       current_source_oid=TIP, current_target_oid=PARENT, pull={
                           "id": 1, "state": "open", "source": "feature/test", "target": "main",
                           "source_oid": TIP, "target_oid": PARENT, "title": "Сравнение",
                       })
        return render("pull", {**context, **values})

    def test_nav_and_policy_only_for_supported_large_repository(self):
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                ctx = {**OWNER, "large_mode_enabled": True, "large_pr_enabled": enabled,
                       "permission": "owner", "tip": TIP}
                for page, html in (("Code", render_repo(ctx)),
                                   ("Settings", render("repo_settings", ctx))):
                    self.assertEqual('href="/r/fixture/pulls"' in html, enabled, page)
                self.assertEqual('id="large-pr-policy"' in render("pulls", ctx), enabled)
        self.assertIn('href="/r/fixture/pulls"', render("repo", OWNER))

    def test_writer_gets_ff_only_and_reader_can_comment(self):
        html = self.detail()
        self.assertIn('id="large-pr-policy"', html)
        self.assertIn('id="pull-merge"', html)
        self.assertIn('name="expected_source" value="' + TIP + '"', html)
        self.assertIn("без создания нового коммита", html)
        self.assertNotIn("Создать коммит слияния", html)
        viewer = self.detail(VIEWER)
        self.assertNotIn('id="pull-merge"', viewer)
        self.assertIn('id="pull-comment"', viewer)

    def test_stale_and_diverged_never_get_a_merge_even_on_bad_3way_state(self):
        for override in ({"merge_state": "diverged"}, {"merge_state": "mergeable3"},
                         {"merge_state": "ready", "current_target_oid": "c1" * 20},
                         {"current_source_oid": None}, {"large_pr_enabled": False}):
            with self.subTest(override=override):
                html = self.detail(**override)
                self.assertNotIn('id="pull-merge"', html)
                self.assertNotIn("Создать коммит слияния", html)
        self.assertIn("Разошедшиеся ветки здесь не сливаются", self.detail(merge_state="diverged"))
        self.assertIn("Откройте новый запрос с актуальными коммитами", self.detail(merge_state="stale"))
        self.assertIn("Создать коммит слияния",
                      self.detail(large_mode_enabled=False, merge_state="mergeable3"))

    def test_binary_and_mode_only_rows_show_truthful_metadata(self):
        changes = [
            {"path": "Контур.bin", "status": "modified", "diff_kind": "binary", "diff": "+not real"},
            {"path": "check.sh", "status": "modified", "diff_kind": "mode-only",
             "old_mode": "100644", "new_mode": "100755"},
            {"path": "other.txt", "status": "added", "diff_kind": "not-previewed"},
        ]
        html = self.detail(changes=changes)
        self.assertIn("Бинарный файл: текстовое сравнение недоступно.", html)
        self.assertIn("Файл стал исполняемым (100644 → 100755). Содержимое файла не изменилось.", html)
        self.assertIn("Построчное сравнение не рассчитано для этого файла.", html)
        self.assertIn("Список показан без построчного сравнения", html)
        self.assertNotIn("not real", html)
        self.assertNotIn('<details class="pr-diff">', html)
        self.assertNotIn("Раскройте строку файла", html)


if __name__ == "__main__":
    unittest.main()
