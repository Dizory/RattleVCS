"""Actual Forge views with 0.23 import disabled/enabled, disposable loopback only."""

from contextlib import contextmanager
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from urllib.parse import urlencode

from forge_auth import Store
import forge_catalogue
import forge_history_profile
import forge_large_mode
from forge_server import make_server
from test_forge_roundtrip import ORIGIN, Client, commit, git, log_in, password


@contextmanager
def _server(root, options):
    with make_server(root, ("127.0.0.1", 0), ORIGIN, stream_enabled=True,
                     branch_enabled=True, history_enabled=True, **options) as server:
        loop = Thread(target=server.serve_forever, kwargs={"poll_interval": .03}, daemon=True)
        loop.start()
        try:
            yield Client(server.server_address[1])
        finally:
            server.shutdown()
            loop.join(timeout=5)


class ImportBudgetUISmoke(unittest.TestCase):
    def test_profiles_render_correct_object_caps_on_real_routes(self):
        with tempfile.TemporaryDirectory(prefix="rv-import-ui-") as directory:
            work = Path(directory).resolve()
            root = work / "forge"
            root.mkdir(mode=0o700)
            (root / "repos").mkdir(mode=0o700)
            store = Store(root / "auth")
            accounts = {role: password() for role in ("owner", "viewer")}
            store.bootstrap("owner", accounts["owner"])
            store.add_user("viewer", accounts["viewer"], "reader")
            for slug in ("classic", "extended", "ordinary"):
                forge_catalogue.create(root, store, slug)
                repo = root / "repos" / (slug + ".git")
                if slug != "ordinary":
                    self.assertTrue(forge_large_mode.activate(repo))
                if slug == "extended":
                    self.assertTrue(forge_history_profile.enable(repo))
                store.grant(slug, "viewer", "viewer")

            source = work / "source"
            source.mkdir()
            git(source, "init", "--object-format=sha1", "-b", "main", "-q")
            tip = commit(source, "README.md", b"# Synthetic import UI smoke\n").decode("ascii")

            for enabled in (False, True):
                options = {"import_512_enabled": True} if enabled else {}
                with self.subTest(import_enabled=enabled), _server(root, options) as client:
                    owner = log_in(client, "owner", accounts["owner"])
                    reader = log_in(client, "viewer", accounts["viewer"])
                    if not enabled:
                        for slug in ("classic", "extended"):
                            git(source, "-c", "pack.window=0", "push", client.git_url(slug),
                                "main", account=("owner", accounts["owner"]))

                    for slug, expected in (("classic", 128), ("extended", 512 if enabled else 128)):
                        base = "/r/" + slug
                        query = urlencode({"branch": "main", "view": "file", "tip": tip, "path": "README.md"})
                        for url in (base, base + "/large?" + query):
                            read = client.get(url, cookie=reader)
                            self.assertEqual(read.status, 200)
                            code = read.body.decode("utf-8")
                            self.assertIn(f'id="stream-incoming-limits" data-objects="{expected}"', code)
                            self.assertIn(f"не более {expected} объектов и 48 МиБ", code)
                            self.assertIn("до 40 МиБ", code)
                            self.assertIn("до 56 МиБ содержимого, 64 МиБ на архив", code)
                        read = client.get(base + "/settings", cookie=owner)
                        self.assertEqual(read.status, 200)
                        settings = read.body.decode("utf-8")
                        self.assertIn(f'id="large-history-incoming-limit" data-objects="{expected}"', settings)
                        self.assertIn(f"До {expected} объектов во входящем пакете", settings)
                        self.assertEqual("входящий пакет сможет содержать до 512 объектов" in settings,
                                         enabled and slug == "classic")
                        self.assertIn(client.get(base + "/settings", cookie=reader).status, (403, 404))
                    read = client.get("/r/ordinary", cookie=reader)
                    self.assertEqual(read.status, 200)
                    self.assertNotIn(b'id="stream-incoming-limits"', read.body)


if __name__ == "__main__":
    unittest.main()
