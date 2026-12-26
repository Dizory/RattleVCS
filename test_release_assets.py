"""Offline tests of the release download checks. No Docker or network access."""
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

from scripts import verify_release as release


class ReleaseDownloads(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_pins_cover_both_images_and_both_architectures(self):
        import json
        assets = json.loads(release.PLAN.read_bytes())["assets"]
        expected = {
            f"RattleVCS-{kind}-{release.VERSION}-linux-{arch}.{suffix}"
            for kind in ("server", "release-check")
            for arch in ("amd64", "arm64")
            for suffix in ("SHA256SUMS", "docker.tar.gz", "notices.tar.gz")
        }
        self.assertEqual(len(assets), len(expected))
        self.assertEqual({row["name"] for row in assets}, expected)

    def test_same_size_corruption_and_missing_files(self):
        path = self.root / "file"
        pin = {"size": 3, "sha256": release.digest(b"old")}
        with self.assertRaisesRegex(ValueError, "regular file"):
            release.verify_asset(path, pin)
        path.write_bytes(b"old")
        self.assertEqual(release.verify_asset(path, pin), pin["sha256"])
        path.write_bytes(b"new")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            release.verify_asset(path, pin)
        path.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "size"):
            release.verify_asset(path, pin)

    def test_reject_duplicate_and_unparseable_checksums(self):
        row = b"0" * 64 + b"  name\n"
        self.assertEqual(release.checksums(row), {"name": "0" * 64})
        for data in (row + row, b"wrong  name\n", row + b"extra\n"):
            with self.assertRaises(ValueError):
                release.checksums(data)

    def test_reject_duplicate_nonregular_or_escaping_notices(self):
        path = self.root / "notices.tar.gz"
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "IMAGE.txt"
        for extra in (link, tarfile.TarInfo("IMAGE.txt"), tarfile.TarInfo("../outside")):
            with self.subTest(extra=extra.name):
                with tarfile.open(path, "w:gz") as archive:
                    image = tarfile.TarInfo("IMAGE.txt")
                    image.size = 2
                    archive.addfile(image, io.BytesIO(b"ok"))
                    archive.addfile(extra)
                with self.assertRaisesRegex(ValueError, "notices member"):
                    release.read_notices(path)
        self.assertEqual(list(self.root.iterdir()), [path])
