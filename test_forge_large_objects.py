"""Standard Git object and PACK round-trips through bounded Forge staging."""
from pathlib import Path
import hashlib
import io
import os
import random
import shutil
import stat
import struct
import subprocess as sp
import tempfile
import time
import unittest
from unittest import mock
import zlib

import forge_large_objects as objects

GIT = shutil.which("git")


def deadline():
    return time.monotonic() + 30


def git(cwd, *args, input=None, source=None, out=sp.PIPE):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "CURL_"))}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    return sp.run([GIT, *args], cwd=cwd, input=input, stdin=source, stdout=out, stderr=sp.PIPE,
                  check=True, env=env, timeout=40).stdout


def seal(data):
    return data + hashlib.sha1(data, usedforsecurity=False).digest()


def pack_entry(kind, body):
    return objects._packet_entry_header(kind, len(body)) + zlib.compress(body)


def loose_payload(kind, raw):
    return kind + b" " + str(len(raw)).encode() + b"\0" + raw


def loose_id(data):
    return hashlib.sha1(data, usedforsecurity=False).hexdigest()


def fixture_pack(rows, *, count=None, extra=b""):
    return seal(struct.pack("!4sII", b"PACK", 2, count if count is not None else len(rows))
                + b"".join(rows) + extra)


def indexed_crcs(stock_idx):
    data = stock_idx.read_bytes()
    assert data[:8] == b"\xfftOc\x00\x00\x00\x02"
    count = int.from_bytes(data[1028:1032], "big")
    names = data[1032:1032 + 20*count]
    crcs = data[1032 + 20*count:1032 + 24*count]
    return {names[i*20:(i+1)*20].hex(): int.from_bytes(crcs[i*4:(i+1)*4], "big") for i in range(count)}


class PackedObjects(unittest.TestCase):
    def setUp(self):
        dir_ = tempfile.TemporaryDirectory(prefix="rv-large-object-fixture-")
        self.addCleanup(dir_.cleanup)
        self.root = Path(dir_.name)
        self.quarantine = self.root / "quarantine"
        self.quarantine.mkdir(mode=0o700)

    def decode(self, raw):
        source = io.BytesIO(b"receiving command prefix" + raw)
        source.seek(len(b"receiving command prefix"))
        return objects.stage_pack(source, self.quarantine, deadline=deadline())

    @unittest.skipUnless(GIT, "stock Git needed to generate and verify PACK objects")
    def test_real_24_and_32_mib_push_pack_to_git_compatible_loose_and_fetch_pack(self):
        for size in (24 * objects.MIB, 32 * objects.MIB):
            with self.subTest(size=size), tempfile.TemporaryDirectory(dir=self.root) as tmp:
                root = Path(tmp)
                repo, receiver, quarantine = root/"local", root/"receiver.git", root/"files"
                repo.mkdir()
                quarantine.mkdir(mode=0o700)
                git(repo, "init", "-q", "--initial-branch=main")
                rng, payload_digest = random.Random(333), hashlib.sha256()
                with (repo/"payload.bin").open("wb") as file:
                    for _ in range(size // objects.MIB):
                        data = rng.randbytes(objects.MIB)
                        file.write(data)
                        payload_digest.update(data)
                (repo/"notes.txt").write_text("Known plain text\n")
                git(repo, "add", ".")
                git(repo, "-c", "user.name=Forge tests", "-c", "user.email=forge@example.invalid",
                    "commit", "-qm", "ordinary files above 16 MiB")
                tip = git(repo, "rev-parse", "HEAD").strip().decode()
                oid = git(repo, "rev-parse", "HEAD:payload.bin").strip().decode()
                stock_pack = root / "stock.pack"
                stock_index = root / "stock.idx"
                with stock_pack.open("wb") as writer:
                    git(repo, "pack-objects", "--stdout", "--revs", "--window=0", "--compression=6",
                        input=b"HEAD\n", out=writer)
                git(repo, "index-pack", "--strict", "-o", str(stock_index), str(stock_pack))
                with stock_pack.open("rb", buffering=0) as source:
                    staged = objects.stage_pack(source, quarantine, deadline=deadline())
                    self.assertEqual(source.tell(), stock_pack.stat().st_size)
                self.assertEqual(len(staged), 4)
                self.assertEqual(tip, staged[tip].oid)
                large = staged[oid]
                self.assertEqual((b"blob", size), (large.typ, large.size))
                self.assertEqual(indexed_crcs(stock_index), {oid: obj.crc32 for oid, obj in staged.items()})
                self.assertEqual((b"blob", size, None),
                                 objects.inspect_loose(large.path, oid, deadline=deadline(), metadata=True))
                for item in staged.values():
                    self.assertEqual(stat.S_IMODE(item.path.stat().st_mode), 0o600)
                    self.assertEqual(git(repo, "cat-file", "-t", item.oid).strip(), item.typ)
                    self.assertEqual(int(git(repo, "cat-file", "-s", item.oid)), item.size)

                git(root, "init", "-q", "--bare", "--initial-branch=main", str(receiver))
                # Prove the files are precisely the ordinary Git loose format
                # (not pointer files and not a custom side-store).
                for item in staged.values():
                    fan = receiver/"objects"/item.oid[:2]
                    fan.mkdir(exist_ok=True)
                    os.link(item.path, fan/item.oid[2:])
                git(receiver, "update-ref", "refs/heads/main", tip)
                git(receiver, "fsck", "--strict")
                with (root/"loose-body.bin").open("wb") as out:
                    git(receiver, "cat-file", "blob", oid, out=out)
                with (root/"loose-body.bin").open("rb") as file:
                    self.assertEqual(payload_digest.digest(), hashlib.file_digest(file, "sha256").digest())

                fetch = root/"fetch.pack"
                with fetch.open("wb") as writer:
                    digest = hashlib.sha1(usedforsecurity=False)

                    class Writer:
                        def write(self, data):
                            self_test.assertLessEqual(len(data), 2*objects.CHUNK)
                            digest.update(data)
                            return writer.write(data)

                    self_test = self
                    sink = Writer()
                    sink.write(struct.pack("!4sII", b"PACK", 2, len(staged)))
                    for item in sorted(staged.values(), key=lambda o: o.oid):
                        objects.emit_member(item.path, item.oid, sink, deadline=deadline())
                    writer.write(digest.digest())
                receiver2 = root/"fetch.git"
                git(root, "init", "-q", "--bare", "--initial-branch=main", str(receiver2))
                with fetch.open("rb") as f:
                    git(receiver2, "index-pack", "--strict", "--stdin", source=f)
                git(receiver2, "update-ref", "refs/heads/main", tip)
                git(receiver2, "fsck", "--strict")
                git(root, "clone", "-q", "--no-local", str(receiver2), "checkout")
                with (root/"checkout"/"payload.bin").open("rb") as file:
                    self.assertEqual(payload_digest.digest(), hashlib.file_digest(file, "sha256").digest())

    def test_strict_envelope_and_no_delta_with_failure_cleanup(self):
        one = pack_entry(b"blob", b"valid first")
        two = pack_entry(b"blob", b"valid second")
        bad = [
            fixture_pack([one])[:-1],
            fixture_pack([one], count=0),
            fixture_pack([one], extra=b"undeclared"),
            fixture_pack([one], count=objects.MAX_OBJECTS+1),
            fixture_pack([one, one]),
            fixture_pack([one, bytes([0x61]) + zlib.compress(b"x")]),
            fixture_pack([one, bytes([0x71]) + b"0"*20 + zlib.compress(b"x")]),
            fixture_pack([one, bytes([0x41]) + zlib.compress(b"x")]),
            fixture_pack([one, two[:-1] + bytes([two[-1] ^ 1])]),
            fixture_pack([one, objects._packet_entry_header(b"blob", objects.MAX_BLOB + 1)+b"x"*8]),
            fixture_pack([one, objects._packet_entry_header(b"tree", objects.MAX_METADATA + 1)+b"x"*8]),
        ]
        for raw in bad:
            with self.subTest(raw_len=len(raw)):
                with self.assertRaises(objects.ObjectError):
                    self.decode(raw)
                self.assertFalse(list(self.quarantine.iterdir()))

        for entry in (bytes([0x61]) + zlib.compress(b"x"),
                      bytes([0x71]) + b"0"*20 + zlib.compress(b"x")):
            with self.assertRaises(objects.UnsupportedDelta):
                self.decode(fixture_pack([one, entry]))
            self.assertFalse(list(self.quarantine.iterdir()))

        staged = self.decode(fixture_pack([one, two]))
        self.assertEqual({obj.size for obj in staged.values()}, {11, 12})
        before = {p.name: p.read_bytes() for p in self.quarantine.iterdir()}
        with self.assertRaises(FileExistsError):
            self.decode(fixture_pack([one]))
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.quarantine.iterdir()})

    def test_total_payload_oversize_and_expired_deadline(self):
        def repeated(byte, size):
            codec = zlib.compressobj()
            block = byte * objects.CHUNK
            wire = bytearray(objects._packet_entry_header(b"blob", size))
            for pos in range(0, size, objects.CHUNK):
                wire.extend(codec.compress(block[:min(size - pos, objects.CHUNK)]))
            wire.extend(codec.flush())
            return wire

        wire = fixture_pack([repeated(b"A", 25*objects.MIB), repeated(b"B", 24*objects.MIB)])
        huge = self.root / "oversize.pack"
        with huge.open("w+b", buffering=0) as f:
            f.truncate(objects.MAX_WIRE + 1)
            with self.assertRaisesRegex(objects.ObjectError, "wire size limit"):
                objects.stage_pack(f, self.quarantine, deadline=deadline())
        self.assertFalse(list(self.quarantine.iterdir()))
        with self.assertRaisesRegex(objects.ObjectError, "uncompressed budget"):
            self.decode(wire)
        self.assertFalse(list(self.quarantine.iterdir()))
        with self.assertRaisesRegex(objects.ObjectError, "deadline"):
            objects.stage_pack(io.BytesIO(wire), self.quarantine, deadline=time.monotonic()-1)
        self.assertFalse(list(self.quarantine.iterdir()))

    def test_strict_loose_validation_bounded_metadata_and_no_symlinks(self):
        path = self.root/"loose"
        for typ, data in [(b"blob", b""), (b"blob", b"content"), (b"commit", b"fixture"),
                          (b"blob", b"B" * (objects.MAX_METADATA+1))]:
            blob = loose_payload(typ, data)
            oid = loose_id(blob)
            path.write_bytes(zlib.compress(blob))
            self.assertEqual(objects.inspect_loose(path, oid, deadline=deadline()),
                             (typ, len(data), None))
            self.assertEqual(objects.inspect_loose(path, oid, metadata=True, deadline=deadline()),
                             (typ, len(data), data if len(data) <= objects.MAX_METADATA else None))
            self.assertRaises(objects.ObjectError, objects.inspect_loose, path, "a"*40, deadline=deadline())
            stream = io.BytesIO()
            objects.emit_member(path, oid, stream, deadline=deadline())
            self.assertEqual(zlib.decompress(stream.getvalue()[len(objects._packet_entry_header(typ, len(data))):]), data)
        for raw in (b"blob 03\0abc", b"blob -1\0", b"blob 2\0abc", b"blob 4\0abc", b"fake 3\0abc",
                    b"tree 300000\0", b"blob\0abc", b"blob 8"):
            path.write_bytes(zlib.compress(raw))
            with self.subTest(raw=raw):
                with self.assertRaises(objects.ObjectError):
                    objects.inspect_loose(path, loose_id(raw), deadline=deadline())
        plain = loose_payload(b"blob", b"abc")
        path.write_bytes(zlib.compress(plain) + b"trailing")
        with self.assertRaises(objects.ObjectError):
            objects.inspect_loose(path, loose_id(plain), deadline=deadline())
        link = self.root/"symlink"
        link.symlink_to(path)
        with self.assertRaises(OSError):
            objects.inspect_loose(link, loose_id(plain), deadline=deadline())

    def test_bounded_native_stdout_even_on_reported_success(self):
        fake = self.root/"fake-helper"
        fake.write_text("#!/bin/sh\nprintf '1234567890123456789'\n")
        fake.chmod(0o700)
        with mock.patch.object(objects, "BLOBSTREAM", fake):
            with self.assertRaisesRegex(objects.ObjectError, "exceeded exact length"):
                self.decode(fixture_pack([pack_entry(b"blob", b"x")]))
        self.assertFalse(list(self.quarantine.iterdir()))


if __name__ == "__main__":
    unittest.main()
