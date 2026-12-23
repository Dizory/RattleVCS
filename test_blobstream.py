"""Functional interoperability checks for the additive Rattle blob decoder."""
from pathlib import Path
import hashlib
import os
import random
import shutil
import struct
import subprocess as sp
import tempfile
import time
import unittest
import zlib

APP = Path(__file__).resolve().parent
BIN = Path(os.environ.get("RV_TEST_BLOBSTREAM", str(APP / "rv-blobstream"))).resolve()
MIB = 1024 * 1024
GIT = shutil.which("git")


def call(mode, size, data):
    return sp.run([BIN, mode, str(size)], input=data, capture_output=True, timeout=30)


def git(where, *cmd, stdin=None, stdout=sp.PIPE):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "CURL_"))}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    return sp.run([GIT, *cmd], cwd=where, env=env, input=stdin, stdout=stdout,
                  stderr=sp.PIPE, check=True, timeout=30).stdout


def header(stream):
    magic, version, count = struct.unpack("!4sII", stream.read(12))
    assert (magic, version, count) == (b"PACK", 2, 1)
    c = stream.read(1)[0]
    kind, size, pos = (c >> 4) & 7, c & 15, 4
    while c & 128:
        c = stream.read(1)[0]
        size |= (c & 127) << pos
        pos += 7
    return kind, size, stream.tell()


def worker(mode, size, source, output):
    started = time.monotonic()
    process = sp.Popen([BIN, mode, str(size)], stdin=source, stdout=output, stderr=sp.DEVNULL)
    high = 0
    while process.poll() is None:
        try:
            status = Path(f"/proc/{process.pid}/status").read_text()
        except (OSError, UnicodeError):
            status = ""
        for line in status.splitlines():
            if line.startswith("VmHWM:"):
                high = max(high, int(line.split()[1]))
        if time.monotonic() - started > 35:
            process.kill()
            process.wait()
            raise TimeoutError("bounded decoder test")
        time.sleep(0.003)
    return process.returncode, high, time.monotonic() - started


class BlobStreamTests(unittest.TestCase):
    def assert_decodes(self, data, encoded):
        strict = call("--strict", len(data), encoded)
        self.assertEqual((0, data, b""), (strict.returncode, strict.stdout, strict.stderr))
        member = call("--member", len(data), encoded + b"following object/trailer bytes")
        self.assertEqual((0, data + struct.pack("!Q", len(encoded))),
                         (member.returncode, member.stdout))

    def test_stored_fixed_dynamic_and_window_wrap(self):
        random_part = random.Random(81253).randbytes(30101)
        data = (random_part * 12) + (b"pattern-xyz" * 43770)
        for level, strategy in [(0, zlib.Z_DEFAULT_STRATEGY), (5, zlib.Z_FIXED),
                                (6, zlib.Z_DEFAULT_STRATEGY), (3, zlib.Z_HUFFMAN_ONLY)]:
            with self.subTest(level=level, strategy=strategy):
                enc = zlib.compressobj(level, zlib.DEFLATED, 15, 8, strategy)
                blocks = enc.compress(data) + enc.flush()
                self.assert_decodes(data, blocks)
        self.assert_decodes(b"", zlib.compress(b""))
        for window in (9, 12, 15):
            enc = zlib.compressobj(5, zlib.DEFLATED, window)
            case = b"abc" * 2048
            self.assert_decodes(case, enc.compress(case) + enc.flush())

    def test_provisional_output_rejected_on_negative_status(self):
        clear = b"round trip data" * 5000
        packed = zlib.compress(clear)
        altered = packed[:-1] + bytes([packed[-1] ^ 1])
        for wrong in (packed[:1], packed[:-1], altered, bytes([0x78, 0x00]) + packed[2:]):
            with self.subTest(prefix=wrong[:4], size=len(wrong)):
                res = call("--member", len(clear), wrong)
                self.assertNotEqual(0, res.returncode)
                self.assertLessEqual(len(res.stdout), len(clear))
        for mode, size, incoming in (
            ("--strict", len(clear), packed + b"trailer"),
            ("--strict", len(clear)-1, packed),
            ("--member", len(clear)+1, packed),
            ("--member", 32*MIB+1, packed),
            ("--member", -1, packed),
            ("--member", "00", packed),
            ("--both", len(clear), packed),
        ):
            with self.subTest(mode=mode, size=size):
                self.assertNotEqual(0, call(mode, size, incoming).returncode)
        compressor = zlib.compressobj(zdict=b"simple dictionary")
        dict_member = compressor.compress(b"dict") + compressor.flush()
        self.assertNotEqual(0, call("--strict", 4, dict_member).returncode)

    def test_block_budget_and_fractional_empty_streams(self):
        # Standard stored blocks with correct empty Adler-32. The decoder's
        # additional fixed 8192-block policy is independent of output size.
        zeros = b"\0\0\0\xff\xff"
        final = b"\x01\0\0\xff\xff"
        allowed = b"\x78\x01" + zeros * 8191 + final + b"\0\0\0\x01"
        excess = b"\x78\x01" + zeros * 8192 + final + b"\0\0\0\x01"
        self.assertEqual(b"", zlib.decompress(excess))  # valid RFC stream beyond our budget
        self.assertEqual(0, call("--strict", 0, allowed).returncode)
        self.assertNotEqual(0, call("--strict", 0, excess).returncode)

    @unittest.skipUnless(GIT, "stock Git needed to generate interoperable PACK fixture")
    def test_actual_git_pack_single_full_blob_to_32_mib_and_body_limit(self):
        cases = [(1*MIB, False), (24*MIB, False), (32*MIB, False),
                 (32*MIB, True), (32*MIB + 1, True)]
        with tempfile.TemporaryDirectory(prefix="rv-test-blobstream-") as directory:
            path = Path(directory)
            git(path, "init", "-q")
            asset, pack, raw = path/"asset.bin", path/"source.pack", path/"result.bin"
            for size, compressible in cases:
                rng = random.Random(1304)
                digest = hashlib.sha256()
                with asset.open("wb") as file:
                    for done in range(0, size, MIB):
                        amount = min(MIB, size-done)
                        chunk = b"K" * amount if compressible else rng.randbytes(amount)
                        file.write(chunk); digest.update(chunk)
                oid = git(path, "hash-object", "-w", str(asset)).strip()
                with pack.open("wb") as output:
                    git(path, "pack-objects", "--stdout", "--window=0", "--compression=6",
                        stdin=oid + b"\n", stdout=output)
                # Pass a physical descriptor at the member start; Python's
                # buffered readers can prefetch beyond their logical tell().
                with pack.open("rb", buffering=0) as source, raw.open("wb") as output:
                    kind, body_size, member_start = header(source)
                    self.assertEqual((3, size), (kind, body_size))
                    status, peak, duration = worker("--member", body_size, source, output)
                wire = pack.stat().st_size - member_start - 20
                print(f"stock Git {'repeat' if compressible else 'random'} body={size} member={wire} "
                      f"exit={status} VmHWM_sample_KiB={peak} seconds={duration:.3f}", flush=True)
                if size > 32*MIB:
                    self.assertNotEqual(status, 0)
                    self.assertEqual(0, raw.stat().st_size)
                    continue
                self.assertEqual(0, status)
                self.assertEqual(size + 8, raw.stat().st_size)
                with raw.open("r+b") as result:
                    result.seek(size)
                    self.assertEqual(wire, struct.unpack("!Q", result.read(8))[0])
                    result.truncate(size)
                    result.seek(0)
                    self.assertEqual(digest.digest(), hashlib.file_digest(result, "sha256").digest())
                self.assertEqual(oid, git(path, "hash-object", str(raw)).strip())


if __name__ == "__main__":
    unittest.main()
