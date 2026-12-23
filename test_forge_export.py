"""Small deterministic tests for bounded output, anonymous spools and cleanup."""
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import forge_export as medium
import receive_pack as legacy


class ForgeSpoolTests(unittest.TestCase):
    def test_exact_cap_then_refusal_without_extra_bytes(self):
        with patch.object(medium, "GRAPH_BYTES", 13), medium.Spool() as spool:
            spool.extend(b"12345678")
            self.assertEqual(len(spool), 13)
            with self.assertRaises(ValueError):
                spool.extend(b"x")
            self.assertEqual(len(spool), 13)
        self.assertTrue(spool.file.closed)
        self.assertEqual(legacy.MAX_EXPORT, 16 * 1024 * 1024)
        self.assertEqual(legacy.MAX_PACK, (16 * 1024 * 1024) + 20)

    def test_native_mapping_size_and_release(self):
        body = b"blob 3\0yes"
        with medium.Spool() as spool:
            spool.extend(len(body).to_bytes(4, "big"))
            spool.extend(body)
            with self.assertRaises(ValueError):
                spool.native(medium.APP / "rv-core", 1, time.monotonic() - 0.01)
            mapped = spool.native(medium.APP / "rv-core", 1, time.monotonic() + 10, keep=True)
        try:
            self.assertTrue(spool.file.closed)
            self.assertEqual(mapped[:4], b"PACK")
            self.assertGreaterEqual(len(mapped), 32)
            backing = mapped.obj
        finally:
            medium.release(mapped)
        self.assertTrue(backing.closed)

    def test_rejects_bad_native_output_or_count(self):
        with tempfile.TemporaryDirectory() as root:
            script = Path(root) / "fixed-test-native"
            script.write_bytes(b"#!/bin/sh\nprintf 'not a native pack'\n")
            script.chmod(0o700)
            with medium.Spool() as spool:
                t = time.monotonic() + 10
                with self.assertRaises(ValueError):
                    spool.native(script, 1, t)
                with self.assertRaises(ValueError):
                    spool.native(script, 2049, t)


if __name__ == "__main__":
    unittest.main()
