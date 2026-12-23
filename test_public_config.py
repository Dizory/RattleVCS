"""Public source boot configuration, with all names/credentials synthetic."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import private_boot


class PublicHost(unittest.TestCase):
    def test_only_bare_canonical_dns_names(self):
        for valid in ("localhost", "forge.example.invalid", "unit-1.test",
                      "a" * 63 + ".test", "a." * 126 + "x"):
            self.assertEqual(private_boot.public_host(valid), valid)
        for invalid in ("", "a", "/", "192.0.2.22", "one.test.", "one.test:443",
                        "https://one.test", "one.test;return", "one.te\nst",
                        "one..test", "one.test#x", "-one.test", "one.ONLINE",
                        "one.t-", "é.test", "a" * 64 + ".test", "a." * 127 + "x"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    private_boot.public_host(invalid)

    def test_rendering_and_subprocess_share_custom_host(self):
        with tempfile.TemporaryDirectory(prefix="rattle-config-") as tmp:
            env = {**os.environ, "RV_PUBLIC_HOST": "forge-local.runtime.example"}
            code = r"""
from pathlib import Path
from private_boot import HOST,MARK
from pilot import DOMAIN, config, forge_edge_config
import sys
work = Path(sys.argv[1])
assert HOST == DOMAIN == 'forge-local.runtime.example'
assert HOST.encode() in MARK
assert "server_name forge-local.runtime.example;" in forge_edge_config()
assert "RV_PUBLIC_HOST" not in forge_edge_config(lfs=True,stream_enabled=True)
for forge in (False, True):
    edge = config(work, 'loopback', work, dokploy=True, forge=forge,
                  lfs=forge, stream_enabled=forge)
    assert 'RV_PUBLIC_HOST' not in edge
    assert 'forge.example.invalid' not in edge
    assert edge.count('server_name forge-local.runtime.example;') == 2
    assert r'^forge-local\.runtime\.example(:443)?$' in edge
    if forge:
        assert 'proxy_set_header Host forge-local.runtime.example;' in edge
"""
            subprocess.run([sys.executable, "-B", "-c", code, tmp], env=env, check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
