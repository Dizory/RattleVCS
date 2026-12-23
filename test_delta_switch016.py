"""Delta enablement and released-guest readiness under the exact runtime adapter."""
from unittest import TestCase
from unittest.mock import patch
from pathlib import Path
import tempfile
import forge_server as server
import forge_large_http as http
import smart_http

class SwitchTests(TestCase):
    def test_native_copy_and_insert_readiness(self):
        server._check_delta_guest()

    def test_without_guest_fails_closed(self):
        with tempfile.TemporaryDirectory() as name, patch.object(server,'APP',Path(name)):
            with self.assertRaisesRegex(ValueError,'readiness check failed'):
                server._check_delta_guest()

    def test_cannot_enable_without_old_stream_gate(self):
        with patch.object(server,'_check_delta_guest',side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError,'requires Large Git'):
                server.make_server(None,None,None,delta_enabled=True)

    def test_optional_receive_cap_only(self):
        for tip in (None,'1'*40):
            for service in (smart_http.RECEIVE,smart_http.UPLOAD):
                off=b''.join(http._advertisement(service,tip,False))
                on=b''.join(http._advertisement(service,tip,False,deltas=True))
                if service==smart_http.RECEIVE:
                    self.assertIn(b' no-thin ',off)
                    self.assertIn(b' no-thin ',on)
                    self.assertNotIn(b'ofs-delta',off)
                    self.assertIn(b'ofs-delta',on)
                else:self.assertEqual(off,on)
