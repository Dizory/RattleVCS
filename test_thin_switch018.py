"""One-way feature negotiation and backwards-compatible opt-in flags."""
from unittest import TestCase
from unittest.mock import patch
import forge_large_http as http
import forge_large_bases as bases
import forge_large_delta as delta
import forge_server as server
import smart_http

class ThinSwitch(TestCase):
    def test_require_large_and_delta(self):
        for stream,deltas in ((False,False),(False,True),(True,False)):
            with self.subTest(stream=stream,deltas=deltas),patch.object(server,'_check_delta_guest',side_effect=AssertionError):
                with self.assertRaisesRegex(ValueError,'require Large Git'):
                    server.make_server(None,None,None,stream_enabled=stream,delta_enabled=deltas,thin_enabled=True)

    def test_omit_only_no_thin_on_receive(self):
        for tip,heads in ((None,None),("1"*40,None),(None,{}),(None,{"main":"1"*40,"cam/a":"2"*40})):
            for v1 in (False,True):
                for service in (smart_http.RECEIVE,smart_http.UPLOAD):
                    full=b''.join(http._advertisement(service,tip,v1,deltas=True,heads=heads))
                    thin=b''.join(http._advertisement(service,tip,v1,deltas=True,heads=heads,thin=True))
                    if service==smart_http.UPLOAD:self.assertEqual(thin,full)
                    else:
                        self.assertIn(b" no-thin ",full)
                        self.assertNotIn(b"no-thin",thin)
                        self.assertIn(b"report-status object-format=sha1 ofs-delta",thin)
        with self.assertRaises(ValueError):http._advertisement(smart_http.RECEIVE,None,False,thin=True)

    def test_published_limits_are_synchronized(self):
        self.assertEqual((bases.MAX_EXTERNAL_BASES,delta.MAX_EXTERNAL_BASES),(16,16))
        self.assertEqual((bases.MAX_EXTERNAL_BYTES,delta.MAX_EXTERNAL_BYTES),(64<<20,64<<20))
        self.assertEqual(delta.MAX_MATERIALIZED_BASE_BYTES,128<<20)
