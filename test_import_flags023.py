"""Factory and Docker pilot must agree before the HTTP listener is opened."""
import itertools
from unittest import TestCase
from unittest.mock import patch
from pathlib import Path
import forge_server, pilot

class ImportProfileStartup(TestCase):
    def test_strict_env_and_dependencies(self):
        for s,b,h in itertools.product((False,True),repeat=3):
            self.assertFalse(pilot.import_profile({},s,b,h))
            self.assertFalse(pilot.import_profile({'RV_IMPORT023':'0'},s,b,h))
            if s and b and h:self.assertTrue(pilot.import_profile({'RV_IMPORT023':'1'},s,b,h))
            else:
                with self.assertRaises(ValueError):pilot.import_profile({'RV_IMPORT023':'1'},s,b,h)
                with self.assertRaisesRegex(ValueError,'Import profile'):forge_server.make_server(Path('/none'),('127.0.0.1',0),'https://local.invalid',stream_enabled=s,branch_enabled=b,history_enabled=h,import_512_enabled=True)
        for value in ('','true','yes','01','2',' 1'):
            with self.assertRaises(ValueError):pilot.import_profile({'RV_IMPORT023':value},True,True,True)
