"""Local account CLI regression using synthetic accounts and a real PTY."""
import errno
import os
from pathlib import Path
import pty
import select
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

import forge_auth as auth
import forge_boot
import forge_catalogue
import forge_migrate
import private_boot
import schema5_volume
import schema6_volume as volume


ROOT=Path(__file__).resolve().parent
P1="Synthetic account fixture before reset"
P2="Synthetic account fixture after reset"


class AuthCLI(unittest.TestCase):
    def _root(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv027-cli-"))).resolve()
        lease=forge_boot.prepare(root,b"Local synthetic pilot CA")
        self.addCleanup(os.close,lease)
        return root

    def _run(self, root, operation, name, prompts=()):
        master,slave=pty.openpty()
        process=None
        seen=bytearray()
        sent=0
        try:
            process=subprocess.Popen([sys.executable,"-B",str(ROOT/"forge_auth.py"),operation,
                                      "--root",str(root),"--username",name],cwd=ROOT,
                                     stdin=slave,stdout=slave,stderr=slave,start_new_session=True)
            os.close(slave)
            slave=-1
            deadline=time.monotonic()+8
            offset=0
            while True:
                interval=deadline-time.monotonic()
                if interval<=0 or not select.select((master,),(),(),interval)[0]:
                    self.fail("interactive subprocess did not finish at its expected prompts")
                try:
                    data=os.read(master,4096)
                except OSError as exc:
                    if exc.errno==errno.EIO:
                        break
                    raise
                if not data:
                    break
                seen.extend(data)
                self.assertLess(len(seen),16384)
                if sent<len(prompts):
                    prompt,answer=prompts[sent]
                    at=seen.find(prompt,offset)
                    if at>=0:
                        os.write(master,answer.encode("ascii")+b"\n")
                        sent+=1
                        offset=at+len(prompt)
            rc=process.wait(timeout=2)
            self.assertEqual(sent,len(prompts))
            self.assertTrue(P1.encode() not in seen and P2.encode() not in seen,"password echoed to PTY transcript")
            return rc,bytes(seen)
        finally:
            if process is not None and process.poll() is None:
                process.kill();process.wait(timeout=2)
            if slave!=-1:
                os.close(slave)
            os.close(master)

    def _refused_without_prompt(self, root):
        rc,note=self._run(root,"bootstrap","owner")
        self.assertEqual(rc,1)
        self.assertIn(b"Forge bootstrap refused",note)
        self.assertNotIn(b"Owner password:",note)
        self.assertNotIn(b"Traceback",note)

    def test_real_tty_bootstrap_reset_revoke_with_serving_lease_held(self):
        root=self._root()
        rc,note=self._run(root,"bootstrap","owner",((b"Owner password: ",P1),(b"Repeat password: ",P1)))
        self.assertEqual(rc,0)
        self.assertIn(b"Forge owner created.",note)
        store=auth.Store(root/"auth")
        self.assertEqual(store.verify("owner",P1),"owner")
        forge_catalogue.create(root,store,"synthetic-cli")
        store.add_user("writer",P1,"writer")
        store.grant("synthetic-cli","writer","contributor")
        old_session,_=store.login("writer",P1)
        _,old_pat=store.issue_pat("writer","synthetic-cli","read",1,"Temporary read token")
        rc,note=self._run(root,"password","writer",((b"New password: ",P2),(b"Repeat password: ",P2)))
        self.assertEqual(rc,0)
        self.assertIn(b"Forge password changed;",note)
        self.assertIsNone(store.session(old_session))
        self.assertIsNone(store.verify("writer",P1))
        self.assertIsNone(store.authenticate_git("writer",old_pat,"synthetic-cli"))
        self.assertEqual(store.verify("writer",P2),"writer")
        new_session,_=store.login("writer",P2)
        rc,note=self._run(root,"revoke","writer",((b"Type writer to revoke this account and its sessions: ","writer"),))
        self.assertEqual(rc,0)
        self.assertIn(b"Forge account revoked.",note)
        self.assertIsNone(store.session(new_session))
        self.assertEqual(store.users(),[{"username":"owner","role":"owner"}])
        self.assertEqual(store.repos(),["synthetic-cli"])
        self.assertEqual(store.grants("synthetic-cli"),[])
        self.assertEqual(self._run(root,"revoke","owner")[0],1)

    def test_missing_transitional_mixed_and_corrupt_catalogs_refused_before_prompt(self):
        cases=("legacy-markers-only","mixed-fresh-markers","copy-guard","legacy-copy-guard",
               "invalid-receipt","unknown-catalog")
        for case in cases:
            with self.subTest(case=case):
                root=self._root()
                if case in ("legacy-markers-only","mixed-fresh-markers"):
                    private_boot.write(root/schema5_volume.SCHEMA5,schema5_volume.SCHEMA5_MARK)
                    private_boot.write(root/schema5_volume.RECEIPT,schema5_volume.FRESH_RECEIPT)
                    if case=="legacy-markers-only":
                        (root/volume.SCHEMA6).unlink()
                        (root/volume.RECEIPT).unlink()
                        (root/forge_migrate.ORIGIN).write_bytes(schema5_volume.FRESH_ORIGIN)
                        path=root/"auth"/"auth.sqlite3"
                        path.unlink()
                        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
                        with sqlite3.connect(path) as db:
                            db.executescript(auth._schema_sql(5))
                elif case in ("copy-guard","legacy-copy-guard"):
                    (root/(volume.COPY_GUARD if case=="copy-guard" else schema5_volume.COPY_GUARD)).mkdir(mode=0o700)
                elif case=="invalid-receipt":
                    (root/volume.RECEIPT).write_bytes(b"Malformed receipt\n")
                else:
                    with sqlite3.connect(root/"auth"/"auth.sqlite3") as db:
                        db.execute("CREATE TABLE unexpected_catalogue(x INT)")
                dbpath=root/"auth"/"auth.sqlite3"
                original=dbpath.read_bytes()
                self._refused_without_prompt(root)
                self.assertEqual(dbpath.read_bytes(),original)

    def test_unprepared_directory_is_never_initialized_by_cli(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory(prefix="rv027-unprepared-cli-"))).resolve()
        self._refused_without_prompt(root)
        self.assertEqual(list(root.iterdir()),[])


if __name__=="__main__":unittest.main()
