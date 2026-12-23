"""Synthetic functional tests for live authorization at tag publication."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import forge_auth as auth


class TagAuthorization(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
        self.s=auth.Store(Path(td.name)/'auth'); self.s.bootstrap('owner','fixture owner password')
        self.s.add_user('writer','fixture writer password','writer')
        self.s.register_repo('alpha');self.s.register_repo('bravo')
        self.s.grant('alpha','writer','contributor')
    def test_linearized_revoke_and_credentials_scope(self):
        s=self.s
        id_,secret=s.issue_pat('writer','alpha','write',1,'fixture'); ident=s.authenticate_git('writer',secret,'alpha')
        with s.git_publication_guard('writer',ident,'alpha'):
            with closing(sqlite3.connect(s.path,timeout=0)) as conn:
                with self.assertRaisesRegex(sqlite3.OperationalError,'locked'):
                    conn.execute('BEGIN IMMEDIATE')
        s.revoke_pat('writer',id_)
        with self.assertRaises(auth.ActorDenied),s.git_publication_guard('writer',ident,'alpha'):self.fail('revoked token')
        for n,i,r in [('other',ident,'alpha'),('writer',ident,'bravo'),('writer',None,'alpha')]:
            with self.assertRaises(auth.ActorDenied),s.git_publication_guard(n,i,r):self.fail('out of scope')
    def test_read_only_expiry_and_grant_revocation(self):
        s=self.s
        with patch.object(auth.time,'time',return_value=2000000000):
            _,read=s.issue_pat('writer','alpha','read',1,'read'); _,write=s.issue_pat('writer','alpha','write',1,'write')
            ri=s.authenticate_git('writer',read,'alpha');wi=s.authenticate_git('writer',write,'alpha')
            with self.assertRaises(auth.ActorDenied),s.git_publication_guard('writer',ri,'alpha'):self.fail('read only')
            with s.git_publication_guard('writer',wi,'alpha'):pass
        with patch.object(auth.time,'time',return_value=2000090000):
            with self.assertRaises(auth.ActorDenied),s.git_publication_guard('writer',wi,'alpha'):self.fail('expired')
        ident=s.authenticate_git('writer','fixture writer password','alpha')
        s.grant('alpha','writer','viewer')
        with self.assertRaises(auth.ActorDenied),s.git_publication_guard('writer',ident,'alpha'):self.fail('revoked write grant')
