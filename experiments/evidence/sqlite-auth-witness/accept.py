# SPDX-License-Identifier: MIT
"""POSIX-lock acceptance test; use only a fixed host that has passed source review."""
import argparse,contextlib,os,selectors,sqlite3,subprocess,tempfile
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('binary',type=Path);p.add_argument('--runner',action='append',default=[]);a=p.parse_args()
binary=a.binary.resolve(strict=True)
with tempfile.TemporaryDirectory(prefix='rv-lock-accept-') as temp:
 root=Path(temp);os.chmod(root,0o700);db=root/'auth.sqlite3';marker=root/'.rv-smart-auth-fixture';marker.write_text('Rattle Rust Smart Git synthetic auth v1 sample\n');marker.chmod(0o600)
 with contextlib.closing(sqlite3.connect(db,timeout=.15,isolation_level=None)) as writer:
  assert writer.execute("pragma journal_mode=delete").fetchone()[0]=='delete'
  writer.executescript("CREATE TABLE sample(id INTEGER PRIMARY KEY,value TEXT NOT NULL);INSERT INTO sample VALUES(1,'initial');");db.chmod(0o600)
  with subprocess.Popen([*a.runner,str(binary),str(db),'sample'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as h:
   def see(s):
    with selectors.DefaultSelector() as e:
     e.register(h.stdout,selectors.EVENT_READ);assert e.select(20),'timeout waiting for fixture'
    assert h.stdout.readline().decode().strip()==s,f'fixture step {s} not observed'
   def advance():h.stdin.write(b'continue\n');h.stdin.flush()
   def busy(sql):
    try:writer.execute(sql)
    except sqlite3.OperationalError as exc:
     assert exc.sqlite_errorcode==sqlite3.SQLITE_BUSY,('unexpected SQLite outcome',exc.sqlite_errorcode)
    else:raise AssertionError("expected SQLite BUSY while the other transaction is deliberately held")
   try:
    see('READ_SNAPSHOT_HELD');assert writer.execute('select value from sample').fetchone()==('initial',)
    writer.execute('BEGIN IMMEDIATE');writer.execute("update sample set value='concurrent' where id=1");busy('COMMIT')
    assert writer.in_transaction;advance();see('READ_RELEASED');writer.execute('COMMIT')
    assert writer.execute('select value from sample').fetchone()==('concurrent',);advance()
    see('WRITE_RESERVED_HELD');busy('BEGIN IMMEDIATE');assert not writer.in_transaction
    assert writer.execute('select value from sample').fetchone()==('concurrent',);advance();see('WRITE_RELEASED')
    writer.execute('BEGIN IMMEDIATE');assert writer.execute('select value from sample').fetchone()==('completed',);writer.execute('COMMIT')
    advance();see('GIT_AUTH_POSIX_SQLITE_LOCK_ACCEPTANCE_PASS rechecks=384 phases=2')
    assert h.wait(timeout=15)==0;assert writer.execute('pragma integrity_check').fetchone()==('ok',)
   finally:
    if h.poll() is None:h.kill();h.wait()
 print('RATTLE_FIXED_GIT_SQLITE_PASS read_commit_busy=yes independent_write_busy=yes after_release_commit=yes integrity=ok')
