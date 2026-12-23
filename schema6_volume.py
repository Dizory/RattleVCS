"""Stopped Forge schema 5 -> 6 copy, coherent backup and fail-closed downgrade.

The normal service never migrates. CLI roots are exact separately mounted
isolated volumes. Recovery and lock diagnosis are different operations.
"""
import argparse
from contextlib import ExitStack, closing
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time

import forge_auth as auth
import forge_migrate as migration
import pilot
import private_boot
import schema5_volume as previous


OWNER, OLD_DATA, OLD_FORGE, OLD_LFS, NEW_FORGE = (
    previous.OWNER, previous.OLD_DATA, previous.OLD_FORGE, previous.OLD_LFS, previous.NEW_FORGE)
ROLLBACK_FORGE = previous.ROLLBACK_FORGE
DB, NONCE = previous.DB, previous.NONCE
SCHEMA6 = ".rv-forge-schema6"
SCHEMA6_MARK = b"RattleVCS Forge: witnessed PR merge outbox v6\n"
RECEIPT = ".rv-v027-copy-receipt"
COPY_GUARD = ".rv-v027-copy-in-progress"
FRESH_ORIGIN = b"fresh-v027\n"
FRESH_RECEIPT = b"RattleVCS Forge 0.27 fresh; no rollback source\n"
COPY_PREFIX = b"RattleVCS Forge 0.27 copied schema5\n"
KEYS = ("legacy", "original", "converted", "lfs")
Refused = previous.Refused
Diverged = previous.Diverged
ACK = "RV_ACK_RUNNER027_STOPPED_AND_RECONCILED"


class Unacknowledged(Refused):
    """External workers or their side effects have not been reconciled."""


class OutstandingLease(Refused):
    """An earlier claim is unresolved, even if its lease has expired."""


def _quiesced(ack):
    if ack is not True:
        raise Unacknowledged("Stop/fence all external runners and webhook workers, and reconcile outstanding receipts first")
_SCHEMA5_SQL_HASH = "b4f79169d304e6b64b25ade798c8e73b137a491dc3645136fa0ed68a7ee31a43"


def need(value):
    if not value:
        raise Refused("Offline schema 6 precondition failed")


@dataclass(frozen=True)
class Registry:
    slugs: frozenset
    nonce: bytes | None
    rows: bytes
    sequences: tuple
    leased: bool


def _schemas():
    need(hashlib.sha256(auth._schema_sql(5).encode()).hexdigest() == _SCHEMA5_SQL_HASH)
    return previous._expected_schema(5), previous._expected_schema(6)


def expected_schema():
    """Exact serving shape independent of any rows, including pending recovery."""
    return _schemas()[1]


def _registry_rows(conn, nonce, baseline, version, *, allow_intents=False, require_fenced=False):
    expected = baseline[version - 5]
    need(conn.execute("PRAGMA application_id").fetchone() == (auth._APP_ID,))
    need(conn.execute("PRAGMA user_version").fetchone() == (version,))
    need(tuple(auth._schema_fingerprint(conn)) == expected)
    need(conn.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",))
    need(conn.execute("PRAGMA foreign_key_check").fetchone() is None)
    if not allow_intents:
        need(conn.execute("SELECT 1 FROM pull_request_merges LIMIT 1").fetchone() is None)
        if version == 6:
            need(conn.execute("SELECT 1 FROM forge_merge_event_gates LIMIT 1").fetchone() is None)
    leased = bool(conn.execute("SELECT 1 FROM forge_wake_jobs WHERE state='leased' LIMIT 1").fetchone()
                  or conn.execute("SELECT 1 FROM forge_webhook_deliveries WHERE state='leased' LIMIT 1").fetchone())
    if require_fenced and leased:
        # Timeouts do not prove the previous recipient did not act. Do not
        # silently requeue or drop even an expired outstanding claim.
        raise OutstandingLease("Resolve previous Wake and webhook effects before cutover")
    slugs = [row[0] for row in conn.execute("SELECT slug FROM repositories LIMIT 4097")]
    need(len(slugs) <= 4096 and len(set(slugs)) == len(slugs) and all(auth.good_slug(s) for s in slugs))
    names = frozenset(row[1] for row in baseline[0] if row[0] == "table")
    sequence = tuple(conn.execute("SELECT name,seq FROM sqlite_sequence ORDER BY name LIMIT ?", (len(names) + 1,)))
    need(len(sequence) <= len(names) and len({key for key, _ in sequence}) == len(sequence))
    need(all(name in names and type(value) is int and 0 <= value < (1 << 63) for name,value in sequence))
    return Registry(frozenset(slugs), nonce, previous._existing_rows(conn, names), sequence, leased)


def _database_files(directory):
    private_boot.check_dir(directory)
    names={p.name for p in directory.iterdir()}
    need(names in ({DB}, {DB, NONCE}))
    nonce=None
    if NONCE in names:
        previous._small_private_regular((directory / NONCE).lstat())
        nonce=private_boot.read(directory / NONCE,65)
        need(re.fullmatch(rb"[0-9a-f]{64}\n",nonce) is not None)
    return names,nonce


def verify_database(directory, version, *, allow_intents=False, require_fenced=False):
    """Exact stopped DELETE-journal SQLite, bounded content and sequence checks."""
    need(version in (5,6))
    names,nonce=_database_files(directory)
    path=directory / DB
    start=path.lstat()
    previous._small_private_regular(start)
    need(100 <= start.st_size <= previous.MAX_DB_BYTES)
    fingerprint=previous._db_stamp(start)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC),"rb") as check:
        need(previous._db_stamp(os.fstat(check.fileno())) == fingerprint)
        head=check.read(20)
        need(head.startswith(b"SQLite format 3\0") and head[18:20] == b"\x01\x01")
        deadline=time.monotonic()+previous.MAX_DB_SECONDS
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro&immutable=1",uri=True)) as conn:
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.set_progress_handler(lambda: int(time.monotonic() >= deadline),1000)
            result=_registry_rows(conn,nonce,_schemas(),version,allow_intents=allow_intents,require_fenced=require_fenced)
        need(time.monotonic() < deadline and previous._db_stamp(path.lstat()) == fingerprint
             and previous._db_stamp(os.fstat(check.fileno())) == fingerprint and _database_files(directory) == (names,nonce))
    return result


def _space_for_copy(dest, inventory):
    """Reserve explicit headroom for a new DB and rollback-journal rebuild."""
    usage=os.statvfs(dest)
    block=max(usage.f_frsize,4096)
    copy_bytes=sum((size or 0)+block for _,_,size,_ in inventory.values())
    db_bytes=inventory[Path("auth")/DB][2]
    # Two replacement tables, their old pages, the rollback journal and
    # preflight reserve. This is deliberately conservative at the size cap.
    need(usage.f_bavail*usage.f_frsize >= copy_bytes + 4*db_bytes + 64*1024**2)


def _convert(destination, old):
    """Only called from an independently leased staging destination with a guard."""
    from forge_merge_outbox import GATE_SCHEMA_SQL
    from forge_webhooks import WEBHOOK_SCHEMA_SQL
    guard=destination / COPY_GUARD
    private_boot.check_dir(guard)
    need(not any(guard.iterdir()))
    directory=destination / "auth"
    path=directory / DB
    need(verify_database(directory,5,require_fenced=True) == old)
    before=previous._db_stamp(path.lstat())
    baseline=_schemas()
    with closing(auth._sqlite(path)) as conn:
        conn.execute("PRAGMA temp_store=MEMORY")
        deadline=time.monotonic()+previous.MAX_DB_SECONDS
        conn.set_progress_handler(lambda: int(time.monotonic() >= deadline),1000)
        conn.execute("BEGIN IMMEDIATE")
        try:
            need(previous._db_stamp(path.lstat()) == before)
            need(_registry_rows(conn,old.nonce,baseline,5,require_fenced=True) == old)
            # These two dependent tables have no child foreign keys in exact
            # schema5. Their rowids and every column remain identical.
            for name,index in (("forge_webhook_filters",1),("forge_webhook_deliveries",2)):
                columns=tuple(row[1] for row in conn.execute(f'PRAGMA table_info("{name}")'))
                need(all(previous.AUTH_TABLE.fullmatch(x) for x in columns))
                names=",".join(f'"{c}"' for c in columns)
                conn.execute(f'ALTER TABLE "{name}" RENAME TO "{name}_v5copy"')
                conn.execute(WEBHOOK_SCHEMA_SQL[index])
                conn.execute(f'INSERT INTO "{name}"(rowid,{names}) SELECT rowid,{names} FROM "{name}_v5copy" ORDER BY rowid')
                conn.execute(f'DROP TABLE "{name}_v5copy"')
            conn.execute(WEBHOOK_SCHEMA_SQL[3])
            for statement in GATE_SCHEMA_SQL:
                conn.execute(statement)
            conn.execute("PRAGMA user_version=6")
            need(_registry_rows(conn,old.nonce,baseline,6,require_fenced=True) == old)
            need(time.monotonic() < deadline)
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise
    private_boot.sync_dir(directory)
    need(verify_database(directory,6,require_fenced=True) == old)


def read_receipt(root):
    path=root / RECEIPT
    previous._small_private_regular(path.lstat())
    raw=private_boot.read(path,384)
    if raw == FRESH_RECEIPT:
        return None
    need(raw.startswith(COPY_PREFIX))
    lines=raw[len(COPY_PREFIX):].splitlines(keepends=True)
    need(len(lines) == len(KEYS))
    result={}
    for key,line in zip(KEYS,lines,strict=True):
        name=key.encode("ascii")+b" "
        need(line.startswith(name) and line.endswith(b"\n"))
        value=line[len(name):-1]
        need(previous.HEX.fullmatch(value) is not None or (key=="lfs" and value==b"absent"))
        result[key]=value
    return result


def validate_markers(root, identity=None, *, allow_catalogue=False, staging_copy=False):
    """Recognize one canonical schema6 volume; optional external pilot CA binding.

    Serving and offline tools pass the independently read CA identity. The
    local account CLI has only a prepared Forge root; it validates the same
    marker format, strict root inventory and copy provenance, but must not
    acquire the stopped-snapshot lease or assume access to legacy /data.
    """
    root=Path(root).absolute()
    private_boot.check_dir(root)
    need(root.resolve(strict=True)==root and ".." not in root.parts)
    for directory in (root/"auth",root/"repos"):
        private_boot.check_dir(directory)
        need(directory.lstat().st_gid==os.getegid())
    need(root.lstat().st_gid==os.getegid())
    for name in (migration.MARKER,migration.ORIGIN,migration.LOCK,SCHEMA6):
        previous._small_private_regular((root/name).lstat())
    need((root/migration.LOCK).lstat().st_size==0)
    stamp=private_boot.read(root/migration.MARKER,128)
    need(re.fullmatch(rb"RattleVCS Forge v1\n[0-9a-f]{64}\n",stamp) is not None)
    if identity is not None:
        wanted=b"RattleVCS Forge v1\n"+hashlib.sha256(identity).hexdigest().encode("ascii")+b"\n"
        need(stamp==wanted)
    need(private_boot.read(root/SCHEMA6,128)==SCHEMA6_MARK)
    receipt=read_receipt(root)
    origin=private_boot.read(root/migration.ORIGIN,128)
    expected={migration.LOCK,migration.MARKER,migration.ORIGIN,"auth","repos",SCHEMA6,RECEIPT}
    if receipt is None:
        need(origin==FRESH_ORIGIN and not staging_copy)
    else:
        # The archived v5 pair is mandatory on copied v6, never an alternate
        # active marker. In particular v5-only/mixed-fresh layouts refuse.
        previous._small_private_regular((root/previous.SCHEMA5).lstat())
        need(private_boot.read(root/previous.SCHEMA5,128)==previous.SCHEMA5_MARK)
        inherited=previous._read_receipt(root)
        need(origin==previous.FRESH_ORIGIN if inherited is None else previous.OLD_ORIGIN.fullmatch(origin) is not None)
        expected.update((previous.SCHEMA5,previous.RECEIPT))
    existing={p.name for p in root.iterdir()}
    if allow_catalogue:
        import forge_catalogue as catalogue
        existing.difference_update((catalogue.STAGE,catalogue.DONE))
    if staging_copy:
        guard=root/COPY_GUARD
        private_boot.check_dir(guard)
        need(not any(guard.iterdir()))
        expected.add(COPY_GUARD)
    need(existing==expected)


def _strict(root,identity,version,inventory,*,allow_intents=False,require_fenced=False):
    if version==5:
        expected={migration.LOCK,migration.MARKER,migration.ORIGIN,"auth","repos",previous.SCHEMA5,previous.RECEIPT}
        previous.validate_markers(root,identity,version=5)
    else:
        need(version==6)
        validate_markers(root,identity)
    if version==5:
        need({p.name for p in root.iterdir()} == expected)
    registry=verify_database(root/"auth",version,allow_intents=allow_intents,require_fenced=require_fenced)
    repos=root/"repos"
    private_boot.check_dir(repos)
    need({p.name for p in repos.iterdir()} == {slug+".git" for slug in registry.slugs})
    if not allow_intents:
        need(not _locks(inventory,"repos"))
    for slug in registry.slugs:
        repo=repos/(slug+".git")
        private_boot.check_dir(repo)
        for name in ("HEAD","config"):
            need(stat.S_ISREG((repo/name).lstat().st_mode))
        for name in ("refs","objects"):
            private_boot.check_dir(repo/name)
    return registry


def _locks(inventory,within):
    return {p for p in inventory if p.parts and p.parts[0]==within and p.name.endswith(".lock")}


def _digest(records,*,converted=False):
    if converted:
        # Retain the inherited v0.25 receipt in this generation's digest.
        # Only this new receipt/guard and its induced root mtime are ignored.
        records={p:v for p,v in records.items() if p not in (Path(RECEIPT),Path(COPY_GUARD))}
        root=Path(".")
        kind,meta,size,content=records[root]
        records[root]=(kind,meta[:3],size,content)
    return previous._digest(records)


def _format_receipt(data,old,new,lfs):
    scores=(_digest(data),_digest(old),_digest(new,converted=True),b"absent" if lfs is None else _digest(lfs))
    return COPY_PREFIX+b"".join(key.encode("ascii")+b" "+value+b"\n" for key,value in zip(KEYS,scores,strict=True))


def _source(helper,legacy,source,lfs_root,held,*,version,require_fenced=False):
    helper.lock(legacy,pilot.LOCK,held)
    helper.lock(source,migration.LOCK,held)
    data=helper.tree(legacy)
    need(not _locks(data,"repo.git"))
    identity=helper.validate_legacy(legacy)
    forge=helper.tree(source)
    registry=_strict(source,identity,version,forge,require_fenced=require_fenced)
    lfs_records=previous._lfs_inventory(helper,lfs_root,source,registry,held=held)
    return data,identity,forge,registry,lfs_records


def copy(legacy=OLD_DATA,source=OLD_FORGE,dest=NEW_FORGE,*,source_lfs=None,runner_stopped_and_reconciled=False,uid=OWNER,mount=None):
    """Leave schema5 untouched. Start only from a new empty named volume."""
    _quiesced(runner_stopped_and_reconciled)
    os.umask(0o077)
    helper=previous._backup()
    roots=[(legacy,True),(source,True),(dest,False)]
    if source_lfs is not None:
        roots.append((source_lfs,True))
    previous._validate_roots(roots,uid,mount or helper.verify_mount)
    need(not any(dest.iterdir()))
    with ExitStack() as held:
        data,identity,original,registry,lfs=_source(helper,legacy,source,source_lfs,held,version=5,require_fenced=True)
        _space_for_copy(dest,original)
        # mkdir provides exclusive claim. Every normal boot refuses this guard.
        guard=dest/COPY_GUARD
        guard.mkdir(mode=0o700)
        private_boot.sync_dir(dest)
        need({p.name for p in dest.iterdir()} == {COPY_GUARD})
        helper.copy(source,dest,original)
        present=helper.tree(dest)
        need(present.pop(Path(COPY_GUARD))[0]=="d" and present == original and helper.tree(source)==original)
        _convert(dest,registry)
        private_boot.write(dest/SCHEMA6,SCHEMA6_MARK)
        converted=helper.tree(dest)
        # Auth DB is the only inherited file allowed to differ.
        mutable={Path("."),Path("auth"),Path("auth")/DB}
        need(all(converted.get(p)==row for p,row in original.items() if p not in mutable))
        need(set(converted)==set(original)|{Path(COPY_GUARD),Path(SCHEMA6)})
        need(verify_database(dest/"auth",6)==registry)
        if lfs is not None:
            helper.validate_lfs(source_lfs,dest,registry.slugs,lfs)
        need(helper.tree(legacy)==data and helper.tree(source)==original
             and (lfs is None or helper.lfs_tree(source_lfs)==lfs))
        private_boot.write(dest/RECEIPT,_format_receipt(data,original,converted,lfs))
        validate_markers(dest,identity,staging_copy=True)
        need(_digest(helper.tree(dest),converted=True)==_digest(converted,converted=True))
        guard.rmdir()
        private_boot.sync_dir(dest)


def preflight(legacy=OLD_DATA,old=OLD_FORGE,current=ROLLBACK_FORGE,*,source_lfs=None,runner_stopped_and_reconciled=False,uid=OWNER,mount=None):
    """Verify stopped inputs only; never restores or authorizes a stale snapshot."""
    _quiesced(runner_stopped_and_reconciled)
    helper=previous._backup()
    roots=[(legacy,True),(old,True),(current,True)]
    if source_lfs is not None:
        roots.append((source_lfs,True))
    previous._validate_roots(roots,uid,mount or helper.verify_mount)
    with ExitStack() as held:
        helper.lock(legacy,pilot.LOCK,held)
        helper.lock(old,migration.LOCK,held)
        helper.lock(current,migration.LOCK,held)
        saved=read_receipt(current)
        need(saved is not None)
        data=helper.tree(legacy); original=helper.tree(old); now=helper.tree(current)
        if (saved["legacy"],saved["original"],saved["converted"]) != (
                _digest(data),_digest(original),_digest(now,converted=True)):
            raise Diverged("State changed: do not replace current ACLs, tokens, jobs, refs or data")
        identity=helper.validate_legacy(legacy)
        original_db=_strict(old,identity,5,original,require_fenced=True)
        need(_strict(current,identity,6,now,require_fenced=True)==original_db)
        lfs=previous._lfs_inventory(helper,source_lfs,old,original_db,held=held)
        if saved["lfs"] != (b"absent" if lfs is None else _digest(lfs)):
            raise Diverged("LFS changed; do not substitute a historical checkpoint")
        if lfs is not None:
            helper.validate_lfs(source_lfs,current,original_db.slugs,lfs)
        need(read_receipt(current)==saved and helper.tree(legacy)==data and helper.tree(old)==original
             and helper.tree(current)==now and (lfs is None or helper.lfs_tree(source_lfs)==lfs))


def backup(legacy=OLD_DATA,source=OLD_FORGE,dest_data=Path("/data"),dest_forge=NEW_FORGE,*,
           source_lfs=None,dest_lfs=Path("/lfs"),uid=OWNER,mount=None):
    """A coherent stopped schema 6 pair/triple backup; never reuses destinations."""
    os.umask(0o077)
    helper=previous._backup()
    sources=(legacy,source) if source_lfs is None else (legacy,source,source_lfs)
    dests=(dest_data,dest_forge) if source_lfs is None else (dest_data,dest_forge,dest_lfs)
    previous._validate_roots([(p,True) for p in sources]+[(p,False) for p in dests],uid,mount or helper.verify_mount)
    need(all(not any(dst.iterdir()) for dst in dests))
    with ExitStack() as held:
        data,identity,forge,registry,lfs=_source(helper,legacy,source,source_lfs,held,version=6)
        before=(data,forge) if lfs is None else (data,forge,lfs)
        walkers=(helper.tree,helper.tree) if lfs is None else (helper.tree,helper.tree,helper.lfs_tree)
        helper._space(dests,before)
        for dst in dests:
            helper.reserve(dst)
        for src,dst,items,walk in zip(sources,dests,before,walkers,strict=True):
            helper.copy(src,dst,items)
            copied=helper.lfs_tree(dst,guard=True) if walk is helper.lfs_tree else walk(dst)
            need(copied.pop(Path(helper.GUARD))[0]=="d" and copied==items==walk(src))
        # Successful PASS is for the complete group only, never for an
        # individual volume after an interrupted ordered removal of guards.
        for dst,items in zip(dests,before,strict=True):
            (dst/helper.GUARD).rmdir()
            helper.set_meta(dst,items[Path(".")][1])
            helper.flush(dst)
        need(all(walk(dst)==items==walk(src)
                 for src,dst,items,walk in zip(sources,dests,before,walkers,strict=True)))
        need(helper.validate_legacy(dests[0])==identity and _strict(dests[1],identity,6,forge)==registry)
        if lfs is not None:
            helper.validate_lfs(dests[2],dests[1],registry.slugs,lfs)
        return registry.leased


def diagnose(legacy=OLD_DATA,source=OLD_FORGE,*,slug,number,uid=OWNER,mount=None):
    """Stopped read-only evidence. No deletion, ref update, recovery or resume."""
    import forge_compare as comparison
    import forge_git as git
    import forge_large_mode as large
    import forge_pr as pr

    need(auth.good_slug(slug) and pr._identifier(number))
    helper=previous._backup()
    previous._validate_roots([(legacy,True),(source,True)],uid,mount or helper.verify_mount)
    with ExitStack() as held:
        helper.lock(legacy,pilot.LOCK,held)
        helper.lock(source,migration.LOCK,held)
        data=helper.tree(legacy)
        identity=helper.validate_legacy(legacy)
        inventory=helper.tree(source)
        registry=_strict(source,identity,6,inventory,allow_intents=True)
        need(slug in registry.slugs and not _locks(data,"repo.git"))
        repo=git.repo_path(source,slug)
        need(not large.mode(repo))
        database=source/"auth"/DB
        with closing(sqlite3.connect(database.as_uri()+"?mode=ro&immutable=1",uri=True)) as conn:
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA trusted_schema=OFF")
            intent=pr._intent(conn,slug,number)
            row=pr._record(conn,slug,number)
            need(row["status"]=="open" and intent is not None and intent.state in ("pending","blocked"))
            need(conn.execute("SELECT target FROM pull_request_merges WHERE slug=? AND pr_number=?",
                              (slug,number)).fetchone() == (row["target"],))
            oid,pair=pr._proof(row,intent)
            bran=row["target"]
            need(pr.good_branch(bran) and pr.good_branch(row["source"]))
            # Only absolute anchored repository paths generated from the
            # verified branch may be opened. All ancestry/ref validation stays
            # in the existing native Git reader; no command runs a write.
            _,live_source,live_target=comparison._read_pair(source,slug,row["source"],bran)
            seen=comparison.ref_witness(source,slug,bran,sync=False)
            rel=Path("repos")/(slug+".git")/"refs"/"heads"/(bran+".lock")
            relevant={p for p in _locks(inventory,"repos") if p.is_relative_to(Path("repos")/(slug+".git"))}
            if not relevant and intent.state=="pending" and pr._seen(seen,oid,pair):
                answer="PUBLISHED_RECEIPT_MATCH"
            elif relevant == {rel} and live_source==row["source_oid"] and live_target==row["target_oid"]:
                fd=os.open(repo,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
                try:
                    root_device=os.fstat(fd).st_dev
                    for part in ("refs","heads",*bran.split("/")[:-1]):
                        nxt=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                        os.close(fd); fd=nxt
                        info=os.fstat(fd)
                        need(info.st_dev==root_device and info.st_uid==uid and stat.S_IMODE(info.st_mode)==0o700)
                    name=bran.split("/")[-1]+".lock"
                    with os.fdopen(os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                                           dir_fd=fd),"rb") as lock:
                        info=os.fstat(lock.fileno())
                        previous._small_private_regular(info)
                        need(info.st_dev==root_device and info.st_size==41 and lock.read(42)==oid.encode("ascii")+b"\n"
                             and pr._witness(info.st_dev,info.st_ino)==pair)
                        need(previous._db_stamp(info)==previous._db_stamp(os.stat(name,dir_fd=fd,follow_symlinks=False)))
                finally:
                    os.close(fd)
                answer="UNPUBLISHED_LOCK_RECEIPT_MATCH"
            else:
                raise Refused("Ambiguous merge evidence; leave all files in place")
        need(helper.tree(source)==inventory and helper.tree(legacy)==data)
        return answer


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command",choices=("copy","preflight","backup","diagnose"))
    parser.add_argument("--with-lfs",action="store_true")
    parser.add_argument("--slug")
    parser.add_argument("--number",type=int)
    args=parser.parse_args()
    action=args.command.upper()
    try:
        if args.command=="diagnose":
            need(not args.with_lfs)
            print("RATTLE_LOCAL_027_DIAGNOSE_"+diagnose(slug=args.slug,number=args.number))
            return 0
        need(args.slug is None and args.number is None)
        source_lfs=OLD_LFS if args.with_lfs else None
        if args.command=="backup":
            if backup(source_lfs=source_lfs):
                print("RATTLE_LOCAL_027_BACKUP_OUTSTANDING_EXTERNAL_RECEIPTS",file=sys.stderr)
        else:
            {"copy":copy,"preflight":preflight}[args.command](
                source_lfs=source_lfs,runner_stopped_and_reconciled=os.environ.get(ACK)=="1")
    except Unacknowledged:
        print("RATTLE_LOCAL_027_"+action+"_RUNNER_NOT_FENCED",file=sys.stderr)
        return 3
    except OutstandingLease:
        print("RATTLE_LOCAL_027_"+action+"_EXTERNAL_LEASE_REFUSED",file=sys.stderr)
        return 2
    except Diverged:
        print("RATTLE_LOCAL_027_"+action+"_DIVERGED",file=sys.stderr)
        return 2
    except Exception:
        print("RATTLE_LOCAL_027_"+action+"_REFUSED",file=sys.stderr)
        return 1
    print("RATTLE_LOCAL_027_"+action+"_PASS")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
