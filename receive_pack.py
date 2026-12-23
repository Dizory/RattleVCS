"""Opt-in local smart HTTP receive-pack backend for one dedicated bare repo.

HTTP layer authenticates a distinct write token, checks Content-Length, and
does not route any unauthenticated request here. No system Git is invoked.
"""
from contextlib import contextmanager
from pathlib import Path
from graph_links import commit_wire, tree_wire
import os
import re
import stat
import subprocess
import tempfile
import time

MAX_PACK = 16 * 1024 * 1024 + 20
MAX_REQUEST = MAX_PACK + 4096
MAX_OBJECT = 16 * 1024 * 1024
MAX_COMPRESSED = MAX_OBJECT + 65568
MAX_OBJECTS = 2048
MAX_EXPORT = 16 * 1024 * 1024
MAX_LOCAL_PACKS = 8
MAX_LOCAL_INDEX = MAX_PACK
MAX_LOCAL_PACK_BYTES = 64 * 1024 * 1024
MAX_LOCAL_NAMES = 250000
MAX_LOOSE_INCOMING = 32
MAX_LOOSE_BYTES = 2 * 1024 * 1024
ZERO = b'0' * 40
HEX = re.compile(rb'[a-f0-9]{40}\Z')
HEX4 = re.compile(rb'[a-fA-F0-9]{4}\Z')
BRANCH = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,62}\Z')
PACKFILE = re.compile(r'(pack-[a-f0-9]{40})\.(pack|idx|rev|bitmap|keep|mtimes)\Z')
TYPES = {1:b'commit', 2:b'tree', 3:b'blob'}


class ReceiveError(ValueError):
    """Malformed protocol or nonconfigured bare-repo layout."""


class Refused(ValueError):
    """Expected, non-server-detail-containing receive refusal."""


def pkt(payload):
    n = len(payload) + 4
    if n > 65520:
        raise ReceiveError('packet too large')
    return f'{n:04x}'.encode('ascii') + payload


def split_request(data, *, view_payload=False, ref_validator=None):
    if len(data) > MAX_REQUEST or len(data) < 8 or not HEX4.fullmatch(data[:4]):
        raise ReceiveError('malformed receive request')
    n = int(data[:4], 16)
    if n < 4 or n > 2048 or len(data) < n+4 or data[n:n+4] != b'0000':
        raise ReceiveError('expected one update')
    line = bytes(data[4:n]).removesuffix(b'\n')
    fields = line.split(b'\0')
    if len(fields) != 2:
        raise ReceiveError('expected one update and its capabilities')
    cmd = fields[0].split(b' ')
    if len(cmd) != 3 or not HEX.fullmatch(cmd[0]) or not HEX.fullmatch(cmd[1]):
        raise ReceiveError('invalid update command')
    if not (ref_validator(cmd[2]) if ref_validator is not None else re.fullmatch(rb'refs/heads/[A-Za-z0-9][A-Za-z0-9_.-]{0,62}',cmd[2])):
        raise ReceiveError('unsupported branch name')
    caps = fields[1].split()
    if b'report-status' not in caps or any(c not in
            (b'report-status', b'object-format=sha1', b'quiet') for c in caps):
        raise ReceiveError('unsupported receive capabilities')
    return (*cmd, memoryview(data)[n+4:] if view_payload else data[n+4:])


def report(ref, message=None, *, unpack=b'ok'):
    if message is None:
        return pkt(b'unpack '+unpack+b'\n') + pkt(b'ok '+ref+b'\n') + b'0000'
    return pkt(b'unpack '+unpack+b'\n') + pkt(b'ng '+ref+b' '+message+b'\n') + b'0000'


def check_dir(path):
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise ReceiveError('unsafe repository layout')
    return path


def read_regular(path, limit, missing=False):
    """No final symlink, FIFO, device, oversized read, or shell expansion."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if missing:
            return None
        raise
    with os.fdopen(fd, 'rb') as f:
        m = os.fstat(f.fileno())
        if not stat.S_ISREG(m.st_mode) or m.st_size > limit:
            raise ReceiveError('unsupported repository file')
        data = f.read(limit+1)
        if len(data) > limit:
            raise ReceiveError('file exceeds limit')
        return data


def write_durable(path, data):
    fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC, 0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def index_names(idx, bound):
    if len(idx) < 1072 or idx[:8] != b'\xfftOc\x00\x00\x00\x02':
        raise Refused('invalid index')
    n = int.from_bytes(idx[1028:1032], 'big')
    end = 1032 + 20*n
    if n > bound or len(idx) < 1072+n*28:
        raise Refused('index exceeds limit')
    ids = set()
    prev = b''
    for i in range(1032, end, 20):
        oid = idx[i:i+20]
        if oid <= prev:
            raise Refused('invalid index name order')
        ids.add(oid.hex().encode('ascii'))
        prev = oid
    return ids


def parse_canonical(raw):
    header, sep, body = raw.partition(b'\0')
    typ, split, number = header.partition(b' ')
    if not sep or not split or typ not in TYPES.values() or number != str(len(body)).encode('ascii'):
        raise Refused('invalid loose object')
    return typ, body


class ReceivePack:
    def __init__(self, repo_dir, import_binary, read_binary, loose_binary, branch='main'):
        if not BRANCH.fullmatch(branch):
            raise ReceiveError('invalid fixed branch')
        self.repo = Path(repo_dir).resolve(strict=True)
        self.index_pack = Path(import_binary).resolve(strict=True)
        self.read_pack = Path(read_binary).resolve(strict=True)
        self.loose = Path(loose_binary).resolve(strict=True)
        self.branch = branch
        self.ref = b'refs/heads/'+branch.encode('ascii')
        self.refs = check_dir(check_dir(self.repo/'refs')/'heads')
        self.obj = check_dir(self.repo/'objects')
        self.packs = check_dir(self.obj/'pack')
        self.tip = self.refs/branch
        config = read_regular(self.repo/'config',65536)
        if not re.search(rb'^\s*bare\s*=\s*true\s*$',config,re.M|re.I):
            raise ReceiveError('expected dedicated bare repository')
        if re.search(rb'^\s*objectformat\s*=',config,re.M|re.I):
            raise ReceiveError('expected basic SHA-1 repository')
        if read_regular(self.repo/'HEAD',256) != b'ref: '+self.ref+b'\n':
            raise ReceiveError('expected HEAD to point to fixed branch')
        alt_dir = self.obj/'info'
        check_dir(alt_dir)
        if read_regular(alt_dir/'alternates',65536,missing=True) is not None:
            raise ReceiveError('alternates are not supported')

    def _current(self):
        raw = read_regular(self.tip,41,missing=True)
        if raw is not None:
            if len(raw) != 41 or not raw.endswith(b'\n') or not HEX.fullmatch(raw[:40]) or raw[:40] == ZERO:
                raise ReceiveError('unexpected loose branch reference')
            return raw[:40]
        return self._packed_current()

    def _packed_current(self):
        packed = read_regular(self.repo/'packed-refs',1024*1024,missing=True)
        if packed is None:
            return ZERO
        found = ZERO
        for line in packed.splitlines():
            if line.startswith((b'#',b'^')):
                continue
            fields = line.split(b' ')
            if len(fields) != 2 or not HEX.fullmatch(fields[0]):
                raise ReceiveError('invalid packed refs')
            if fields[1] == self.ref:
                if found != ZERO or fields[0] == ZERO:
                    raise ReceiveError('invalid configured packed ref')
                found = fields[0]
        return found

    def advertise(self):
        oid = self._current()
        name = b'capabilities^{}' if oid == ZERO else self.ref
        return pkt(oid+b' '+name+b'\0report-status no-thin ofs-delta object-format=sha1\n')+b'0000'

    def _native(self, exe, args, data, cap, deadline):
        t = deadline-time.monotonic()
        if t <= 0:
            raise Refused('receive work limit')
        try:
            q = subprocess.run([exe,*args],input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                               check=False,timeout=min(5,t))
        except (OSError,subprocess.TimeoutExpired):
            raise Refused('native validation unavailable') from None
        if q.returncode or not q.stdout.startswith(b'+') or len(q.stdout) > cap+1:
            raise Refused('native validation refused')
        return q.stdout[1:]

    def _pack_paths(self, staged=()):
        paths = {}
        total = count = 0
        for path in self.packs.iterdir():
            count += 1
            m = path.lstat()
            match = PACKFILE.fullmatch(path.name)
            if count > 128 or not stat.S_ISREG(m.st_mode) or not match:
                raise Refused('unsupported backing pack entries')
            tag,ext = match.groups()
            if ext in ('idx','pack'):
                if m.st_size > MAX_PACK:
                    raise Refused('backing pack exceeds limit')
                total += m.st_size
                paths.setdefault(tag,{})[ext] = path
        for tag, parts in paths.items():
            if set(parts) != {'pack','idx'}:
                raise Refused('incomplete backing pack pair')
        adding = bool(staged and staged[0].stem not in paths)
        if adding:
            total += sum(path.stat().st_size for path in staged)
        if len(paths)+adding > MAX_LOCAL_PACKS or total > MAX_LOCAL_PACK_BYTES or count+2*adding > 128:
            raise Refused('pack budget reached; repack the dedicated repository offline')
        return paths,adding

    def _known_packs(self, deadline):
        result = []
        paths,_ = self._pack_paths()
        count = 0
        for name, pair in sorted(paths.items()):
            idx,pack = pair['idx'],pair['pack']
            with pack.open('rb') as f:
                if f.seek(0,2)<32:
                    raise Refused('truncated backing pack')
                f.seek(-20,2)
                if f.read(20).hex() != name[5:]:
                    raise Refused('unexpected backing pack name')
            out = self._native(self.read_pack,['--list',idx,pack],b'',MAX_LOCAL_INDEX,deadline)
            if not out or out[0] != 0 or (len(out)-1)%20:
                raise Refused('unsupported backing pack index')
            count += (len(out)-1)//20
            if count > MAX_LOCAL_NAMES:
                raise Refused('backing pack name budget')
            names = {out[i:i+20].hex().encode('ascii') for i in range(1,len(out),20)}
            result.append((names,idx,pack))
        return result,count

    def _object(self, oid, named_packs, deadline, *, allow_loose=True):
        if allow_loose:
            fan_dir = self.obj/oid[:2].decode('ascii')
            try:
                check_dir(fan_dir)
            except FileNotFoundError:
                compressed = None
            else:
                path = fan_dir/oid[2:].decode('ascii')
                compressed = read_regular(path,MAX_COMPRESSED,missing=True)
            if compressed is not None:
                raw = self._native(self.loose,[],b'D'+compressed,MAX_OBJECT+32,deadline)
                if self._native(self.loose,[],b'H'+raw,20,deadline).hex().encode('ascii') != oid:
                    raise Refused('loose ID mismatch')
                return parse_canonical(raw)
        for names, idx, pack in named_packs:
            if oid not in names:
                continue
            payload = self._native(self.read_pack,[oid.decode('ascii'),idx,pack],b'',MAX_OBJECT+1,deadline)
            if not payload or payload[0] not in TYPES:
                raise Refused('unsupported packed type')
            return TYPES[payload[0]],payload[1:]
        raise Refused('required object is missing')

    def _links(self, typ, body, deadline):
        try:
            if typ == b'commit':
                call = lambda op: self._native(self.loose,[],op,345,deadline)
                tree,parents,_ = commit_wire(body,call)
                return [(tree.hex().encode('ascii'),b'tree')] + [
                    (p.hex().encode('ascii'),b'commit') for p in parents]
            if typ == b'tree':
                call = lambda op: self._native(self.loose,[],op,MAX_OBJECT+4,deadline)
                return [(target.hex().encode('ascii'), b'tree' if mode==b'40000' else b'blob')
                        for mode,_,target in tree_wire(body,call,limit=MAX_OBJECTS)]
        except ValueError as exc:
            raise Refused('invalid object links') from exc
        return []

    @contextmanager
    def _export_buffer(self):
        yield bytearray(b'W\0\0\0\0')

    def _graph_limit(self):
        return MAX_EXPORT

    def _verify_export(self, export, count, deadline):
        export[1:5] = count.to_bytes(4, 'big')
        candidate = self._native(self.loose, [], export, MAX_PACK, deadline)
        if candidate[:4] != b'PACK':
            raise Refused('branch cannot be exported')

    def _graph(self, old, new, incoming, named_packs, deadline, *,
               trusted=None, stage_pair=None, validate_export=True, collect_loose=False):
        with self._export_buffer() as export:
            return self._walk_graph(old, new, incoming, named_packs, deadline, export,
                                    trusted=trusted, stage_pair=stage_pair,
                                    validate_export=validate_export, collect_loose=collect_loose)

    def _walk_graph(self, old, new, incoming, named_packs, deadline, export, *,
                    trusted, stage_pair, validate_export, collect_loose):
        work = [(new,b'commit')]
        seen = {}
        collect = {} if collect_loose else None
        collected_bytes = 0
        while work:
            oid, expected = work.pop()
            if oid in seen:
                if seen[oid] != expected:
                    raise Refused('object references have conflicting types')
                continue
            if len(seen) >= MAX_OBJECTS or time.monotonic() > deadline:
                raise Refused('graph budget exceeded')
            if trusted is None or oid in trusted:
                typ, body = self._object(oid,named_packs,deadline)
            elif oid in incoming and stage_pair is not None:
                typ, body = self._object(oid,[stage_pair],deadline,allow_loose=False)
            else:
                # Do not probe even existence of unrelated on-server objects.
                raise Refused('required object is missing')
            if typ != expected:
                raise Refused('object has wrong type')
            prefix = typ+b' '+str(len(body)).encode('ascii')+b'\0'
            size = len(prefix)+len(body)
            if len(export)+4+size > self._graph_limit():
                raise Refused('reachable branch exceeds clone export budget')
            export.extend(size.to_bytes(4,'big'))
            export.extend(prefix)
            export.extend(body)
            if collect is not None and oid in incoming:
                collected_bytes += size
                if collected_bytes > MAX_LOOSE_BYTES:
                    collect = None
                else:
                    collect[oid] = prefix+body
            seen[oid] = typ
            links = self._links(typ,body,deadline)
            if len(links)+len(work) > MAX_OBJECTS*2:
                raise Refused('graph link budget exceeded')
            work.extend(links)
        if old != ZERO and seen.get(old) != b'commit':
            raise Refused('non-fast-forward')
        if incoming - seen.keys():
            raise Refused('incoming objects outside branch closure')
        if validate_export:
            # Exercise the same native writer and output bounds as upload-pack.
            self._verify_export(export, len(seen), deadline)
        return seen.keys(),collect

    def _stage_loose(self, stage, objects, deadline):
        files = []
        folder = stage/'loose'
        folder.mkdir(mode=0o700)
        for oid,canonical in sorted(objects.items()):
            # Identity is already native-verified by INDEX+lookup. Recheck
            # canonical creation and zlib roundtrip before any publication.
            packed = self._native(self.loose,[],b'E'+canonical,MAX_COMPRESSED,deadline)
            if self._native(self.loose,[],b'H'+canonical,20,deadline).hex().encode('ascii') != oid:
                raise Refused('loose ID mismatch before publication')
            if self._native(self.loose,[],b'D'+packed,MAX_OBJECT+32,deadline) != canonical:
                raise Refused('loose encode roundtrip failed')
            path = folder/oid.decode('ascii')
            write_durable(path,packed)
            files.append((oid,path,canonical))
        return files

    def _install_immutable(self, source, dest, installed):
        os.link(source,dest,follow_symlinks=False)
        ident = source.stat()
        installed.append((dest,ident.st_dev,ident.st_ino))

    @contextmanager
    def _ref_parent(self, *, create=False):
        fd = os.open(self.refs, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            yield fd, self.tip.name
        finally:
            os.close(fd)

    def _assert_ref_parent(self, fd):
        fresh = self.refs.lstat()
        opened = os.fstat(fd)
        if not stat.S_ISDIR(fresh.st_mode) or (fresh.st_dev, fresh.st_ino) != (opened.st_dev, opened.st_ino):
            raise Refused('branch directory replaced')

    def _publish(self, old, new, stage_pack, stage_idx, loose_files, deadline):
        with self._ref_parent(create=True) as (ref_dir, basename):
            self._publish_at(ref_dir, basename, old, new, stage_pack, stage_idx, loose_files, deadline)

    def _publish_at(self, ref_dir, basename, old, new, stage_pack, stage_idx, loose_files, deadline):
        lock = basename + '.lock'
        owned = None
        installed = []
        created_dirs = []
        touched_dirs = set()
        committed = False
        try:
            try:
                fd = os.open(lock,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=ref_dir)
                with os.fdopen(fd,'wb') as f:
                    owned = os.fstat(f.fileno())
                    f.write(new+b'\n')
                    f.flush()
                    os.fsync(f.fileno())
            except FileExistsError:
                raise Refused('branch locked') from None
            if self._current() != old:
                raise Refused('stale branch reference')
            # Publish immutable contents first and the branch ref last.
            if loose_files:
                for oid,source,canonical in loose_files:
                    fan = self.obj/oid[:2].decode('ascii')
                    dest = fan/oid[2:].decode('ascii')
                    try:
                        fan.mkdir(mode=0o700)
                        created_dirs.append(fan)
                    except FileExistsError:
                        check_dir(fan)
                    touched_dirs.add(fan)
                    try:
                        self._install_immutable(source,dest,installed)
                    except FileExistsError:
                        packed = read_regular(dest,MAX_COMPRESSED)
                        if self._native(self.loose,[],b'D'+packed,MAX_OBJECT+32,deadline) != canonical:
                            raise Refused('existing immutable object does not match')
                for fan in touched_dirs:
                    fsync_dir(fan)
                if created_dirs:
                    fsync_dir(self.obj)
            if stage_pack is not None:
                self._pack_paths((stage_pack,stage_idx))
                for source in (stage_pack,stage_idx):
                    dest = self.packs/source.name
                    try:
                        self._install_immutable(source,dest,installed)
                    except FileExistsError:
                        a = read_regular(source,MAX_PACK)
                        b = read_regular(dest,MAX_PACK)
                        if a != b:
                            raise Refused('existing immutable pack does not match')
                fsync_dir(self.packs)
            self._assert_ref_parent(ref_dir)
            actual = os.stat(lock,dir_fd=ref_dir,follow_symlinks=False)
            if not stat.S_ISREG(actual.st_mode) or (actual.st_dev,actual.st_ino) != (owned.st_dev,owned.st_ino):
                raise Refused('branch lock replaced')
            os.replace(lock,basename,src_dir_fd=ref_dir,dst_dir_fd=ref_dir)
            committed = True
            owned = None
            try:
                os.fsync(ref_dir)
            except OSError:
                # The reference is already visible. Do not falsely report a refusal.
                pass
        finally:
            if owned is not None:
                try:
                    actual = os.stat(lock,dir_fd=ref_dir,follow_symlinks=False)
                    if (actual.st_dev,actual.st_ino) == (owned.st_dev,owned.st_ino):
                        os.unlink(lock,dir_fd=ref_dir)
                except FileNotFoundError:
                    pass
            if not committed:
                for path,dev,ino in reversed(installed):
                    try:
                        actual = path.lstat()
                        if (actual.st_dev,actual.st_ino) == (dev,ino):
                            path.unlink()
                    except FileNotFoundError:
                        pass
                for directory in reversed(created_dirs):
                    try:
                        directory.rmdir()
                    except OSError:
                        pass

    def _split_request(self, request):
        return split_request(request, view_payload=True)

    def receive(self, request):
        old,new,ref,payload = self._split_request(request)
        if ref != self.ref:
            return report(ref,b'branch not permitted')
        if new == ZERO:
            return report(ref,b'deletion not permitted')
        parsed_pack = False
        deadline = time.monotonic()+15
        try:
            if self._current() != old:
                raise Refused('stale branch reference')
            if old == new:
                if payload:
                    raise Refused('no-op update with pack not permitted')
                return report(ref)
            known,known_count = self._known_packs(deadline)
            trusted = set()
            if old != ZERO:
                trusted,_ = self._graph(ZERO,old,set(),known,deadline,validate_export=False)
            with tempfile.TemporaryDirectory(prefix='.rattle-quarantine-',dir=self.repo) as dirpath:
                stage = Path(dirpath)
                stage_pack = stage_idx = stage_pair = None
                names = set()
                if payload:
                    if not (32 <= len(payload) <= MAX_PACK and payload[:4] == b'PACK'):
                        raise Refused('incomplete or unsupported pack')
                    n = int.from_bytes(payload[8:12],'big')
                    if n > MAX_OBJECTS:
                        raise Refused('incoming object budget exceeded')
                    idx = self._native(self.index_pack,[],payload,MAX_LOCAL_INDEX,deadline)
                    names = index_names(idx,MAX_OBJECTS)
                    stage_pack = stage/('pack-'+payload[-20:].hex()+'.pack')
                    stage_idx = stage_pack.with_suffix('.idx')
                    write_durable(stage_pack,payload)
                    write_durable(stage_idx,idx)
                    stage_pair = (names,stage_idx,stage_pack)
                parsed_pack = True
                _,small = self._graph(old,new,names,known,deadline,trusted=trusted,stage_pair=stage_pair,
                        collect_loose=len(names)<=MAX_LOOSE_INCOMING)
                loose_files = []
                if small is not None:
                    if len(small) != len(names):
                        raise Refused('incomplete loose staging')
                    if small:
                        loose_files = self._stage_loose(stage,small,deadline)
                    stage_pack = stage_idx = None
                elif stage_pack is not None:
                    _,adding = self._pack_paths((stage_pack,stage_idx))
                    if known_count+len(names)*adding > MAX_LOCAL_NAMES:
                        raise Refused('pack names budget reached; repack the dedicated repository offline')
                self._publish(old,new,stage_pack,stage_idx,loose_files,deadline)
            return report(ref)
        except Refused as e:
            return report(ref,str(e).encode('ascii'),unpack=b'ok' if parsed_pack or not payload else b'pack rejected')
        except (OSError,ReceiveError):
            return report(ref,b'repository I/O refused',unpack=b'ok' if parsed_pack or not payload else b'pack rejected')
