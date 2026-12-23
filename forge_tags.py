"""Immutable, flat lightweight tags for Forge only; caller holds repo guard."""
from collections import deque
from contextlib import contextmanager
import errno
import hashlib,os,re,stat,time
import forge_refs as refs
import receive_pack as v
import smart_http

MAX_TAGS=64
PREFIX=b"refs/tags/"
def valid(n):
    return isinstance(n,str) and bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}",n)) and ".." not in n and not n.endswith((".lock",".")) and n!="HEAD"
def good_wire(r):
    if not isinstance(r,bytes) or not r.startswith(PREFIX):return False
    try:return valid(r[len(PREFIX):].decode("ascii"))
    except UnicodeError:return False
@contextmanager
def _dir(repo):
    with refs._dir(repo.git) as (r,m),refs._dir("refs",at=r,mount=m) as (f,_),refs._dir("tags",at=f,mount=m) as (d,_):
        yield d,m

def _packed(repo):
    try:
        with refs._dir(repo.git) as (root,mount),refs._leaf(root,"packed-refs",mount) as (fd,info):
            if info.st_size>1<<20:raise ValueError("Packed refs exceed size limit")
            with os.fdopen(fd,"rb",closefd=False) as read:
                raw=read.read((1<<20)+1)
            if len(raw)>1<<20:raise ValueError("Packed refs exceed size limit")
            return raw
    except FileNotFoundError:
        return b""

def snapshot(repo):
    raw=_packed(repo)
    if any(b" refs/tags/" in row for row in raw.splitlines() if row and row[:1]!=b"#"):
        raise ValueError("Packed tags require operator migration; no metadata overwritten")
    result={}
    with _dir(repo) as (fd,m),os.scandir(fd) as entries:
        for i,item in enumerate(entries):
            if i>=MAX_TAGS or not valid(item.name):raise ValueError("Invalid tag inventory")
            oid,_=refs._read_at(fd,item.name,m);result[item.name]=oid.decode("ascii")
    if len(result)+len(repo.refs)>smart_http.MAX_BRANCHES:raise ValueError("Ref budget")
    # Validate that every advertised tag selects a real commit, including
    # tags which equal a visible branch tip. A ref string alone is not proof.
    wanted=set(result.values())
    if wanted:
        seen=set();work=deque(sorted(set(repo.refs.values())))
        while work and wanted:
            oid=work.popleft()
            if oid in seen:continue
            if len(seen)>=v.MAX_OBJECTS or time.monotonic()>repo.deadline:raise ValueError("Tag reachability budget")
            _,parents,_=repo.get_commit(oid)
            seen.add(oid);wanted.discard(oid);work.extend(p for p in parents if p not in seen)
            if len(work)>2*v.MAX_OBJECTS:raise ValueError("Tag work budget")
        if wanted:raise ValueError("Unreachable tag")
    return result

def _record(repo,name,oid):
    with _dir(repo) as (fd,mount):
        lock=name+".lock"
        f=os.open(lock,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
        owned=None
        try:
            with os.fdopen(f,"wb") as out:
                owned=refs.identity(os.fstat(out.fileno()))
                out.write(oid+b"\n");out.flush();os.fsync(out.fileno())
            current,data=refs._read_at(fd,lock,mount)
            if current!=oid or refs.identity(data)!=owned:
                raise OSError(errno.ESTALE,"tag stage changed")
            with _dir(repo) as (actual,actual_mount):
                if actual_mount!=mount or refs.identity(os.fstat(actual))!=refs.identity(os.fstat(fd)):
                    raise OSError(errno.ESTALE,"tag directory changed")
            # No overwrite; a crash before unlink leaves a fail-closed lock.
            os.link(lock,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
        finally:
            try:current=os.stat(lock,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError:pass
            else:
                if stat.S_ISREG(current.st_mode) and refs.identity(current)==owned:
                    os.unlink(lock,dir_fd=fd)
            os.fsync(fd)
def receive(repo,data,tagmap):
    old,new,path,payload=v.split_request(data,view_payload=True,ref_validator=good_wire)
    name=path[len(PREFIX):].decode("ascii")
    if old!=v.ZERO or new==v.ZERO or name in tagmap:return v.report(path,b"immutable tag")
    if len(tagmap)>=MAX_TAGS or len(tagmap)+len(repo.refs)>=smart_http.MAX_BRANCHES:return v.report(path,b"ref limit")
    if new.decode("ascii") not in repo.refs.values():return v.report(path,b"tag must target existing branch tip")
    if payload:
        empty=b"PACK"+(2).to_bytes(4,"big")+bytes(4)
        if payload!=empty+hashlib.sha1(empty).digest():return v.report(path,b"only existing lightweight tags supported")
    repo.get_commit(new.decode("ascii"))
    try:_record(repo,name,new)
    except FileExistsError:return v.report(path,b"immutable or locked tag")
    return v.report(path)

def refs_for_receive(branches,tags):
    rows=[(oid.encode(),b"refs/heads/"+name.encode()) for name,oid in sorted(branches.items())]
    rows.extend((oid.encode(),PREFIX+name.encode()) for name,oid in sorted(tags.items()))
    if not rows:rows=[(v.ZERO,b"capabilities^{}")]
    return b"".join(v.pkt(oid+b" "+ref+(b"\0report-status no-thin ofs-delta object-format=sha1" if i==0 else b"")+b"\n") for i,(oid,ref) in enumerate(rows))+b"0000"

class TaggedUploadPack(smart_http.UploadPack):
    def __init__(self,*args,tags,**kwargs):
        self.tags=tags;super().__init__(*args,**kwargs)
    def snapshot(self,repo):
        snap=super().snapshot(repo)
        return smart_http.Snapshot(snap.refs+tuple((PREFIX+k.encode("ascii"),oid) for k,oid in sorted(self.tags.items())),snap.head)
