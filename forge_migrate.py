"""Private offline copy of an existing Forge v0.10 volume to a *different*, empty volume."""
import fcntl
import hashlib
import os
import re
from pathlib import Path
import shutil
import stat

import forge_auth
import private_boot

MARKER=".rv-forge-v1"
LOCK=".rv-forge.lock"
V2=".rv-forge-schema2"
V2MARK=b"RattleVCS Forge: isolated repository grants + scoped credentials v2\n"
V2_ORIGIN=".rv-v09-source"
V3=".rv-forge-schema3"
V3MARK=b"RattleVCS Forge: local pull requests and durable merge intents v3\n"
V3_ORIGIN=".rv-v010-source"
V3_IN_PROGRESS=".rv-v010-copy-in-progress"
V4=".rv-forge-schema4"
V4MARK=b"RattleVCS Forge: verified pull-request merge results v4\n"
ORIGIN=".rv-v011-source"
IN_PROGRESS=".rv-v011-copy-in-progress"

def need(b): 
    if not b: raise ValueError("Offline Forge migration precondition failed; no old data modified")

def tree(root):
    out={}
    def walk(p):
        s=p.lstat()
        need(s.st_uid==os.geteuid() and s.st_gid==os.getegid() and not s.st_mode&0o7000)
        rel=p.relative_to(root)
        if stat.S_ISDIR(s.st_mode):
            out[rel]=("d",stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid,None)
            for q in sorted(p.iterdir()):walk(q)
        else:
            need(stat.S_ISREG(s.st_mode) and s.st_nlink==1)
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,"rb") as f:
                other=os.fstat(f.fileno());need((other.st_ino,other.st_dev)==(s.st_ino,s.st_dev))
                digest=hashlib.file_digest(f,"sha256").digest()
            out[rel]=("f",stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid,(s.st_size,digest))
    walk(root);return out

def fingerprint(records):
    digest=hashlib.sha256()
    for rel,row in sorted(records.items()):
        for value in (os.fsencode(str(rel)),row[0].encode("ascii"),str(row[1:4]).encode("ascii"),
                      b"" if row[4] is None else str(row[4][0]).encode("ascii")+b":"+row[4][1]):
            digest.update(len(value).to_bytes(8,"big"));digest.update(value)
    return b"copied-v010 "+digest.hexdigest().encode("ascii")+b"\n"

def same_source(src,dst):
    private_boot.check_dir(src);private_boot.check_dir(dst)
    stamp=private_boot.read(dst/ORIGIN,128)
    need(stamp.startswith(b"copied-v010 ") and not os.path.samefile(src,dst))
    lock=os.open(src/LOCK,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        need(stamp==fingerprint(tree(src)))
    finally:os.close(lock)

def copy_upgrade(src,dst,identity):
    src,dst=Path(src),Path(dst)
    private_boot.check_dir(src);private_boot.check_dir(dst)
    need(not os.path.samefile(src,dst) and not any(dst.iterdir()))
    need({p.name for p in src.iterdir()}=={MARKER,LOCK,"repos","auth",V3,V3_ORIGIN})
    need(private_boot.read(src/V3,128)==V3MARK)
    need(re.fullmatch(rb"(fresh-v010|copied-v09 [0-9a-f]{64})\n",private_boot.read(src/V3_ORIGIN,128)))
    wanted=b"RattleVCS Forge v1\n"+hashlib.sha256(identity).hexdigest().encode()+b"\n"
    need(private_boot.read(src/MARKER,256)==wanted)
    lock=os.open(src/LOCK,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        fdstat=os.fstat(lock)
        need(stat.S_ISREG(fdstat.st_mode) and fdstat.st_nlink==1 and fdstat.st_size==0 and stat.S_IMODE(fdstat.st_mode)==0o600)
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        before=tree(src)
        forge_auth.Store.verify_v3_source(src/"auth")
        for repository in (src/"repos").iterdir():
            need(not os.path.lexists(repository/"packed-refs.lock"))
            need(not any(ref.name.endswith(".lock") for ref in (repository/"refs"/"heads").iterdir()))
        guard=dst/IN_PROGRESS;guard.mkdir(mode=0o700);private_boot.sync_dir(dst)
        need({p.name for p in dst.iterdir()}=={IN_PROGRESS})
        for rel,row in before.items():
            if rel==Path("."):continue
            a,b=src/rel,dst/rel
            if row[0]=="d":b.mkdir(0o700)
            else:
                fd=os.open(a,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                with os.fdopen(fd,"rb") as i,b.open("xb") as o:
                    shutil.copyfileobj(i,o,262144);o.flush();os.fchmod(o.fileno(),row[1]);os.fsync(o.fileno())
        for rel,row in reversed(list(before.items())):
            if row[0]=="d":
                p=dst/rel;os.chmod(p,row[1]);private_boot.sync_dir(p)
        dest=tree(dst);dest.pop(Path(IN_PROGRESS));need(dest==before==tree(src))
        forge_auth.Store.upgrade_v3(dst/"auth")
        db=forge_auth.Store(dst/"auth")
        need({p.name for p in (dst/"repos").iterdir()}=={slug+".git" for slug in db.repos()})
        (dst/V3).unlink();(dst/V3_ORIGIN).unlink()
        private_boot.write(dst/ORIGIN,fingerprint(before));private_boot.write(dst/V4,V4MARK);private_boot.sync_dir(dst)
        guard.rmdir();private_boot.sync_dir(dst)
    finally:os.close(lock)
