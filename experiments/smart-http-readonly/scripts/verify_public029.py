#!/usr/bin/env python3
"""Read only a pristine detached source tree; never stage a Git index."""
from hashlib import sha1,sha256
from pathlib import Path,PurePosixPath
import re,stat,sys

TREE="3c1142759fdb72b24eb1f17cc5230df10b5941af"
MANIFEST="b5789edaee9b8a72d2fd206d2f4db323b4a847bf87277e8b685764aff95fabde"
ORIGIN="ad18a1ba9b494b5fcf45e648b6b057d68f24ad92685cc396f08538c9843ef8c6"

def need(ok,msg="not the exact detached public Forge 0.29 source tree"):
    if not ok:raise ValueError(msg)

def oid(typ,data):
    # Git object identity for functional tree attestation, not a protection scheme.
    return sha1(typ+b" "+str(len(data)).encode()+b"\0"+data).digest()

def verify(source):
    need(not source.is_symlink())
    base=source.resolve(strict=True)
    entries={}
    def visit(folder):
        parts=[]
        for p in folder.iterdir():
            key=p.relative_to(base).as_posix()
            m=p.lstat()
            n=p.name.encode()
            if stat.S_ISDIR(m.st_mode):
                parts.append((n+b"/",b"40000 "+n+b"\0"+visit(p)))
                continue
            need(stat.S_ISREG(m.st_mode) and m.st_nlink==1 and m.st_size<=1_500_000)
            raw=p.read_bytes()
            entries[key]=sha256(raw).hexdigest()
            mode=b"100755 " if m.st_mode&0o100 else b"100644 "
            parts.append((n,mode+n+b"\0"+oid(b"blob",raw)))
        return oid(b"tree",b"".join(x[1] for x in sorted(parts)))
    need(visit(base).hex()==TREE)
    need(entries.pop("SOURCE-FILES.sha256",None)==MANIFEST)
    need(entries.pop("SOURCE-ORIGIN.tsv",None)==ORIGIN)
    for line in (base/"SOURCE-FILES.sha256").read_text().splitlines():
        h,n=line.split("  ",1); rel=PurePosixPath(n)
        need(not rel.is_absolute() and rel.as_posix()==n and ".." not in rel.parts and re.fullmatch(r"[0-9a-f]{64}",h))
        need(entries.pop(n,None)==h)
    need(not entries)
    print("Exact public .29 source tree and manifests verified:",TREE)

if __name__=="__main__":
    if len(sys.argv)!=2:raise SystemExit("usage: verify_public029.py DETACHED_PUBLIC_029_SOURCE")
    verify(Path(sys.argv[1]))
