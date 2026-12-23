# SPDX-License-Identifier: MIT
"""Copy exact verified public-source inputs to the disposable oracle only."""
from hashlib import sha256
from pathlib import Path,PurePosixPath
import stat

MANIFEST="b5789edaee9b8a72d2fd206d2f4db323b4a847bf87277e8b685764aff95fabde"
GUESTS={"rv-core","rv-indexpack","rv-pack","rv-blobstream","rv-deltastream"}

def bytes_local(path,cap):
    m=path.lstat()
    if not stat.S_ISREG(m.st_mode) or not 0<m.st_size<=cap:
        raise ValueError("expected bounded regular oracle input")
    return path.read_bytes()

def rows(path,cap):
    result={}
    for line in bytes_local(path,cap).decode("utf-8").splitlines():
        h,n=line.split("  ",1)
        p=PurePosixPath(n)
        if p.is_absolute() or ".." in p.parts or n in result or not n or n.startswith(".git/"):
            raise ValueError("invalid oracle path")
        result[n]=h
    return result

def copy_baseline(root,guests,destination):
    root=Path(root).resolve(strict=True); guests=Path(guests).resolve(strict=True)
    manifest=root/"SOURCE-FILES.sha256"
    if sha256(bytes_local(manifest,256*1024)).hexdigest()!=MANIFEST:
        raise ValueError("need exact detached public 0.29 and verified build")
    # Runtime QA needs only the public Python source and locale JSON, no Docs,
    # licenses, mounted config or any original deployment scripts/files.
    for n,h in rows(manifest,256*1024).items():
        path=PurePosixPath(n)
        if n!="forge.css" and path.suffix!=".py" and not (path.parts[0]=="ui-locales" and path.suffix==".json"):
            continue
        b=bytes_local(root/n,1_500_000)
        if sha256(b).hexdigest()!=h: raise ValueError("oracle source mismatch")
        p=destination/n; p.parent.mkdir(mode=0o700,exist_ok=True,parents=True)
        with p.open("xb") as f:f.write(b)
    build=rows(guests/"NATIVE-BUILD.sha256",4096)
    if set(build)!=GUESTS:raise ValueError("wrong fresh guest closure")
    for n,h in build.items():
        b=bytes_local(guests/n,16*1024*1024)
        if not b.startswith(b"\x7fELF\x02\x01") or sha256(b).hexdigest()!=h:
            raise ValueError("fresh guest checksum mismatch")
        p=destination/n
        with p.open("xb") as f:f.write(b)
        p.chmod(0o500)
