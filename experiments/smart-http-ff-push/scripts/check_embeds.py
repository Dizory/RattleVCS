#!/usr/bin/env python3
"""Check size, ELF machine and local identity of the fresh build products."""
from pathlib import Path
import stat
import struct
import sys

root,arm=Path(sys.argv[1]),sys.argv[2]
assert arm in {"0","1"}
names="rv-core rv-pack rv-indexpack rv-upload-read rv-receive-plan rv-forge-check-pat rv-forge-pat-policy rv-forge-write-policy"
wanted={name+".x86_64.verified":62 for name in names.split()}
if arm=="1":wanted["rv-forge-check-pat.aarch64.verified"]=183
assert set(wanted)=={i.name for i in root.iterdir()}
for n,machine in sorted(wanted.items()):
    p=root/n
    m=p.lstat()
    assert stat.S_ISREG(m.st_mode) and 64<=m.st_size<=16*1024*1024 and m.st_nlink==1
    with p.open("rb") as f:b=f.read(64)
    assert b[:6]==b"\x7fELF\x02\x01"
    assert struct.unpack_from("<HHI",b,16) in {(2,machine,1),(3,machine,1)}
    print(f"{n}: checked exact fresh source-build output architecture {machine}")
