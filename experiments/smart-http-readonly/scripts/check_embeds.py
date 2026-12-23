#!/usr/bin/env python3
"""Validate privately source-built input identities and architectures before embedding."""
from pathlib import Path
import stat
import struct
import sys

root,arm=Path(sys.argv[1]),sys.argv[2]
assert arm in {"0","1"}
wanted={"rv-core":62,"rv-upload-read":62,"rv-forge-pat-policy":62,"rv-forge-check-pat":62}
if arm=="1":wanted["rv-forge-check-pat-aarch64"]=183
assert {x.name for x in root.iterdir()}==wanted.keys()
for n,machine in wanted.items():
    f=root/n
    meta=f.lstat()
    assert stat.S_ISREG(meta.st_mode) and 64<=meta.st_size<=16*1024*1024 and meta.st_nlink==1
    with f.open("rb") as inp: header=inp.read(64)
    assert header[:6]==b"\x7fELF\x02\x01"
    assert struct.unpack_from("<HHI",header,16) in {(2,machine,1),(3,machine,1)}
    print(f"Check fresh {n} {machine}: Linux ELF64, single regular file")
