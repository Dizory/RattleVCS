"""Finite object graph adapters. Network policy and ref publication are separate."""
from pathlib import Path
import struct,subprocess
ROOT=Path(__file__).resolve().parent
PACK_LIMIT=16*1024*1024+20
# Reserve room for pack headers, zlib stored blocks and trailer at the reader's 16 MiB ceiling.
PAYLOAD_LIMIT=16*1024*1024
def binary(exe,payload,cap):
    q=subprocess.run([str(ROOT/exe)],input=payload,capture_output=True,timeout=60,check=True)
    if not q.stdout.startswith(b"+") or len(q.stdout)>cap+1:raise ValueError("Native pack codec refused request or size")
    return q.stdout[1:]
def make_index(raw):
    if not 32<=len(raw)<=PACK_LIMIT:raise ValueError("Pack outside project limits")
    return binary("rv-indexpack",raw,PACK_LIMIT)
def export(repo,tips):
    tips=list(tips)
    if not tips or len(tips)>128:raise ValueError("Expect 1–128 commit tips")
    work=[(x,b"C") for x in tips];seen={};buf=bytearray(b'W\0\0\0\0')
    while work:
        oid,expected=work.pop()
        if oid in seen:
            if seen[oid]!=expected:raise ValueError("Reference has wrong type")
            continue
        if len(seen)>=100000:raise ValueError("Export exceeds object count limit")
        tag,body=repo.get(oid)
        if expected!=tag:raise ValueError("Referenced object has wrong type")
        seen[oid]=tag
        prefix={b"C":b"commit",b"B":b"blob",b"T":b"tree"}[tag]+b" "+str(len(body)).encode()+b"\0"
        n=len(prefix)+len(body)
        if len(buf)+4+n>PAYLOAD_LIMIT:raise ValueError("Export exceeds small-repository input limit")
        buf.extend(struct.pack("!I",n));buf.extend(prefix);buf.extend(body)
        if tag==b"C":
            tree,parents,_=repo.get_commit(oid);work.extend((p,b"C") for p in parents);work.append((tree,b"T"))
        elif tag==b"T":
            for mode,name,child in repo.parse_tree(body):
                if len(work)>100000:raise ValueError("Too many pending object links")
                work.append((child,b"T" if mode==b"40000" else b"B"))
    struct.pack_into('!I',buf,1,len(seen))
    return binary("rv-core",buf,PACK_LIMIT)
