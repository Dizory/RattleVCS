"""Measure ONLY in-process object-store streaming, not the whole server or ARM."""
import argparse,hashlib,io,json,resource,tempfile,time
from pathlib import Path
from forge_lfs_store import CHUNK_BYTES,LFSStore

class Reader:
 def __init__(self,total,block):
    self.remaining=total;self.block=block;self.max_request=0
 def read(self,requested):
    if requested<0 or requested>len(self.block):raise ValueError("unbounded read")
    self.max_request=max(requested,self.max_request)
    size=min(requested,self.remaining);self.remaining-=size;return self.block[:size]

def run(mib):
    size=mib*1024*1024
    block=bytes(range(256))*(CHUNK_BYTES//256)
    digest=hashlib.sha256()
    for _ in range(size//len(block)):digest.update(block)
    expected=digest.hexdigest()
    with tempfile.TemporaryDirectory() as temp:
        store=LFSStore.initialize(Path(temp))
        source=Reader(size,block);start=time.monotonic();rss_before=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        assert store.upload("bench",expected,size,source)
        upload=time.monotonic()-start;start=time.monotonic()
        with store.open("bench",expected,expected_size=size) as (f,n):
            check=hashlib.file_digest(f,"sha256").hexdigest()
        assert n==size and check==expected and source.remaining==0
        print(json.dumps({"mib":mib,"upload_s":round(upload,4),"read_rehash_s":round(time.monotonic()-start,4),
            "max_request_bytes":source.max_request,"maxrss_before_kib":rss_before,"maxrss_after_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}))
if __name__=="__main__":
    arg=argparse.ArgumentParser();arg.add_argument("mib",type=int,choices=(1,16,40,64));run(arg.parse_args().mib)
