"""Filesystem adapter for immutable, bounded native PACK/IDX v2 pairs."""
from pathlib import Path
import os, re, stat, subprocess
PACKEXE=Path(__file__).resolve().with_name("rv-pack")
PAIR=re.compile(r"pack-([0-9a-f]{40})\.(pack|idx|rev|bitmap|keep|mtimes)\Z")
class Store:
    def __init__(self,root):
        self.by_id={}
        if not os.path.lexists(root):return
        if not stat.S_ISDIR(root.lstat().st_mode):raise ValueError("Invalid pack directory")
        files={};scan_count=0;total_bytes=0
        for p in root.iterdir():
            scan_count+=1
            if scan_count>128:raise ValueError("Too many entries in pack directory")
            st=p.lstat()
            if not stat.S_ISREG(st.st_mode):raise ValueError("Non-regular pack entry")
            m=PAIR.fullmatch(p.name)
            if not m:raise ValueError("Unsupported auxiliary pack file: "+p.name)
            stem,ext=m.groups()
            if ext in ("pack","idx"):
                if st.st_size>16*1024*1024+20:raise ValueError("Pack or index above 16 MiB trial limit")
                total_bytes+=st.st_size
                if total_bytes>64*1024*1024:raise ValueError("Aggregate pack size above 64 MiB limit")
                files.setdefault(stem,{})[ext]=p
        if len(files)>8:raise ValueError("At most eight pack/index pairs supported")
        total=0
        for name,parts in sorted(files.items()):
            if set(parts)!={"idx","pack"}:raise ValueError("Pack/index pair incomplete")
            idx,pack=parts["idx"],parts["pack"]
            with pack.open("rb") as f:
                if f.seek(0,2)<32:raise ValueError("Truncated pack")
                f.seek(-20,2)
                if f.read(20).hex()!=name:raise ValueError("Pack name does not match trailer")
            out=self.call("--list",idx,pack)
            if not out.startswith(b"+\0") or (len(out)-2)%20:raise ValueError("Invalid pack index")
            total+=(len(out)-2)//20
            if total>250000:raise ValueError("More than 250000 indexed objects")
            for i in range(2,len(out),20):self.by_id.setdefault(out[i:i+20],(idx,pack))
    @staticmethod
    def call(op,idx,pack):
        result=subprocess.run([str(PACKEXE),op,str(idx),str(pack)],capture_output=True,timeout=45,check=True)
        return result.stdout
    def has(self,oid):return bytes.fromhex(oid) in self.by_id
    def get(self,oid):
        pair=self.by_id.get(bytes.fromhex(oid))
        if pair is None:return None
        raw=self.call(oid,*pair)
        kinds={1:b"C",2:b"T",3:b"B"}
        if len(raw)<2 or raw[0]!=43 or raw[1] not in kinds:raise ValueError("Corrupt or unsupported packed object")
        return kinds[raw[1]],raw[2:]
