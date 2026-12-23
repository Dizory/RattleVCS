"""One real blob: cover hashing, packing, indexing, listing and extraction."""
from pathlib import Path
import hashlib, subprocess, struct, tempfile

def main():
    root = Path(__file__).resolve().parent
    def run(name, payload, *args):
        p = subprocess.run([str(root/name), *map(str, args)], input=payload,
                           capture_output=True, timeout=30, check=True)
        if p.stdout[:1] != b"+":
            raise RuntimeError(f"{name}: protocol rejected")
        return p.stdout[1:]
    def expect(ok, name):
        if not ok:
            raise RuntimeError(name)
    data = b"arm-adapter\n"
    blob = b"blob %d\0" % len(data) + data
    oid = hashlib.sha1(blob).digest()
    expect(run("rv-core", b"H" + blob) == oid, "digest")
    pack = run("rv-core", b"W" + struct.pack(">II", 1, len(blob)) + blob)
    expect(pack[:12] == b"PACK" + struct.pack(">II", 2, 1), "pack header")
    expect(hashlib.sha1(pack[:-20]).digest() == pack[-20:], "pack trailer")
    idx = run("rv-indexpack", pack)
    with tempfile.TemporaryDirectory() as d:
        i, p = Path(d)/"one.idx", Path(d)/"one.pack"
        i.write_bytes(idx)
        p.write_bytes(pack)
        expect(run("rv-pack", b"", "--list", i, p) == b"\0"+oid, "list")
        expect(run("rv-pack", b"", oid.hex(), i, p) == b"\x03"+data, "blob")
    print("ok: hash / pack / index / list / extract")
if __name__ == "__main__":
    main()
