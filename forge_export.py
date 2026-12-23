"""Forge-only, bounded spool for the native Rattle full-pack writer.

Rattle's shipped W command still uses bounded memory inside the guest.
Spooling avoids retaining input+output-sized Python bytes simultaneously.
The legacy /repo.git codec and incoming pack/object limits are unchanged.
"""
from pathlib import Path
import mmap
import os
import subprocess
import tempfile
import time

# The shipped native writer caps requests at 64 MiB and output at 65 MiB.
# Store much less than either; future size changes require fresh measurement.
GRAPH_BYTES = 24 * 1024 * 1024 + 128 * 1024  # content plus canonical framing
PACK_BYTES = 25 * 1024 * 1024
EXPIRE = 12
APP = Path(__file__).resolve().parent
TYPES = {b"C": b"commit", b"T": b"tree", b"B": b"blob"}


class Spool:
    def __init__(self):
        # Anonymous/unlinked private files: no persistent paths to clean.
        self.file = tempfile.TemporaryFile(mode="w+b")
        self.used = 0
        self.extend(b"W\0\0\0\0")

    def __len__(self):
        return self.used

    def extend(self, chunk):
        if self.used + len(chunk) > GRAPH_BYTES:
            raise ValueError("repository exceeds Forge clone export budget")
        self.file.write(chunk)
        self.used += len(chunk)

    def close(self):
        self.file.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def native(self, executable, count, deadline, *, keep=False):
        if not 0 < count <= 2048:
            raise ValueError("Forge pack count outside its bounded subset")
        self.file.seek(1)
        self.file.write(count.to_bytes(4, "big"))
        self.file.seek(0)
        left = min(EXPIRE, deadline - time.monotonic())
        if left <= 0:
            raise ValueError("Forge native export work limit")
        with tempfile.TemporaryFile(mode="w+b") as output:
            result = subprocess.run(
                [str(executable)], stdin=self.file, stdout=output,
                stderr=subprocess.DEVNULL, check=False, timeout=left,
            )
            size = os.fstat(output.fileno()).st_size
            output.seek(0)
            header = b"+PACK\0\0\0\x02" + count.to_bytes(4, "big")
            if result.returncode or not 33 <= size <= PACK_BYTES + 1 or output.read(len(header)) != header:
                raise ValueError("Forge native pack output missing or outside bounds")
            if not keep:
                return None
            # Exclude the native status byte. The mapping retains the anonymous
            # file after its descriptor closes, without a second full bytes copy.
            mapped = mmap.mmap(output.fileno(), size, access=mmap.ACCESS_READ)
            return memoryview(mapped)[1:]


def release(mapped_view):
    if isinstance(mapped_view, memoryview) and isinstance(mapped_view.obj, mmap.mmap):
        backing = mapped_view.obj
        mapped_view.release()
        backing.close()


def export(repo, tips):
    """Export only already-authorized wanted tips under graph/decode budgets."""
    tips = tuple(tips)
    if not 1 <= len(tips) <= 128:
        raise ValueError("invalid number of Forge wanted tips")
    deadline = min(repo.expires, getattr(repo.repo, "deadline", repo.expires))
    work, seen = [(tip, b"C") for tip in tips], {}
    with Spool() as spool:
        while work:
            oid, expected = work.pop()
            if time.monotonic() > deadline:
                raise ValueError("Forge export deadline exceeded")
            if oid in seen:
                if seen[oid] != expected:
                    raise ValueError("conflicting Forge object kinds")
                continue
            if len(seen) >= 2048:
                raise ValueError("Forge export object budget exceeded")
            kind, body = repo.get(oid)
            if kind != expected:
                raise ValueError("unexpected Forge object kind")
            seen[oid] = kind
            prefix = TYPES[kind] + b" " + str(len(body)).encode("ascii") + b"\0"
            spool.extend((len(prefix) + len(body)).to_bytes(4, "big"))
            spool.extend(prefix)
            spool.extend(body)
            if kind == b"C":
                tree, parents, _ = repo.get_commit(oid)
                work.append((tree, b"T"))
                work.extend((p, b"C") for p in parents)
            elif kind == b"T":
                for mode, _name, target in repo.parse_tree(body):
                    if len(work) >= 4096:
                        raise ValueError("Forge export link work limit")
                    work.append((target, b"T" if mode == b"40000" else b"B"))
            if len(work) > 4096:
                raise ValueError("Forge export link work limit")
        return spool.native(APP / "rv-core", len(seen), deadline, keep=True)
