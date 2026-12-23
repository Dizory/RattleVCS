"""Read-only pinned PUBLIC 0.26 source fixture; never a deployment backup."""
from hashlib import file_digest
from pathlib import Path, PurePosixPath
import stat

MANIFEST="555518d308955e77656b7fe4a15b73398096402982f45bc23d90839c34d791ae"
ORIGIN="917ee6687957602a1d93aa326bb7385a06c2ab79fd4303ba8a674a3968bf8ca4"

def digest(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Public predecessor contains non-regular input")
    with path.open("rb") as file:return file_digest(file,"sha256").hexdigest()

def verify(path: Path) -> Path:
    if path.is_symlink():raise ValueError("Require a detached source directory, not a symlink")
    p=path.resolve(strict=True)
    if digest(p/"SOURCE-FILES.sha256")!=MANIFEST or digest(p/"SOURCE-ORIGIN.tsv")!=ORIGIN:
        raise ValueError("Public predecessor does not match sealed 0.26 inventory")
    entries={"SOURCE-FILES.sha256","SOURCE-ORIGIN.tsv"}
    for line in (p/"SOURCE-FILES.sha256").read_text().splitlines():
        expected,name=line.split("  ",1)
        rel=PurePosixPath(name)
        if rel.is_absolute() or ".." in rel.parts or name in entries or rel.as_posix()!=name:
            raise ValueError("Unexpected public predecessor path")
        if digest(p/name)!=expected:raise ValueError("Public predecessor file differs")
        entries.add(name)
    actual=set()
    for item in p.rglob("*"):
        it=item.lstat()
        if not (stat.S_ISREG(it.st_mode) or stat.S_ISDIR(it.st_mode)):
            raise ValueError("Public predecessor contains symlink or non-regular input")
        if stat.S_ISREG(it.st_mode):actual.add(item.relative_to(p).as_posix())
    if entries!=actual:
        raise ValueError("Require detached source; exclude .git, binaries and caches")
    return p
