"""Detach the exact public .27 inputs for synthetic locale rollback checks."""
from hashlib import file_digest
from pathlib import Path, PurePosixPath
import re
import shutil
import stat

MANIFEST="00eeb3a79c6b0016c1364c98174621acbeec74aef5926152421cab3f4546e041"
ORIGIN="972932bff9d4b20a37472e6001fc5c006efbbf2ebab03859201d6afa55ab049e"
GUESTS={"rv-core","rv-pack","rv-indexpack","rv-blobstream","rv-deltastream"}


def digest(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Public predecessor contains non-regular input")
    with path.open("rb") as file:return file_digest(file,"sha256").hexdigest()


def verify(path):
    if path.is_symlink():raise ValueError("Use a detached source directory, not a symlink")
    src=path.resolve(strict=True)
    if digest(src/"SOURCE-FILES.sha256")!=MANIFEST or digest(src/"SOURCE-ORIGIN.tsv")!=ORIGIN:
        raise ValueError("Expected exact public .27 source manifest")
    entries={"SOURCE-FILES.sha256","SOURCE-ORIGIN.tsv"}
    for line in (src/"SOURCE-FILES.sha256").read_text().splitlines():
        expected,name=line.split("  ",1)
        rel=PurePosixPath(name)
        if rel.is_absolute() or ".." in rel.parts or name in entries or rel.as_posix()!=name:
            raise ValueError("Unexpected public predecessor path")
        if digest(src/name)!=expected:raise ValueError("Public predecessor file differs")
        entries.add(name)
    actual=set()
    for item in src.rglob("*"):
        mode=item.lstat().st_mode
        if stat.S_ISREG(mode):actual.add(item.relative_to(src).as_posix())
        elif not stat.S_ISDIR(mode):raise ValueError("Public predecessor contains links or special files")
    if entries!=actual:raise ValueError("Use the exact source, excluding .git, generated executables and caches")
    return src


def prepare(source: Path, dest: Path, current_app: Path) -> Path:
    src=verify(source)
    def cores(root):
        return {p.relative_to(root).as_posix():digest(p) for p in (root/"core-source-v07").rglob("*") if p.is_file()}
    if cores(src)!=cores(current_app):raise ValueError("Native sources changed across locale-only rollout")
    manifest=current_app/"NATIVE-BUILD.sha256"
    lines=manifest.read_text().splitlines()
    seen=set()
    for line in lines:
        expected,name=line.split("  ",1)
        if (name not in GUESTS or name in seen or not re.fullmatch(r"[0-9a-f]{64}",expected)
                or digest(current_app/name)!=expected):
            raise ValueError("Use locally rebuilt, manifest-verified native guests")
        seen.add(name)
    if seen!=GUESTS:raise ValueError("Locally rebuilt native guest set is incomplete")
    shutil.copytree(src,dest)
    verify(dest)
    # The previous Python runtime is exact; the unchanged Rattle guests were
    # freshly rebuilt for this test, not extracted from a deployment archive.
    for name in GUESTS:
        shutil.copyfile(current_app/name,dest/name)
        (dest/name).chmod(0o555)
    return dest
