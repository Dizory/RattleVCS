#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify the published 0.30.0-rc.1 downloads offline. No extraction or Docker."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import runpy
import sys
import tarfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "ci/r6-release/finalize-plan.json"
IMAGE_CHECK = ROOT / "ci/r6-runtime/production-future/verify-saved-image-r1.py"
VERSION = "0.30.0"
TAG = f"v{VERSION}-rc.1"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_asset(path, pin):
    require(not path.is_symlink() and path.is_file(), f"{path.name}: expected a regular file")
    require(path.stat().st_size == pin["size"], f"{path.name}: size mismatch")
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    require(actual == pin["sha256"], f"{path.name}: SHA-256 mismatch")
    return actual


def checksums(raw):
    rows = {}
    for line in raw.decode("utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, "malformed checksum row")
        sha, name = match.groups()
        require(name not in rows, "duplicate checksum row")
        rows[name] = sha
    return rows


def read_notices(path):
    files = {}
    total = 0
    with tarfile.open(path, "r|gz") as archive:
        for item in archive:
            name = PurePosixPath(item.name)
            require(item.isfile() and item.name not in files and item.name == str(name)
                    and not name.is_absolute() and ".." not in name.parts
                    and "\\" not in item.name, "unexpected notices member")
            total += item.size
            require(len(files) < 256 and 0 <= item.size <= 2**20 and total <= 8 * 2**20,
                    "notices exceed read limits")
            with archive.extractfile(item) as stream:
                files[item.name] = stream.read()
            require(len(files[item.name]) == item.size, "incomplete notices member")
    return files


def verify_kind(directory, arch, kind, pins, source, check_image):
    stem = f"RattleVCS-{kind}-{VERSION}-linux-{arch}"
    docker = directory / f"{stem}.docker.tar.gz"
    notices = directory / f"{stem}.notices.tar.gz"
    sums = directory / f"{stem}.SHA256SUMS"
    # Check all three against the tracked plan before parsing any downloaded content.
    actual = {p.name: verify_asset(p, pins[p.name]) for p in (docker, notices, sums)}
    actual.pop(sums.name)
    require(checksums(sums.read_bytes()) == actual, "download checksum inventory mismatch")

    files = read_notices(notices)
    expected = checksums(files.pop("SHA256SUMS"))
    inner = {name: digest(raw) for name, raw in files.items()}
    require(docker.name not in inner, "unexpected embedded Docker archive")
    inner[docker.name] = actual[docker.name]
    require(inner == expected, "notice checksum inventory mismatch")
    source_name = "SOURCE-FILES" if kind == "server" else "UNIFIED-SOURCE-FILES"
    require(inner[f"notices/{source_name}.sha256"] == source, "source manifest mismatch")
    runtime = inner["notices/NATIVE-RUNTIME-FILES.sha256"]
    lines = files["IMAGE.txt"].decode("ascii").splitlines()
    info = dict(line.split(" ", 1) for line in lines)
    require(len(info) == len(lines) and info == {
        "image": info["image"], "architecture": f"linux/{arch}", "version": VERSION,
        "kind": kind, "runtime-manifest": runtime, "source-manifest": source,
        "local-only": "yes",
    }, "IMAGE.txt does not match the pinned build")
    tag = f"rattlevcs-{kind}:{VERSION}-linux-{arch}"
    verified = check_image(docker, info["image"], tag, arch, kind)
    require(verified == json.loads(files["ARCHIVE-VERIFIED.json"]), "image receipt mismatch")
    return {**verified, "runtime_manifest": runtime, "archive_sha256": actual[docker.name]}


def verify(directory, arch):
    plan = json.loads(PLAN.read_bytes())
    require(plan["tag"] == TAG and plan["repository"] == "Dizory/RattleVCS",
            "unexpected release plan")
    pins = {row["name"]: row for row in plan["assets"]}
    require(len(pins) == len(plan["assets"]) == 12, "invalid asset inventory")
    check_image = runpy.run_path(str(IMAGE_CHECK))["verify"]
    images = [verify_kind(directory, arch, kind, pins, plan["source_manifest"], check_image)
              for kind in ("server", "release-check")]
    return {"status": "PASS", "tag": TAG, "source_commit": plan["source_commit"],
            "source_manifest": plan["source_manifest"], "images": images}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=("arm64", "amd64"))
    parser.add_argument("directory", type=Path, help="directory with the six release files")
    args = parser.parse_args()
    try:
        report = verify(args.directory, args.arch)
    except (OSError, EOFError, ValueError, AssertionError, KeyError, TypeError,
            tarfile.TarError, zlib.error) as error:
        print(f"Release verification failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
