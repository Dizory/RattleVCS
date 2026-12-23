"""Opt-in app-specific Dokploy origin credentials; never exposed in logs."""
import hashlib
import hmac
import os
import re
import secrets
import shutil

import private_boot

DIR = ".rv-dokploy-domain-v1"
STAGE = ".rv-dokploy-domain-creating"
FILES = {"read.token", "write.token", "marker"}


def marker(bootstrap):
    return (b"RattleVCS Dokploy test origin v1\n" + private_boot.HOST.encode() + b"\n"
            + hashlib.sha256(bootstrap["pilot-ca.pem"]).hexdigest().encode() + b"\n")


def validate(path, bootstrap):
    private_boot.check_dir(path)
    if {p.name for p in path.iterdir()} != FILES:
        raise ValueError("Dokploy origin state incomplete or unexpected; not repairing")
    if private_boot.read(path / "marker", 256) != marker(bootstrap):
        raise ValueError("Dokploy origin state does not belong to this bootstrap instance")
    roles = tuple(private_boot.read(path / f"{role}.token", 80) for role in ("read", "write"))
    if not all(re.fullmatch(rb"[A-Za-z0-9_-]{48}\n", value) for value in roles):
        raise ValueError("Dokploy origin credentials invalid")
    if hmac.compare_digest(*roles) or any(
        hmac.compare_digest(new, bootstrap[role + ".token"])
        for new in roles for role in ("read", "write")
    ):
        raise ValueError("Dokploy origin credentials must be independent")
    return tuple(value[:-1] for value in roles)


def setup(root, bootstrap):
    """Caller must hold the existing dedicated-volume application lock."""
    private_boot.check_dir(root)
    target, stage = root / DIR, root / STAGE
    if os.path.lexists(stage):
        raise ValueError("Interrupted Dokploy origin initialization; not repairing")
    if os.path.lexists(target):
        return validate(target, bootstrap)
    stage.mkdir(mode=0o700)
    published = False
    try:
        private_boot.sync_dir(root)
        private_boot.write(stage / "marker", marker(bootstrap))
        for role in ("read", "write"):
            private_boot.write(stage / f"{role}.token", secrets.token_urlsafe(36).encode() + b"\n")
        values = validate(stage, bootstrap)
        private_boot.sync_dir(stage)
        if os.path.lexists(target):
            raise ValueError("Dokploy origin state appeared concurrently")
        os.rename(stage, target)
        published = True
        private_boot.sync_dir(root)
        return values
    finally:
        if not published:
            shutil.rmtree(stage)
