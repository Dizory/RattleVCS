"""One-time, offline setup for an empty Dokploy application. Never used on deploy."""
import os
import subprocess
import sys

import domain_boot
import forge_auth
import forge_boot
import forge_lfs_boot
import pilot
import private_boot


def initialize(username, password):
    if os.geteuid() == 0 or not forge_auth.good_username(username):
        raise ValueError("Invalid installer UID or owner name")
    if not os.environ.get("RV_PUBLIC_HOST") or pilot.DOMAIN.endswith(".invalid"):
        raise ValueError("Set RV_PUBLIC_HOST to the public DNS name")
    if forge_auth._password_bytes(password) is None:
        raise ValueError("Invalid owner password")
    for root in (pilot.DATA, pilot.FORGE, pilot.LFS):
        private_boot.check_dir(root)
        if not pilot.exact_mount(root) or not pilot.no_submounts(root) or any(root.iterdir()):
            raise ValueError("Three empty, dedicated volumes are required")
    if len({(p.stat().st_dev, p.stat().st_ino) for p in (pilot.DATA, pilot.FORGE, pilot.LFS)}) != 3:
        raise ValueError("Use distinct volumes")
    _, bootstrap = private_boot.setup(pilot.DATA)

    def init_bare(path):
        subprocess.run([sys.executable, str(pilot.APP / "rv.py"), "init-bare", str(path)],
                       stdin=subprocess.DEVNULL, check=True)

    repo_lock = pilot.prep_repo(pilot.DATA, init_bare, has_private_state=True)
    try:
        domain_boot.setup(pilot.DATA, bootstrap)
        forge_lock = forge_boot.prepare(pilot.FORGE, bootstrap["pilot-ca.pem"])
        try:
            forge_lfs_boot.prepare(pilot.LFS, pilot.FORGE, "fresh")
            forge_auth.Store(pilot.FORGE / "auth").bootstrap(username, password)
        finally:
            os.close(forge_lock)
    finally:
        os.close(repo_lock)


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) != 2 or sys.stdin.isatty():
        raise SystemExit("Pass an owner name and pipe one password through stdin")
    value = sys.stdin.buffer.read(514)
    try:
        initialize(sys.argv[1], value.removesuffix(b"\n").decode("utf-8"))
    except UnicodeError:
        raise SystemExit("Password must be UTF-8") from None
    print("Forge initialized. Start the regular application on these volumes.")
