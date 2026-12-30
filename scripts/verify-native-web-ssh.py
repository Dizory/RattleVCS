#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise web-managed keys and stock Git/OpenSSH in the synthetic owner fixture."""

import os
from pathlib import Path
import random
import runpy
import shlex
import subprocess
import sys


account = runpy.run_path(str(Path(__file__).with_name("verify-native-account.py")))
Browser, fields, forms, grant, new_user, require = (
    account[name] for name in ("Browser", "fields", "forms", "grant", "new_user", "require")
)
PATH = "/account/ssh-keys"
REPO = "/r/sandbox"
SSH = "ssh://git@127.0.0.1:2222/sandbox.git"
VIEWER = "ssh-reader"
PORT = 2222


class Clients:
    def __init__(self, work, create=True):
        self.work = work
        self.env = {"HOME": str(work), "PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}
        self.owner, self.viewer, self.unknown = (work / name for name in ("writer", "reader", "unknown"))
        self.known = work / "known_hosts"
        if not create:
            return
        for key in (self.owner, self.viewer, self.unknown):
            subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(key)], env=self.env, check=True)
        host = Path("/etc/rattlevcs-git-ssh/host_ed25519.pub").read_text().split()[:2]
        self.known.write_text(f"[127.0.0.1]:{PORT} " + " ".join(host) + "\n")

    def command(self, key):
        return ["/usr/bin/ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o",
                "GlobalKnownHostsFile=/dev/null", "-o", f"UserKnownHostsFile={self.known}", "-o",
                "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5", "-i", str(key)]

    def git(self, *args, key=None, cwd=None, denied=False):
        result = subprocess.run(["git", "-c", "protocol.version=0", "-c", "user.name=SSH QA", "-c",
                                 "user.email=qa@fixture.invalid", *args], cwd=cwd or self.work,
                                env={**self.env, "GIT_SSH_COMMAND": shlex.join(self.command(key or self.owner))},
                                capture_output=True, timeout=60)
        require((result.returncode != 0) == denied,
                f"stock Git SSH {args[0]} returned {result.returncode}: {result.stderr[:200]!r}")
        return result.stdout.strip()

    def shell_denied(self):
        command = [*self.command(self.owner), "-p", str(PORT), "git@127.0.0.1", "id"]
        result = subprocess.run(command, env=self.env, capture_output=True, timeout=20)
        require(result.returncode != 0 and not result.stdout, "no remote shell")

    def begin_upload(self):
        command = [*self.command(self.owner), "-p", str(PORT), "git@127.0.0.1", "git-upload-pack '/sandbox.git'"]
        return subprocess.Popen(command, env=self.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def key_form(browser, action):
    matches = [f for f in forms(browser.page(PATH), PATH) if f'name="action" value="{action}"' in f]
    require(len(matches) == 1, f"one {action} form")
    return fields(matches[0], "csrf", *(('id',) if action == "remove" else ()))


def add(browser, key, label):
    data = dict(key_form(browser, "add"), action="add", label=label, key=key.with_suffix(".pub").read_text())
    require(browser.page(PATH, data, 303) == PATH, "user registered own public key")
    require(label in browser.page(PATH) and data["key"].split()[1] not in browser.page(PATH), "labeled key with no public blob reflected")
    return data


def current_tip(stream):
    packet = b""
    for _ in range(128):
        prefix = stream.read(4)
        require(len(prefix) == 4, "authenticated channel advertised Git refs")
        if prefix == b"0000":
            return packet
        line = stream.read(int(prefix, 16) - 4)
        if b" HEAD\x00" in line:
            packet = line[:40]
    raise RuntimeError("too many advertised refs in the SSH fixture")


def verify(work, password):
    owner, reader = Browser("127.0.0.1"), Browser("127.0.0.1")
    owner.login("owner", password)
    require('href="/account/ssh-keys"' in owner.page("/account"), "account links to SSH keys")
    require("ssh://git@forge.example.org:2222/sandbox.git" in owner.page(REPO), "Code offers the pinned SSH clone URL")
    new_user(owner, VIEWER, "reader", password)
    reader.login(VIEWER, password)
    clients = Clients(work)
    data = dict(key_form(owner, "add"), action="add", label="Invalid key", key="command=bad ssh-ed25519 key")
    owner.page(PATH, data, 400)
    owner.page(PATH, dict(data, csrf="Z" * 43), 403)
    owner.page(PATH, data, 403, site="cross-site")
    add(owner, clients.owner, "Writer fixture key")
    reader.page(PATH, dict(key_form(reader, "add"), action="add", label="Duplicate", key=clients.owner.with_suffix(".pub").read_text()), 409)
    add(reader, clients.viewer, "Reader fixture key")
    remove = dict(key_form(owner, "remove"), action="remove")
    reader.page(PATH, dict(remove, csrf=key_form(reader, "remove")["csrf"]), 404)

    clients.git("ls-remote", SSH, key=clients.unknown, denied=True)
    clients.git("ls-remote", SSH, key=clients.viewer, denied=True)
    clients.git("ls-remote", SSH.replace("sandbox.git", "unknown.git"), denied=True)
    clients.shell_denied()
    clients.git("clone", "-q", SSH, "seed")
    seed = work / "seed"
    payload = random.Random(12).randbytes(1536 * 1024)
    (seed / "ssh-payload.bin").write_bytes(payload)
    clients.git("add", "ssh-payload.bin", cwd=seed)
    clients.git("commit", "-qm", "Published with a web-managed SSH key", cwd=seed)
    clients.git("push", "-q", "origin", "HEAD:main", cwd=seed)
    tip = clients.git("rev-parse", "HEAD", cwd=seed)
    clients.git("push", "--force", "-q", "origin", "HEAD~:main", cwd=seed, denied=True)
    grant(owner, REPO, VIEWER, "viewer")
    clients.git("clone", "-q", SSH, "received", key=clients.viewer)
    received = work / "received"
    clients.git("fsck", "--strict", "--full", cwd=received)
    require(clients.git("rev-parse", "HEAD", cwd=received) == tip and (received / "ssh-payload.bin").read_bytes() == payload,
            "read grant sees only actual Git publication and preserves packed bytes")
    clients.git("push", "-q", "origin", "HEAD:refs/heads/reader-write", key=clients.viewer, cwd=seed, denied=True)
    grant(owner, REPO, VIEWER, "none")
    clients.git("fetch", "-q", key=clients.viewer, cwd=received, denied=True)
    clients.git("push", "-q", "origin", "HEAD:refs/heads/ssh-drop", cwd=seed)
    clients.git("push", "-q", "origin", "--delete", "ssh-drop", cwd=seed)
    require(not clients.git("ls-remote", "--heads", SSH, "ssh-drop"), "SSH deleted the branch without a pack")

    with clients.begin_upload() as channel:
        try:
            require(current_tip(channel.stdout) == tip, "SSH session was authenticated before revocation")
            require(owner.page(PATH, remove, 303) == PATH, "owner revoked own key")
            add(owner, clients.owner, "Replacement fixture key")
            want = b"want " + tip + b"\n"
            payload = f"{4 + len(want):04x}".encode() + want + b"00000009done\n"
            answer, _ = channel.communicate(payload, timeout=20)
            require(channel.returncode != 0 and not answer, "old SSH session stayed revoked after re-registering the same key")
        finally:
            if channel.poll() is None:
                channel.kill()
    clients.git("fetch", "-q", cwd=received)
    owner.page(PATH, dict(key_form(reader, "remove"), action="remove", csrf=key_form(owner, "remove")["csrf"]), 404)
    print("Stock OpenSSH with web keys passed clone, push, deletion, fetch, fsck, live ACL and session revocation")


def check_restart(work, password):
    owner = Browser("127.0.0.1")
    owner.login("owner", password)
    require("Replacement fixture key" in owner.page(PATH), "web SSH registry persists across owner restart")
    clients = Clients(work, create=False)
    clients.git("fetch", "-q", cwd=work / "received")
    owner.page(PATH, dict(key_form(owner, "remove"), action="remove"), 303)
    clients.git("ls-remote", SSH, denied=True)
    print("SSH registry survived verified restart and revoked keys fail new OpenSSH authentication")


if __name__ == "__main__":
    require(os.geteuid() == 0 and len(sys.argv) == 3, "isolated synthetic fixture required")
    for kind, original in (("mnt", "PARENT_MNT"), ("net", "PARENT_NET")):
        prior = os.environ.get(original)
        require(prior and prior != os.readlink(f"/proc/self/ns/{kind}"), "private mount and network namespaces required")
    work = Path(sys.argv[2])
    require(work.parent == Path("/srv") and work.name == "ssh-qa", "fixture scratch path")
    password = sys.stdin.readline().rstrip("\n")
    if sys.argv[1] == "first":
        work.mkdir(mode=0o700)
        verify(work, password)
    elif sys.argv[1] == "restart":
        check_restart(work, password)
    elif sys.argv[1] == "disabled":
        owner = Browser("127.0.0.1")
        owner.login("owner", password)
        require('href="/account/ssh-keys"' not in owner.page("/account"), "account has no SSH link by default")
        require("ssh://git@" not in owner.page(REPO), "Code has no SSH link by default")
        owner.page(PATH, status=404)
        print("Default native owner has no SSH socket or UI")
    else:
        raise RuntimeError("unknown fixture phase")
