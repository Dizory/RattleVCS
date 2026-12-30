#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Synthetic SSH client-to-owner test. Run only in the isolated native fixture."""

import ctypes as C
import os
from pathlib import Path
import random
import re
import runpy
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time


fixture = runpy.run_path(str(Path(__file__).with_name("verify-native-pull-open.py")))
Client, check, pat, value = (fixture[name] for name in ("Client", "check", "pat", "value"))


def libssh():
    api = C.CDLL("libssh.so.4")
    pointer, string, integer = C.c_void_p, C.c_char_p, C.c_int
    signatures = {
        "ssh_bind_new": (pointer, ()),
        "ssh_bind_options_set": (integer, (pointer, integer, pointer)),
        "ssh_bind_listen": (integer, (pointer,)),
        "ssh_bind_get_fd": (integer, (pointer,)),
        "ssh_bind_accept": (integer, (pointer, pointer)),
        "ssh_new": (pointer, ()),
        "ssh_handle_key_exchange": (integer, (pointer,)),
        "ssh_set_auth_methods": (None, (pointer, integer)),
        "ssh_pki_import_pubkey_file": (integer, (string, C.POINTER(pointer))),
        "ssh_message_get": (pointer, (pointer,)),
        "ssh_message_type": (integer, (pointer,)),
        "ssh_message_subtype": (integer, (pointer,)),
        "ssh_message_auth_user": (string, (pointer,)),
        "ssh_message_auth_pubkey": (pointer, (pointer,)),
        "ssh_message_auth_publickey_state": (integer, (pointer,)),
        "ssh_key_cmp": (integer, (pointer, pointer, integer)),
        "ssh_message_auth_reply_pk_ok_simple": (integer, (pointer,)),
        "ssh_message_auth_reply_success": (integer, (pointer, integer)),
        "ssh_message_reply_default": (integer, (pointer,)),
        "ssh_message_free": (None, (pointer,)),
        "ssh_message_channel_request_open_reply_accept": (pointer, (pointer,)),
        "ssh_message_channel_request_command": (string, (pointer,)),
        "ssh_message_channel_request_reply_success": (integer, (pointer,)),
        "ssh_channel_read_nonblocking": (integer, (pointer, pointer, C.c_uint, integer)),
        "ssh_channel_is_eof": (integer, (pointer,)),
        "ssh_channel_write": (integer, (pointer, pointer, C.c_uint)),
        "ssh_channel_request_send_exit_status": (integer, (pointer, integer)),
        "ssh_channel_send_eof": (integer, (pointer,)),
        "ssh_channel_close": (integer, (pointer,)),
        "ssh_channel_free": (None, (pointer,)),
        "ssh_blocking_flush": (integer, (pointer, integer)),
        "ssh_is_connected": (integer, (pointer,)),
        "ssh_event_new": (pointer, ()),
        "ssh_event_add_session": (integer, (pointer, pointer)),
        "ssh_event_dopoll": (integer, (pointer, integer)),
        "ssh_event_remove_session": (integer, (pointer, pointer)),
        "ssh_event_free": (None, (pointer,)),
        "ssh_disconnect": (None, (pointer,)),
        "ssh_free": (None, (pointer,)),
    }
    for name, (result, arguments) in signatures.items():
        function = getattr(api, name)
        function.restype = result
        function.argtypes = arguments
    return api


class Server:
    """Only a loopback test broker; production uses an OpenSSH forced command."""

    def __init__(self, host_key, public_key, bridge, credential):
        self.api = libssh()
        self.bridge = bridge
        self.credential = credential
        self.key = C.c_void_p()
        check(self.api.ssh_pki_import_pubkey_file(os.fsencode(public_key), C.byref(self.key)) == 0,
              "synthetic authorized key could be loaded")
        self.handle = self.api.ssh_bind_new()
        check(self.handle, "isolated SSH listener")
        # Bind address, port, explicit host key, disable inherited daemon config.
        for option, setting in [
            (0, C.c_char_p(b"127.0.0.1")), (1, C.byref(C.c_uint(0))),
            (3, C.c_char_p(os.fsencode(host_key))), (19, C.byref(C.c_int(0))),
        ]:
            check(self.api.ssh_bind_options_set(self.handle, option, setting) == 0, "isolated SSH option")
        check(self.api.ssh_bind_listen(self.handle) == 0, "isolated SSH listen")
        with socket.fromfd(self.api.ssh_bind_get_fd(self.handle), socket.AF_INET, socket.SOCK_STREAM) as listener:
            self.port = listener.getsockname()[1]
        self.failure = None
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        try:
            while True:
                session = self.api.ssh_new()
                check(session and self.api.ssh_bind_accept(self.handle, session) == 0, "isolated SSH accept")
                try:
                    self.connection(session)
                finally:
                    if self.api.ssh_is_connected(session):
                        self.api.ssh_disconnect(session)
                    self.api.ssh_free(session)
        except Exception as error:
            self.failure = error

    def connection(self, session):
        api = self.api
        check(api.ssh_handle_key_exchange(session) == 0, "synthetic SSH key exchange")
        api.ssh_set_auth_methods(session, 4)  # public key only
        authorized = False
        channel = None
        try:
            while message := api.ssh_message_get(session):
                try:
                    kind = api.ssh_message_type(message)
                    subtype = api.ssh_message_subtype(message)
                    if kind == 1 and subtype == 4 and api.ssh_message_auth_user(message) == b"git":
                        offered = api.ssh_message_auth_pubkey(message)
                        state = api.ssh_message_auth_publickey_state(message)
                        if offered and api.ssh_key_cmp(offered, self.key, 0) == 0:
                            if state == 0:
                                api.ssh_message_auth_reply_pk_ok_simple(message)
                                continue
                            if state == 1:
                                check(api.ssh_message_auth_reply_success(message, 0) == 0,
                                      "synthetic key accepted")
                                authorized = True
                                continue
                    if authorized and kind == 2 and subtype == 1 and channel is None:
                        channel = api.ssh_message_channel_request_open_reply_accept(message)
                        check(channel, "isolated Git session")
                        continue
                    if authorized and channel and kind == 3 and subtype == 2:
                        command = api.ssh_message_channel_request_command(message)
                        check(api.ssh_message_channel_request_reply_success(message) == 0, "Git exec accepted")
                        self.run_bridge(channel, command)
                        return
                    api.ssh_message_reply_default(message)
                finally:
                    api.ssh_message_free(message)
        finally:
            if channel:
                api.ssh_channel_close(channel)
                api.ssh_blocking_flush(session, 1000)
                # Let the peer consume the pack and finish the SSH close
                # handshake before freeing its socket. A raw close with
                # unread control packets can reset a busy TCP stream.
                event = api.ssh_event_new()
                if event:
                    try:
                        if api.ssh_event_add_session(event, session) == 0:
                            deadline = time.monotonic() + 2
                            while api.ssh_is_connected(session) and time.monotonic() < deadline:
                                if api.ssh_event_dopoll(event, 50) == -1:
                                    break
                            api.ssh_event_remove_session(event, session)
                    finally:
                        api.ssh_event_free(event)
                api.ssh_channel_free(channel)

    def run_bridge(self, channel, command):
        api = self.api
        process = subprocess.Popen(
            [self.bridge, "-c", f"/usr/local/bin/rv-ssh-git 127.0.0.1:19081 {self.credential}"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={"SSH_ORIGINAL_COMMAND": command.decode("ascii")},
            user=65532, group=65532, extra_groups=(),
        )
        try:
            os.set_blocking(process.stdout.fileno(), False)
            buf = C.create_string_buffer(32768)
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                try:
                    data = os.read(process.stdout.fileno(), len(buf))
                except BlockingIOError:
                    data = None
                if data == b"":
                    api.ssh_channel_request_send_exit_status(channel, process.wait(timeout=2))
                    api.ssh_channel_send_eof(channel)
                    return
                if data:
                    while data and time.monotonic() < deadline:
                        sent = api.ssh_channel_write(channel, C.c_char_p(data), len(data))
                        check(sent > 0, "SSH reply delivery")
                        data = data[sent:]
                    check(not data, "SSH reply delivery timed out")
                got = api.ssh_channel_read_nonblocking(channel, buf, len(buf), 0)
                if got > 0 and not process.stdin.closed:
                    try:
                        process.stdin.write(buf.raw[:got])
                        process.stdin.flush()
                    except BrokenPipeError:
                        process.stdin.close()
                if got <= 0 and api.ssh_channel_is_eof(channel) and not process.stdin.closed:
                    process.stdin.close()
                if not data and got <= 0:
                    time.sleep(0.002)
            check(False, "isolated Git SSH bridge timed out")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def verify(bridge, workspace, password):
    client = Client("127.0.0.1")
    client.page("/login", {"username": "owner", "password": password}, 303)
    secret = pat(client)
    host, authorized, unauthorized = (workspace / name for name in ("host-key", "authorized", "unauthorized"))
    env = {"HOME": str(workspace), "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    for key in (host, authorized, unauthorized):
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(key)], env=env, check=True)
    credentials = workspace / "credential"
    credentials.mkdir(mode=0o700)
    credential = credentials / "grant"
    credential.write_text(f"RATTLE-GIT-SSH-V1\nowner\n{secret}\n")
    credential.chmod(0o400)
    os.chown(credentials, 65532, 65532)
    os.chown(credential, 65532, 65532)
    server = Server(host, authorized.with_suffix(".pub"), bridge, credential)
    known_hosts = workspace / "known_hosts"
    known_hosts.write_text(f"[127.0.0.1]:{server.port} " + " ".join(host.with_suffix(".pub").read_text().split()[:2]) + "\n")
    source = f"ssh://git@127.0.0.1:{server.port}/sandbox.git"

    def git(*args, failed=False, key=authorized, where=workspace):
        command = shlex.join([
            "/usr/bin/ssh", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", f"UserKnownHostsFile={known_hosts}",
            "-o", "StrictHostKeyChecking=yes", "-i", str(key),
        ])
        result = subprocess.run(
            ["git", "-c", "protocol.version=0", "-c", "user.name=SSH QA", "-c", "user.email=qa@example.invalid", *args],
            cwd=where, env={**env, "GIT_SSH_COMMAND": command, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
            capture_output=True, timeout=60,
        )
        check(server.failure is None, "isolated SSH broker")
        check((result.returncode != 0) == failed, f"stock Git SSH {args[0]} returned {result.returncode}")
        return result.stdout.strip()

    git("ls-remote", source, failed=True, key=unauthorized)
    git("ls-remote", source.replace("/sandbox.git", "/unknown.git"), failed=True)
    git("clone", "-q", source, "seed")
    seed = workspace / "seed"
    (seed / "ssh-note.txt").write_text("Pushed over SSH via the ordinary Git owner\n")
    payload = random.Random(12).randbytes(1536 * 1024)
    (seed / "ssh-payload.bin").write_bytes(payload)
    git("add", "ssh-note.txt", "ssh-payload.bin", where=seed)
    git("commit", "-qm", "SSH fixture commit", where=seed)
    git("push", "-q", "origin", "HEAD:main", where=seed)
    tip = git("rev-parse", "HEAD", where=seed)
    git("clone", "-q", source, "received")
    git("fsck", "--strict", "--full", where=workspace / "received")
    check(git("rev-parse", "HEAD", where=workspace / "received") == tip, "SSH clone observes exact published ref")
    check((workspace / "received" / "ssh-payload.bin").read_bytes() == payload, "SSH preserves a large packed blob")

    git("push", "-q", "origin", "HEAD:refs/heads/ssh-drop", where=seed)
    git("push", "-q", "origin", "--delete", "ssh-drop", where=seed)
    check(not git("ls-remote", "--heads", source, "ssh-drop"), "SSH deleted the branch without a pack")

    path = fixture["REPO"] + "/tokens"
    page = client.page(path)
    revoke = re.search(r'<form [^>]+action="/r/sandbox/tokens/revoke"[^>]*>.*?</form>', page, re.S)
    check(revoke, "synthetic key grant revocation form")
    client.page(path + "/revoke", {name: value(revoke[0], name) for name in ("csrf", "id")}, 303)
    git("ls-remote", source, failed=True)
    git("commit", "-qm", "Rejected after revocation", "--allow-empty", where=seed)
    git("push", "-q", "origin", "HEAD:main", failed=True, where=seed)
    print("Stock SSH authentication, clone, push, branch deletion, strict fsck and grant revocation passed")


if __name__ == "__main__":
    check(os.geteuid() == 0 and len(sys.argv) == 2, "isolated supervisor fixture required")
    for kind, original in (("mnt", "PARENT_MNT"), ("net", "PARENT_NET")):
        prior = os.environ.get(original)
        check(prior and prior != os.readlink(f"/proc/self/ns/{kind}"), "fixture needs private mount and network namespaces")
    with tempfile.TemporaryDirectory(prefix="rv-git-ssh-", dir="/srv") as work:
        workspace = Path(work)
        workspace.chmod(0o755)
        verify(Path(sys.argv[1]), workspace, sys.stdin.readline().rstrip("\n"))
