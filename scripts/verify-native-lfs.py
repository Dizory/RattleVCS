#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Real Git LFS client in a disposable private network, including replacement.

The isolated owner and edge serve sandbox on 127.0.0.1:18081. The fixture
must map forge.example.org exclusively to localhost, provide git-lfs on PATH
and leave 127.0.0.1:443 available. The only TLS trust injected is the
one-day certificate generated inside this disposable test directory.
"""
import argparse
import hashlib
import http.client
import http.server
import os
from pathlib import Path
import runpy
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

qa = runpy.run_path(str(Path(__file__).with_name("verify-native-pull-open.py")))
host, Client, pat, check = (qa[k] for k in ("HOST", "Client", "pat", "check"))
destination = "https://" + host + "/git/sandbox.git"


class Proxy(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def relay(self):
        if self.headers.get("Host") != host or not self.path.startswith("/git/sandbox.git/"):
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", 0))
        check(0 <= length <= 12 * 1024 * 1024 and "Transfer-Encoding" not in self.headers,
              "only bounded Git requests in this fixture")
        headers = {"Host": host, "X-Forwarded-Proto": "https"}
        for k in ("Content-Type", "Content-Length", "Accept", "User-Agent", "Git-Protocol", "Authorization"):
            if k in self.headers:
                headers[k] = self.headers[k]
        backend = http.client.HTTPConnection("127.0.0.1", 18081, timeout=100)
        try:
            backend.request(self.command, self.path, self.rfile.read(length) if length else None, headers)
            reply = backend.getresponse()
            raw = reply.read()
            if "/info/lfs/" in self.path:
                op = "batch" if self.path.endswith("/batch") else self.command
                self.server.operations.append((op, reply.status))
            self.send_response_only(reply.status)
            for k, v in reply.getheaders():
                if k.lower() not in ("connection", "transfer-encoding", "content-length"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)
            self.close_connection = True
        finally:
            backend.close()

    do_POST = do_GET = do_PUT = relay

    def log_message(self, *args):
        pass


def exercise(directory, cert, token, server, reopen):
    env = dict(PATH=os.environ["PATH"], HOME=str(directory), GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https",
               LC_ALL="C", SSL_CERT_FILE=str(cert), GIT_SSL_CAINFO=str(cert), RV_FIXTURE=token,
               NO_PROXY="*", no_proxy="*")
    helper = '!f() { if test "$1" = get; then printf "username=owner\\npassword=%s\\n" "$RV_FIXTURE"; fi; }; f'

    def git(work, *args):
        result = subprocess.run(["git", "-c", "credential.helper=" + helper, "-c", "protocol.version=0",
                                 "-c", "user.name=QA", "-c", "user.email=q@example.org",
                                 "-c", "lfs.concurrenttransfers=1", "-c", "lfs.transfer.maxretries=1",
                                 "-c", "filter.lfs.process=git-lfs filter-process",
                                 "-c", "filter.lfs.required=true", *args],
                                cwd=work, env=env, capture_output=True, timeout=170)
        check(result.returncode == 0, f"Git {args[0]} returned {result.returncode} after {server.operations}")
        return result.stdout

    data = bytes(range(256)) * (9 * 4096) + b"native LFS\n"
    digest = hashlib.sha256(data).hexdigest()
    if not reopen:
        git(directory, "clone", "-q", destination, "source")
        work = directory / "source"
        git(work, "lfs", "install", "--local")
        git(work, "lfs", "track", "*.bin")
        (work / "part.bin").write_bytes(data)
        git(work, "add", ".gitattributes", "part.bin")
        git(work, "commit", "-qm", "LFS fixture")
        pointer = git(work, "show", "HEAD:part.bin")
        check(f"oid sha256:{digest}\nsize {len(data)}\n".encode() in pointer, "LFS clean filter")
        git(work, "push", "-q", "origin", "HEAD:refs/heads/main")
        check(("PUT", 200) in server.operations, "basic upload")
    git(directory, "clone", "-q", destination, "consumer")
    consumer = directory / "consumer"
    check((consumer / "part.bin").read_bytes() == data, "fresh clone restored LFS payload")
    git(consumer, "fsck", "--strict", "--full")
    git(consumer, "lfs", "fsck")
    check(("batch", 200) in server.operations and ("GET", 200) in server.operations,
          "LFS client used negotiated basic transfer")
    print("Verified HTTPS Git LFS batch, 9 MiB payload, clone and both fsck commands.",
          "After replacement." if reopen else "First push.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", choices=["127.0.0.1"])
    parser.add_argument("--reopen", action="store_true")
    args = parser.parse_args()
    check({s[4][0] for s in socket.getaddrinfo(host, 443)} == {"127.0.0.1"}, "isolated name required")
    with tempfile.TemporaryDirectory() as name:
        directory = Path(name)
        cert = directory / "test.crt"
        key = directory / "test.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=" + host, "-addext", "subjectAltName=DNS:" + host,
                        "-keyout", key, "-out", cert], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        with http.server.ThreadingHTTPServer(("127.0.0.1", 443), Proxy) as server:
            server.operations = []
            server.socket = context.wrap_socket(server.socket, server_side=True)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                client = Client(args.address)
                client.page("/login", {"username": "owner", "password": sys.stdin.readline().rstrip("\n")}, 303)
                exercise(directory, cert, pat(client), server, args.reopen)
            finally:
                server.shutdown()


if __name__ == "__main__":
    main()
