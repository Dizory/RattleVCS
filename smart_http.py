#!/usr/bin/env python3
"""Authenticated, loopback-only Git Smart HTTP upload-pack prototype."""

import argparse
import base64
import binascii
import configparser
from dataclasses import dataclass
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time

import rv
from transport_io import export

PREFIX = "/repo.git"
UPLOAD = "git-upload-pack"
RECEIVE = "git-receive-pack"
AUTH_ENV = "RV_HTTP_TOKEN"
OID = re.compile(rb"[0-9a-f]{40}\Z")
HEADER = re.compile(rb"[0-9a-fA-F]{4}\Z")
BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
MAX_WANTS = 128
MAX_HAVES = 4096
MAX_BRANCHES = 128
MAX_UPLOAD_REQUEST = 256 * 1024
MAX_PACK = 65 * 1024 * 1024
READ_DEADLINE = 10
EXPORT_DEADLINE = 20
MAX_EXPORT_READS = 8192
ZERO = b"0" * 40
FLUSH = b"0000"


class ProtocolError(ValueError):
    pass


def pkt(payload):
    if not 0 < len(payload) <= 65516:
        raise ProtocolError("Invalid packet size")
    return f"{len(payload) + 4:04x}".encode("ascii") + payload


def packets(data):
    i = 0
    while i < len(data):
        header = data[i:i+4]
        if not HEADER.fullmatch(header):
            raise ProtocolError("Malformed packet header")
        size = int(header, 16)
        if size == 0:
            yield None
            i += 4
            continue
        if not 5 <= size <= 65520 or size > len(data) - i:
            raise ProtocolError("Malformed packet length")
        yield data[i+4:i+size]
        i += size


def oid(raw):
    if raw == ZERO or not OID.fullmatch(raw):
        raise ProtocolError("Malformed object ID")
    return raw.decode("ascii")


def upload_request(data, allowed_caps):
    wants, haves = [], []
    phase = "wants"
    done = False
    for line in packets(data):
        if phase == "end":
            raise ProtocolError("Unexpected trailing packet")
        if line is None:
            if phase == "wants" and wants:
                phase = "haves"
            elif phase == "haves":
                phase = "end"
            else:
                raise ProtocolError("Unexpected flush")
            continue
        if line.endswith(b"\n"):
            line = line[:-1]
        if phase == "wants" and line.startswith(b"want "):
            parts = line.split(b" ")
            if len(wants) >= MAX_WANTS or len(parts) < 2:
                raise ProtocolError("Too many wants")
            if len(parts) != 2:
                caps = parts[2:]
                if wants or len(caps) != len(set(caps)) or not set(caps) <= allowed_caps:
                    raise ProtocolError("Unsupported capability")
            value = oid(parts[1])
            wants.append(value)
        elif phase == "haves" and line.startswith(b"have "):
            if len(haves) >= MAX_HAVES:
                raise ProtocolError("Too many haves")
            haves.append(oid(line[5:]))
        elif phase == "haves" and line == b"done":
            done = True
            phase = "end"
        else:
            raise ProtocolError("Unexpected upload-pack packet")
    if phase == "wants" or (phase == "haves" and haves):
        raise ProtocolError("Truncated upload-pack request")
    return tuple(dict.fromkeys(wants)), done


@dataclass(frozen=True)
class Snapshot:
    refs: tuple
    head: tuple | None

    def capabilities(self):
        return (b"symref=HEAD:" + self.head[0],) if self.head else ()

    def advertisement(self, version_one=False):
        rows = list(self.refs)
        if self.head:
            rows.insert(0, (b"HEAD", self.head[1]))
        if not rows:
            rows.append((b"capabilities^{}", ZERO.decode("ascii")))
        out = bytearray(pkt(b"version 1\n") if version_one else b"")
        for i, (name, value) in enumerate(rows):
            row = value.encode("ascii") + b" " + name
            if i == 0:
                row += b"\0" + b" ".join(self.capabilities())
            out.extend(pkt(row + b"\n"))
        out.extend(FLUSH)
        return out

    def authorize(self, wants):
        tips = {value for _, value in self.refs}
        return all(value in tips for value in wants)


class ExportBudget:
    """Bound the work of the small prototype even for fragmented histories."""
    def __init__(self, repo):
        self.repo = repo
        self.expires = time.monotonic() + EXPORT_DEADLINE
        self.remaining = MAX_EXPORT_READS

    def charge(self):
        if self.remaining <= 0 or time.monotonic() > self.expires:
            raise ValueError("HTTP export work budget exceeded")
        self.remaining -= 1

    def get(self, value):
        self.charge()
        return self.repo.get(value)

    def get_commit(self, value):
        self.charge()
        return self.repo.get_commit(value)

    def parse_tree(self, body):
        return self.repo.parse_tree(body)


class UploadPack:
    def __init__(self, branches=(), factory=rv.Repo, pack_service=export, *, branch_validator=BRANCH.fullmatch):
        if len(branches) > MAX_BRANCHES or any(not branch_validator(n) for n in branches):
            raise ValueError("Invalid public branch allowlist")
        if len(set(branches)) != len(branches):
            raise ValueError("Duplicate public branch name")
        self.branches = branches
        self.factory = factory
        self.pack_service = pack_service

    def snapshot(self, repo):
        name, _, value = repo.head()
        public = self.branches or ((name,) if name is not None else ())
        refs = []
        for branch in sorted(public):
            v = repo.read_ref(repo.git / "refs" / "heads" / branch)
            if v is None and (not self.branches or (value is None and branch==name)):
                continue  # Empty repository with unborn default branch.
            if v is None:
                raise ValueError("Advertised ref unavailable")
            refs.append((b"refs/heads/" + branch.encode("ascii"), oid(v.encode("ascii"))))
        head_ref = (b"refs/heads/" + name.encode("ascii"), value) if name else None
        return Snapshot(tuple(refs), head_ref if head_ref in refs else None)

    def advertise(self, version_one):
        return self.snapshot(self.factory()).advertisement(version_one)

    def upload(self, request):
        repo = self.factory()
        snap = self.snapshot(repo)
        wants, done = upload_request(request, set(snap.capabilities()))
        if not snap.authorize(wants):
            return pkt(b"ERR requested object is not advertised\n")
        if not done:
            return pkt(b"NAK\n")
        # No common object advertised or haves considered. Return the complete
        # requested closure; transport_io reads only wanted advertised roots.
        pack = self.pack_service(ExportBudget(repo), wants)
        if pack[:4] != b"PACK" or not 32 <= len(pack) <= MAX_PACK:
            raise ValueError("Invalid native pack output")
        return pkt(b"NAK\n"), pack


def token_from(file,env_name=AUTH_ENV):
    env = os.environ.pop(env_name, None)
    if env is not None and file is not None:
        raise ValueError("Use one token source")
    if file is not None:
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        fd = os.open(file, flags)
        with os.fdopen(fd, "rb") as stream:
            meta = os.fstat(stream.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or meta.st_mode & 0o077:
                raise ValueError("Token file must be owner-only")
            value = stream.read(130).removesuffix(b"\n")
    else:
        value = env.encode("ascii") if env else b""
    if not re.fullmatch(rb"[!-~]{24,128}", value):
        raise ValueError("Invalid or missing token")
    return b"rattle:" + value


class Server(HTTPServer):
    allow_reuse_address = True
    request_queue_size = 8

    def __init__(self, address, credential, upload, receive=None, receive_limit=0,
                 receive_credential=None, container_listen=False):
        if address[0] != "127.0.0.1" and not (container_listen and address[0]=="0.0.0.0"):
            raise ValueError("Prototype only supports local loopback")
        self.credential = credential
        self.upload_backend = upload
        if receive is not None and (
            receive_credential is None or hmac.compare_digest(credential, receive_credential)
        ):
            raise ValueError("Receive-pack needs its own credential")
        self.receive_backend = receive
        self.receive_credential = receive_credential
        self.receive_limit = receive_limit
        super().__init__(address, Handler)

    def get_request(self):
        conn, addr = super().get_request()
        conn.settimeout(5)
        return conn, addr

    def handle_error(self, request, client_address):
        # Never log headers, URL, request bytes, secrets, or exception data.
        sys.stderr.write("RattleVCS HTTP: request failed\n")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "RattleVCS"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def send_error(self, code, message=None, explain=None):
        self.reply(code, b"HTTP request rejected\n")

    def reply(self, status, body, content_type="text/plain; charset=utf-8", challenge=False):
        chunks = body if isinstance(body, tuple) else (body,)
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(sum(len(c) for c in chunks)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if challenge:
            self.send_header("WWW-Authenticate", 'Basic realm="RattleVCS"')
        self.end_headers()
        if self.command != "HEAD":
            for chunk in chunks:
                self.wfile.write(chunk)

    def authorized(self):
        fields = self.headers.get_all("Authorization", [])
        if len(fields) != 1 or len(fields[0]) > 200:
            return False
        scheme, sep, payload = fields[0].partition(" ")
        if not sep or scheme.lower() != "basic":
            return False
        try:
            decoded = base64.b64decode(payload, validate=True)
        except (ValueError, binascii.Error):
            return False
        write_path = self.path in (
            PREFIX + "/info/refs?service=" + RECEIVE, PREFIX + "/" + RECEIVE
        )
        expected = (self.server.receive_credential if write_path
                    and self.server.receive_backend is not None else self.server.credential)
        return hmac.compare_digest(decoded, expected)

    def handle_expect_100(self):
        self.reply(417, b"Expect not supported\n")
        return False

    def do_GET(self):
        if not self.authorized():
            self.reply(401, b"Authentication required\n", challenge=True)
            return
        if self.path == PREFIX + "/info/refs?service=" + UPLOAD:
            service = UPLOAD
            backend = self.server.upload_backend
        elif (self.path == PREFIX + "/info/refs?service=" + RECEIVE
              and self.server.receive_backend is not None):
            service = RECEIVE
            backend = self.server.receive_backend
        else:
            self.reply(404, b"Endpoint unavailable\n")
            return
        version_one = self.headers.get("Git-Protocol", "") == "version=1"
        try:
            rows = backend.advertise(version_one) if service == UPLOAD else backend.advertise()
        except (ValueError, OSError, subprocess.SubprocessError, configparser.Error):
            self.reply(503, b"Repository unavailable\n")
            return
        self.reply(200, (pkt(("# service=" + service + "\n").encode("ascii")), FLUSH, rows),
                   "application/x-" + service + "-advertisement")

    def request_body(self, limit, *, mutable=False):
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,9}", lengths[0]):
            raise ProtocolError("Missing or invalid content length")
        n = int(lengths[0])
        if n <= 0 or n > limit:
            raise ProtocolError("Request exceeds limit")
        if self.headers.get("Transfer-Encoding") is not None:
            raise ProtocolError("Unsupported transfer encoding")
        if self.headers.get("Content-Encoding") not in (None, "identity"):
            raise ProtocolError("Unsupported content encoding")
        deadline = time.monotonic() + READ_DEADLINE
        if mutable:
            # One bounded request buffer, filled in-place. The two receivers use
            # views onto this private buffer, not additional pack-sized copies.
            out=bytearray(n); view=memoryview(out); pos=0
            try:
                while pos<n:
                    left=deadline-time.monotonic()
                    if left<=0:raise ProtocolError("Request timed out")
                    self.connection.settimeout(min(5,left))
                    got=self.rfile.readinto1(view[pos:min(n,pos+65536)])
                    if not got:raise ProtocolError("Request ended early")
                    pos+=got
            finally:view.release()
            self.connection.settimeout(5)
            return out
        out = bytearray()
        while len(out) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                raise ProtocolError("Request timed out")
            self.connection.settimeout(min(5, left))
            chunk = self.rfile.read1(min(n - len(out), 65536))
            if not chunk:
                raise ProtocolError("Request ended early")
            out.extend(chunk)
        self.connection.settimeout(5)
        return bytes(out)

    def do_POST(self):
        if not self.authorized():
            self.reply(401, b"Authentication required\n", challenge=True)
            return
        if self.path == PREFIX + "/" + UPLOAD:
            service = UPLOAD
            limit = MAX_UPLOAD_REQUEST
            backend = self.server.upload_backend.upload
        elif self.path == PREFIX + "/" + RECEIVE and self.server.receive_backend is not None:
            service = RECEIVE
            limit = self.server.receive_limit
            backend = self.server.receive_backend.receive
        else:
            self.reply(404, b"Endpoint unavailable\n")
            return
        types = self.headers.get_all("Content-Type", [])
        if types != ["application/x-" + service + "-request"]:
            self.reply(415, b"Unsupported content type\n")
            return
        try:
            request = self.request_body(limit)
        except (ProtocolError, socket.timeout):
            self.reply(400, b"Invalid request\n")
            return
        try:
            output = backend(request)
        except ProtocolError:
            output = pkt(b"ERR invalid Git request\n")
        except (ValueError, OSError, subprocess.SubprocessError, configparser.Error):
            output = pkt(b"ERR repository unavailable\n")
        self.reply(200, output, "application/x-" + service + "-result")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--bare", action="store_true", help="read a private bare SHA-1 repository")
    parser.add_argument("--branch", action="append", default=[], metavar="PUBLIC_BRANCH",
                        help="advertise only this branch; repeat for multiple (default: HEAD branch)")
    parser.add_argument("--token-file", type=Path)
    parser.add_argument("--container-listen",action="store_true",help="Listen on all container interfaces; publish host loopback only")
    parser.add_argument("--write-token-file",type=Path,help="Opt in to authenticated single-branch pushes; distinct token")
    parser.add_argument("--write-branch",help="Fixed branch permitted for fast-forward pushes")
    args = parser.parse_args()
    try:
        # Secrets may not reside in a served worktree or bare repository.
        root=args.repo.absolute()
        for key in (args.token_file,args.write_token_file):
            if key is not None and key.resolve().is_relative_to(root.resolve()):
                raise ValueError("Token files must be outside the served repository")
        if args.container_listen and not Path("/.dockerenv").exists():
            raise ValueError("All-interface mode is reserved for an isolated Docker container")
        credential = token_from(args.token_file)
        if not 0 <= args.port <= 65535:
            raise ValueError("Invalid port")
        root = args.repo.absolute()
        factory = lambda: rv.Repo(root, bare=args.bare)
        factory()
        upload = UploadPack(tuple(args.branch), factory=factory)
        receive=writer=None;limit=0
        if args.write_branch is not None or args.write_token_file is not None:
            if not args.bare or args.write_branch is None or (args.write_token_file is None and not os.getenv("RV_HTTP_WRITE_TOKEN")):
                raise ValueError("Push requires explicit bare repository, write branch and credential")
            if args.branch and args.branch != [args.write_branch]:
                raise ValueError("With write mode only the single write branch may be advertised")
            writer=token_from(args.write_token_file,"RV_HTTP_WRITE_TOKEN")
            import receive_pack
            base=Path(__file__).resolve().parent
            receive=receive_pack.ReceivePack(root,base/"rv-indexpack",base/"rv-pack",base/"rv-core",branch=args.write_branch)
            limit=receive_pack.MAX_REQUEST
        elif os.getenv("RV_HTTP_WRITE_TOKEN") is not None:
            raise ValueError("Write credential supplied without explicit write branch")
        host="0.0.0.0" if args.container_listen else "127.0.0.1"
        with Server((host, args.port), credential, upload, receive,limit,writer,container_listen=args.container_listen) as server:
            print(f"RattleVCS HTTP listening on {host}:{server.server_port}", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except (ValueError, OSError, subprocess.SubprocessError, configparser.Error):
        print("RattleVCS HTTP could not start", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
