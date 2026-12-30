#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Paired test instance only: signed reports, ACLs and durable hook settings.
--receiver runs only with a private test CA and loopback in an isolated test namespace.
"""
from pathlib import Path
import hmac
import http.server
import ipaddress
import json
import queue
import re
import runpy
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import time

load = lambda x: runpy.run_path(str(Path(__file__).with_name("verify-native-" + x + ".py")))
api, collab = load("pull-open"), load("collaboration")
Client, value, check, repo = (api[k] for k in ("Client", "value", "check", "REPO"))
download = load("release")["download"]
actions, security, hooks = (repo + "/" + s for s in ["actions", "security", "webhooks"])
url = "https://hooks.example.test/events"


def signature(key, message):
    return hmac.digest(key.encode("ascii"), message, "sha256").hex()


def collect(key):
    # The fixture namespace has no default route, only the loopback interface.
    check(socket.if_nameindex() == [(1, "lo")], "dedicated test network required")
    check(socket.gethostbyname("hooks.example.test") == "93.184.216.34", "local test name required")
    traffic = queue.Queue()
    count = 0

    class Listener(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            nonlocal count
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received = self.headers["X-Hub-Signature-256"]
            valid = (self.path == "/events" and self.headers["Host"] == "hooks.example.test" and
                     hmac.compare_digest(received, "sha256=" + signature(key, body)))
            count += 1
            traffic.put((valid, self.headers["X-Rattle-Event"], self.headers["X-Rattle-Delivery"], body))
            self.send_response(503 if count == 1 else 204)
            self.end_headers()

        def log_message(self, fmt, *args):
            pass

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("/etc/ssl/certs/ca-certificates.crt", "/srv/lab/tls.key")
    server = http.server.ThreadingHTTPServer(("93.184.216.34", 443), Listener)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return traffic


def delivered(owner, path, traffic, name, status=204):
    end = time.monotonic() + 15
    while time.monotonic() < end:
        detail = owner.page(path)
        if f"{name} · " in detail and f"HTTP {status}" in detail and not traffic.empty():
            valid, event, token, body = traffic.get_nowait()
            check(valid and event == name and token in detail and len(token) == 32, "signed delivery")
            data = json.loads(body)
            check(data["event"] == event and data["repository"] == "sandbox", "delivery payload")
            return token, body
        time.sleep(.25)
    raise AssertionError("delivery completion timeout for " + name)


def run(owner, reopen, receiver):
    page = owner.page(security)
    csrf = value(page, "csrf")
    if reopen:
        check("Signing enabled" in page and "v2" in page, "rotated key persisted")
        check("Paired deployment" in owner.page(hooks), "persistent subscription")
        detail = owner.page(hooks + "?hook=1")
        check("Paused" in detail, "disabled hook survives a restart")
        if receiver:
            check("HTTP 204" in detail and "issue.opened" in detail, "receipt history")
        owner.page(hooks, dict(csrf=csrf, action="delete", id=1, version=2), 303)
        owner.page(hooks + "?hook=1", status=404)
        owner.page(security, dict(csrf=csrf, action="remove-key", version=2), 303)
        check("Signing off" in owner.page(security), "signing can be revoked")
        print("Verified automation settings, secret rotation, revocation and subscription removal.")
        return

    other = collab["account"](owner, "automation-user", "writer", "contributor")
    other.page(security, status=404)
    other.page(hooks, status=404)
    peer = value(other.page(repo + "/issues"), "csrf")
    other.page(security, dict(csrf=peer, action="rotate-key", version=0, secret="x" * 48), 403)
    other.page(hooks, dict(csrf=peer, action="ping", id=1, version=1), 403)
    first, second, key = [secrets.token_urlsafe(36) for _ in range(3)]
    operation = dict(csrf=csrf, action="rotate-key", version=0, secret=first)
    owner.page(security, dict(operation, secret="short"), 400)
    owner.page(security, dict(operation, csrf="q" * 43), 403)
    owner.page(security, operation, 303)
    owner.page(security, operation, 409)
    definition = dict(csrf=csrf, action="define", id=0, version=0, name="Signed check",
                      trigger="hooks/report", enabled=1, script="require README.md")
    owner.page(actions, definition, 303)
    list_html = owner.page(actions)
    workflow = re.search(r'\?workflow=(\d+)"[^>]*>Signed check</a>', list_html)[1]
    pin = re.search(r'<option value="([a-f0-9]{40}:main)"', list_html)[1]

    def verify(location, secret):
        detail = owner.page(location)
        report = download(owner, location.replace("?run=", "?download="), "text/plain; charset=utf-8")
        check(signature(secret, report) in detail and secret not in detail and secret.encode() not in report,
              "signature covers exact downloadable bytes without revealing the key")
    request = dict(csrf=csrf, action="run", id=workflow, version=1, pin=pin)
    manual = owner.page(actions, request, 303)
    verify(manual, first)
    owner.page(security, dict(operation, version=1, secret=second), 303)
    verify(owner.page(actions, request, 303), second)
    verify(manual, first)
    hook = dict(csrf=csrf, action="configure", id=0, version=0, name="Paired deployment",
                url=url, secret=key, issue=1, git=1)
    owner.page(hooks, dict(hook, url="http://hooks.example.test/events"), 400)
    owner.page(hooks, dict(hook, url="https://127.0.0.1/events"), 400)
    owner.page(hooks, dict(hook, secret="short"), 400)
    detail = owner.page(hooks, hook, 303)
    owner.page(hooks, hook, 409)
    check(all(s not in owner.page(security) + owner.page(hooks + "?edit=1") for s in [key, first, second]),
          "write-only secrets")
    control = dict(csrf=csrf, id=1, version=1)
    if receiver:
        traffic = collect(key)
        owner.page(hooks, dict(control, action="ping"), 303)
        failed = delivered(owner, detail, traffic, "ping", 503)
        owner.page(hooks, dict(control, action="retry", delivery=1), 303)
        check(failed == delivered(owner, detail, traffic, "ping"), "retry kept delivery ID and body")
        owner.page(hooks, dict(control, action="retry", delivery=1), 409)
        # An action run is not one of the selected topics.
        verify(owner.page(actions, request, 303), second)
        route = repo + "/issues/create"
        issue = collab["form"](owner.page(repo + "/issues"), route)
        owner.page(route, dict(issue, title="Example", description="private note"), 303)
        _, raw = delivered(owner, detail, traffic, "issue.opened")
        check(b"private note" not in raw and b"Example" not in raw, "issue contents withheld")
        with tempfile.TemporaryDirectory() as tmp:
            git = api["git_client"](owner.ip, api["pat"](owner), tmp)
            git("push", "origin", "HEAD:refs/heads/hooks/report")
            _, raw = delivered(owner, detail, traffic, "git.push")
            check(json.loads(raw)["after"] == git("rev-parse", "HEAD"), "signed push describes exact branch tip")
        row = re.search(r'href="([^"]+\?run=\d+)">Signed check #', owner.page(actions))
        verify(row[1], second)
        check(traffic.empty() and "actions.run" not in owner.page(detail), "only subscribed topics delivered")
    owner.page(hooks, dict(control, action="disable"), 303)
    owner.page(hooks, dict(control, action="ping"), 409)
    owner.page(hooks, dict(control, action="ping", version=2), 400)
    check("Paused" in owner.page(detail), "paused hook")
    print("Signed reports, protected settings, subscription validation and pause passed." +
          (" Verified HTTPS, HMAC, redelivery, push payload and topic isolation." if receiver else ""))


if __name__ == "__main__":
    ip = ipaddress.IPv4Address(sys.argv[1])
    check(ip.is_private and not ip.is_unspecified and not ip.is_link_local, "private fixture IP required")
    check(set(sys.argv[2:]) <= {"--receiver", "--reopen"}, "unexpected options")
    pw = sys.stdin.readline(128).strip()
    check(re.fullmatch(r"[a-f0-9]{64}", pw), "test password shape")
    run(collab["login"](str(ip), "owner", pw), "--reopen" in sys.argv, "--receiver" in sys.argv)
