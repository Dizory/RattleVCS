#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify the shipped native CLI and paired external API on synthetic data only."""
from contextlib import closing, contextmanager
import argparse
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import ssl
import subprocess
import sys
import tempfile
import threading

LIFE = runpy.run_path(str(Path(__file__).with_name("verify-native-repository-lifecycle.py")))
check, fields, git, remote = (LIFE[k] for k in ("require", "form_fields", "git", "remote"))
HOST = LIFE["HOST"]
SLUG = "sandbox"
REPO = f"/r/{SLUG}"
AGENTS = f"/native/agents/{SLUG}"
API = f"/repos/{SLUG}/api/v1"
MCP = f"/repos/{SLUG}/mcp"


def issue(owner, label, scope, api=True, poll=False):
    endpoint = AGENTS + "/create"
    proof = fields(owner.request(AGENTS), endpoint, "csrf", "nonce")
    form = dict(proof, label=label, audience="forge-api" if api else "forge-mcp", days="1")
    form["scope_" + scope.replace(".", "_")] = "1"
    if poll:
        form["confirm_event_polling"] = "1"
    page = owner.request(endpoint, form, 201)
    m = re.search(r'<code id="pat-secret" class="service-token">(rva_(api|mcp)_[A-Za-z0-9_-]{43})</code>', page)
    check(m, "credential shown on one-time receipt")
    check(m[1] not in owner.request(AGENTS), "credential never listed in clear text")
    return m[1]


def revoke(owner, label):
    page = owner.request(AGENTS)
    form = fields(page, AGENTS + "/revoke", "csrf", "nonce")
    row = re.search(r'<option value="([A-Za-z0-9_-]{22})">' + re.escape(label) + r" · …", page)
    check(row, "listed fixture credential")
    owner.request(AGENTS + "/revoke", dict(form, credential_id=row[1]), 303)


def call(ip, path, token=None, data=None, status=(200,), mcp=False):
    headers = {"Host": HOST, "X-Forwarded-Proto": "https", "Accept": "application/json"}
    if mcp:
        headers["Accept"] += ", text/event-stream"
        headers["MCP-Protocol-Version"] = "2025-11-25"
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if data is not None:
        headers["Content-Type"] = "application/json"
    with closing(http.client.HTTPConnection(ip, 18081, timeout=16)) as conn:
        conn.request("GET" if data is None else "POST", path,
                     body=None if data is None else json.dumps(data).encode(), headers=headers)
        reply = conn.getresponse()
        body = reply.read(2 << 20)
        check(reply.status in status, f"{path.split('?')[0]} returned {reply.status}, wanted {status}")
        if reply.status == 200 and body:
            check(reply.getheader("Content-Type") == "application/json", "JSON response")
            return json.loads(body)
    return None


@contextmanager
def proxy(ip, scratch):
    cert, key = scratch / "fixture-ca.pem", scratch / "fixture-server-key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-out", str(cert), "-keyout", str(key)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    class Proxy(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *values):
            pass

        def forward(self):
            headers = {"Host": HOST, "X-Forwarded-Proto": "https"}
            for name in ("Authorization", "Accept", "Content-Type", "MCP-Protocol-Version"):
                if name in self.headers:
                    headers[name] = self.headers[name]
            size = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(size) if size else None
            with closing(http.client.HTTPConnection(ip, 18081, timeout=25)) as conn:
                conn.request(self.command, self.path, body, headers)
                reply = conn.getresponse()
                data = reply.read(2 << 20)
                self.send_response(reply.status)
                self.send_header("Content-Type", reply.getheader("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

        do_GET = forward
        do_POST = forward

    server = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://localhost:{server.server_port}", cert
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def cli(binary, target, token, *commands, trusted=True, success=True):
    origin, cert = target
    argv = [str(binary), "forge", *(["--ca", str(cert)] if trusted else []), origin, SLUG, *commands]
    result = subprocess.run(argv, input=(token + "\n").encode(), capture_output=True, timeout=35)
    detail = re.search(rb"Forge (returned HTTP [1-5][0-9]{2}|refused the MCP operation \([1-5][0-9]{2}\)|HTTPS request failed)",
                       result.stderr)
    error = detail[0].decode("ascii") if detail else f"exit {result.returncode}"
    check((result.returncode == 0) == success, f"rv forge {commands[0]}: {error}")
    check(token.encode() not in result.stderr + result.stdout, "CLI never prints a bearer")
    return json.loads(result.stdout) if success else None


def initial(owner, ip, binary, target, scratch):
    repo = issue(owner, "Integration repo read", "repo.read")
    reader = issue(owner, "Integration issue read", "issue.read")
    writer = issue(owner, "Integration issue write", "issue.write")
    pr_reader = issue(owner, "Integration PR read", "pr.read")
    pr_writer = issue(owner, "Integration PR comments", "pr.write")
    mcp = issue(owner, "Integration MCP PR", "pr.write", api=False)
    check(cli(binary, target, repo, "repo").get("slug") == SLUG, "native CLI uses the actual REST repository")
    cli(binary, target, repo, "repo", trusted=False, success=False)
    call(ip, API, mcp, status=(401,))
    call(ip, MCP, repo, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, (401,), mcp=True)
    call(ip, API + "/issue_list", repo, {}, (403,))
    call(ip, API + "/issue_create", reader, {"title": "Refused", "body": "Read only"}, (401, 403))
    call(ip, "/repos/missing-repo/api/v1", repo, status=(404,))
    cli(binary, target, writer, "open-issue", "Earlier integration issue")
    unsubscribed = issue(owner, "Integration wake only", "wake.consume")
    feed = issue(owner, "Integration event feed", "wake.consume", poll=True)
    call(ip, API + "/events", unsubscribed, status=(403,))
    call(ip, API + "/events", reader, status=(403,))
    call(ip, API + "/events", status=(401,))
    call(ip, "/repos/missing-repo/api/v1/events", feed, status=(404,))
    start = call(ip, API + "/events", feed)
    check(start["events"] == [], "feed exposes only events after owner consent")
    item = cli(binary, target, writer, "open-issue", "Integration issue", "Scoped REST write.")
    number = str(item["number"])
    key = {"number": item["number"]}
    check(item["slug"] == SLUG and item["status"] == "open", "create receipt identifies the open issue")
    reply = cli(binary, target, writer, "comment-issue", number, "Verified from native CLI")
    check(reply["slug"] == SLUG and reply["issue_number"] == item["number"] and
          reply["body"] == "Verified from native CLI", "comment receipt identifies both issue and reply")
    call(ip, API + "/issue_close", pr_writer, key, (403,))
    call(ip, API + "/issue_close", writer, dict(key, actor="owner"), (400,))
    closed = cli(binary, target, writer, "close-issue", number)
    check(closed["number"] == item["number"] and closed["status"] == "closed", "close receipt")
    call(ip, API + "/issue_close", writer, key, (409,))
    call(ip, API + "/issue_comment", writer, dict(key, body="Refused on a closed issue"), (409,))
    opened = cli(binary, target, writer, "reopen-issue", number)
    check(opened["number"] == item["number"] and opened["status"] == "open", "reopen receipt")
    call(ip, API + "/issue_reopen", writer, key, (409,))
    path, archive = LIFE["archive_form"](owner, REPO, "archive")
    owner.request(path, archive, 303)
    call(ip, API + "/issue_comment", writer, dict(key, body="Refused on an archived repository"), (403,))
    cli(binary, target, writer, "close-issue", number, success=False)
    path, restore = LIFE["archive_form"](owner, REPO, "restore")
    owner.request(path, restore, 303)
    check("Verified from native CLI" in json.dumps(cli(binary, target, reader, "issue", number)), "REST reader sees written issue")
    seen = cli(binary, target, feed, "events", str(start["next_after"]))
    check([event["kind"] for event in seen["events"]] ==
          ["issue.opened", "issue.reply.created", "issue.closed", "issue.reopened"],
          "only acknowledged writes appear in the scoped cursor")
    check(all(set(event) == {"id", "kind", "entity", "created_at"} for event in seen["events"]), "minimal event metadata")
    check(cli(binary, target, feed, "events", str(seen["next_after"]))["events"] == [], "returned cursor resumes without replay")

    pat_form = fields(owner.request(REPO + "/tokens"), REPO + "/tokens/issue", "csrf", "nonce")
    receipt = owner.request(REPO + "/tokens/issue", dict(pat_form, label="API Git fixture", scope="write", days="1"))
    pat = re.search(r'<code id="pat-secret">(rvp_[A-Za-z0-9_-]{43})</code>', receipt)
    check(pat, "Git credential for isolated PR branch")
    git(scratch, pat[1], "clone", remote(SLUG), "checkout")
    checkout = scratch / "checkout"
    target_oid = git(checkout, pat[1], "rev-parse", "HEAD")
    git(checkout, pat[1], "checkout", "-b", "api-review")
    (checkout / "api.txt").write_text("Synthetic review fixture.\n", encoding="utf-8")
    git(checkout, pat[1], "add", "api.txt")
    git(checkout, pat[1], "commit", "-m", "API review fixture")
    source_oid = git(checkout, pat[1], "rev-parse", "HEAD")
    git(checkout, pat[1], "push", "origin", "HEAD:refs/heads/api-review")
    git(checkout, pat[1], "fsck", "--strict")
    check(source_oid in json.dumps(cli(binary, target, repo, "branches")), "remote CLI reads pushed Git refs")

    init = call(ip, MCP, mcp, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
          "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "QA", "version": "0"}}}, mcp=True)
    check(init.get("result", {}).get("protocolVersion") == "2025-11-25", "native MCP handshake")
    call(ip, MCP, mcp, {"jsonrpc": "2.0", "method": "notifications/initialized"}, (202,), mcp=True)
    tools = call(ip, MCP, mcp, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, mcp=True)
    check("pr_open" in [tool["name"] for tool in tools["result"]["tools"]], "MCP discovers scoped PR operation")
    pr = cli(binary, target, mcp, "open-pull", "api-review", source_oid, "main", target_oid, "Integration review")
    pr_number = str(pr["number"])
    response = cli(binary, target, pr_writer, "review-comment", pr_number, "Review comment from native client")
    check(response["slug"] == SLUG and response["pr_number"] == pr["number"], "PR comment receipt")
    check("Review comment from native client" in json.dumps(cli(binary, target, pr_reader, "pull", pr_number)),
          "external client round-trips PR review comment")
    return dict(feed=feed, reader=reader, writer=writer, pr_reader=pr_reader, number=number, pr_number=pr_number,
                after=seen["next_after"])


def reopened(owner, ip, binary, target, state):
    issue = cli(binary, target, state["reader"], "issue", state["number"])
    check("Verified from native CLI" in json.dumps(issue), "issue and comment survived a clean restart")
    pr = cli(binary, target, state["pr_reader"], "pull", state["pr_number"])
    check("Review comment from native client" in json.dumps(pr), "review survived a clean restart")
    feed = cli(binary, target, state["feed"], "events", str(state["after"]))
    check("pr.reply.created" in [event["kind"] for event in feed["events"]], "event cursor survived a clean restart")
    revoke(owner, "Integration event feed")
    call(ip, API + "/events", state["feed"], status=(401,))
    revoke(owner, "Integration issue write")
    call(ip, API + "/issue_close", state["writer"], {"number": int(state["number"])}, (401,))
    cli(binary, target, state["writer"], "close-issue", state["number"], success=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ip", type=ipaddress.IPv4Address)
    parser.add_argument("binary", type=Path)
    parser.add_argument("state", type=Path)
    parser.add_argument("--reopen", action="store_true")
    args = parser.parse_args()
    check(args.ip.is_private, "isolated fixture address")
    ip = str(args.ip)
    remote.__globals__["ADDRESS"] = ip
    owner = LIFE["Browser"]()
    owner.login(sys.stdin.readline().rstrip("\r\n"))
    with tempfile.TemporaryDirectory(prefix="rv-native-integration-") as root:
        scratch = Path(root)
        with proxy(ip, scratch) as target:
            if args.reopen:
                reopened(owner, ip, args.binary, target, json.loads(args.state.read_text()))
                args.state.unlink()
            else:
                state = initial(owner, ip, args.binary, target, scratch)
                fd = os.open(args.state, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as file:
                    json.dump(state, file)
    print("Verified native Forge CLI, scoped REST, MCP, PR work and event polling.")
