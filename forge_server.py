"""Loopback-only Forge web front end. Never serves filesystem paths or logs user data."""
import argparse
import base64
from contextlib import contextmanager
from collections import OrderedDict, deque
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import re
import socketserver
import threading
import time
from urllib.parse import parse_qsl, urlsplit

import forge_auth as auth
import forge_history_profile as history
import forge_large_tag_routes as tag_routes
import forge_large_tag_profile as tag_profile
import forge_git as git
import forge_pull_routes as pulls
import forge_issue_routes as issues
import forge_preview as preview
import forge_catalogue as catalogue
import forge_ui as ui
import private_boot
import forge_agent_mentions as mention_engine
import forge_discussion_routes as discussion_routes

APP = Path(__file__).resolve().parent
COOKIE = "__Host-rvsession"
FONTS=frozenset("/assets/forge-instrument-"+x+".woff2" for x in ("sans-regular","sans-bold","mono"))
GIT_ROUTE = re.compile(r"/git/([a-z0-9][a-z0-9-]{0,62})\.git(/.*)")
REPO_ROUTE = re.compile(r"/r/([a-z0-9][a-z0-9-]{0,62})")
FILE_HISTORY_ROUTE = re.compile(r"/r/([a-z0-9][a-z0-9-]{0,62})/history")
ARCHIVE_ROUTE = re.compile(r"/r/([a-z0-9][a-z0-9-]{0,62})/archive[.]zip")
LARGE_BROWSE_ROUTE = re.compile(r"/r/([a-z0-9][a-z0-9-]{0,62})/large")
LARGE_DOWNLOAD_ROUTE=re.compile(r"/r/([a-z0-9][a-z0-9-]{0,62})/large/(raw|archive[.]zip)")
LARGE_TAGS_ROUTE = re.compile(r"/r/([a-z0-9][a-z0-9-]{0,62})/large-tags")
REPO_SETTINGS = re.compile(r"/r/([a-z0-9][a-z0-9-]{0,62})/settings")
REPO_CAP = 256
CSP = "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
# Only the fixed password visibility control may run on sign-in pages.
SIGNIN_CSP = CSP + "; script-src 'sha256-Qjp8sqrIb/N4d2xLT550fFu3BMlGwN8gESVUcqthHvw='"
READ_SERVICES = {("GET","/info/refs?service=git-upload-pack"),("POST","/git-upload-pack")}
WRITE_SERVICES = {("GET","/info/refs?service=git-receive-pack"),("POST","/git-receive-pack")}

def list_arguments(raw, fields):
    if len(raw) > 2048 or not raw.isascii() or re.search(r"%(?![0-9a-fA-F]{2})", raw):
        raise ValueError("Invalid list query")
    return arguments(raw, fields)


def arguments(raw, max_fields=8):
    pairs=parse_qsl(raw, keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=max_fields)
    result=dict(pairs)
    if len(result)!=len(pairs): raise ValueError("ambiguous request")
    return result

class Busy(Exception): pass

class Brake:
    """Bound password-hash work and failed attempts per submitted identity."""
    def __init__(self):
        self.lock=threading.Lock(); self.active=threading.BoundedSemaphore(2); self.failures=OrderedDict()
    def run(self, identity, fn):
        with self.lock:
            now=time.monotonic()
            if not isinstance(identity,str) or len(identity)>32: return None
            values=self.failures.get(identity,())
            if len(values)>=10 and now-values[0]<30:raise Busy()
        if not self.active.acquire(False): raise Busy()
        try:
            result=fn()
            if not result:
                with self.lock:
                    values=self.failures.setdefault(identity,deque(maxlen=10));values.append(time.monotonic());self.failures.move_to_end(identity)
                    if len(self.failures)>512:self.failures.popitem(last=False)
            return result
        finally:self.active.release()

class Server(socketserver.ThreadingMixIn,HTTPServer):
    daemon_threads=True
    request_queue_size=12
    allow_reuse_address=True
    def __init__(self,address,root,origin):
        if address[0]!="127.0.0.1":raise ValueError("loopback only")
        parsed=urlsplit(origin)
        if parsed.scheme!="https" or parsed.path or parsed.query or parsed.fragment or parsed.username or not parsed.hostname or parsed.netloc!=parsed.netloc.lower():raise ValueError("canonical HTTPS origin required")
        self.root=Path(root);self.origin=origin;self.brake=Brake();self.gate=threading.BoundedSemaphore(10);self.io=threading.RLock()
        self.archives=threading.BoundedSemaphore(2);self.native=threading.BoundedSemaphore(2);self.repo_locks={}
        self.store=auth.Store(self.root/"auth"); self.css=(APP/"forge-primer.css").read_bytes()+b"\n"+(APP/"forge.css").read_bytes()
        self.pull=pulls.prs.PRStore(self.store);self.issues=issues.forge_issues.IssueStore(self.store)
        pulls.recover(self)
        super().__init__(address, Handler)
    @contextmanager
    def transaction(self,slug,identity=None,write=False,witness=None,session_token=None):
        with self.io:
            if slug not in self.store.repos():raise FileNotFoundError()
            lock=self.repo_locks.setdefault(slug,threading.Lock())
        if not lock.acquire(timeout=3):raise Busy()
        try:
            if not self.native.acquire(timeout=3):raise Busy()
            try:
                if identity is not None:
                    if witness is not None:
                        if not self.store.git_access(identity,witness,slug,write): raise PermissionError()
                    else:
                        live=self.store.session(session_token) if session_token else None
                        perm=self.store.access(identity,slug) if live and live[0]==identity else 'none'
                        if perm=='none':raise FileNotFoundError()
                        if write and perm not in ('owner','contributor'):raise PermissionError()
                if write:
                    # Do not let a normal Git push overwrite evidence before
                    # the in-progress merge has been resolved. Startup recovery
                    # is read-guarded and remains able to inspect the receipt.
                    with self.store._connection(snapshot=True) as db:
                        if db.execute("SELECT 1 FROM pull_request_merges WHERE slug=? AND state='pending'",
                                      (slug,)).fetchone():
                            from forge_pr import MergeUncertain
                            raise MergeUncertain("repository merge evidence is awaiting reconciliation")
                yield
            finally:self.native.release()
        finally:lock.release()

    def get_request(self):
        conn,address=super().get_request(); conn.settimeout(8);return conn,address
    def process_request(self,request,address):
        if not self.gate.acquire(False): self.shutdown_request(request);return
        try: super().process_request(request,address)
        except BaseException: self.gate.release();raise
    def process_request_thread(self,request,address):
        try: super().process_request_thread(request,address)
        finally:self.gate.release()
    def handle_error(self,request,address):pass

def _check_delta_guest():
    # Probe the exact packaged native executable and its QEMU wrapper before
    # reporting READY, using synthetic data alone and no repository volumes.
    import subprocess
    import tempfile
    with tempfile.TemporaryDirectory(prefix="rv-delta-selfcheck-") as directory:
        base=Path(directory)/"base"
        with base.open("xb") as f:
            os.fchmod(f.fileno(),0o600)
            f.write(b"ABCDEF")
        with tempfile.TemporaryFile() as output:
            try:
                result=subprocess.run([str(APP/"rv-deltastream"),"--apply",str(base),"6","4"],
                                      input=bytes((6,4,0x91,1,3,1,33)),stdout=output,
                                      stderr=subprocess.DEVNULL,timeout=8)
            except (OSError,subprocess.TimeoutExpired):
                raise ValueError("Native delta readiness check failed") from None
            output.seek(0)
            if result.returncode or output.read(5)!=b"BCD!":
                raise ValueError("Native delta readiness check failed")

import forge_i18n as i18n

def make_server(root,address,origin,*,lfs=None,stream_enabled=False,delta_enabled=False,branch_enabled=False,thin_enabled=False,history_enabled=False,large_pr_enabled=False,large_tags_enabled=False,import_512_enabled=False,fetch_024_enabled=False,discussions_enabled=False,repo_search_enabled=False,mentions_enabled=False,ui_i18n_enabled=False,ui_default_locale="ru"):
    if ui_default_locale not in i18n.LANGUAGES:raise ValueError("Unknown UI locale")
    i18n.catalogs()  # Fail at startup, not during a locale-specific request.
    if fetch_024_enabled and not (branch_enabled and stream_enabled):raise ValueError("Fetch negotiation requires Large Git named branches")
    if import_512_enabled and not (branch_enabled and stream_enabled and history_enabled):raise ValueError("Import profile requires Large Git named branches and extended history")
    if large_tags_enabled and not (branch_enabled and stream_enabled):raise ValueError("Large tags require named Large Git branches")
    if large_pr_enabled and not (branch_enabled and stream_enabled):raise ValueError("Large PRs require named Large Git branches")
    if history_enabled and not (branch_enabled and stream_enabled):raise ValueError("Extended history requires named Large Git branches")
    if thin_enabled and not (stream_enabled and delta_enabled):raise ValueError("Thin packs require Large Git delta processing")
    if branch_enabled and not stream_enabled:raise ValueError("Named branches require Large Git")
    if delta_enabled and not stream_enabled:raise ValueError("Delta requires Large Git")
    if delta_enabled:_check_delta_guest()
    root=Path(root); private_boot.check_dir(root)
    repos=root/"repos"
    if not os.path.lexists(repos):repos.mkdir(mode=0o700)
    private_boot.check_dir(repos)
    server=Server(address,root,origin)
    server.lfs=lfs
    server.ui_i18n_enabled=ui_i18n_enabled is True
    server.ui_default_locale=ui_default_locale
    server.stream_enabled=bool(stream_enabled)
    server.delta_enabled=bool(delta_enabled)
    server.branch_enabled=bool(branch_enabled)
    server.thin_enabled=bool(thin_enabled)
    server.history_enabled=bool(history_enabled)
    server.large_pr_enabled=bool(large_pr_enabled)
    server.large_tags_enabled=bool(large_tags_enabled)
    server.import_512_enabled=bool(import_512_enabled)
    server.fetch_024_enabled=bool(fetch_024_enabled)
    server.repo_search=None
    if repo_search_enabled is True:
        from forge_repo_search import SearchService
        server.repo_search=SearchService(server)
    server.wake_enabled=discussions_enabled is True
    if mentions_enabled is True and not server.wake_enabled:
        server.server_close()
        raise ValueError("Agent mentions require the enabled agent platform")
    server.mentions_enabled=mentions_enabled is True
    server.discussions_enabled=discussions_enabled is True
    if server.discussions_enabled:
        server.discussions=discussion_routes.discussion.DiscussionStore(server.store)
    server.stream_slots=threading.BoundedSemaphore(1)
    return server

class Handler(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    server_version="RattleVCS"
    sys_version=""
    def log_message(self,*a):pass
    def handle_expect_100(self):
        if self.command=="PUT" and self.server.lfs is not None:
            import forge_lfs_routes
            if forge_lfs_routes.ROUTE.fullmatch(self.path):return True  # handler sends 100 only after authorization
        if self.command=="POST" and getattr(self.server,"stream_enabled",False) and self.path.startswith("/git/"):
            m=GIT_ROUTE.fullmatch(self.path)
            if m and m[2] in ("/git-receive-pack","/git-upload-pack"):
                return True  # Never acknowledge unauthenticated requests here.
        self.reply(417,b"Expectation not supported");return False
    def send_error(self,code,*unused):self.reply(code,b"Request rejected")
    def reply(self,status,body=b"",content_type="text/plain; charset=utf-8",challenge=False,extra=(),*,signin=False):
        chunks=body if isinstance(body,tuple) else (body,)
        self.close_connection=True;self.send_response(status)
        headers=[("Content-Type",content_type),("Content-Length",str(sum(map(len,chunks)))),("Cache-Control","no-store"),("Connection","close"),("Content-Security-Policy",SIGNIN_CSP if signin else CSP),("X-Content-Type-Options","nosniff"),("Referrer-Policy","same-origin"),("X-Frame-Options","DENY")]
        if challenge: headers.append(("WWW-Authenticate",'Basic realm="RattleVCS Forge", charset="UTF-8"'))
        for k,v in headers+list(extra):self.send_header(k,v)
        self.end_headers()
        if self.command!="HEAD":
            for c in chunks:self.wfile.write(c)
    def redirect(self,path,cookie=None):
        headers=[("Location",path)]
        if cookie is not None:headers.append(("Set-Cookie",f"{COOKIE}={cookie}; Path=/; Secure; HttpOnly; SameSite=Strict"+("" if cookie else "; Max-Age=0")))
        self.reply(303,extra=headers)
    def cookie(self):
        # Browsers may append unrelated (even inherited domain) cookies.
        # Apply the small, exact limit to our token, not to the total of
        # unrelated cookie values. Keep a separate bounded header budget.
        rows=self.headers.get_all("Cookie",[])
        if len(rows)>8 or sum(map(len,rows))>32768:return ""
        found=None
        for row in rows:
            for field in row.split(";"):
                name,sep,value=field.strip().partition("=")
                if name!=COOKIE:continue
                if found is not None or not sep or not re.fullmatch(r"[A-Za-z0-9_-]{43}",value):return ""
                found=value
        return found or ""
    def page(self,view,session=None,status=200,**kw):
        if session:kw.update(username=session[0],role=session[1],csrf=session[2])
        # Display the established ACL-filtered inventory, not a separate
        # source of repo visibility or a new permission check.
        if session and status < 400 and "workspace_repos" not in kw:
            kw["workspace_repos"] = self.server.store.visible(session[0])[:10]
        if session and kw.get("slug") and self.server.repo_search is not None:
            kw["repo_search_enabled"]=True
        if session and kw.get("slug") and discussion_routes.available(self.server):
            kw["discussions_enabled"]=True
            import forge_webhook_routes,forge_wake_ui,forge_agent_mentions
            kw["mentions_enabled"]=forge_agent_mentions.available(self.server)
            kw["wake_settings_available"]=forge_wake_ui.available(self.server)
            kw["webhook_settings_available"]=forge_webhook_routes.available(self.server)
        self.reply(status,ui.render(view,kw).encode(),"text/html; charset=utf-8",
                   signin=view == "login" and session is None and status in (200, 401))
    def basic(self,slug):
        hh=self.headers.get_all("Authorization",[])
        if len(hh)!=1 or len(hh[0])>1800:return None
        scheme,_,enc=hh[0].partition(" ")
        if scheme.lower()!="basic":return None
        try:
            name,passwd=base64.b64decode(enc,validate=True).decode().split(":",1)
        except ValueError:return None
        verified=self.server.brake.run(name,lambda:self.server.store.authenticate_git(name,passwd,slug))
        return (name,verified) if verified is not None else None
    def form(self,limit=8192):
        if self.headers.get_all("Origin",[])!=[self.server.origin]:raise PermissionError()
        if self.headers.get_all("Content-Type",[])!=["application/x-www-form-urlencoded"] or self.headers.get_all("Transfer-Encoding",[]):raise ValueError()
        ll=self.headers.get_all("Content-Length",[])
        if len(ll)!=1 or not re.fullmatch(r"[0-9]{1,5}",ll[0]) or int(ll[0])>limit:raise ValueError()
        n=int(ll[0]); val=self.rfile.read(n)
        if len(val)!=n:raise ValueError()
        return arguments(val.decode(),6)
    def _file_history(self, slug, raw_query, session, token):
        import forge_large_mode as large_mode
        from forge_repo_search import SearchStale

        if not auth.good_slug(slug):
            raise FileNotFoundError()
        if len(raw_query) > 12736 or not raw_query.isascii() or re.search(r"%(?![0-9a-fA-F]{2})", raw_query):
            raise ValueError()
        query = arguments(raw_query, 5)
        required = {"branch", "path", "expected_tip"}
        if set(query) not in (required, required | {"rev"}, required | {"base", "rev"},
                              required | {"blame", "rev"}):
            raise ValueError()
        branch, path, tip = query["branch"], query["path"], query["expected_tip"]
        base, revision = query.get("base"), query.get("rev")
        start = query.get("blame")
        if start is not None and (not re.fullmatch(r"[1-9][0-9]{0,3}", start) or int(start) > git.BLAME_MAX_LINES):
            raise ValueError()
        if not git.forge_refs.good_branch(branch) or not git._path_parts(path):
            raise ValueError()
        for pin in (tip, base, revision):
            if pin is not None and (not re.fullmatch(r"[0-9a-f]{40}", pin) or pin == "0" * 40):
                raise ValueError()

        svc = self.server
        name = session[0]
        digest = auth._token_digest(token)
        if digest is None:
            raise PermissionError()

        def live_access():
            # Read the session and its grant from the same committed snapshot.
            with svc.store._connection(snapshot=True) as db:
                live = auth._session_row(db, digest, int(time.time()))
                permission = auth._access(db, name, slug) if live and live[0] == name else "none"
            if not live or live[0] != name:
                raise PermissionError()
            if not auth._allowed(permission, False):
                raise FileNotFoundError()
            return live, permission

        def ordinary_repo():
            repo = git.repo_path(svc.root, slug)
            if large_mode.mode(repo):
                raise FileNotFoundError()
            return repo

        answer = failure = None
        with svc.transaction(slug, name, session_token=token):
            live_access()
            ordinary_repo()
            try:
                answer = git.file_versions(svc.root, slug, branch, path,
                                           expected_tip=tip, revision=revision, base=base,
                                           blame=start is not None)
            except (FileNotFoundError, ValueError) as exc:
                failure = exc

        # Recheck even failure responses so a revoked reader gets no hints
        # about the path. Do not retain repository locks while rendering.
        with svc.transaction(slug, name, session_token=token):
            live_access()
            current = git._ReadRepository(ordinary_repo()).refs.get(branch)
            live_session, permission = live_access()

        if current != tip or isinstance(failure, SearchStale):
            return self.page("error", live_session, status=409,
                             message="Ветка изменилась. Откройте файл заново.")
        if failure is not None:
            raise failure
        if not isinstance(answer, dict) or answer.get("tip") != tip:
            raise ValueError()
        for field, selected in (("base", base), ("version", revision)):
            version = answer.get(field)
            if selected is None:
                if version is not None:
                    raise ValueError()
            elif not isinstance(version, dict) or version.get("oid") != selected:
                raise ValueError()
        if (("blame" in answer) != (start is not None) or "blame_start" in answer
                or not git.valid_blame(answer.get("blame"), answer.get("version"), max_bytes=git.MAX_TEXT)):
            raise ValueError()
        if start is not None:
            answer["blame_start"] = int(start)
        return self.page("file_history", live_session, slug=slug, branch=branch, path=path,
                         versions=answer, permission=permission)

    def _archive(self,slug,query,session,token):
        import forge_source_archive as archives
        svc=self.server
        if not auth.good_slug(slug):raise FileNotFoundError()
        args=arguments(query,2)
        if set(args)!={"branch","oid"}:raise ValueError()
        branch,oid=args["branch"],args["oid"]
        if not git.forge_refs.good_branch(branch) or not re.fullmatch(r"[0-9a-f]{40}",oid) or oid=="0"*40:raise ValueError()
        if not svc.archives.acquire(False):raise Busy()
        try:
            # Build under a guard. Do not retain repository locks while a browser downloads.
            try:
                with svc.transaction(slug,session[0],session_token=token):
                    import forge_large_mode
                    if forge_large_mode.mode(git.repo_path(svc.root,slug)):
                        return self.page("error",session,status=409,message="Для этого репозитория скачайте файлы командой git clone.")
                    prepared=archives.build(svc.root,slug,branch,oid)
            except archives.ArchiveLimit:return self.page("error",session,status=413,message="Эта версия слишком велика для ZIP. Используйте git clone.")
            except archives.ArchiveUnsupported:return self.page("error",session,status=409,message="Не все пути можно безопасно сохранить в ZIP. Используйте git clone.")
            except archives.ArchiveConflict:return self.page("error",session,status=409,message="Ветка изменилась. Обновите страницу и выберите нужную версию.")
            with prepared:
                with svc.transaction(slug,session[0],session_token=token):
                    # Authorize immediately before headers, also require the tip still matches.
                    repo=git._ReadRepository(git.repo_path(svc.root,slug))
                    if repo.refs.get(branch)!=oid:
                        # Drop private prepared bytes before a stale response is observable.
                        prepared.close()
                        return self.page("error",session,status=409,message="Ветка изменилась. Обновите страницу.")
                self.close_connection=True
                try:
                    self.send_response(200)
                    for key,val in (("Content-Type","application/zip"),("Content-Length",str(prepared.size)),
                      ("Content-Disposition",'attachment; filename="'+slug+'-'+oid[:12]+'.zip"'),
                      ("Connection","close"),("X-Accel-Buffering","no"),("Cache-Control","private, no-store"),("Referrer-Policy","same-origin"),
                      ("X-Content-Type-Options","nosniff"),("Cross-Origin-Resource-Policy","same-origin"),
                      ("Content-Security-Policy","default-src 'none'; sandbox")):self.send_header(key,val)
                    self.end_headers()
                    if self.command=="HEAD":return
                    end=time.monotonic()+120
                    while time.monotonic()<end:
                        payload=prepared.file.read(128*1024)
                        if not payload:break
                        self.connection.settimeout(min(10,max(.01,end-time.monotonic())))
                        self.wfile.write(payload)
                except (OSError,ValueError):pass
        finally:svc.archives.release()
    def action(self):
        if len(self.requestline.split())<2 or self.requestline.split()[1]!=self.path or len(self.path)>16384 or not self.path.startswith("/") or self.path.startswith("//") or "#" in self.path:raise ValueError()
        svc=self.server; store=svc.store; path,_,query=self.path.partition("?")
        platform=getattr(svc,"discussions_enabled",False)
        if platform and path.startswith("/repos/") and not query:
            import forge_wake_routes as wakes, forge_agent_http as agent_http
            wm=wakes.ROUTE.fullmatch(self.path)
            if wm:return wakes.serve(self,wm)
            m=agent_http.ROUTE.fullmatch(self.path)
            if m:return agent_http.serve(self,m)
        if self.path in FONTS and self.command in ("GET","HEAD"):
            return self.reply(200,(APP/"ui-fonts"/self.path.rsplit("/",1)[1]).read_bytes(),"font/woff2")
        if self.path=="/assets/forge.css" and self.command in ("GET","HEAD"):
            return self.reply(200,svc.css,"text/css; charset=utf-8")
        if self.path in ("/favicon.ico","/assets/forge-mark.svg") and self.command in ("GET","HEAD"):
            return self.reply(200,ui.FAVICON,"image/svg+xml")
        if svc.lfs is not None:
            import forge_lfs_routes as lfs_routes
            lm=lfs_routes.ROUTE.fullmatch(self.path)
            if lm:return lfs_routes.handle(self,lm)
        if self.command=="PUT":raise FileNotFoundError()
        m=GIT_ROUTE.fullmatch(self.path)
        if m:
            slug,tail=m.groups(); pair=(self.command,tail)
            if pair not in READ_SERVICES|WRITE_SERVICES or not auth.good_slug(slug):raise FileNotFoundError()
            identity=self.basic(slug)
            if identity is None:return self.reply(401,b"Credentials required",challenge=True)
            name,witness=identity
            if store.access(name,slug)=="none":raise FileNotFoundError()
            if not store.git_access(name,witness,slug,pair in WRITE_SERVICES):raise PermissionError()
            import forge_large_mode as large_mode
            write=pair in WRITE_SERVICES
            guard=lambda:svc.transaction(slug,name,write,witness=witness)
            def reauth():
                if not store.git_access(name,witness,slug,write): raise PermissionError()
                return True
            if write:
                reauth.publication_guard=lambda: store.git_publication_guard(name,witness,slug)
            with guard():
                path=git.repo_path(svc.root,slug);large=large_mode.mode(path)
            if large:
                if not svc.stream_enabled:return self.reply(503,b"Stream pilot disabled; repository retained")
                if not svc.large_tags_enabled and tag_profile.tags_enabled(path):return self.reply(503,b"Large tag profile is disabled; repository retained")
                if not svc.history_enabled and history.is_extended(path):return self.reply(503,b"Extended history is disabled; repository retained")
                import forge_large_http as stream
                return stream.serve(self,path,tail,guard=guard,reauthorize=reauth,slots=svc.stream_slots)
            return git.serve_git(self,svc.root,slug,tail,guard=guard,enable_named_branches=True,allow_stream_chunked=svc.stream_enabled)
        token=self.cookie(); session=store.session(token) if token else None
        if svc.repo_search is not None:
            import forge_repo_search_routes as repository_search
            search_match=repository_search.ROUTE.fullmatch(path)
            if search_match:return repository_search.serve(self,search_match[1],arguments(query,2),session,token)
        if path=="/locale" and not query and self.command=="POST" and getattr(svc,"ui_i18n_enabled",False) is True:
            return i18n.preference_action(self,session=session,session_token=token)
        if platform and not query:
            import forge_wake_ui
            wm=forge_wake_ui.ROUTE.fullmatch(path)
            if wm:return forge_wake_ui.serve(self,wm[1],wm[2],session,token)
            import forge_agent_identity_routes as identity_routes
            m=identity_routes.ROUTE.fullmatch(path)
            if m:return identity_routes.serve(self,m[1],m[2],session,token)
        if platform:
            import forge_webhook_routes as hooks
            if hooks.available(svc):
                m=hooks.ROUTE.fullmatch(path)
                if self.command in ("GET","HEAD") and m:return hooks.get(self,m,arguments(query,1),session,token)
                if self.command=="POST" and not query and path in hooks.MUTATIONS:
                    if not session:raise PermissionError()
                    return hooks.post(self,path,self.form(),session,token)
        if self.command in ("GET","HEAD"):
            if path=="/":
                if not session:return self.page("login")
                args=arguments(query,1)
                if set(args)-{"q"}:raise ValueError()
                q=args.get("q","").strip()
                if len(q)>64 or any(ord(c)<32 or ord(c)==127 for c in q):raise ValueError()
                visible=store.visible(session[0])
                return self.page("repos",session,repos=[slug for slug in visible if q.lower() in slug],q=q,
                                 repo_count=len(visible),workspace_repos=visible[:10])
            if path=="/login" and not query:
                return self.redirect("/") if session else self.page("login")
            if not session:raise PermissionError()
            dl=LARGE_DOWNLOAD_ROUTE.fullmatch(path)
            if dl:
                import forge_large_download_routes as downloads
                if len(query)>12736 or not query.isascii() or re.search(r"%(?![0-9a-fA-F]{2})",query):raise ValueError()
                return downloads.serve(self,"raw" if dl[2]=="raw" else "zip",dl[1],arguments(query,3),session,token)
            ar=ARCHIVE_ROUTE.fullmatch(path)
            if ar:return self._archive(ar[1],query,session,token)
            history_match = FILE_HISTORY_ROUTE.fullmatch(path)
            if history_match and self.command == "GET":
                return self._file_history(history_match[1], query, session, token)
            lb=LARGE_BROWSE_ROUTE.fullmatch(path)
            if lb:
                import forge_large_browse_routes as browse_routes
                # Reject malformed percent encoding before interpreting UTF-8 components.
                if len(query)>12736 or not query.isascii() or re.search(r"%(?![0-9a-fA-F]{2})",query):raise ValueError()
                return browse_routes.get(self,lb[1],arguments(query,6),session,token)
            tg=LARGE_TAGS_ROUTE.fullmatch(path)
            if tg and not query:return tag_routes.get(self,tg[1],session,token)
            if discussion_routes.available(svc):
                discussion_match=discussion_routes.ROUTE.fullmatch(path)
                if discussion_match:
                    options = arguments(query, 2) if discussion_match[2] else list_arguments(query, 4)
                    return discussion_routes.get(self, discussion_match, options, session, token)
            iss=issues.ROUTE.fullmatch(path)
            if iss:
                options = arguments(query, 1) if iss[2] else list_arguments(query, 3)
                return issues.get(self, iss, options, session, token)
            sm=REPO_SETTINGS.fullmatch(path)
            if sm and not query:
                slug=sm[1]
                if not auth.good_slug(slug):raise FileNotFoundError()
                with svc.transaction(slug,session[0],session_token=token):
                    if store.access(session[0],slug)!="owner":raise PermissionError()
                    import forge_large_mode as large_mode
                    path=git.repo_path(svc.root,slug);active=large_mode.mode(path)
                    kw=dict(slug=slug,permission="owner",grants=store.grants(slug),users=store.users(),
                            large_pr_enabled=active and pulls.large_available(svc,path),large_history_available=svc.history_enabled,import_512_enabled=svc.import_512_enabled,large_history_extended=active and history.is_extended(path),
                            large_mode_enabled=active,large_downloads_enabled=svc.stream_enabled,large_thin_enabled=svc.thin_enabled,large_branches_enabled=svc.branch_enabled,large_delta_enabled=svc.delta_enabled,large_mode_eligible=svc.stream_enabled and not active and large_mode.can_activate(path))
                if active:kw.update(tag_routes.flags(svc,path))
                return self.page("repo_settings",session,**kw)
            pr=pulls.ROUTE.fullmatch(path)
            if pr:
                options = arguments(query, 1) if pr[2] else list_arguments(query, 3)
                return pulls.get(self, pr, options, session, token)
            m=REPO_ROUTE.fullmatch(path)
            if m:
                slug=m[1]; query=arguments(query,3)
                if set(query)-{"branch","path","expected_tip"} or not auth.good_slug(slug):raise ValueError()
                if "expected_tip" in query and (svc.repo_search is None or not re.fullmatch(r"[0-9a-f]{40}",query["expected_tip"]) or query["expected_tip"]=="0"*40):raise ValueError()
                with svc.transaction(slug,session[0],session_token=token):
                    import forge_large_mode as large_mode
                    repo=git.repo_path(svc.root,slug)
                    streaming=large_mode.mode(repo)
                    if streaming:
                        if "expected_tip" in query:raise ValueError()
                        if not svc.stream_enabled:return self.page("error",session,status=503,message="Потоковый пилот сейчас выключен. Данные репозитория сохранены.")
                        if query.get("path") or (query.get("branch","main")!="main" and not svc.branch_enabled):raise FileNotFoundError()
                    else:
                        from forge_repo_search import SearchStale
                        try:snap=git.snapshot(svc.root,slug,query.get("branch",""),query.get("path",""),expected_tip=query.get("expected_tip"))
                        except SearchStale:return self.page("error",session,status=409,message="Ветка изменилась. Откройте поиск заново.")
                        readme=pulls.cmp.branch_readme(svc.root,slug,snap["branch"]) if not snap["path"] and snap["branches"] else None
                        tags=sorted(git.forge_tags.snapshot(git._ReadRepository(git.repo_path(svc.root,slug))).items())
                if streaming:
                    # No nested per-repo lock. The route itself rechecks access, active
                    # marker and current commit under its own guarded snapshot.
                    import forge_large_browse_routes as browse_routes
                    return browse_routes.landing(self,slug,session,token,branch=query.get("branch","main"))
                kw={"source_archive":True,"lfs_enabled":svc.lfs is not None,"tags":tags,"permission":store.access(session[0],slug),"named_branches":True,"readme":readme,"clone_url":svc.origin+"/git/"+slug+".git"}
                return self.page("repo",session,slug=slug,snap=snap,**kw)
            if path=="/tokens" and not query:
                return self.page("tokens",session,repos=store.visible(session[0]),writable_repos=store.writable(session[0]),tokens=store.list_pats(session[0]))
            if path=="/settings" and not query:
                if session[1]!="owner":raise PermissionError()
                return self.page("settings",session,users=store.users())
            raise FileNotFoundError()
        discussion_actions=discussion_routes.MUTATIONS if discussion_routes.available(svc) else frozenset()
        if self.command!="POST" or query or path not in ({"/login","/logout","/users","/roles","/repos","/access","/stream/enable","/tokens/issue","/tokens/revoke","/branches","/large/branches","/large/history/enable","/large/tags/enable"}|pulls.MUTATIONS|issues.MUTATIONS|discussion_actions|preview.ACTIONS):raise FileNotFoundError()
        # PR fields may be percent-encoded UTF-8 (up to 3 wire octets per byte).
        data=self.form(16384 if path in (pulls.MUTATIONS|issues.MUTATIONS|discussion_actions|preview.ACTIONS) else 8192)
        if path=="/login":
            result=svc.brake.run(data.get("username",""),lambda:store.login(data.get("username",""),data.get("password","")))
            if not result:return self.page("login",status=401,message="Не удалось войти. Проверьте имя и пароль.")
            if session:store.logout(token)
            return self.redirect("/",result[0])
        session=store.session(token) if token else None  # validate after the bounded form read
        if not session or not hmac.compare_digest(session[2].encode(),data.get("csrf","").encode()):raise PermissionError()
        if path=="/logout":store.logout(token);return self.redirect("/","")
        name=session[0]
        if path in preview.ACTIONS:return preview.post(self,path,data,session,token)
        if path in discussion_actions:return discussion_routes.post(self,path,data,session,token)
        if path in issues.MUTATIONS:return issues.post(self,path,data,session,token)
        if path in pulls.MUTATIONS:return pulls.post(self,path,data,session,token)
        if path=="/tokens/issue":
            days=data.get("days","")
            if not re.fullmatch(r"[1-9][0-9]?",days):raise ValueError()
            _,raw=store.issue_pat(name,data.get("slug",""),data.get("scope",""),int(days),data.get("label",""),actor=(token,session[2]))
            return self.page("tokens",session,repos=store.visible(name),writable_repos=store.writable(name),tokens=store.list_pats(name),issued=raw)
        if path=="/tokens/revoke":
            tid=data.get("id","")
            store.revoke_pat(name,tid,actor=(token,session[2]))
            return self.redirect("/tokens")
        if path=="/large/branches":
            import forge_large_browse_routes as large_routes
            return large_routes.create(self,data,session,token)
        if path=="/branches":
            slug=data.get("slug","");new=data.get("new","");source=data.get("source","")
            if not auth.good_slug(slug):raise ValueError()
            with svc.transaction(slug,name,write=True,session_token=token):
                import forge_large_mode
                if forge_large_mode.mode(git.repo_path(svc.root,slug)):
                    return self.page("error",session,status=409,message="Потоковый пилот поддерживает только main.")
                try:git.from_branch(svc.root,slug,new,source)
                except FileExistsError:return self.page("error",session,status=409,message="Ветка с таким именем уже есть.")
            return self.redirect("/r/"+slug+"?branch="+new.replace("/","%2F"))
        if session[1]!="owner":raise PermissionError()
        if path=="/large/tags/enable":return tag_routes.enable(self,data,session,token)
        if path=="/large/history/enable":
            if not svc.history_enabled:raise FileNotFoundError()
            if set(data)!={"slug","csrf","confirm"} or data["confirm"]!="extended" or not auth.good_slug(data["slug"]):raise ValueError()
            slug=data["slug"]
            with svc.transaction(slug,name,write=True,session_token=token):
                @contextmanager
                def publication_guard():
                    with store._connection(write=True) as db:
                        auth._check_actor(db,(token,data["csrf"]),owner=True,username=name)
                        if auth._access(db,name,slug)!="owner":raise auth.ActorDenied("Owner required")
                        yield
                with publication_guard():pass
                repo=git.repo_path(svc.root,slug)
                if not svc.large_tags_enabled and tag_profile.tags_enabled(repo):return self.page("error",session,status=503,message="Репозиторий с тегами приостановлен. Конфигурация не изменена.")
                try:history.enable(repo,publication_guard=publication_guard)
                except history.PublicationUncertain:return self.page("error",session,status=503,message="Не удалось подтвердить сохранение конфигурации. Проверьте профиль в настройках.")
                except history.ProfileError:return self.page("error",session,status=409,message="Профиль не изменён. Проверьте режим Large Git и состояние репозитория.")
            return self.redirect("/r/"+slug+"/settings")
        if path=="/stream/enable":
            if not svc.stream_enabled:raise FileNotFoundError()
            if set(data)!={"slug","csrf"} or not auth.good_slug(data["slug"]):raise ValueError()
            import forge_large_mode as large_mode
            slug=data["slug"]
            with svc.transaction(slug,name,write=True,session_token=token):
                if store.access(name,slug)!="owner":raise PermissionError()
                try:large_mode.activate(git.repo_path(svc.root,slug))
                except large_mode.LargeModeDurabilityError:return self.page("error",session,status=503,message="Не удалось подтвердить устойчивое сохранение режима. Проверьте конфигурацию; не повторяйте активацию вслепую.")
                except large_mode.LargeModeError:return self.page("error",session,status=409,message="Пилот можно включить только на пустом репозитории без существующих объектов.")
            return self.redirect("/r/"+slug)
        if path=="/access":
            slug=data.get("slug","")
            if not auth.good_slug(slug):raise ValueError()
            with svc.io:store.grant(slug,data.get("username",""),data.get("level",""),actor=(token,session[2]))
            return self.redirect("/r/"+slug+"/settings")
        if path=="/repos":
            slug=data.get("slug","")
            if not auth.good_slug(slug):raise ValueError()
            with svc.io:
                known=store.repos()
                if len(known)>=REPO_CAP or slug in known:return self.page("error",session,status=409,message="Не удалось создать репозиторий: имя занято или достигнут лимит.")
                catalogue.create(svc.root,store,slug)
            return self.redirect("/r/"+slug)
        user=data.get("username",""); role=data.get("role","")
        if role not in ("writer","reader"):raise ValueError()
        with svc.io:
            if path=="/users":store.add_user(user,data.get("password",""),role,actor=(token,session[2]))
            else:store.set_role(user,role,actor=(token,session[2]))
        self.redirect("/settings")
    def dispatch(self):
        with i18n.request(self.headers,active=getattr(self.server,"ui_i18n_enabled",False),
                          default=getattr(self.server,"ui_default_locale","ru"),path=self.path):
            return self._dispatch_localized()
    def _dispatch_localized(self):
        try:self.action()
        except (Busy,auth.AuthBusy):self.reply(429,b"Try again later",extra=[("Retry-After","30")])
        except (pulls.prs.MergeUncertain,pulls.cmp.PublicationUncertain):self.page("error",status=409,message="Не удалось подтвердить слияние. Проверьте ветку; не повторяйте слияние вслепую.")
        except issues.forge_issues.IssueConflict:self.page("error",status=409,message="Не удалось обновить задачу: её состояние изменилось или достигнут лимит.")
        except (pulls.prs.PRConflict,pulls.cmp.Conflict):self.page("error",status=409,message="Запрос не выполнен: состояние запроса или веток изменилось, ветки разошлись либо достигнут лимит. Откройте запрос заново.")
        except PermissionError:self.page("error",status=403,message="Доступ запрещён.")
        except FileNotFoundError:self.page("error",status=404,message="Страница не найдена.")
        except mention_engine.MentionConflict:self.page("error",status=409,message="Ответ не отправлен: выбранный агент не может получить сигнал.")
        except mention_engine.events.EventLimit:self.page("error",status=409,message="Изменение не сохранено: очередь событий заполнена.")
        except (ValueError,TypeError):self.page("error",status=400,message="Проверьте введённые данные.")
        except (BrokenPipeError,ConnectionResetError,TimeoutError):pass
        except Exception:self.page("error",status=503,message="Сервис временно недоступен.")
    do_GET=do_POST=do_HEAD=do_PUT=dispatch

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--root",type=Path,default=Path("/forge"))
    parser.add_argument("--port",type=int,default=8083)
    parser.add_argument("--lfs-root",type=Path)
    parser.add_argument("--stream-large",action="store_true")
    parser.add_argument("--branch-large",action="store_true")
    parser.add_argument("--thin-large",action="store_true")
    parser.add_argument("--fetch-large",action="store_true")
    parser.add_argument("--agent-platform",action="store_true")
    parser.add_argument("--machine-pr-merge",action="store_true")
    parser.add_argument("--repo-search",action="store_true")
    parser.add_argument("--agent-mentions",action="store_true")
    parser.add_argument("--ui-i18n",action="store_true")
    parser.add_argument("--ui-default-locale",choices=i18n.LANGUAGES,default="ru")
    parser.add_argument("--runner026",action="store_true")
    parser.add_argument("--import-large",action="store_true")
    parser.add_argument("--large-tags",action="store_true")
    parser.add_argument("--history-large",action="store_true")
    parser.add_argument("--large-pr",action="store_true")
    parser.add_argument("--delta-large",action="store_true")
    args=parser.parse_args()
    os.umask(0o077)
    lfs=None
    if args.lfs_root:
        import forge_lfs_store
        lfs=forge_lfs_store.LFSStore(args.lfs_root)
    if args.machine_pr_merge and not args.agent_platform:parser.error("Machine PR merge requires the agent platform")
    with make_server(args.root,("127.0.0.1",args.port),"https://"+private_boot.HOST,lfs=lfs,stream_enabled=args.stream_large,delta_enabled=args.delta_large,branch_enabled=args.branch_large,thin_enabled=args.thin_large,history_enabled=args.history_large,large_pr_enabled=args.large_pr,large_tags_enabled=args.large_tags,import_512_enabled=args.import_large,fetch_024_enabled=args.fetch_large,discussions_enabled=args.agent_platform,repo_search_enabled=args.repo_search,mentions_enabled=args.agent_mentions,ui_i18n_enabled=args.ui_i18n,ui_default_locale=args.ui_default_locale) as server:
        server.machine_merges_enabled=args.machine_pr_merge
        controller=None
        if args.runner026:
            if not args.agent_platform:raise ValueError("runner needs explicit agent platform")
            import forge_wake_proof26 as proof,pilot as runtime
            credential_path=Path("/run/rv-wake/instance.id")
            if not (runtime.exact_mount(credential_path,readonly=True) or
                    (runtime.exact_mount(credential_path.parent,readonly=True) and runtime.no_submounts(credential_path.parent))):
                raise ValueError("runner instance must be operator-mounted read-only")
            proof.attach_file(server,credential_path)
        if args.agent_platform:
            import forge_webhook_routes
            controller=forge_webhook_routes.configure_from_env(server,os.environ)
        try:server.serve_forever()
        finally:
            if controller is not None:controller.close()
if __name__=="__main__":main()
