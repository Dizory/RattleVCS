"""Owner-activated immutable tags: private web views, never an upload endpoint."""
from contextlib import contextmanager
import time
import forge_auth as auth
import forge_git as git
import forge_history_profile as history
import forge_large_tag_profile as profile


def available(svc,path):
    return bool(getattr(svc,"large_tags_enabled",False) and svc.branch_enabled and svc.stream_enabled
                and (svc.history_enabled or not history.is_extended(path)))


def flags(svc,path):
    active = profile.tags_enabled(path) is True
    capable = available(svc,path)
    return dict(large_tags_active=active,large_tags_available=capable,large_tags_enabled=capable and active)


def get(handler,slug,session,token):
    from forge_large_browse_routes import _live,_repository
    from forge_large_tags import ref_inventory
    from forge_large_graph import GraphError
    if not auth.good_slug(slug):raise FileNotFoundError()
    name=session[0];svc=handler.server
    with svc.transaction(slug,name,session_token=token):
        _live(svc,slug,name,token)
        repo=_repository(svc,slug)
        gates=flags(svc,repo)
        if not gates['large_tags_enabled']:raise FileNotFoundError()
        if not svc.stream_slots.acquire(False):return handler.reply(429,b'Busy',extra=[('Retry-After','30')])
        try:
            refs,tags=ref_inventory(repo,deadline=time.monotonic()+15)
            items=sorted(tags.items());branches=sorted(refs)
        except (GraphError,OSError):
            live,_=_live(svc,slug,name,token)
            return handler.page("error",live,status=503,message="Не удалось проверить теги репозитория. Попробуйте позже.")
        finally:svc.stream_slots.release()
        live,permission=_live(svc,slug,name,token)
    return handler.page('large_tags',live,slug=slug,permission=permission,tags=[{'name':n,'oid':v} for n,v in items],
                        branches=branches,large_mode_enabled=True,large_pr_enabled=bool(svc.large_pr_enabled),clone_url=svc.origin+'/git/'+slug+'.git',**gates)


def enable(handler,data,session,token):
    svc=handler.server;name=session[0]
    if not getattr(svc,'large_tags_enabled',False):raise FileNotFoundError()
    if session[1]!='owner':raise PermissionError()
    if set(data)!={'slug','csrf','confirm'} or data['confirm']!='tags' or not auth.good_slug(data['slug']):raise ValueError()
    slug=data['slug'];repo=git.repo_path(svc.root,slug)
    with svc.transaction(slug,name,write=True,session_token=token):
        @contextmanager
        def publication_guard():
            with svc.store._connection(write=True) as db:
                auth._check_actor(db,(token,data['csrf']),owner=True,username=name)
                if auth._access(db,name,slug)!='owner':raise auth.ActorDenied('Owner required')
                yield
        with publication_guard():pass
        if not available(svc,repo):return handler.page('error',session,status=503,message='Профиль репозитория не доступен с текущими настройками сервера.')
        if not svc.stream_slots.acquire(False):return handler.reply(429,b'Busy',extra=[('Retry-After','30')])
        try:
            try:profile.enable(repo,publication_guard=publication_guard)
            except profile.PublicationUncertain:return handler.page('error',session,status=503,message='Состояние не подтверждено. Проверьте настройки перед повторной попыткой.')
            except profile.TagProfileError:return handler.page('error',session,status=409,message='Не удалось включить теги. Проверьте режим Large Git и состояние репозитория.')
        finally:svc.stream_slots.release()
    return handler.redirect('/r/'+slug+'/settings')
