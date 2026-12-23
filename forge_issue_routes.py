"""Private per-repository Issue endpoints, with bounded query and post payloads."""
import re
import forge_auth as auth
import forge_issues
from forge_pull_routes import positive

ROUTE=re.compile(r"/r/([a-z0-9][a-z0-9-]{0,62})/issues(?:/([1-9][0-9]{0,8}))?")
MUTATIONS={"/issues/create","/issues/comment","/issues/close","/issues/reopen"}

def get(handler,match,query,session,token):
    svc=handler.server;slug,number=match.groups()
    if not auth.good_slug(slug):raise FileNotFoundError()
    allowed={"after"} if number else {"before"}
    if set(query)-allowed:raise ValueError("Invalid page")
    offset=positive(next(iter(query.values()))) if query else None
    with svc.transaction(slug,session[0],session_token=token):
        import forge_git,forge_large_mode
        out=dict(slug=slug,permission=svc.store.access(session[0],slug),large_mode_enabled=forge_large_mode.mode(forge_git.repo_path(svc.root,slug)))
        if out["large_mode_enabled"]:
            from forge_pull_routes import large_available
            out["large_pr_enabled"]=large_available(svc,forge_git.repo_path(svc.root,slug))
            if getattr(svc,"large_tags_enabled",False):
                from forge_large_tag_routes import flags
                out.update(flags(svc,forge_git.repo_path(svc.root,slug)))
        if number:
            issue=svc.issues.detail(slug,positive(number),token,after=offset)
            out.update(issue=issue,comments=issue["comments"],next_after=issue["next_after"]);view="issue"
            from forge_agent_mentions import context as mention_context
            out.update(mention_context(svc,slug,"issue",issue["number"],token,issue["comments"],
                                       open_for_replies=issue["status"]=="open"))
        else:
            page=svc.issues.list(slug,token,before=offset)
            out.update(issues=page["items"],next_before=page["next_before"],counts=svc.issues.counts(slug,token));view="issues"
    return handler.page(view,session,**out)

def post(handler,path,data,session,token):
    svc=handler.server;slug=data.get("slug","")
    if not auth.good_slug(slug):raise FileNotFoundError()
    actor=(token,session[2]);number=None if path=="/issues/create" else positive(data.get("id",""))
    with svc.transaction(slug,session[0],write=path!="/issues/comment",session_token=token):
        if path=="/issues/create":number=svc.issues.create(slug,actor=actor,title=data.get("title",""),body=data.get("description",""))["number"]
        elif path=="/issues/comment":
            from forge_agent_mentions import form_target
            svc.issues.comment(slug,number,data.get("body",""),actor=actor,
                               mention_agent=form_target(svc,data.get("mention_agent")))
        elif path=="/issues/close":svc.issues.close(slug,number,actor=actor)
        elif path=="/issues/reopen":svc.issues.reopen(slug,number,actor=actor)
    return handler.redirect("/r/"+slug+"/issues/"+str(number))
