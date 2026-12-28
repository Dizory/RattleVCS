"""Private per-repository Issue endpoints, with bounded query and post payloads."""
import re
import forge_auth as auth
import forge_thread
import forge_issues
from forge_pull_routes import positive

ROUTE=re.compile(r"/r/([a-z0-9][a-z0-9-]{0,62})/issues(?:/([1-9][0-9]{0,8}))?")
MUTATIONS={"/issues/create","/issues/comment","/issues/close","/issues/reopen","/issues/edit","/issues/task"}

def get(handler,match,query,session,token):
    svc=handler.server;slug,number=match.groups()
    if not auth.good_slug(slug):raise FileNotFoundError()
    if number:
        offset, quoted = forge_thread.page_cursor(query, positive)
    else:
        if set(query) - {"before", "q", "sort"}:
            raise ValueError("Invalid page")
        offset = positive(query["before"]) if "before" in query else None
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
            if issue["status"] == "open" and forge_issues.can_edit(issue, session[0], out["permission"]):
                out["issue_revision"] = forge_issues.revision(issue)
            from forge_agent_mentions import context as mention_context
            can_reply = issue["status"] == "open"
            out["quote"] = forge_thread.from_thread(issue["comments"], quoted, enabled=can_reply)
            out.update(mention_context(svc,slug,"issue",issue["number"],token,issue["comments"],
                                       open_for_replies=can_reply))
        else:
            page=svc.issues.browser_list(slug,token,before=offset,q=query.get("q",""),sort=query.get("sort",""))
            out.update(issues=page["items"],next_before=page["next_before"],counts=page["counts"],
                       list_search=page["list_search"]);view="issues"
    return handler.page(view,session,**out)

def post(handler,path,data,session,token):
    svc=handler.server;slug=data.get("slug","")
    if not auth.good_slug(slug):raise FileNotFoundError()
    actor = (token, session[2])
    number = None if path == "/issues/create" else positive(data.get("id", ""))
    conflict = False
    suffix = ""
    with svc.transaction(slug,session[0],write=path!="/issues/comment",session_token=token):
        if path=="/issues/create":number=svc.issues.create(slug,actor=actor,title=data.get("title",""),body=data.get("description",""))["number"]
        elif path=="/issues/comment":
            from forge_agent_mentions import form_target
            comment = svc.issues.comment(slug, number, data.get("body", ""), actor=actor,
                                        mention_agent=form_target(svc, data.get("mention_agent")))
            suffix = forge_thread.comment_suffix("issues", comment["number"])
        elif path in ("/issues/edit", "/issues/task"):
            editing = path == "/issues/edit"
            required = {"slug", "id", "csrf", "revision"} | ({"title", "description"} if editing else {"task"})
            if set(data) != required:
                raise ValueError("Invalid issue form")
            task = None if editing else positive(data["task"])
            try:
                svc.issues.revise(slug, number, actor=actor, expected=data["revision"], task=task,
                                  title=data.get("title"), body=data.get("description"))
            except forge_issues.IssueChanged:
                conflict = True
            suffix = "#issue-description-title" if editing else f"#issue-task-{task}"
        elif path=="/issues/close":svc.issues.close(slug,number,actor=actor)
        elif path=="/issues/reopen":svc.issues.reopen(slug,number,actor=actor)
    if conflict:
        return handler.page("issue_changed", session, status=409, slug=slug, issue_number=number,
                            draft_title=data.get("title", ""), draft_body=data.get("description", ""))
    return handler.redirect(f"/r/{slug}/issues/{number}{suffix}")
