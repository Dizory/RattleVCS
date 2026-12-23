"""One repository/permission service shared by HTTP, official SDK fixture and stdio client."""
import forge_auth
from forge_agent_identity import authenticate, authenticate_transport
from forge_discussions import DiscussionStore,DiscussionConflict,MachineCredentials

class Denied(Exception): pass
class Unavailable(Exception): pass
class BadRequest(Exception): pass
class Stale(BadRequest): pass
class Conflict(BadRequest): pass

OP_SCOPES = {
    "repo_info": "repo.read", "repo_branches": "repo.read", "repo_browse": "repo.read",
    "repo_search": "repo.read",
    "mention_targets": "repo.read",
    "discussion_list": "discussion.read", "discussion_get": "discussion.read",
    "discussion_create": "discussion.write", "discussion_reply": "discussion.write",
    "discussion_answer": "discussion.write",
    "issue_list": "issue.read", "issue_get": "issue.read",
    "issue_create": "issue.write", "issue_comment": "issue.write", "issue_close": "issue.write",
    "issue_reopen": "issue.write",
    "pr_list": "pr.read", "pr_get": "pr.read",
    "pr_open": "pr.write", "pr_comment": "pr.write", "pr_close": "pr.write", "pr_merge": "pr.merge",
    "wake_claim": "wake.consume", "wake_status": "wake.consume", "wake_finish": "wake.consume",
}


class Domain:
    def __init__(self,store,slug,server=None):
        if not forge_auth.good_slug(slug): raise ValueError("invalid configured repository")
        self.store,self.slug,self.discussions,self.server=store,slug,DiscussionStore(store),server
    def principal(self,token,audience,*,scope=None):
        """Transport identity by default; an explicit scope for action checks."""
        with self.store._connection(snapshot=True) as conn:
            if scope is None:
                return authenticate_transport(conn,token,audience=audience,slug=self.slug)
            return authenticate(conn,token,audience=audience,slug=self.slug,scope=scope)
    def call(self,op,token,audience,**data):
        if not isinstance(op,str) or op not in OP_SCOPES:
            raise BadRequest("unsupported action")
        # No transport may turn an authenticated identity into a grant.
        # The operation-specific store/publisher likewise rechecks inside its
        # own transaction; this early check is never used as a stale witness.
        principal=self.principal(token,audience,scope=OP_SCOPES[op])
        if principal is None:raise Denied("forbidden")
        subject=MachineCredentials(token,audience,wake_job_id=data.pop("wake_job_id",None),wake_lease_token=data.pop("wake_lease_token",None))
        if op=="repo_info":
            return {"slug":self.slug,"visibility":"private","actor":principal.author}
        if op=="repo_search":
            from forge_repo_search_routes import search_agent
            return search_agent(self,token,audience,data)
        if op in ("repo_branches","repo_browse"):
            if self.server is None:raise Unavailable("repository reader unavailable")
            from forge_agent_repo import read_repo
            return read_repo(self,op,token,audience,data)
        if op in ("wake_claim","wake_status","wake_finish"):
            from forge_wake_routes import machine_call
            try:return machine_call(self.store,self.slug,op[5:],token=token,audience=audience,data={**data,"agent_id":principal.credential_id})
            except (ValueError,TypeError):raise BadRequest("invalid or inactive job") from None
        from forge_agent_mentions import available, MentionConflict, agent_choices
        from forge_events import EventLimit
        if "mention_agent" in data and (not available(self.server)
                                        or op not in ("discussion_reply","issue_comment","pr_comment")):
            raise BadRequest("explicit mention unavailable")
        try:
            if op=="mention_targets":return agent_choices(self,token,audience,**data)
            if op=="discussion_list": return self.discussions.list(self.slug,subject,**data)
            if op=="discussion_get": return self.discussions.detail(self.slug,subject=subject,**data)
            if op=="discussion_create": return self.discussions.create_topic(self.slug,actor=subject,**data)
            if op=="discussion_reply": return self.discussions.reply(self.slug,actor=subject,**data)
            if op=="discussion_answer": return self.discussions.set_answer(self.slug,actor=subject,**data)
            if op=="pr_merge":
                if self.server is None or not getattr(self.server,"machine_merges_enabled",False):
                    raise BadRequest("service merge is not enabled")
                from forge_agent_repo import merge_pr
                return merge_pr(self,subject,data)
            if op.startswith(("pr_","issue_")):
                from forge_issues import IssueStore
                from forge_pr import PRStore
                channel,action=op.split("_",1);db=IssueStore(self.store) if channel=="issue" else PRStore(self.store)
                if action=="list":return db.list(self.slug,subject,**data)
                if action=="get":return db.detail(self.slug,session_token=subject,**data)
                if action=="comment":return db.comment(self.slug,actor=subject,**data)
                if action=="close":return db.close(self.slug,actor=subject,**data)
                if channel=="issue" and action=="reopen":return db.reopen(self.slug,actor=subject,**data)
                if channel=="issue" and action=="create":return db.create(self.slug,actor=subject,**data)
                if channel=="pr" and action=="open":
                    if not self.server:raise Unavailable("repository reader unavailable")
                    from forge_agent_repo import open_pr
                    return open_pr(self,subject,data)
            raise BadRequest("unsupported action")
        except (MentionConflict,EventLimit):raise Conflict("notification unavailable; comment not saved") from None
        except (FileNotFoundError,PermissionError) as exc: raise Denied("not found or not permitted") from None
        except DiscussionConflict: raise BadRequest("discussion state does not permit the action") from None
        except (ValueError,TypeError): raise BadRequest("invalid parameters") from None

