"""One private collaboration actor per operation. Caller owns the existing transaction."""
def read(conn,slug,subject,channel):
    from forge_discussions import MachineCredentials
    from forge_pr import _Missing,_read_access
    if type(subject) is not MachineCredentials:return _read_access(conn,slug,subject)
    from forge_agent_identity import authenticate
    if authenticate(conn,subject.token,audience=subject.audience,slug=slug,scope=channel+".read") is None:raise _Missing("resource unavailable")

def actor(conn,slug,subject,channel,*,write):
    from forge_discussions import MachineCredentials
    from forge_pr import _mutation_actor
    if type(subject) is not MachineCredentials:return _mutation_actor(conn,slug,subject,write=write)
    from forge_agent_identity import authenticate
    from forge_auth import ActorDenied
    p=authenticate(conn,subject.token,audience=subject.audience,slug=slug,scope=channel+".write")
    if p is None:raise ActorDenied("not permitted")
    return p.author

def emit(conn,slug,subject,name,kind,number,reply=None,*,mention_agent=None):
    from forge_discussions import MachineCredentials
    from forge_events import emit as publish,causation_for
    ch=kind.split(".",1)[0];payload={ch:number};proof=None
    if reply is not None:payload["reply"]=reply
    if type(subject) is MachineCredentials and (subject.wake_job_id is not None or subject.wake_lease_token is not None):
        proof=causation_for(conn,slug=slug,agent_id=name[6:],token=subject.token,audience=subject.audience,job_id=subject.wake_job_id,lease_token=subject.wake_lease_token)
    posted=publish(conn,slug=slug,kind=kind,actor=name,entity=f"{ch}:{number}",payload=payload,causation=proof)
    if mention_agent is not None:
        from forge_agent_mentions import publish as mention
        return mention(conn,slug=slug,family=ch,number=number,reply=reply,
                       author=name,target=mention_agent,causation=proof)
    return posted
