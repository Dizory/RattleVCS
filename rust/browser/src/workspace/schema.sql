CREATE TABLE ws.instance (binding TEXT PRIMARY KEY NOT NULL) STRICT;
CREATE TABLE ws.projects (
 id INTEGER PRIMARY KEY,
 slug TEXT NOT NULL, name TEXT NOT NULL COLLATE NOCASE,
 creator TEXT NOT NULL, created INTEGER NOT NULL,
 UNIQUE(slug,name)
) STRICT;
CREATE TABLE ws.stages (
 slug TEXT NOT NULL, project INTEGER NOT NULL,
 position INTEGER NOT NULL CHECK(position BETWEEN 1 AND 6),
 title TEXT NOT NULL COLLATE NOCASE,
 PRIMARY KEY(slug,project,position), UNIQUE(slug,project,title)
) STRICT;
CREATE TABLE ws.labels (
 id INTEGER PRIMARY KEY, slug TEXT NOT NULL,
 name TEXT NOT NULL COLLATE NOCASE, color TEXT NOT NULL,
 UNIQUE(slug,name)
) STRICT;
CREATE TABLE ws.milestones (
 id INTEGER PRIMARY KEY, slug TEXT NOT NULL,
 name TEXT NOT NULL COLLATE NOCASE, due TEXT NOT NULL,
 closed INTEGER NOT NULL DEFAULT 0 CHECK(closed IN (0,1)),
 UNIQUE(slug,name)
) STRICT;
CREATE TABLE ws.tickets (
 slug TEXT NOT NULL, issue INTEGER NOT NULL, version INTEGER NOT NULL,
 assignee TEXT NOT NULL, milestone INTEGER NOT NULL,
 priority INTEGER NOT NULL CHECK(priority BETWEEN 0 AND 4),
 changed_by TEXT NOT NULL, changed INTEGER NOT NULL,
 PRIMARY KEY(slug,issue)
) STRICT;
CREATE TABLE ws.tags (
 slug TEXT NOT NULL, issue INTEGER NOT NULL,
 label INTEGER NOT NULL REFERENCES labels(id) ON DELETE CASCADE,
 PRIMARY KEY(slug,issue,label)
) STRICT;
CREATE TABLE ws.cards (
 slug TEXT NOT NULL, project INTEGER NOT NULL, issue INTEGER NOT NULL,
 stage INTEGER NOT NULL CHECK(stage BETWEEN 1 AND 6),
 version INTEGER NOT NULL, changed_by TEXT NOT NULL, changed INTEGER NOT NULL,
 PRIMARY KEY(slug,project,issue),
 FOREIGN KEY(slug,project,stage) REFERENCES stages(slug,project,position)
) STRICT;
CREATE TABLE ws.activity (
 id INTEGER PRIMARY KEY, slug TEXT NOT NULL, kind TEXT NOT NULL, actor TEXT NOT NULL,
 subject TEXT NOT NULL, detail TEXT NOT NULL, stamp INTEGER NOT NULL
) STRICT;
CREATE INDEX ws.repo_activity ON activity(slug,id);
CREATE TABLE ws.watches (
 slug TEXT NOT NULL, user TEXT NOT NULL, mode TEXT NOT NULL CHECK(mode IN ('all','participating','off')),
 PRIMARY KEY(slug,user)
) STRICT;
CREATE TABLE ws.receipts (
 slug TEXT NOT NULL, user TEXT NOT NULL, origin TEXT NOT NULL, seq INTEGER NOT NULL,
 read INTEGER NOT NULL CHECK(read IN (0,1)), saved INTEGER NOT NULL CHECK(saved IN (0,1)),
 PRIMARY KEY(slug,user,origin,seq)
) STRICT;
CREATE TABLE ws.cursors (
 slug TEXT NOT NULL, user TEXT NOT NULL, auth_seq INTEGER NOT NULL,
 local_seq INTEGER NOT NULL, PRIMARY KEY(slug,user)
) STRICT;
CREATE TABLE ws.releases (
 id INTEGER PRIMARY KEY, slug TEXT NOT NULL, tag TEXT NOT NULL,
 title TEXT NOT NULL, notes TEXT NOT NULL, branch TEXT NOT NULL, oid TEXT NOT NULL,
 channel TEXT NOT NULL CHECK(channel IN ('draft','stable','preview')),
 author TEXT NOT NULL, created INTEGER NOT NULL, published INTEGER NOT NULL,
 version INTEGER NOT NULL, UNIQUE(slug,tag)
) STRICT;
CREATE TABLE ws.packages (
 id INTEGER PRIMARY KEY, slug TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
 path TEXT NOT NULL, branch TEXT NOT NULL, oid TEXT NOT NULL, digest TEXT NOT NULL,
 size INTEGER NOT NULL, publisher TEXT NOT NULL, created INTEGER NOT NULL,
 withdrawn INTEGER NOT NULL DEFAULT 0, UNIQUE(slug,name,version)
) STRICT;
CREATE TABLE ws.release_files (
 slug TEXT NOT NULL, release INTEGER NOT NULL REFERENCES releases(id) ON DELETE CASCADE,
 package INTEGER NOT NULL REFERENCES packages(id), PRIMARY KEY(slug,release,package)
) STRICT;
CREATE TABLE ws.workflows (
 id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, name TEXT NOT NULL COLLATE NOCASE,
 script TEXT NOT NULL, trigger_branch TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 author TEXT NOT NULL, updated INTEGER NOT NULL, version INTEGER NOT NULL CHECK(version>0),
 UNIQUE(slug,name)
) STRICT;
CREATE TABLE ws.runs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL,
 workflow INTEGER NOT NULL REFERENCES workflows(id), version INTEGER NOT NULL, name TEXT NOT NULL,
 branch TEXT NOT NULL, oid TEXT NOT NULL, actor TEXT NOT NULL, trigger TEXT NOT NULL,
 started INTEGER NOT NULL, duration_ms INTEGER NOT NULL CHECK(duration_ms>=0),
 status TEXT NOT NULL CHECK(status IN ('success','failure','error')),
 script TEXT NOT NULL, log TEXT NOT NULL
) STRICT;
CREATE INDEX ws.run_target ON runs(slug,workflow,version,oid,id);
CREATE TABLE ws.rules (
 slug TEXT NOT NULL, branch TEXT NOT NULL, version INTEGER NOT NULL,
 approvals INTEGER NOT NULL CHECK(approvals BETWEEN 0 AND 6),
 check_id INTEGER NOT NULL, author TEXT NOT NULL, updated INTEGER NOT NULL,
 PRIMARY KEY(slug,branch)
) STRICT;
CREATE TABLE ws.page_builds (
 id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, title TEXT NOT NULL,
 branch TEXT NOT NULL, oid TEXT NOT NULL, path TEXT NOT NULL, manifest TEXT NOT NULL,
 documents INTEGER NOT NULL, author TEXT NOT NULL, created INTEGER NOT NULL,
 UNIQUE(slug,oid,path,title)
) STRICT;
CREATE TABLE ws.sites (
 slug TEXT PRIMARY KEY NOT NULL, build INTEGER REFERENCES page_builds(id), version INTEGER NOT NULL,
 publisher TEXT NOT NULL, published INTEGER NOT NULL
) STRICT;
CREATE TABLE ws.report_keys (
 slug TEXT PRIMARY KEY NOT NULL, version INTEGER NOT NULL,
 sealed TEXT NOT NULL, author TEXT NOT NULL, changed INTEGER NOT NULL
) STRICT;
CREATE TABLE ws.signatures (
 run INTEGER PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE,
 slug TEXT NOT NULL, version INTEGER NOT NULL, mac TEXT NOT NULL
) STRICT;
CREATE TABLE ws.webhooks (
 id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL,
 name TEXT NOT NULL, url TEXT NOT NULL, events INTEGER NOT NULL,
 sealed TEXT NOT NULL, version INTEGER NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 author TEXT NOT NULL, changed INTEGER NOT NULL, auth_seq INTEGER NOT NULL,
 activity_seq INTEGER NOT NULL, UNIQUE(slug,url)
) STRICT;
CREATE TABLE ws.deliveries (
 id INTEGER PRIMARY KEY AUTOINCREMENT, token TEXT NOT NULL UNIQUE,
 hook INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE, version INTEGER NOT NULL,
 kind TEXT NOT NULL, body TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('waiting','sending','done','failed','cancelled')),
 attempt INTEGER NOT NULL, due INTEGER NOT NULL, status INTEGER NOT NULL, updated INTEGER NOT NULL
) STRICT;
CREATE INDEX ws.hook_history ON deliveries(hook,id);
CREATE INDEX ws.send_at ON deliveries(state,due);
CREATE TABLE ws.environments (
 id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, owner TEXT NOT NULL, name TEXT NOT NULL,
 branch TEXT NOT NULL, oid TEXT NOT NULL, version INTEGER NOT NULL CHECK(version>0),
 running INTEGER NOT NULL CHECK(running IN (0,1)), updated INTEGER NOT NULL,
 source TEXT NOT NULL DEFAULT '', manifest TEXT NOT NULL DEFAULT '',
 script TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '', log TEXT NOT NULL DEFAULT '',
 UNIQUE(slug,owner,name)
) STRICT;
CREATE TABLE ws.changes (
 environment INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
 path TEXT NOT NULL, removed INTEGER NOT NULL CHECK(removed IN (0,1)), body TEXT NOT NULL,
 PRIMARY KEY(environment,path)
) STRICT;
CREATE TABLE ws.repository_archives (
 slug TEXT PRIMARY KEY NOT NULL, archived INTEGER NOT NULL CHECK(archived IN (0,1)),
 version INTEGER NOT NULL CHECK(version>0), actor TEXT NOT NULL, changed INTEGER NOT NULL CHECK(changed>=0)
) STRICT;
CREATE TABLE ws.extensions (
 slug TEXT NOT NULL, app TEXT NOT NULL CHECK(app IN ('labels','board','milestones')),
 author TEXT NOT NULL, version INTEGER NOT NULL CHECK(version>0),
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), permissions INTEGER NOT NULL,
 target INTEGER NOT NULL, keyword TEXT NOT NULL, cursor INTEGER NOT NULL,
 changed INTEGER NOT NULL, applied INTEGER NOT NULL, PRIMARY KEY(slug,app)
) STRICT;
PRAGMA ws.application_id=1381381971;
PRAGMA ws.user_version=1;

-- Delivery rules
CREATE TABLE ws.deployment_targets (
 id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('pages','package')),
 workflow INTEGER NOT NULL REFERENCES workflows(id), version INTEGER NOT NULL CHECK(version>0),
 branch TEXT NOT NULL, path TEXT NOT NULL, title TEXT NOT NULL, preview INTEGER NOT NULL CHECK(preview IN (0,1)),
 author TEXT NOT NULL, updated INTEGER NOT NULL, UNIQUE(slug,kind)
) STRICT;
CREATE TABLE ws.deployments (
 run INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE, slug TEXT NOT NULL, kind TEXT NOT NULL,
 target INTEGER NOT NULL, result TEXT NOT NULL CHECK(result IN ('preview','published','failed')),
 artifact INTEGER NOT NULL, title TEXT NOT NULL, path TEXT NOT NULL, PRIMARY KEY(run,kind)
) STRICT;

-- Dependency catalogue
CREATE TABLE ws.dependency_versions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, tool TEXT NOT NULL CHECK(tool IN ('cargo','npm','pip')),
 name TEXT NOT NULL, target TEXT NOT NULL, author TEXT NOT NULL, updated INTEGER NOT NULL,
 UNIQUE(slug,tool,name)
) STRICT;

-- Agent event feed
CREATE TABLE ws.agent_event_feeds (
 slug TEXT NOT NULL, agent_id TEXT NOT NULL,
 generation INTEGER NOT NULL CHECK(generation BETWEEN 0 AND 2147483647),
 first_sequence INTEGER NOT NULL CHECK(first_sequence BETWEEN 0 AND 32768),
 PRIMARY KEY(slug,agent_id)
) STRICT;

-- Organization catalogue
CREATE TABLE ws.org_organizations (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL COLLATE NOCASE UNIQUE,
 creator TEXT NOT NULL, created INTEGER NOT NULL
) STRICT;
CREATE TABLE ws.org_members (
 org INTEGER NOT NULL REFERENCES org_organizations(id) ON DELETE CASCADE,
 username TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('owner','admin','member')),
 PRIMARY KEY(org,username)
) STRICT;
CREATE TABLE ws.org_repositories (
 org INTEGER NOT NULL REFERENCES org_organizations(id) ON DELETE CASCADE,
 slug TEXT NOT NULL UNIQUE,
 PRIMARY KEY(org,slug)
) STRICT;
CREATE TABLE ws.org_teams (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 org INTEGER NOT NULL REFERENCES org_organizations(id) ON DELETE CASCADE,
 name TEXT NOT NULL COLLATE NOCASE,
 UNIQUE(org,id), UNIQUE(org,name)
) STRICT;
CREATE TABLE ws.org_team_members (
 org INTEGER NOT NULL, team INTEGER NOT NULL, username TEXT NOT NULL,
 PRIMARY KEY(org,team,username),
 FOREIGN KEY(org,team) REFERENCES org_teams(org,id) ON DELETE CASCADE,
 FOREIGN KEY(org,username) REFERENCES org_members(org,username) ON DELETE CASCADE
) STRICT;
CREATE TABLE ws.org_team_grants (
 org INTEGER NOT NULL, team INTEGER NOT NULL, slug TEXT NOT NULL,
 level INTEGER NOT NULL CHECK(level IN (1,2)),
 PRIMARY KEY(org,team,slug),
 FOREIGN KEY(org,team) REFERENCES org_teams(org,id) ON DELETE CASCADE,
 FOREIGN KEY(org,slug) REFERENCES org_repositories(org,slug) ON DELETE CASCADE
) STRICT;
CREATE TABLE ws.org_access (
 org INTEGER NOT NULL REFERENCES org_organizations(id),
 slug TEXT NOT NULL, username TEXT NOT NULL,
 direct INTEGER NOT NULL CHECK(direct BETWEEN 0 AND 2),
 inherited INTEGER NOT NULL CHECK(inherited IN (1,2)),
 PRIMARY KEY(slug,username)
) STRICT;
CREATE INDEX ws.org_access_by_organization ON org_access(org);
