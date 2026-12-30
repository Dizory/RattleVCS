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
PRAGMA ws.application_id=1381381971;
PRAGMA ws.user_version=1;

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
