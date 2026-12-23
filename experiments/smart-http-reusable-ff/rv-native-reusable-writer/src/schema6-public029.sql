
BEGIN IMMEDIATE;
PRAGMA application_id = 1381385799;
PRAGMA user_version = 6;

CREATE TABLE users (
    username TEXT PRIMARY KEY NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('owner', 'writer', 'reader')),
    salt BLOB NOT NULL CHECK (length(salt) = 16),
    password_digest BLOB NOT NULL CHECK (length(password_digest) = 32),
    session_revision INTEGER NOT NULL DEFAULT 0 CHECK (session_revision >= 0)
);
CREATE TABLE sessions (
    id INTEGER PRIMARY KEY,
    digest BLOB NOT NULL UNIQUE CHECK (length(digest) = 32),
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    session_revision INTEGER NOT NULL,
    csrf TEXT NOT NULL CHECK (length(csrf) = 43),
    expires_at INTEGER NOT NULL
);
CREATE INDEX sessions_user_idx ON sessions(username, id);
CREATE INDEX sessions_expiry_idx ON sessions(expires_at);
CREATE TABLE repositories (slug TEXT PRIMARY KEY NOT NULL);

CREATE TABLE repo_grants (
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE CASCADE,
        username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
        level TEXT NOT NULL CHECK (level IN ('viewer', 'contributor')),
        PRIMARY KEY (slug, username)
    );
CREATE INDEX repo_grants_user_idx ON repo_grants(username, slug);
CREATE TABLE personal_tokens (
        id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 22),
        username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE CASCADE,
        digest BLOB NOT NULL UNIQUE CHECK (length(digest) = 32),
        scope TEXT NOT NULL CHECK (scope IN ('read', 'write')),
        label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 80),
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL CHECK (expires_at > created_at)
    );
CREATE INDEX personal_tokens_user_repo_idx ON personal_tokens(username, slug);
CREATE INDEX personal_tokens_expiry_idx ON personal_tokens(expires_at);
CREATE TABLE pull_requests (
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE CASCADE,
        number INTEGER NOT NULL CHECK (number > 0),
        title TEXT NOT NULL CHECK (length(title) <= 120 AND length(CAST(title AS BLOB)) BETWEEN 1 AND 240),
        body TEXT NOT NULL CHECK (length(body) <= 1000 AND length(CAST(body AS BLOB)) <= 4096),
        author TEXT NOT NULL,
        source TEXT NOT NULL,
        target TEXT NOT NULL,
        source_oid TEXT NOT NULL CHECK (length(source_oid) = 40),
        target_oid TEXT NOT NULL CHECK (length(target_oid) = 40),
        status TEXT NOT NULL CHECK (status IN ('open', 'closed', 'merged')),
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        merged_oid TEXT,
        merged_by TEXT,
        closed_by TEXT,
        PRIMARY KEY (slug, number),
        CHECK (source <> target AND source_oid <> target_oid),
        CHECK ((status = 'open' AND merged_oid IS NULL AND merged_by IS NULL AND closed_by IS NULL)
            OR (status = 'closed' AND merged_oid IS NULL AND merged_by IS NULL AND closed_by IS NOT NULL)
            OR (status = 'merged' AND merged_oid IS NOT NULL AND length(merged_oid) = 40
                AND merged_oid NOT GLOB '*[^0-9a-f]*'
                AND merged_oid <> '0000000000000000000000000000000000000000'
                AND merged_oid <> target_oid
                AND merged_by IS NOT NULL AND closed_by IS NULL))
    );
CREATE UNIQUE INDEX pull_requests_one_open_pair
       ON pull_requests(slug,source,target) WHERE status = 'open';
CREATE TABLE pull_request_comments (
        slug TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        number INTEGER NOT NULL CHECK (number > 0),
        author TEXT NOT NULL,
        body TEXT NOT NULL CHECK (length(body) <= 1000 AND length(CAST(body AS BLOB)) BETWEEN 1 AND 2048),
        created_at INTEGER NOT NULL,
        PRIMARY KEY (slug, pr_number, number),
        FOREIGN KEY (slug, pr_number) REFERENCES pull_requests(slug, number) ON DELETE CASCADE
    );
CREATE TABLE pull_request_merges (
        slug TEXT NOT NULL,
        pr_number INTEGER NOT NULL,
        target TEXT NOT NULL,
        attempt TEXT NOT NULL CHECK (length(attempt) = 22),
        actor_name TEXT NOT NULL,
        started_at INTEGER NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('pending', 'blocked')),
        device TEXT,
        inode TEXT,
        result_oid TEXT CHECK (result_oid IS NULL OR (
            length(result_oid) = 40 AND result_oid NOT GLOB '*[^0-9a-f]*'
            AND result_oid <> '0000000000000000000000000000000000000000'
        )),
        PRIMARY KEY (slug, pr_number),
        FOREIGN KEY (slug, pr_number) REFERENCES pull_requests(slug, number) ON DELETE CASCADE,
        CHECK ((device IS NULL) = (inode IS NULL) AND (device IS NULL) = (result_oid IS NULL))
    );
CREATE UNIQUE INDEX pull_request_merges_one_pending_target
       ON pull_request_merges(slug,target) WHERE state = 'pending';
CREATE TABLE issues (
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE CASCADE,
        number INTEGER NOT NULL CHECK (number > 0),
        title TEXT NOT NULL CHECK (length(title) <= 120 AND length(CAST(title AS BLOB)) BETWEEN 1 AND 240),
        body TEXT NOT NULL CHECK (length(body) <= 1000 AND length(CAST(body AS BLOB)) <= 4096),
        author TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('open', 'closed')),
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        closed_by TEXT,
        closed_at INTEGER,
        PRIMARY KEY (slug, number),
        CHECK ((status = 'open' AND closed_by IS NULL AND closed_at IS NULL)
            OR (status = 'closed' AND closed_by IS NOT NULL AND closed_at IS NOT NULL))
    );
CREATE TABLE issue_comments (
        slug TEXT NOT NULL,
        issue_number INTEGER NOT NULL,
        number INTEGER NOT NULL CHECK (number > 0),
        author TEXT NOT NULL,
        body TEXT NOT NULL CHECK (length(body) <= 1000 AND length(CAST(body AS BLOB)) BETWEEN 1 AND 2048),
        created_at INTEGER NOT NULL,
        PRIMARY KEY (slug, issue_number, number),
        FOREIGN KEY (slug,issue_number) REFERENCES issues(slug,number) ON DELETE CASCADE
    );
CREATE TABLE agent_credentials (
        id TEXT PRIMARY KEY NOT NULL CHECK (length(id) = 22 AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE CASCADE,
        audience TEXT NOT NULL CHECK (audience IN ('forge-api', 'forge-mcp')),
        digest BLOB NOT NULL UNIQUE CHECK (typeof(digest) = 'blob' AND length(digest) = 32),
        scope_mask INTEGER NOT NULL CHECK (typeof(scope_mask) = 'integer' AND scope_mask BETWEEN 1 AND 1023),
        label TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 80 AND length(CAST(label AS BLOB)) <= 160),
        issuer TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
        issuer_revision INTEGER NOT NULL CHECK (typeof(issuer_revision) = 'integer' AND issuer_revision >= 0),
        generation INTEGER NOT NULL CHECK (typeof(generation) = 'integer' AND generation BETWEEN 0 AND 2147483647),
        created_at INTEGER NOT NULL CHECK (typeof(created_at) = 'integer' AND created_at > 0),
        issued_at INTEGER NOT NULL CHECK (typeof(issued_at) = 'integer' AND issued_at >= created_at),
        expires_at INTEGER NOT NULL CHECK (typeof(expires_at) = 'integer'
            AND expires_at > issued_at AND expires_at <= issued_at + 7776000)
    );
CREATE INDEX agent_credentials_repo_idx ON agent_credentials(slug, created_at, id);
CREATE INDEX agent_credentials_issuer_idx ON agent_credentials(issuer);
CREATE TABLE discussion_categories(
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE RESTRICT,
        number INTEGER NOT NULL CHECK (number BETWEEN 1 AND 2147483647),
        name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 120 AND length(CAST(name AS BLOB)) <= 240),
        name_key TEXT NOT NULL CHECK (length(CAST(name_key AS BLOB)) BETWEEN 1 AND 720),
        kind TEXT NOT NULL CHECK (kind IN ('discussion','qa')),
        created_by TEXT NOT NULL,
        created_at INTEGER NOT NULL CHECK (created_at >= 0),
        PRIMARY KEY (slug,number),
        UNIQUE (slug,name_key)
    );
CREATE TABLE discussion_topics(
        slug TEXT NOT NULL,
        number INTEGER NOT NULL CHECK (number BETWEEN 1 AND 2147483647),
        category_number INTEGER NOT NULL,
        title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 120 AND length(CAST(title AS BLOB)) <= 240),
        body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 1000 AND length(CAST(body AS BLOB)) <= 4096),
        author TEXT NOT NULL,
        created_at INTEGER NOT NULL CHECK (created_at >= 0),
        updated_at INTEGER NOT NULL CHECK (updated_at >= created_at),
        locked INTEGER NOT NULL DEFAULT 0 CHECK (locked IN (0,1)),
        hidden INTEGER NOT NULL DEFAULT 0 CHECK (hidden IN (0,1)),
        accepted_reply INTEGER,
        PRIMARY KEY (slug,number),
        FOREIGN KEY (slug,category_number) REFERENCES discussion_categories(slug,number) ON DELETE RESTRICT,
        FOREIGN KEY (slug,number,accepted_reply) REFERENCES discussion_replies(slug,topic_number,number) ON DELETE RESTRICT,
        CHECK (hidden=0 OR accepted_reply IS NULL)
    );
CREATE TABLE discussion_replies(
        slug TEXT NOT NULL,
        topic_number INTEGER NOT NULL,
        number INTEGER NOT NULL CHECK (number BETWEEN 1 AND 2147483647),
        parent_number INTEGER,
        depth INTEGER NOT NULL CHECK (depth BETWEEN 0 AND 6),
        body TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 1000 AND length(CAST(body AS BLOB)) <= 2048),
        author TEXT NOT NULL,
        created_at INTEGER NOT NULL CHECK (created_at >= 0),
        hidden INTEGER NOT NULL DEFAULT 0 CHECK (hidden IN (0,1)),
        PRIMARY KEY (slug,topic_number,number),
        FOREIGN KEY (slug,topic_number) REFERENCES discussion_topics(slug,number) ON DELETE RESTRICT,
        FOREIGN KEY (slug,topic_number,parent_number) REFERENCES discussion_replies(slug,topic_number,number) ON DELETE RESTRICT,
        CHECK ((parent_number IS NULL AND depth=0)
            OR (parent_number IS NOT NULL AND parent_number BETWEEN 1 AND number-1 AND depth>0))
    );
CREATE TABLE discussion_moderation(
        slug TEXT NOT NULL,
        number INTEGER NOT NULL CHECK (number BETWEEN 1 AND 2147483647),
        topic_number INTEGER NOT NULL,
        reply_number INTEGER,
        action TEXT NOT NULL CHECK (action IN ('locked','unlocked','topic-hidden','reply-hidden')),
        actor TEXT NOT NULL,
        reason TEXT NOT NULL CHECK (length(reason) <= 120 AND length(CAST(reason AS BLOB)) <= 240),
        created_at INTEGER NOT NULL CHECK (created_at >= 0),
        PRIMARY KEY (slug,number),
        FOREIGN KEY (slug,topic_number) REFERENCES discussion_topics(slug,number) ON DELETE RESTRICT,
        FOREIGN KEY (slug,topic_number,reply_number) REFERENCES discussion_replies(slug,topic_number,number) ON DELETE RESTRICT,
        CHECK ((action='reply-hidden' AND reply_number IS NOT NULL)
            OR (action!='reply-hidden' AND reply_number IS NULL))
    );
CREATE INDEX discussion_topics_by_category ON discussion_topics(slug,category_number,number);
CREATE TABLE forge_events (
        sequence INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE CHECK(length(event_id)=32 AND event_id NOT GLOB '*[^0-9a-f]*'),
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE RESTRICT,
        kind TEXT NOT NULL CHECK(kind IN ('discussion.answer.changed','discussion.category.created','discussion.content.hidden','discussion.lock.changed','discussion.mention.created','discussion.reply.created','discussion.topic.created','issue.closed','issue.mention.created','issue.opened','issue.reopened','issue.reply.created','pr.closed','pr.mention.created','pr.merged','pr.opened','pr.reply.created')),
        actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 32),
        entity TEXT NOT NULL CHECK(length(entity) BETWEEN 3 AND 27),
        payload TEXT NOT NULL CHECK(length(CAST(payload AS BLOB)) BETWEEN 2 AND 256),
        origin_agent TEXT CHECK(origin_agent IS NULL OR (length(origin_agent)=22 AND origin_agent NOT GLOB '*[^A-Za-z0-9_-]*')),
        causation_id TEXT,
        hop INTEGER NOT NULL CHECK(hop BETWEEN 0 AND 4),
        created_at INTEGER NOT NULL CHECK(created_at > 0),
        UNIQUE(slug,event_id),
        FOREIGN KEY(slug,causation_id) REFERENCES forge_events(slug,event_id) ON DELETE RESTRICT,
        CHECK((hop=0 AND causation_id IS NULL) OR (hop>0 AND causation_id IS NOT NULL AND origin_agent IS NOT NULL))
    );
CREATE INDEX forge_events_slug_seq ON forge_events(slug,sequence);
CREATE INDEX forge_events_causation ON forge_events(slug,causation_id) WHERE causation_id IS NOT NULL;
CREATE TABLE forge_wake_subscriptions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        slug TEXT NOT NULL REFERENCES repositories(slug) ON DELETE RESTRICT,
        agent_id TEXT NOT NULL CHECK(length(agent_id)=22 AND agent_id NOT GLOB '*[^A-Za-z0-9_-]*'),
        audience TEXT NOT NULL CHECK(audience IN ('forge-api','forge-mcp')),
        entity TEXT CHECK(entity IS NULL OR length(entity) BETWEEN 3 AND 27),
        created_by TEXT NOT NULL,
        created_at INTEGER NOT NULL CHECK(created_at > 0),
        disabled_at INTEGER CHECK(disabled_at IS NULL OR disabled_at >= created_at),
        UNIQUE(slug,id,agent_id)
    );
CREATE UNIQUE INDEX forge_wake_active_recipients ON forge_wake_subscriptions(slug,agent_id) WHERE disabled_at IS NULL;
CREATE TABLE forge_wake_filters (
        subscription_id INTEGER NOT NULL REFERENCES forge_wake_subscriptions(id) ON DELETE RESTRICT,
        kind TEXT NOT NULL CHECK(kind IN ('discussion.answer.changed','discussion.category.created','discussion.content.hidden','discussion.lock.changed','discussion.mention.created','discussion.reply.created','discussion.topic.created','issue.closed','issue.mention.created','issue.opened','issue.reopened','issue.reply.created','pr.closed','pr.mention.created','pr.merged','pr.opened','pr.reply.created')),
        PRIMARY KEY(subscription_id,kind)
    );
CREATE TABLE forge_wake_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        slug TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        subscription_id INTEGER NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('pending','leased','completed','failed','cancelled')),
        attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
        lease_until INTEGER,
        lease_digest BLOB CHECK(lease_digest IS NULL OR (typeof(lease_digest)='blob' AND length(lease_digest)=32)),
        credential_generation INTEGER,
        finished_at INTEGER,
        UNIQUE(event_id,subscription_id),
        FOREIGN KEY(slug,event_id) REFERENCES forge_events(slug,event_id) ON DELETE RESTRICT,
        FOREIGN KEY(slug,subscription_id,agent_id)
            REFERENCES forge_wake_subscriptions(slug,id,agent_id) ON DELETE RESTRICT,
        CHECK((lease_digest IS NULL) = (credential_generation IS NULL)),
        CHECK((state='leased') = (lease_until IS NOT NULL)),
        CHECK((state IN ('completed','failed','cancelled')) = (finished_at IS NOT NULL)),
        CHECK(state!='leased' OR (lease_digest IS NOT NULL AND attempts>0)),
        CHECK(state NOT IN ('pending','cancelled') OR lease_digest IS NULL)
    );
CREATE INDEX forge_wake_agent_fifo ON forge_wake_jobs(slug,agent_id,id) WHERE state IN ('pending','leased');
CREATE INDEX forge_wake_sub_jobs ON forge_wake_jobs(subscription_id,state);
CREATE TABLE forge_webhooks (
       hook_id TEXT PRIMARY KEY, slug TEXT NOT NULL REFERENCES repositories(slug),
       binding TEXT NOT NULL, owner TEXT NOT NULL, endpoint TEXT NOT NULL, pin TEXT NOT NULL,
       key_salt TEXT NOT NULL, custody TEXT NOT NULL,
       generation INTEGER NOT NULL CHECK(generation>=1),
       enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), after_sequence INTEGER NOT NULL CHECK(after_sequence>=0),
       last_test INTEGER NOT NULL DEFAULT 0, UNIQUE(slug,endpoint),
       CHECK(length(custody)=32 AND custody NOT GLOB '*[^0-9a-f]*'),
       CHECK((enabled=0 AND key_salt='') OR
             (enabled=1 AND length(key_salt)=32 AND key_salt NOT GLOB '*[^0-9a-f]*')));
CREATE TABLE forge_webhook_filters (
       hook_id TEXT NOT NULL REFERENCES forge_webhooks(hook_id),
       kind TEXT NOT NULL CHECK(kind IN ('discussion.answer.changed','discussion.category.created','discussion.lock.changed','discussion.reply.created','discussion.topic.created','issue.closed','issue.opened','issue.reopened','issue.reply.created','pr.closed','pr.merged','pr.opened','pr.reply.created')),
       PRIMARY KEY(hook_id,kind));
CREATE TABLE forge_webhook_deliveries (
       hook_id TEXT NOT NULL REFERENCES forge_webhooks(hook_id),
       event_id TEXT NOT NULL, generation INTEGER NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('webhook.test','discussion.answer.changed','discussion.category.created','discussion.lock.changed','discussion.reply.created','discussion.topic.created','issue.closed','issue.opened','issue.reopened','issue.reply.created','pr.closed','pr.merged','pr.opened','pr.reply.created')), entity TEXT NOT NULL,
       state TEXT NOT NULL CHECK(state IN ('queued','leased','delivered','dead','cancelled')),
       due INTEGER NOT NULL, attempts INTEGER NOT NULL CHECK(attempts BETWEEN 0 AND 4),
       lease TEXT, expires INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL,
       PRIMARY KEY(hook_id,event_id),
       CHECK((state='leased' AND lease IS NOT NULL AND expires>0)
             OR (state!='leased' AND lease IS NULL AND expires=0)));
CREATE INDEX forge_webhook_due ON forge_webhook_deliveries(hook_id,state,due,created_at);
CREATE TABLE forge_merge_event_gates (
        slug TEXT NOT NULL,
        pr_number INTEGER NOT NULL CHECK(pr_number BETWEEN 1 AND 2147483647),
        attempt TEXT NOT NULL CHECK(length(attempt)=22),
        event_id TEXT NOT NULL UNIQUE,
        PRIMARY KEY(slug,pr_number),
        FOREIGN KEY(slug,pr_number) REFERENCES pull_request_merges(slug,pr_number) ON DELETE RESTRICT,
        FOREIGN KEY(slug,event_id) REFERENCES forge_events(slug,event_id) ON DELETE RESTRICT
    );
COMMIT;
