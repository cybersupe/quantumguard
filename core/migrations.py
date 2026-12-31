"""Versioned schema changes. Add to the end; never edit one that has shipped."""

from passlib.hash import sha256_crypt

# The hash of a random value that was thrown away. It is valid, so version 3 answers "wrong password".
LOCKED_HASH = "$5$rounds=535000$MT8NwxbzoCmeOXob$cgJVqtZTDnAMbjg4meAGwiPo7WyspJ5eLG3biCzU0z2"
assert sha256_crypt.identify(LOCKED_HASH)

MIGRATIONS = [
    ("2026-12-28-platform", """
        ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ;
        ALTER TABLE users ADD COLUMN IF NOT EXISTS password_set BOOLEAN NOT NULL DEFAULT TRUE;
        ALTER TABLE users ADD COLUMN IF NOT EXISTS is_demo BOOLEAN NOT NULL DEFAULT FALSE;
        ALTER TABLE users ADD COLUMN IF NOT EXISTS email_alerts BOOLEAN NOT NULL DEFAULT TRUE;
        ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret TEXT;
        ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enabled_at TIMESTAMPTZ;
        ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step BIGINT NOT NULL DEFAULT 0;
        ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_hashes TEXT[] NOT NULL DEFAULT '{}';
        ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_failures INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_locked_until TIMESTAMPTZ;

        CREATE TABLE email_tokens (
            token_hash TEXT PRIMARY KEY,
            user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            purpose    TEXT NOT NULL CHECK (purpose IN ('verify', 'reset')),
            expires_at TIMESTAMPTZ NOT NULL,
            used_at    TIMESTAMPTZ
        );
        CREATE INDEX idx_email_tokens_user ON email_tokens (user_id, purpose);

        CREATE TABLE assets (
            id           TEXT PRIMARY KEY,
            org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            kind         TEXT NOT NULL CHECK (kind IN ('domain', 'repository')),
            target       TEXT NOT NULL,
            name         TEXT NOT NULL,
            importance   TEXT NOT NULL DEFAULT 'normal' CHECK (importance IN ('low', 'normal', 'high')),
            verify_token TEXT NOT NULL,
            verified_at  TIMESTAMPTZ,
            schedule     TEXT NOT NULL DEFAULT 'off' CHECK (schedule IN ('off', 'daily', 'weekly')),
            next_run_at  TIMESTAMPTZ,
            last_error   TEXT,
            created_by   TEXT REFERENCES users(id) ON DELETE SET NULL,
            created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (org_id, kind, target)
        );
        CREATE INDEX idx_assets_due ON assets (next_run_at) WHERE schedule <> 'off';

        ALTER TABLE scan_history ADD COLUMN IF NOT EXISTS target_key TEXT;
        ALTER TABLE scan_history ADD COLUMN IF NOT EXISTS asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL;
        ALTER TABLE scan_history ADD COLUMN IF NOT EXISTS report JSONB;
        UPDATE scan_history SET target_key = scan_type || ':' || lower(target) WHERE target_key IS NULL;
        CREATE INDEX idx_scan_history_key ON scan_history (org_id, target_key, created_at DESC);

        CREATE TABLE plan_tasks (
            id         TEXT PRIMARY KEY,
            org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            target_key TEXT NOT NULL,
            target     TEXT NOT NULL,
            algorithm  TEXT NOT NULL,
            status     TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'done', 'accepted')),
            owner_id   TEXT REFERENCES users(id) ON DELETE SET NULL,
            due_on     DATE,
            note       TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (org_id, target_key, algorithm)
        );

        CREATE TABLE notifications (
            id         BIGSERIAL PRIMARY KEY,
            org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            kind       TEXT NOT NULL,
            title      TEXT NOT NULL,
            body       TEXT NOT NULL DEFAULT '',
            link       TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX idx_notifications_org ON notifications (org_id, id DESC);
        CREATE TABLE notification_reads (
            user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            last_id BIGINT NOT NULL DEFAULT 0
        );

        CREATE TABLE leads (
            id         TEXT PRIMARY KEY,
            topic      TEXT NOT NULL CHECK (topic IN ('demo', 'sales', 'support', 'academy')),
            name       TEXT NOT NULL,
            email      TEXT NOT NULL,
            company    TEXT NOT NULL DEFAULT '',
            message    TEXT NOT NULL DEFAULT '',
            status     TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'contacted', 'closed')),
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
    """),
    # Version 3 has no second step and checks only hashed_password. While two-step sign-in is on, the real
    # hash lives in mfa_password_hash and hashed_password holds one that no password matches, so going back
    # to version 3 locks these accounts instead of letting them in without their second step.
    ("2026-12-28-audit-fixes", f"""
        ALTER TABLE users ADD COLUMN mfa_password_hash TEXT;
        UPDATE users SET mfa_password_hash = hashed_password, hashed_password = '{LOCKED_HASH}' WHERE totp_enabled_at IS NOT NULL;
        ALTER TABLE users ADD CONSTRAINT mfa_hides_password CHECK (
            (totp_enabled_at IS NULL) = (mfa_password_hash IS NULL)
            AND (totp_enabled_at IS NULL OR hashed_password = '{LOCKED_HASH}'));

        -- Invitations from version 3 could be accepted without proving the address. They must be sent again.
        UPDATE org_invitations SET status = 'cancelled' WHERE status = 'pending';

        DELETE FROM scan_history s WHERE s.org_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM organizations o WHERE o.id = s.org_id);
    """),
    ("2026-12-28-sessions", """
        CREATE TABLE sessions (
            id           TEXT PRIMARY KEY,
            user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            how          TEXT NOT NULL CHECK (how IN ('password', 'google', 'demo')),
            created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            auth_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            expires_at   TIMESTAMPTZ NOT NULL,
            ended_at     TIMESTAMPTZ,
            ip           TEXT,
            device       TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX idx_sessions_user ON sessions (user_id, created_at DESC);

        -- Which Google account may open which QuantumGuard account. The subject never changes; an address can.
        CREATE TABLE identities (
            provider   TEXT NOT NULL CHECK (provider IN ('google')),
            subject    TEXT NOT NULL,
            user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (provider, subject),
            UNIQUE (user_id, provider)
        );

        CREATE TABLE auth_failures (
            key      TEXT PRIMARY KEY,
            failures INTEGER NOT NULL DEFAULT 1,
            since    TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
    """),
    ("2026-12-28-environment", """
        CREATE TABLE deployment (
            only_row    BOOLEAN PRIMARY KEY CHECK (only_row),
            environment TEXT NOT NULL CHECK (environment IN ('production', 'staging', 'development', 'test'))
        );
    """),
    ("2026-12-28-rate-limits", """
        CREATE UNLOGGED TABLE rate_limits (          -- counters only: losing them in a crash just resets the limits
            key        TEXT PRIMARY KEY,
            hits       INTEGER NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL
        );
        CREATE INDEX idx_rate_limits_expires ON rate_limits (expires_at);
    """),
    # Requests work with the role below, which sees only rows of the signed-in person and their organization, even if a
    # query forgets to ask for that. The tables' owner is not restricted, so version 3 and backups keep working.
    ("2026-12-28-tenant-isolation", """
        CREATE FUNCTION qg_user() RETURNS TEXT LANGUAGE sql STABLE AS $$ SELECT NULLIF(current_setting('app.user_id', TRUE), '') $$;
        CREATE FUNCTION qg_orgs() RETURNS SETOF TEXT LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
            SELECT org_id FROM org_members WHERE user_id = qg_user()
            UNION SELECT id FROM organizations WHERE owner_id = qg_user()
            UNION SELECT current_setting('app.org_id', TRUE) WHERE NULLIF(current_setting('app.org_id', TRUE), '') IS NOT NULL $$;
        CREATE FUNCTION qg_people() RETURNS SETOF TEXT LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
            SELECT qg_user()
            UNION SELECT user_id FROM org_members WHERE org_id IN (SELECT qg_orgs())
            UNION SELECT actor_id FROM audit_log WHERE org_id IN (SELECT qg_orgs()) $$;

        ALTER TABLE users ENABLE ROW LEVEL SECURITY;
        CREATE POLICY tenant ON users TO quantumguard_tenant USING (id IN (SELECT qg_people()));
        ALTER TABLE scan_history ENABLE ROW LEVEL SECURITY;
        CREATE POLICY tenant ON scan_history TO quantumguard_tenant USING ((org_id IS NULL AND user_id = qg_user()) OR org_id IN (SELECT qg_orgs()));
        ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
        CREATE POLICY tenant ON organizations TO quantumguard_tenant USING (id IN (SELECT qg_orgs()));
        ALTER TABLE notification_reads ENABLE ROW LEVEL SECURITY;
        CREATE POLICY tenant ON notification_reads TO quantumguard_tenant USING (user_id = qg_user());
        DO $$ DECLARE t TEXT; BEGIN
            FOREACH t IN ARRAY ARRAY['org_members', 'org_invitations', 'api_keys', 'assets', 'plan_tasks', 'notifications', 'audit_log'] LOOP
                EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
                EXECUTE format('CREATE POLICY tenant ON %I TO quantumguard_tenant USING (org_id IN (SELECT qg_orgs()))', t);
            END LOOP;
        END $$;
    """),
    ("2026-12-29-support-plan-risk", """
        CREATE TABLE support_tickets (
            id         TEXT PRIMARY KEY,
            org_id     TEXT REFERENCES organizations(id) ON DELETE SET NULL,
            user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            subject    TEXT NOT NULL,
            category   TEXT NOT NULL CHECK (category IN ('question', 'problem', 'billing', 'security')),
            status     TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'answered', 'closed')),
            shared     BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX idx_support_tickets_user ON support_tickets (user_id, updated_at DESC);
        CREATE INDEX idx_support_tickets_org ON support_tickets (org_id) WHERE shared;
        CREATE TABLE support_messages (
            id         TEXT PRIMARY KEY,
            ticket_id  TEXT NOT NULL REFERENCES support_tickets(id) ON DELETE CASCADE,
            author_id  TEXT REFERENCES users(id) ON DELETE SET NULL,
            from_staff BOOLEAN NOT NULL DEFAULT FALSE,
            body       TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
        );
        CREATE INDEX idx_support_messages_ticket ON support_messages (ticket_id, created_at);

        ALTER TABLE organizations ADD COLUMN IF NOT EXISTS stripe_customer_id TEXT,
            ADD COLUMN stripe_subscription_id TEXT UNIQUE, ADD COLUMN subscription_status TEXT,
            ADD COLUMN period_end TIMESTAMPTZ, ADD COLUMN cancel_at_period_end BOOLEAN NOT NULL DEFAULT FALSE;

        -- Accepting a risk needs a reason, a person and a date to look again. Older ones have none and ask for review.
        ALTER TABLE plan_tasks ADD COLUMN accept_reason TEXT NOT NULL DEFAULT '', ADD COLUMN accept_until DATE,
            ADD COLUMN accepted_by TEXT REFERENCES users(id) ON DELETE SET NULL, ADD COLUMN accepted_at TIMESTAMPTZ,
            ADD COLUMN accept_alerted BOOLEAN NOT NULL DEFAULT FALSE;
    """),
    ("2026-12-29-support-isolation", """
        ALTER TABLE support_tickets ENABLE ROW LEVEL SECURITY;
        CREATE POLICY tenant ON support_tickets TO quantumguard_tenant USING (user_id = qg_user() OR (shared AND org_id IN (SELECT qg_orgs())));
        -- Nobody but staff can write as staff, whatever a request says
        ALTER TABLE support_messages ENABLE ROW LEVEL SECURITY;
        CREATE POLICY tenant ON support_messages TO quantumguard_tenant USING (ticket_id IN (SELECT id FROM support_tickets))
            WITH CHECK (ticket_id IN (SELECT id FROM support_tickets) AND NOT from_staff AND author_id = qg_user());
    """),
    ("2026-12-30-single-sign-on", """
        ALTER TABLE identities DROP CONSTRAINT identities_provider_check, ADD CONSTRAINT identities_provider_check CHECK (provider IN ('google', 'sso'));
        ALTER TABLE sessions DROP CONSTRAINT sessions_how_check, ADD CONSTRAINT sessions_how_check CHECK (how IN ('password', 'google', 'demo', 'sso'));
        CREATE TABLE sso_connections (
            org_id        TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
            issuer        TEXT NOT NULL,
            client_id     TEXT NOT NULL,
            client_secret TEXT,                     -- sealed like two-step secrets
            default_role  TEXT NOT NULL DEFAULT 'viewer' CHECK (default_role IN ('viewer', 'member', 'auditor')),
            enabled       BOOLEAN NOT NULL DEFAULT FALSE,
            required      BOOLEAN NOT NULL DEFAULT FALSE,
            last_ok_at    TIMESTAMPTZ,
            created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE TABLE sso_domains (
            id          TEXT PRIMARY KEY,
            org_id      TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            domain      TEXT NOT NULL,
            token       TEXT NOT NULL,
            verified_at TIMESTAMPTZ,
            UNIQUE (org_id, domain)
        );
        CREATE UNIQUE INDEX idx_sso_domains_proven ON sso_domains (domain) WHERE verified_at IS NOT NULL;      -- one organization speaks for a domain
        CREATE TABLE sso_logins (                   -- sign-ins on their way, ten minutes at most
            state_hash   TEXT PRIMARY KEY,
            browser_hash TEXT NOT NULL,
            org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            nonce        TEXT NOT NULL,
            verifier     TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            site         TEXT NOT NULL,
            goal         TEXT NOT NULL,
            again        BOOLEAN NOT NULL DEFAULT FALSE,
            expires_at   TIMESTAMPTZ NOT NULL
        );
    """),
    ("2026-12-30-report-mails", """
        CREATE TABLE report_mails (                 -- who wants the risk report by e-mail
            org_id  TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            every   TEXT NOT NULL CHECK (every IN ('week', 'month')),
            next_at TIMESTAMPTZ NOT NULL,
            PRIMARY KEY (org_id, user_id)
        );
    """),
    ("2026-12-30-report-mails-isolation", """
        ALTER TABLE report_mails ENABLE ROW LEVEL SECURITY;
        CREATE POLICY tenant ON report_mails TO quantumguard_tenant USING (user_id = qg_user() AND org_id IN (SELECT qg_orgs()));
    """),
    # Collectors run inside a customer's network and report the cryptography they find
    ("2026-12-31-collectors", """
        ALTER TABLE organizations ADD COLUMN collectors_stopped_at TIMESTAMPTZ;          -- the emergency stop
        CREATE TABLE collector_authority (          -- signs the client certificates of collectors
            only_row    BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (only_row),
            certificate TEXT NOT NULL,
            sealed_key  TEXT NOT NULL
        );
        CREATE TABLE collectors (
            id            TEXT PRIMARY KEY,
            org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            name          TEXT NOT NULL,
            status        TEXT NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'active', 'revoked')),
            code_hash     TEXT UNIQUE,              -- one-time enrollment code
            code_expires  TIMESTAMPTZ,
            public_key    TEXT,
            fingerprint   TEXT,                     -- of the client certificate
            cert_expires  TIMESTAMPTZ,
            old_key       TEXT,                     -- still accepted for a day after a renewal
            old_fingerprint TEXT,
            old_until     TIMESTAMPTZ,
            host          TEXT NOT NULL DEFAULT '',
            platform      TEXT NOT NULL DEFAULT '',
            version       TEXT NOT NULL DEFAULT '',
            allows        JSONB NOT NULL DEFAULT '{}',   -- what its own settings permit, as it told us
            local_stop    BOOLEAN NOT NULL DEFAULT FALSE,
            mtls          BOOLEAN NOT NULL DEFAULT FALSE,
            last_seen     TIMESTAMPTZ,
            offline_alerted BOOLEAN NOT NULL DEFAULT FALSE,
            created_by    TEXT REFERENCES users(id) ON DELETE SET NULL,
            created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX idx_collectors_org ON collectors (org_id);
        CREATE TABLE collector_nonces (nonce TEXT PRIMARY KEY, expires_at TIMESTAMPTZ NOT NULL);
        CREATE TABLE collector_scans (
            id            TEXT PRIMARY KEY,
            org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            collector_id  TEXT NOT NULL REFERENCES collectors(id) ON DELETE CASCADE,
            kind          TEXT NOT NULL CHECK (kind IN ('network', 'computer', 'cloud')),
            networks      TEXT[] NOT NULL DEFAULT '{}',
            ports         INTEGER[] NOT NULL DEFAULT '{}',
            provider      TEXT NOT NULL DEFAULT '',
            per_second    INTEGER NOT NULL DEFAULT 0,
            every         TEXT NOT NULL DEFAULT 'once' CHECK (every IN ('once', 'daily', 'weekly')),
            next_at       TIMESTAMPTZ,
            authorized_by TEXT REFERENCES users(id) ON DELETE SET NULL,
            authorized_name TEXT NOT NULL,          -- kept when the person leaves
            created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX idx_collector_scans_due ON collector_scans (collector_id, next_at);
        CREATE TABLE collector_runs (
            id           TEXT PRIMARY KEY,
            org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            scan_id      TEXT NOT NULL REFERENCES collector_scans(id) ON DELETE CASCADE,
            collector_id TEXT NOT NULL REFERENCES collectors(id) ON DELETE CASCADE,
            status       TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'done', 'failed', 'stopped')),
            cancel       BOOLEAN NOT NULL DEFAULT FALSE,
            done         INTEGER NOT NULL DEFAULT 0,
            total        INTEGER NOT NULL DEFAULT 0,
            found        INTEGER NOT NULL DEFAULT 0,
            fresh        INTEGER NOT NULL DEFAULT 0,
            vanished     INTEGER NOT NULL DEFAULT 0,
            error        TEXT NOT NULL DEFAULT '',
            started_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            heard_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            ended_at     TIMESTAMPTZ
        );
        CREATE INDEX idx_collector_runs ON collector_runs (org_id, started_at DESC);
        CREATE UNIQUE INDEX idx_one_run ON collector_runs (collector_id) WHERE status = 'running';
        CREATE TABLE crypto_items (
            id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            org_id       TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            collector_id TEXT NOT NULL REFERENCES collectors(id) ON DELETE CASCADE,
            source       TEXT NOT NULL,             -- network, computer, or the cloud provider
            kind         TEXT NOT NULL,
            place        TEXT NOT NULL,
            key          TEXT NOT NULL,
            port         INTEGER,
            data         JSONB NOT NULL,
            alerted      TEXT[] NOT NULL DEFAULT '{}',
            first_seen   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_seen    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            gone_at      TIMESTAMPTZ,
            UNIQUE (collector_id, kind, place, key)
        );
        CREATE INDEX idx_crypto_items_org ON crypto_items (org_id, kind) WHERE gone_at IS NULL;
        CREATE TABLE estate_tasks (                 -- one per rule: who fixes it, by when
            org_id        TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            rule          TEXT NOT NULL,
            status        TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'accepted')),
            owner_id      TEXT REFERENCES users(id) ON DELETE SET NULL,
            due_on        DATE,
            note          TEXT NOT NULL DEFAULT '',
            most          INTEGER NOT NULL DEFAULT 0,       -- the largest number of places seen, to measure progress
            accept_reason TEXT NOT NULL DEFAULT '',
            accept_until  DATE,
            accepted_name TEXT NOT NULL DEFAULT '',
            ticket_url    TEXT NOT NULL DEFAULT '',
            updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (org_id, rule)
        );
        CREATE TABLE estate_days (                  -- one line a day, for the trend
            org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            day    DATE NOT NULL,
            data   JSONB NOT NULL,
            PRIMARY KEY (org_id, day)
        );
        CREATE TABLE integrations (
            id         TEXT PRIMARY KEY,
            org_id     TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            kind       TEXT NOT NULL CHECK (kind IN ('splunk', 'sentinel', 'webhook', 'jira', 'servicenow', 'github')),
            settings   JSONB NOT NULL,
            secret     TEXT NOT NULL,               -- sealed like two-step secrets
            enabled    BOOLEAN NOT NULL DEFAULT TRUE,
            last_ok_at TIMESTAMPTZ,
            last_error TEXT NOT NULL DEFAULT '',
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            UNIQUE (org_id, kind)
        );
        CREATE TABLE integration_events (           -- waiting to be delivered
            id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            org_id         TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            integration_id TEXT NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
            event          JSONB NOT NULL,
            tries          INTEGER NOT NULL DEFAULT 0,
            next_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
        );
        CREATE INDEX idx_integration_events_due ON integration_events (next_at);
    """),
    ("2026-12-31-collectors-isolation", """
        DO $$ DECLARE t TEXT; BEGIN
            FOREACH t IN ARRAY ARRAY['collectors', 'collector_scans', 'collector_runs', 'crypto_items', 'estate_tasks', 'estate_days', 'integrations', 'integration_events'] LOOP
                EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
                EXECUTE format('CREATE POLICY tenant ON %I TO quantumguard_tenant USING (org_id IN (SELECT qg_orgs()))', t);
            END LOOP;
        END $$;
    """),
]

TENANT_ROLE = "quantumguard_tenant"
NEEDS_ROLE = {"2026-12-28-tenant-isolation", "2026-12-29-support-isolation", "2026-12-30-report-mails-isolation", "2026-12-31-collectors-isolation"}
# What requests may touch at all. Everything else (sessions, identities, tokens, leads...) is out of their reach.
GRANTS = f"""
    GRANT USAGE ON SCHEMA public TO {TENANT_ROLE};
    GRANT SELECT (id, email, name, plan, scan_count, created_at) ON users TO {TENANT_ROLE};
    GRANT SELECT, UPDATE ON organizations TO {TENANT_ROLE};
    GRANT SELECT ON audit_log TO {TENANT_ROLE};
    GRANT SELECT, INSERT, UPDATE, DELETE ON scan_history, org_members, org_invitations, api_keys, assets, plan_tasks, notifications, notification_reads, support_tickets, support_messages, report_mails, collectors, collector_scans, collector_runs, crypto_items, estate_tasks, estate_days, integrations, integration_events TO {TENANT_ROLE};
    GRANT USAGE ON SEQUENCE notifications_id_seq TO {TENANT_ROLE};
"""


def tenant_role(cur) -> bool:
    """Create the restricted role if it is missing. Roles belong to the server, not the database, so a restored
    backup may lack it. False if this database account may not create roles."""
    import psycopg2
    cur.execute("SAVEPOINT tenant_role")
    try:
        cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (TENANT_ROLE,))
        if not cur.fetchone():
            cur.execute(f"CREATE ROLE {TENANT_ROLE} NOLOGIN NOBYPASSRLS")
        cur.execute("SELECT pg_has_role(current_user, %s, 'USAGE') AND NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)", (TENANT_ROLE,))
        if not cur.fetchone()[0]:
            cur.execute(f"GRANT {TENANT_ROLE} TO CURRENT_USER")
        cur.execute(f"SET LOCAL ROLE {TENANT_ROLE}; RESET ROLE")
    except (psycopg2.errors.InsufficientPrivilege, psycopg2.errors.UniqueViolation, psycopg2.errors.DuplicateObject):
        cur.execute("ROLLBACK TO SAVEPOINT tenant_role")
        return False
    cur.execute("RELEASE SAVEPOINT tenant_role")
    return True


def migrate(conn) -> tuple[list[str], bool]:
    """Apply what is missing, each in the caller's transaction. Safe with several servers starting.
    Returns what was applied, and whether the database itself keeps tenants apart."""
    applied = []
    with conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(727274)")
        cur.execute("CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, at TIMESTAMPTZ NOT NULL DEFAULT NOW())")
        cur.execute("SELECT name FROM schema_migrations")
        done = {row[0] for row in cur.fetchall()}
        isolated = tenant_role(cur)
        for name, sql in MIGRATIONS:
            if name not in done and (isolated or name not in NEEDS_ROLE):
                cur.execute(sql)
                cur.execute("INSERT INTO schema_migrations (name) VALUES (%s)", (name,))
                applied.append(name)
        if isolated:
            cur.execute(GRANTS)         # at every start, because backups are restored without grants
    return applied, isolated
