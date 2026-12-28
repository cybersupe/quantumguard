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
]


def migrate(conn) -> list[str]:
    """Apply what is missing, each in the caller's transaction. Safe with several servers starting."""
    applied = []
    with conn.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(727274)")
        cur.execute("CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, at TIMESTAMPTZ NOT NULL DEFAULT NOW())")
        cur.execute("SELECT name FROM schema_migrations")
        done = {row[0] for row in cur.fetchall()}
        for name, sql in MIGRATIONS:
            if name not in done:
                cur.execute(sql)
                cur.execute("INSERT INTO schema_migrations (name) VALUES (%s)", (name,))
                applied.append(name)
    return applied
