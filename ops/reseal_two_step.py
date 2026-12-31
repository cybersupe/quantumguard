"""Seal every two-step, company sign-in, integration and collector secret with the newest signing key. Run after changing JWT_SECRET_KEY, with the old value in
JWT_SECRET_KEY_PREVIOUS: see docs/KEY-ROTATION.md. Safe to run again. Prints a count, never a secret."""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))


def reseal_all(cursor) -> int:
    from core import totp
    with cursor() as cur:
        cur.execute("SELECT id, totp_secret FROM users WHERE totp_secret IS NOT NULL FOR UPDATE")
        rows = cur.fetchall()
        for row in rows:
            cur.execute("UPDATE users SET totp_secret = %s WHERE id = %s", (totp.reseal(row["totp_secret"]), row["id"]))
        cur.execute("SELECT org_id, client_secret FROM sso_connections WHERE client_secret IS NOT NULL FOR UPDATE")
        shared = cur.fetchall()
        for row in shared:
            cur.execute("UPDATE sso_connections SET client_secret = %s WHERE org_id = %s", (totp.reseal(row["client_secret"]), row["org_id"]))
        cur.execute("SELECT id, secret FROM integrations FOR UPDATE")
        tools = cur.fetchall()
        for row in tools:
            cur.execute("UPDATE integrations SET secret = %s WHERE id = %s", (totp.reseal(row["secret"]), row["id"]))
        cur.execute("SELECT sealed_key FROM collector_authority FOR UPDATE")
        authority = cur.fetchall()
        for row in authority:
            cur.execute("UPDATE collector_authority SET sealed_key = %s", (totp.reseal(row["sealed_key"]),))
    return len(rows) + len(shared) + len(tools) + len(authority)


if __name__ == "__main__":
    if not os.getenv("DATABASE_URL"):
        sys.exit("Set DATABASE_URL, JWT_SECRET_KEY and JWT_SECRET_KEY_PREVIOUS first.")
    import api
    api.init_db()
    print(f"{reseal_all(api.db_cursor)} secrets sealed with the newest key. JWT_SECRET_KEY_PREVIOUS can be removed after 24 hours.")
