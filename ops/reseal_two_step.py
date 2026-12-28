"""Seal every two-step secret with the newest signing key. Run after changing JWT_SECRET_KEY, with the old value in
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
    return len(rows)


if __name__ == "__main__":
    if not os.getenv("DATABASE_URL"):
        sys.exit("Set DATABASE_URL, JWT_SECRET_KEY and JWT_SECRET_KEY_PREVIOUS first.")
    import api
    api.init_db()
    print(f"{reseal_all(api.db_cursor)} two-step secrets sealed with the newest key. JWT_SECRET_KEY_PREVIOUS can be removed after 24 hours.")
