"""Rate-limit counters in PostgreSQL, for the `limits` library that slowapi uses. Without a database, in memory."""

import time

from limits.storage import MemoryStorage, Storage


class DatabaseStorage(Storage):
    STORAGE_SCHEME = ["quantumguard-db"]

    def __init__(self, uri=None, wrap_exceptions=False, **options):
        super().__init__(uri, wrap_exceptions=wrap_exceptions, **options)
        self._memory = MemoryStorage()

    @property
    def base_exceptions(self):
        import psycopg2
        return psycopg2.Error

    @staticmethod
    def _api():
        import api
        return api

    def incr(self, key: str, expiry: int, amount: int = 1) -> int:
        """Counts in one statement, so that requests at the same moment on several servers cannot both be the last allowed."""
        if self._api().db_pool is None:
            return self._memory.incr(key, expiry, amount=amount)
        with self._api().system_cursor() as cur:
            cur.execute("""INSERT INTO rate_limits (key, hits, expires_at) VALUES (%(k)s, %(n)s, NOW() + make_interval(secs => %(s)s))
                           ON CONFLICT (key) DO UPDATE SET hits = CASE WHEN rate_limits.expires_at > NOW() THEN rate_limits.hits + %(n)s ELSE %(n)s END,
                               expires_at = CASE WHEN rate_limits.expires_at > NOW() THEN rate_limits.expires_at ELSE EXCLUDED.expires_at END
                           RETURNING hits""", {"k": key, "n": amount, "s": expiry})
            return cur.fetchone()["hits"]

    def get(self, key: str) -> int:
        if self._api().db_pool is None:
            return self._memory.get(key)
        with self._api().system_cursor() as cur:
            cur.execute("SELECT hits FROM rate_limits WHERE key = %s AND expires_at > NOW()", (key,))
            row = cur.fetchone()
            return row["hits"] if row else 0

    def get_expiry(self, key: str) -> float:
        if self._api().db_pool is None:
            return self._memory.get_expiry(key)
        with self._api().system_cursor() as cur:
            cur.execute("SELECT EXTRACT(EPOCH FROM expires_at)::float8 AS at FROM rate_limits WHERE key = %s", (key,))
            row = cur.fetchone()
            return row["at"] if row else time.time()

    def check(self) -> bool:
        return True

    def reset(self) -> int:
        if self._api().db_pool is None:
            return self._memory.reset()
        with self._api().system_cursor() as cur:
            cur.execute("DELETE FROM rate_limits")
            return cur.rowcount

    def clear(self, key: str) -> None:
        if self._api().db_pool is None:
            return self._memory.clear(key)
        with self._api().system_cursor() as cur:
            cur.execute("DELETE FROM rate_limits WHERE key = %s", (key,))
