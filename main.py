"""
Dedicated Database Module for Virtual Number App.
- Uses PostgreSQL automatically when DATABASE_URL is set (persistent forever on Render).
- Falls back to SQLite (DB_PATH or virtual_number.db) when running locally.
"""

import os
import sqlite3

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
# Render/Heroku sometimes provide postgres:// which psycopg2 expects as postgresql://
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

IS_POSTGRES = bool(DATABASE_URL)
DB_PATH = os.getenv("DB_PATH", "virtual_number.db")

if IS_POSTGRES:
    import psycopg2
    import psycopg2.extras


class _RowProxy(dict):
    """Allows both row['col'] and row[0] access like sqlite3.Row."""
    def __init__(self, data, keys):
        super().__init__(zip(keys, data))
        self._tuple = tuple(data)

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._tuple[key]
        return super().__getitem__(key)


class _CursorWrapper:
    def __init__(self, cursor, is_pg):
        self._cur = cursor
        self._is_pg = is_pg

    def fetchone(self):
        row = self._cur.fetchone()
        if row is None:
            return None
        if self._is_pg:
            keys = [d[0] for d in self._cur.description]
            return _RowProxy(row, keys)
        return row

    def fetchall(self):
        rows = self._cur.fetchall()
        if not rows:
            return []
        if self._is_pg:
            keys = [d[0] for d in self._cur.description]
            return [_RowProxy(r, keys) for r in rows]
        return rows


class _DBConnection:
    """Thin wrapper unifying SQLite and PostgreSQL queries."""
    def __init__(self, conn, is_pg):
        self._conn = conn
        self._is_pg = is_pg
        self.row_factory = None

    def _adapt_sql(self, query: str) -> str:
        if not self._is_pg:
            return query
        q = query.replace("?", "%s")
        if "INSERT OR IGNORE INTO" in q:
            q = q.replace("INSERT OR IGNORE INTO", "INSERT INTO")
            q = q.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
        elif "INSERT OR REPLACE INTO settings" in q:
            q = (
                "INSERT INTO settings (key, value) VALUES (%s, %s) "
                "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value"
            )
        return q

    def execute(self, query: str, params: tuple = ()):
        adapted = self._adapt_sql(query)
        if self._is_pg:
            cur = self._conn.cursor()
            cur.execute(adapted, params)
            return _CursorWrapper(cur, True)
        return self._conn.execute(adapted, params)

    def commit(self):
        self._conn.commit()

    def close(self):
        self._conn.close()


def get_connection() -> _DBConnection:
    """Open a PostgreSQL connection if DATABASE_URL is set, otherwise SQLite."""
    if IS_POSTGRES:
        try:
            return _DBConnection(psycopg2.connect(DATABASE_URL, connect_timeout=5), True)
        except Exception as exc:
            print(f"[DB ERROR] PostgreSQL connection failed: {exc}")
            raise
    parent_dir = os.path.dirname(DB_PATH)
    if parent_dir and not os.path.exists(parent_dir):
        os.makedirs(parent_dir, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return _DBConnection(conn, False)


def init_db() -> None:
    """Create all required tables and default settings if they don't exist."""
    pk = "SERIAL PRIMARY KEY" if IS_POSTGRES else "INTEGER PRIMARY KEY AUTOINCREMENT"
    conn = get_connection()
    try:
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS messages (
                id {pk},
                message_sid TEXT UNIQUE NOT NULL,
                direction TEXT NOT NULL,
                from_number TEXT NOT NULL,
                to_number TEXT NOT NULL,
                body TEXT NOT NULL,
                received_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS calls (
                id {pk},
                call_sid TEXT UNIQUE NOT NULL,
                direction TEXT NOT NULL,
                from_number TEXT NOT NULL,
                to_number TEXT NOT NULL,
                status TEXT NOT NULL,
                duration_sec INTEGER DEFAULT 0,
                started_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS contacts (
                id {pk},
                phone_number TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS voicemails (
                id {pk},
                from_number TEXT NOT NULL,
                duration_sec INTEGER DEFAULT 12,
                transcript TEXT NOT NULL,
                audio_url TEXT DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS portal_messages (
                id {pk},
                client_id TEXT NOT NULL,
                sender TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        if not IS_POSTGRES:
            try:
                conn.execute("ALTER TABLE voicemails ADD COLUMN audio_url TEXT DEFAULT ''")
            except sqlite3.OperationalError:
                pass
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('dnd', 'false')")
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('forward_number', '')")
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('auto_reply', '')")
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('app_pin', '1234')")
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('portal_access_code', 'HELP2027')")
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('portal_pending_amount', '$0.00')")
        existing_portal = conn.execute(
            "SELECT COUNT(*) AS cnt FROM portal_messages WHERE client_id = 'default'"
        ).fetchone()
        if existing_portal and int(existing_portal[0]) == 0:
            conn.execute(
                """
                INSERT INTO portal_messages (client_id, sender, body, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    "default",
                    "agent",
                    "Hello customer, please present your customer ID code so we can assist you. Once you upload your ID code, we will connect you right away.",
                    "2026-12-24T00:00:00+00:00",
                ),
            )
        conn.commit()
    except Exception as exc:
        print(f"[DB INIT ERROR] {exc}")
        raise
    finally:
        conn.close()