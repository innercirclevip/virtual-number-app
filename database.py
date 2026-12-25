"""
Dedicated SQLite Database Module for Virtual Number App.
Uses DB_PATH from environment variables so you can mount a persistent disk
on Render (e.g. /var/data/virtual_number.db) and never lose messages on restart.
"""

import os
import sqlite3

# Defaults to local file; on Render with a Persistent Disk set DB_PATH=/var/data/virtual_number.db
DB_PATH = os.getenv("DB_PATH", "virtual_number.db")


def get_connection() -> sqlite3.Connection:
    """Open a SQLite connection and ensure its parent directory exists."""
    parent_dir = os.path.dirname(DB_PATH)
    if parent_dir and not os.path.exists(parent_dir):
        os.makedirs(parent_dir, exist_ok=True)
    return sqlite3.connect(DB_PATH)


def init_db() -> None:
    """Create all required tables and default settings if they don't exist."""
    conn = get_connection()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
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
            """
            CREATE TABLE IF NOT EXISTS calls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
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
            """
            CREATE TABLE IF NOT EXISTS contacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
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
            """
            CREATE TABLE IF NOT EXISTS voicemails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                from_number TEXT NOT NULL,
                duration_sec INTEGER DEFAULT 12,
                transcript TEXT NOT NULL,
                audio_url TEXT DEFAULT '',
                created_at TEXT NOT NULL
            )
            """
        )
        # Ensure existing databases get the audio_url column safely
        try:
            conn.execute("ALTER TABLE voicemails ADD COLUMN audio_url TEXT DEFAULT ''")
        except sqlite3.OperationalError:
            pass
        # Default routing & security rules
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('dnd', 'false')")
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('forward_number', '')")
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('auto_reply', '')")
        conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES ('app_pin', '1234')")
        conn.commit()
    finally:
        conn.close()