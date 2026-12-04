"""All SQLite code lives here. The database file is created automatically."""
import os
import sqlite3
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
DB_PATH = os.path.join(INSTANCE_DIR, "secureauth.db")


def now():
    return datetime.now().strftime("%d %b %Y, %I:%M:%S %p")


def query(sql, params=(), one=False):
    """Run one SQL statement. The ? placeholders prevent SQL injection."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        with conn:  # commits automatically
            rows = conn.execute(sql, params).fetchall()
    finally:
        conn.close()
    if one:
        return rows[0] if rows else None
    return rows


def init_db():
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    query("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name     TEXT NOT NULL,
            email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
            username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            created_at    TEXT NOT NULL
        )""")
    query("""
        CREATE TABLE IF NOT EXISTS login_activity (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id    INTEGER NOT NULL REFERENCES users(id),
            event      TEXT NOT NULL,
            success    INTEGER NOT NULL,
            ip_address TEXT,
            created_at TEXT NOT NULL
        )""")


def create_user(full_name, email, username, password_hash):
    query("INSERT INTO users (full_name, email, username, password_hash, created_at) "
          "VALUES (?, ?, ?, ?, ?)", (full_name, email, username, password_hash, now()))


def find_by_username(username):
    return query("SELECT * FROM users WHERE username = ?", (username,), one=True)


def find_by_email(email):
    return query("SELECT * FROM users WHERE email = ?", (email,), one=True)


def find_by_id(user_id):
    return query("SELECT * FROM users WHERE id = ?", (user_id,), one=True)


def log_activity(user_id, event, success, ip):
    query("INSERT INTO login_activity (user_id, event, success, ip_address, created_at) "
          "VALUES (?, ?, ?, ?, ?)", (user_id, event, int(success), ip, now()))


def recent_activity(user_id, limit=8):
    return query("SELECT * FROM login_activity WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                 (user_id, limit))


def previous_login(user_id):
    """The successful login before the current one (None on the first login)."""
    return query("SELECT * FROM login_activity WHERE user_id = ? AND event = 'Login successful' "
                 "ORDER BY id DESC LIMIT 1 OFFSET 1", (user_id,), one=True)
