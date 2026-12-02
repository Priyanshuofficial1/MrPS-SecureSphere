"""Core security primitives for the independent MrPS SecureSphere starter."""
from __future__ import annotations
import hashlib, hmac, secrets, sqlite3, time
from dataclasses import dataclass
from pathlib import Path

ITERATIONS = 310_000

def hash_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    if len(password) < 12:
        raise ValueError("password must be at least 12 characters")
    salt = salt or secrets.token_bytes(16)
    return salt, hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)

def verify_password(password: str, salt: bytes, expected: bytes) -> bool:
    actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return hmac.compare_digest(actual, expected)

def new_session() -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    return token, digest

@dataclass(frozen=True)
class Session:
    user_id: int
    role: str
    expires_at: int

    def active(self, now: int | None = None) -> bool:
        return self.expires_at > (now if now is not None else int(time.time()))

    def require_role(self, role: str) -> None:
        if not self.active():
            raise PermissionError("session expired")
        if self.role != role:
            raise PermissionError("insufficient role")

def connect(path: str | Path) -> sqlite3.Connection:
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript("""
      CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, salt BLOB NOT NULL, password_hash BLOB NOT NULL, role TEXT NOT NULL DEFAULT 'user');
      CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), expires_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS audit_events (id INTEGER PRIMARY KEY, actor_id INTEGER, event TEXT NOT NULL, created_at INTEGER NOT NULL);
      CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are immutable'); END;
      CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are immutable'); END;
    """)
    return db

def record_event(db: sqlite3.Connection, actor_id: int | None, event: str) -> None:
    if not event or len(event) > 200:
        raise ValueError("event must contain 1-200 characters")
    db.execute("INSERT INTO audit_events(actor_id,event,created_at) VALUES(?,?,?)", (actor_id,event,int(time.time())))
    db.commit()
