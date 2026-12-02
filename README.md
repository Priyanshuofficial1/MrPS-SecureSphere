# MrPS SecureSphere

A lightweight, independently implemented secure web-app foundation by MrPS. This codebase is original and is **not copied** from Ctrl-Joy/SecureSphere (whose repository had no verifiable LICENSE file at inspection time).

## Included in this starter

- SQLite schema for users, sessions, and audit events
- PBKDF2-HMAC-SHA256 password-hashing primitives with per-user random salts
- Opaque random session-token generation and hash helper
- Session-expiry and role-check primitives
- Append-only audit-event database triggers
- Local health endpoint with baseline browser security headers
- Unit tests for password hashing, session expiry, role checks, and audit immutability

## Run

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
pytest
python -m securesphere --db ./securesphere.db --host 127.0.0.1 --port 8787
```

Current scope is a security-core starter plus a health endpoint; registration, login, session persistence, CSRF enforcement, and the full dashboard are not implemented yet. It is not production-ready. Add those flows, HTTPS, MFA, rate limiting, operational monitoring, and an external security review before handling real accounts.
