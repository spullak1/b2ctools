"""
invites.py
----------
Server-side invitation store: the single control point that the old design
(30-day signed link straight to B2C) never had.

State machine
-------------
    pending ──hint issued──▶ in_progress ──SPA /complete──▶ used
       │                          │
       └──────── revoke ──────────┴──▶ revoked        (terminal)
       └──────── now > expires_at ───▶ expired        (derived, not stored)

*  A link can be clicked many times while pending / in_progress (the driver may
   close the tab, lose signal, mistype the phone code ...).  Each click mints a
   NEW short-lived hint; nothing long-lived is ever in the e-mail.
*  After `used`, `revoked` or `expired` no further hint is issued.
*  Creating a new invite for the same user supersedes (revokes) older ones.

Storage
-------
SQLite keeps the POC self-contained.  Every transition is a single atomic
statement / BEGIN IMMEDIATE transaction, so swapping in SQL Server, Postgres or
Cosmos (conditional write on `status`) keeps the same guarantees.  The raw
invite id is never stored — only its SHA-256 — so a DB leak yields no live links.
"""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Optional

PENDING, IN_PROGRESS, USED, REVOKED, EXPIRED = (
    "pending", "in_progress", "used", "revoked", "expired",
)
_OPEN = (PENDING, IN_PROGRESS)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS invites (
    id_hash      TEXT PRIMARY KEY,
    ref          TEXT UNIQUE NOT NULL,       -- short, log-safe handle
    email        TEXT NOT NULL,
    oid          TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('pending','in_progress','used','revoked')),
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    created_by   TEXT,
    hint_count   INTEGER NOT NULL DEFAULT 0,
    used_at      INTEGER,
    revoked_at   INTEGER,
    revoke_reason TEXT
);
CREATE INDEX IF NOT EXISTS ix_invites_oid ON invites(oid);
CREATE TABLE IF NOT EXISTS hint_issuances (
    jti        TEXT PRIMARY KEY,
    id_hash    TEXT NOT NULL REFERENCES invites(id_hash),
    issued_at  INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_hint_invite ON hint_issuances(id_hash, issued_at);
"""


def hash_invite_id(raw_id: str) -> str:
    return hashlib.sha256(raw_id.encode()).hexdigest()


class InviteError(Exception):
    """Business-rule rejection.  `code` is stable and shown to the SPA."""

    def __init__(self, code: str, message: str, http_status: int):
        super().__init__(message)
        self.code, self.message, self.http_status = code, message, http_status


@dataclass
class Invite:
    id_hash: str
    ref: str
    email: str
    oid: str
    status: str            # effective status (expiry applied)
    created_at: int
    expires_at: int
    hint_count: int
    used_at: Optional[int]
    revoked_at: Optional[int]
    revoke_reason: Optional[str]


class InviteStore:
    def __init__(self, db_path: str):
        self._path = db_path
        self._lock = threading.Lock()
        with self._conn() as c:
            c.executescript(_SCHEMA)

    # -- plumbing -----------------------------------------------------------
    @contextmanager
    def _conn(self):
        c = sqlite3.connect(self._path, timeout=10, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys=ON")
        try:
            yield c
        finally:
            c.close()          # an unfinished transaction is rolled back on close

    @staticmethod
    def _to_invite(row: sqlite3.Row, now: int) -> Invite:
        status = row["status"]
        if status in _OPEN and now >= row["expires_at"]:
            status = EXPIRED
        return Invite(
            id_hash=row["id_hash"], ref=row["ref"], email=row["email"], oid=row["oid"],
            status=status, created_at=row["created_at"], expires_at=row["expires_at"],
            hint_count=row["hint_count"], used_at=row["used_at"],
            revoked_at=row["revoked_at"], revoke_reason=row["revoke_reason"],
        )

    # -- admin side ---------------------------------------------------------
    def create(self, email: str, oid: str, ttl_seconds: int,
               created_by: str = "cli", now: Optional[int] = None) -> tuple[str, Invite]:
        """Create an invite; supersede any still-open invite for the same user."""
        now = int(now if now is not None else time.time())
        raw_id = secrets.token_urlsafe(32)               # 256-bit, goes in the e-mail
        id_hash = hash_invite_id(raw_id)
        ref = id_hash[:10]
        with self._lock, self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute(
                "UPDATE invites SET status='revoked', revoked_at=?, revoke_reason='superseded' "
                "WHERE oid=? AND status IN ('pending','in_progress')", (now, oid))
            c.execute(
                "INSERT INTO invites(id_hash, ref, email, oid, status, created_at, expires_at, created_by) "
                "VALUES (?,?,?,?, 'pending', ?, ?, ?)",
                (id_hash, ref, email.strip().lower(), oid.lower(), now, now + ttl_seconds, created_by))
            c.execute("COMMIT")
            row = c.execute("SELECT * FROM invites WHERE id_hash=?", (id_hash,)).fetchone()
        return raw_id, self._to_invite(row, now)

    def revoke(self, ref: str, reason: str = "admin", now: Optional[int] = None) -> Invite:
        now = int(now if now is not None else time.time())
        with self._lock, self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM invites WHERE ref=?", (ref,)).fetchone()
            if not row:
                c.execute("ROLLBACK")
                raise InviteError("invite_not_found", "Unknown invite.", 404)
            if row["status"] in _OPEN:
                c.execute("UPDATE invites SET status='revoked', revoked_at=?, revoke_reason=? "
                          "WHERE id_hash=?", (now, reason, row["id_hash"]))
            c.execute("COMMIT")
            row = c.execute("SELECT * FROM invites WHERE ref=?", (ref,)).fetchone()
        return self._to_invite(row, now)

    def get_by_ref(self, ref: str, now: Optional[int] = None) -> Invite:
        now = int(now if now is not None else time.time())
        with self._conn() as c:
            row = c.execute("SELECT * FROM invites WHERE ref=?", (ref,)).fetchone()
        if not row:
            raise InviteError("invite_not_found", "Unknown invite.", 404)
        return self._to_invite(row, now)

    # -- driver side --------------------------------------------------------
    @staticmethod
    def _reject_for_status(status: str) -> None:
        msg = {
            USED:    ("invite_used",    "This invitation has already been used. Please sign in."),
            REVOKED: ("invite_revoked", "This invitation is no longer valid. Ask your manager to send a new one."),
            EXPIRED: ("invite_expired", "This invitation has expired. Ask your manager to send a new one."),
        }.get(status)
        if msg:
            raise InviteError(msg[0], msg[1], 410)

    def issue_hint(self, raw_id: str, jti: str, hint_ttl: int, max_per_hour: int,
                   now: Optional[int] = None) -> Invite:
        """
        Atomically authorise ONE hint for this invite and record its `jti`.
        Raises InviteError (404 unknown, 410 used/revoked/expired, 429 rate limit).
        Call this BEFORE minting the JWT; mint only if it returns.
        """
        now = int(now if now is not None else time.time())
        id_hash = hash_invite_id(raw_id)
        with self._lock, self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM invites WHERE id_hash=?", (id_hash,)).fetchone()
            if not row:
                c.execute("ROLLBACK")
                raise InviteError("invite_not_found", "This invitation link is not valid.", 404)
            inv = self._to_invite(row, now)
            if inv.status not in _OPEN:
                c.execute("ROLLBACK")
                self._reject_for_status(inv.status)
            recent = c.execute(
                "SELECT COUNT(*) FROM hint_issuances WHERE id_hash=? AND issued_at > ?",
                (id_hash, now - 3600)).fetchone()[0]
            if recent >= max_per_hour:
                c.execute("ROLLBACK")
                raise InviteError("rate_limited", "Too many attempts. Please wait a few minutes and try again.", 429)
            c.execute("INSERT INTO hint_issuances(jti, id_hash, issued_at, expires_at) VALUES (?,?,?,?)",
                      (jti, id_hash, now, now + hint_ttl))
            c.execute("UPDATE invites SET status='in_progress', hint_count=hint_count+1 WHERE id_hash=?",
                      (id_hash,))
            c.execute("COMMIT")
            row = c.execute("SELECT * FROM invites WHERE id_hash=?", (id_hash,)).fetchone()
        return self._to_invite(row, now)

    def complete(self, raw_id: str, oid: str, now: Optional[int] = None) -> tuple[Invite, bool]:
        """
        Mark the invite used.  `oid` comes from the VALIDATED bearer token, so
        only the invited user can consume it.  Idempotent for the same user.
        Returns (invite, newly_completed).
        """
        now = int(now if now is not None else time.time())
        id_hash = hash_invite_id(raw_id)
        with self._lock, self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM invites WHERE id_hash=?", (id_hash,)).fetchone()
            if not row:
                c.execute("ROLLBACK")
                raise InviteError("invite_not_found", "This invitation link is not valid.", 404)
            if row["oid"].lower() != oid.lower():
                c.execute("ROLLBACK")
                raise InviteError("invite_user_mismatch", "This invitation belongs to a different user.", 403)
            if row["status"] == USED:
                c.execute("COMMIT")
                return self._to_invite(row, now), False       # idempotent
            if row["status"] == REVOKED:
                c.execute("ROLLBACK")
                self._reject_for_status(REVOKED)
            if row["status"] == PENDING:
                # completion without a hint issuance is not a legitimate path
                c.execute("ROLLBACK")
                raise InviteError("invite_not_started", "This invitation was not started.", 409)
            c.execute("UPDATE invites SET status='used', used_at=? WHERE id_hash=?", (now, id_hash))
            c.execute("COMMIT")
            row = c.execute("SELECT * FROM invites WHERE id_hash=?", (id_hash,)).fetchone()
        return self._to_invite(row, now), True

    # -- B2C REST step ------------------------------------------------------
    def validate_hint(self, jti: str, now: Optional[int] = None) -> tuple[bool, str]:
        """
        Called from inside the B2C journey (REST technical profile) with the
        hint's `jti`.  Lets B2C itself refuse a hint whose invite was used,
        revoked or expired — hints cannot be revoked in B2C, this is the fix.
        """
        now = int(now if now is not None else time.time())
        with self._conn() as c:
            row = c.execute(
                "SELECT i.*, h.expires_at AS hint_exp FROM hint_issuances h "
                "JOIN invites i ON i.id_hash = h.id_hash WHERE h.jti=?", (jti,)).fetchone()
        if not row:
            return False, "unknown_hint"
        inv = self._to_invite(row, now)
        if inv.status not in _OPEN:
            return False, f"invite_{inv.status}"
        return True, "ok"
