"""
Each test maps to a problem in the design doc (see "Problems addressed").
P1  hint in the e-mail lives 30 days / is a bearer credential
P2  link can be clicked repeatedly until expiry, even after success
P3  no way to revoke
P4  token/policy confusion ("weakest policy sets the bar")
P5  anyone holding an invite id must not be able to consume someone else's invite
"""
import time
import jwt
import pytest
from conftest import ADMIN_KEY, B2C_KEY, OID, EMAIL


def _hint(client, raw):
    return client.post("/api/invites/hint", json={"invite_id": raw})


# ── creation / e-mail link ────────────────────────────────────────────────────

def test_create_returns_spa_link_without_any_jwt(make_invite):
    raw, ref, data = make_invite()
    assert data["invite_url"].startswith("http://localhost:3085/invite?inv=")
    assert "." not in raw and len(raw) >= 43            # opaque 256-bit id, NOT a JWT
    assert "id_token_hint" not in data["invite_url"]    # P1: no credential in the inbox


def test_admin_key_required(client):
    body = {"email": EMAIL, "oid": OID}
    assert client.post("/api/invites", json=body).status_code == 401
    assert client.post("/api/invites", json=body, headers={"X-Api-Key": "wrong"}).status_code == 401


def test_raw_invite_id_not_stored(make_invite, tmp_path):
    raw, _, _ = make_invite()
    import sqlite3, config
    db = config.get_settings().invite_db_path
    dump = "".join(str(r) for r in sqlite3.connect(db).execute("SELECT * FROM invites"))
    assert raw not in dump                               # only the hash is persisted


# ── P1: hint is short-lived and correct for B2C ───────────────────────────────

def test_hint_is_short_lived_and_signed_for_b2c(client, make_invite, keypair):
    raw, _, _ = make_invite()
    r = _hint(client, raw)
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    body = r.json()
    pub = keypair[0].public_key()
    claims = jwt.decode(body["id_token_hint"], pub, algorithms=["RS256"],
                        audience="https://efmnonprod.b2clogin.com/efmnonprod.onmicrosoft.com/B2C_1A_InvitePasswordSet_Test")
    assert claims["iss"] == "https://invite-test.local"
    assert claims["email"] == EMAIL and claims["sub"] == OID and claims["jti"]
    assert claims["exp"] - claims["iat"] == 600           # 10 min, not 30 days
    assert jwt.get_unverified_header(body["id_token_hint"])["kid"] == "invite-hint-key-1"
    assert body["email_masked"] == "d***@example.com"


# ── P2: multi-click before completion OK, dead after completion ───────────────

def test_multiple_clicks_allowed_before_completion_each_gets_new_jti(client, make_invite):
    raw, _, _ = make_invite()
    jtis = {jwt.decode(_hint(client, raw).json()["id_token_hint"], options={"verify_signature": False})["jti"]
            for _ in range(3)}
    assert len(jtis) == 3


def test_link_is_dead_after_completion(client, make_invite):
    raw, ref, _ = make_invite()
    assert _hint(client, raw).status_code == 200
    assert client.post("/api/invites/complete", json={"invite_id": raw}).json() == {"status": "used", "already_completed": False}
    r = _hint(client, raw)                               # double click AFTER success
    assert r.status_code == 410 and r.json()["detail"]["code"] == "invite_used"


def test_complete_is_idempotent(client, make_invite):
    raw, _, _ = make_invite()
    _hint(client, raw)
    client.post("/api/invites/complete", json={"invite_id": raw})
    again = client.post("/api/invites/complete", json={"invite_id": raw})
    assert again.status_code == 200 and again.json()["already_completed"] is True


def test_complete_without_starting_is_rejected(client, make_invite):
    raw, _, _ = make_invite()
    r = client.post("/api/invites/complete", json={"invite_id": raw})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "invite_not_started"


def test_expired_invite(client, make_invite, monkeypatch):
    raw, _, _ = make_invite(ttl_hours=1)
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 2 * 3600)
    r = _hint(client, raw)
    assert r.status_code == 410 and r.json()["detail"]["code"] == "invite_expired"


def test_unknown_invite(client):
    r = _hint(client, "x" * 43)
    assert r.status_code == 404 and r.json()["detail"]["code"] == "invite_not_found"


# ── P3: revoke / supersede ────────────────────────────────────────────────────

def test_revoke_blocks_further_hints(client, make_invite, admin):
    raw, ref, _ = make_invite()
    assert _hint(client, raw).status_code == 200
    assert client.post(f"/api/invites/{ref}/revoke", headers=admin).json()["status"] == "revoked"
    r = _hint(client, raw)
    assert r.status_code == 410 and r.json()["detail"]["code"] == "invite_revoked"


def test_reinvite_supersedes_old_link(client, make_invite):
    old_raw, _, _ = make_invite()
    new_raw, _, _ = make_invite()
    assert _hint(client, old_raw).json()["detail"]["code"] == "invite_revoked"
    assert _hint(client, new_raw).status_code == 200


def test_status_endpoint(client, make_invite, admin):
    raw, ref, _ = make_invite()
    _hint(client, raw)
    s = client.get(f"/api/invites/{ref}", headers=admin).json()
    assert s["status"] == "in_progress" and s["hint_count"] == 1


# ── P4: policy allow-list ─────────────────────────────────────────────────────

def test_complete_requires_invite_policy_token(client, make_invite, claims):
    raw, _, _ = make_invite()
    _hint(client, raw)
    claims["tfp"] = "B2C_1A_SIGNINADAPTIVE_Test"          # a normal sign-in token is NOT proof of the invite
    assert client.post("/api/invites/complete", json={"invite_id": raw}).status_code == 403


def test_complete_missing_policy_claim_rejected(client, make_invite, claims):
    raw, _, _ = make_invite()
    _hint(client, raw)
    del claims["tfp"]
    assert client.post("/api/invites/complete", json={"invite_id": raw}).status_code == 401


# ── P5: only the invited user can consume it ──────────────────────────────────

def test_other_user_cannot_complete(client, make_invite, claims):
    raw, _, _ = make_invite()
    _hint(client, raw)
    claims["oid"] = "00000000-0000-0000-0000-000000000001"
    r = client.post("/api/invites/complete", json={"invite_id": raw})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "invite_user_mismatch"


# ── abuse limits ──────────────────────────────────────────────────────────────

def test_per_invite_hourly_limit(client, make_invite):
    raw, _, _ = make_invite()
    codes = [_hint(client, raw).status_code for _ in range(7)]
    assert codes[:6] == [200] * 6 and codes[6] == 429


def test_per_ip_limit(client, make_invite, monkeypatch):
    monkeypatch.setenv("INVITE_HINT_IP_PER_MINUTE", "2")
    import config; config.get_settings.cache_clear()
    raw, _, _ = make_invite()
    assert [_hint(client, raw).status_code for _ in range(3)] == [200, 200, 429]


# ── optional B2C REST step: B2C itself refuses stale hints ────────────────────

def _jti(client, raw):
    return jwt.decode(_hint(client, raw).json()["id_token_hint"], options={"verify_signature": False})["jti"]


def test_b2c_rest_validate_hint(client, make_invite, admin):
    raw, ref, _ = make_invite()
    jti = _jti(client, raw)
    h = {"X-Api-Key": B2C_KEY}
    assert client.post("/api/b2c/validate-hint", json={"jti": jti}, headers=h).status_code == 200
    client.post("/api/invites/complete", json={"invite_id": raw})                       # driver finished
    r = client.post("/api/b2c/validate-hint", json={"jti": jti}, headers=h)   # replay of the still-unexpired hint
    assert r.status_code == 409 and r.json()["status"] == 409 and "userMessage" in r.json()


def test_b2c_rest_revoked_and_unknown_and_auth(client, make_invite, admin):
    raw, ref, _ = make_invite()
    jti = _jti(client, raw)
    client.post(f"/api/invites/{ref}/revoke", headers=admin)
    h = {"X-Api-Key": B2C_KEY}
    assert client.post("/api/b2c/validate-hint", json={"jti": jti}, headers=h).status_code == 409
    assert client.post("/api/b2c/validate-hint", json={"jti": "nope"}, headers=h).status_code == 409
    assert client.post("/api/b2c/validate-hint", json={"jti": jti}).status_code == 401


# ── credential hygiene ────────────────────────────────────────────────────────

def test_invite_id_is_never_accepted_in_a_url(client, make_invite):
    raw, _, _ = make_invite()
    assert client.post(f"/api/invites/{raw}/hint").status_code in (404, 405)


def test_malformed_invite_id_is_rejected_before_touching_the_store(client):
    for bad in ("short", "x" * 200, "has spaces and ! symbols....", ""):
        assert client.post("/api/invites/hint", json={"invite_id": bad}).status_code == 422
