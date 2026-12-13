import json, os, sys, time, pathlib
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

SRC = pathlib.Path(__file__).resolve().parents[1] / "bff" / "src"
sys.path.insert(0, str(SRC))

ADMIN_KEY = "test-admin-key"
B2C_KEY = "test-b2c-key"
OID = "7dc0d6b8-8c49-42fc-b0bc-549ac62482f5"
EMAIL = "driver@example.com"


@pytest.fixture(scope="session")
def keypair(tmp_path_factory):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    d = tmp_path_factory.mktemp("keys")
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    path = d / "hint_private.pem"
    path.write_bytes(pem)
    return key, str(path)


@pytest.fixture()
def env(tmp_path, keypair, monkeypatch):
    _, key_path = keypair
    monkeypatch.setenv("B2C_TENANT_ID", "tenant-guid")
    monkeypatch.setenv("BFF_CLIENT_ID", "bff-client")
    monkeypatch.setenv("GRAPH_CLIENT_ID", "g")
    monkeypatch.setenv("GRAPH_CLIENT_SECRET", "s")
    monkeypatch.setenv("GRAPH_TENANT_ID", "tenant-guid")
    monkeypatch.setenv("INVITE_DB_PATH", str(tmp_path / "invites.db"))
    monkeypatch.setenv("INVITE_HINT_PRIVATE_KEY_PATH", key_path)
    monkeypatch.setenv("INVITE_ADMIN_API_KEY", ADMIN_KEY)
    monkeypatch.setenv("B2C_REST_API_KEY", B2C_KEY)
    monkeypatch.setenv("ALLOWED_POLICIES", json.dumps(["B2C_1A_SIGNINADAPTIVE_Test", "B2C_1A_InvitePasswordSet_Test"]))
    monkeypatch.setenv("INVITE_POLICIES", json.dumps(["B2C_1A_InvitePasswordSet_Test"]))
    monkeypatch.setenv("INVITE_HINT_IP_PER_MINUTE", "1000")
    import config
    config.get_settings.cache_clear()
    import invite_routes
    invite_routes._store_for.cache_clear()
    invite_routes._ip_limiter._hits.clear()
    yield
    config.get_settings.cache_clear()


@pytest.fixture()
def claims():
    """Mutable claim set the fake B2C auth dependency returns."""
    return {"oid": OID, "tfp": "B2C_1A_InvitePasswordSet_Test", "aud": "bff-client"}


@pytest.fixture()
def client(env, claims):
    from fastapi.testclient import TestClient
    import main
    from auth import get_current_claims
    main.app.dependency_overrides[get_current_claims] = lambda: claims
    yield TestClient(main.app)
    main.app.dependency_overrides.clear()


@pytest.fixture()
def admin():
    return {"X-Api-Key": ADMIN_KEY}


@pytest.fixture()
def make_invite(client, admin):
    def _make(email=EMAIL, oid=OID, ttl_hours=None):
        body = {"email": email, "oid": oid}
        if ttl_hours:
            body["ttl_hours"] = ttl_hours
        r = client.post("/api/invites", json=body, headers=admin)
        assert r.status_code == 201, r.text
        data = r.json()
        raw = data["invite_url"].split("inv=")[1]
        return raw, data["ref"], data
    return _make
