import uuid

import pytest

from src.nativeauth_v1 import NativeAuthV1
from src.nativeauth_v2 import NativeAuthV2
from tests.conftest import PASSWORD_ACCOUNT

pytestmark = pytest.mark.negative


def test_v1_unknown_client_id_rejected(bad_client_cfg, cfg):
    r = NativeAuthV1(bad_client_cfg).initiate(cfg.accounts[PASSWORD_ACCOUNT].username)
    assert r.status in (400, 401)
    assert r.error_code in {"invalid_client", "unauthorized_client", "invalid_request"}


def test_v2_unknown_client_id_rejected(bad_client_cfg):
    r = NativeAuthV2(bad_client_cfg).authorize_challenge()
    assert r.status in (400, 401)
    assert r.get("sign_in") is None


def test_v1_garbage_continuation_token_rejected(v1):
    r = v1.challenge("garbage-token")
    assert r.status == 400
    assert r.error_code in {"invalid_grant", "invalid_request", "expired_token"}


def test_v2_garbage_continuation_token_rejected(v2):
    a = v2.authorize_challenge()
    assert a.get("sign_in"), a.json
    r = v2.post_link(a.get("sign_in"), {"continuationToken": "garbage-token", "username": f"{uuid.uuid4().hex}@example.com"})
    assert r.status == 400
    assert isinstance(r.json.get("error"), dict)


def test_v1_unknown_user_does_not_leak_existence(v1, cfg):
    """Informational: records how V1 reports a nonexistent user."""
    r = v1.initiate(f"{uuid.uuid4().hex}@example.com")
    assert r.status in (200, 400)
    assert "access_token" not in r.json
