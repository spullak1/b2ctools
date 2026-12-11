"""Native Authentication V2 (preview): authorize-challenge -> follow HAL links -> code exchange."""
import pytest

from src.claims_validator import hard_failures
from tests.conftest import OTP_ACCOUNT, PASSWORD_ACCOUNT

pytestmark = pytest.mark.v2


def test_authorize_challenge_offers_journey_links(v2):
    r = v2.authorize_challenge()
    assert r.status == 401, r.json or r.text
    assert r.get("error") == "InsufficientAuthorization"
    assert r.get("continuation_token")
    assert r.get("sign_in"), "sign_in link missing (is the app associated with a sign-in user flow?)"


def test_signin_start_returns_hal_method_selection(v2, cfg):
    acct = cfg.accounts[PASSWORD_ACCOUNT]
    if not acct.usable:
        pytest.skip(acct.unusable_reason)
    a = v2.authorize_challenge()
    r = v2.post_link(a.get("sign_in"), {"continuationToken": a.get("continuation_token"), "username": acct.username})
    assert r.ok, r.json
    assert r.get("state") == "interactionRequired" and r.get("action") == "challenge"
    types = [m["type"] for m in r.json["_embedded"]["methods"]]
    assert "password" in types, types


def test_password_signin_issues_all_tokens(journey):
    j = journey("v2", PASSWORD_ACCOUNT)
    assert j.flow.success, j.flow.error
    for k in ("id_token", "access_token", "refresh_token"):
        assert j.flow.tokens.get(k), f"{k} missing (offline_access in scopes?)"


def test_password_signin_has_no_mfa_step(journey):
    j = journey("v2", PASSWORD_ACCOUNT)
    assert j.flow.success, j.flow.error
    assert not j.flow.mfa_performed


def test_id_token_claims(journey):
    j = journey("v2", PASSWORD_ACCOUNT)
    assert not hard_failures(j.checks), [(c.name, c.detail) for c in hard_failures(j.checks)]


def test_email_otp_signin(journey):
    j = journey("v2", OTP_ACCOUNT)
    assert j.flow.success, j.flow.error


@pytest.mark.negative
def test_wrong_password_is_rejected(v2, cfg):
    """One attempt only - repeated failures trigger smart lockout on the test account."""
    acct = cfg.accounts[PASSWORD_ACCOUNT]
    if not acct.usable:
        pytest.skip(acct.unusable_reason)
    a = v2.authorize_challenge()
    r = v2.post_link(a.get("sign_in"), {"continuationToken": a.get("continuation_token"), "username": acct.username})
    pw = next(m for m in r.json["_embedded"]["methods"] if m["type"] == "password")
    r = v2.post_link(pw["_links"]["challenge"]["href"], {"continuationToken": r.get("continuationToken")})
    assert r.ok and r.get("action") == "verify", r.json
    r = v2.post_link(r.json["_links"]["verify"]["href"],
                     {"continuationToken": r.get("continuationToken"), "password": "Wrong-Password-1!"})
    assert r.status in (400, 401)
    assert isinstance(r.json.get("error"), dict), "expected the nested native error envelope"
    assert "access_token" not in r.json
