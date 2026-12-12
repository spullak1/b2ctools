"""Native Authentication V1 (GA): initiate -> challenge -> token."""
import pytest

from src.claims_validator import hard_failures
from tests.conftest import OTP_ACCOUNT, PASSWORD_ACCOUNT

pytestmark = pytest.mark.v1


def test_password_signin_issues_all_tokens(journey):
    j = journey("v1", PASSWORD_ACCOUNT)
    assert j.flow.success, j.flow.error
    for k in ("id_token", "access_token", "refresh_token"):
        assert j.flow.tokens.get(k), f"{k} missing"


def test_password_signin_has_no_mfa_step(journey):
    j = journey("v1", PASSWORD_ACCOUNT)
    assert j.flow.success, j.flow.error
    assert not j.flow.mfa_performed, "password_only account unexpectedly challenged for MFA (check Conditional Access scope)"


def test_password_signin_call_sequence(journey):
    j = journey("v1", PASSWORD_ACCOUNT)
    assert [s.name for s in j.flow.steps] == ["initiate", "challenge", "token(password)"]


def test_id_token_claims(journey):
    j = journey("v1", PASSWORD_ACCOUNT)
    assert not hard_failures(j.checks), [(c.name, c.detail) for c in hard_failures(j.checks)]


def test_email_otp_signin(journey):
    j = journey("v1", OTP_ACCOUNT)
    assert j.flow.success, j.flow.error
    assert j.flow.tokens.get("id_token")


@pytest.mark.negative
def test_initiate_without_redirect_challenge_type_is_rejected(v1, cfg):
    r = v1.initiate(cfg.accounts[PASSWORD_ACCOUNT].username, challenge_type="password")
    assert r.status == 400
    assert r.error_code in {"invalid_request", "unsupported_challenge_type"}


@pytest.mark.negative
def test_wrong_password_is_rejected(v1, cfg):
    """One attempt only - repeated failures trigger smart lockout on the test account."""
    acct = cfg.accounts[PASSWORD_ACCOUNT]
    if not acct.usable:
        pytest.skip(acct.unusable_reason)
    r = v1.initiate(acct.username)
    assert r.ok, r.json
    r = v1.challenge(r.get("continuation_token"))
    assert r.ok and r.get("challenge_type") == "password", r.json
    r = v1.token_password(r.get("continuation_token"), "Wrong-Password-1!")
    assert r.status == 400
    assert r.error_code == "invalid_grant"
    assert "access_token" not in r.json
