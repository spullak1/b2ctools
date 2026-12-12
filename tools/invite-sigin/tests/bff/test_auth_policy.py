"""Existing bearer validation + new policy allow-list, against a real RS256 token."""
import time, jwt, pytest
from fastapi import HTTPException

AUD = "bff-client"
ISS = "https://efmnonprod.b2clogin.com/tenant-guid/v2.0/"


@pytest.fixture()
def token_for(env, keypair, monkeypatch):
    import auth

    class _Key:  # stands in for PyJWKClient's signing key
        key = keypair[0].public_key()

    class _Client:
        def get_signing_key_from_jwt(self, _):
            return _Key()

    monkeypatch.setattr(auth, "_get_jwks_client", lambda uri: _Client())

    def make(**extra):
        now = int(time.time())
        claims = {"iss": ISS, "aud": AUD, "exp": now + 300, "iat": now, "oid": "u1", **extra}
        return jwt.encode(claims, keypair[0], algorithm="RS256")
    return make


def _validate(tok):
    import auth, config
    return auth.validate_b2c_token(tok, config.get_settings())


@pytest.mark.parametrize("policy", ["B2C_1A_SIGNINADAPTIVE_Test", "b2c_1a_invitepasswordset_test"])
def test_both_flows_accepted_case_insensitive(token_for, policy):
    assert _validate(token_for(tfp=policy))["oid"] == "u1"


def test_other_policy_rejected(token_for):
    with pytest.raises(HTTPException) as e:
        _validate(token_for(tfp="B2C_1A_PasswordChange"))
    assert e.value.status_code == 403


def test_missing_policy_claim_rejected_by_default(token_for):
    with pytest.raises(HTTPException) as e:
        _validate(token_for())
    assert e.value.status_code == 401


def test_missing_policy_claim_allowed_when_configured(token_for, monkeypatch):
    monkeypatch.setenv("REQUIRE_POLICY_CLAIM", "false")
    import config; config.get_settings.cache_clear()
    assert _validate(token_for())["oid"] == "u1"
