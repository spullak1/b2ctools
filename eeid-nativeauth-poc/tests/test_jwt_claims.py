import pytest

from src.claims_validator import hard_failures
from src.jwt_helper import verify_id_token
from tests.conftest import PASSWORD_ACCOUNT, VERSIONS


@pytest.mark.parametrize("version", VERSIONS)
def test_id_token_header_and_core_claims(journey, cfg, version):
    j = journey(version, PASSWORD_ACCOUNT)
    assert j.flow.success, j.flow.error
    assert j.id_jwt is not None, "id_token missing/undecodable"
    assert j.id_jwt.header.get("alg") == "RS256"
    assert j.id_jwt.header.get("kid")
    assert j.id_claims["aud"] == cfg.client_id(version)
    assert not hard_failures(j.checks), [(c.name, c.detail) for c in hard_failures(j.checks)]


@pytest.mark.parametrize("version", VERSIONS)
def test_access_token_is_decodable_jwt(journey, version):
    j = journey(version, PASSWORD_ACCOUNT)
    assert j.flow.success, j.flow.error
    if j.access_jwt is None:
        pytest.skip("access token is opaque for this resource (not a failure)")
    assert j.access_jwt.claims.get("tid")


@pytest.mark.parametrize("version", VERSIONS)
def test_id_token_signature_verifies(journey, cfg, version):
    if not cfg.verify_signature:
        pytest.skip('set "verify_id_token_signature": true in config to enable')
    j = journey(version, PASSWORD_ACCOUNT)
    assert j.flow.success, j.flow.error
    verify_id_token(j.flow.tokens["id_token"], metadata_url=cfg.oidc_metadata_url, client_id=cfg.client_id(version))
