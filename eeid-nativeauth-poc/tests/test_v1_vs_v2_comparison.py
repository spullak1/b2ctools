"""Same user through both APIs: tokens must be equivalent where it matters."""
import pytest

from src.claims_validator import compare_claims
from tests.conftest import PASSWORD_ACCOUNT

pytestmark = pytest.mark.compare


def test_core_claims_equivalent(journey, cfg, record_property):
    a, b = journey("v1", PASSWORD_ACCOUNT), journey("v2", PASSWORD_ACCOUNT)
    assert a.flow.success and b.flow.success, (a.flow.error, b.flow.error)
    diff = compare_claims(a.id_claims, b.id_claims, same_app=cfg.v1_client_id == cfg.v2_client_id)
    record_property("claims_only_v1", diff["only_v1"])
    record_property("claims_only_v2", diff["only_v2"])
    record_property("claims_differing", list(diff["differing"]))
    for k in ("ver", "tid", "iss"):
        assert a.id_claims.get(k) == b.id_claims.get(k), f"claim {k!r} differs between V1 and V2"
    assert a.id_claims.get("oid") == b.id_claims.get("oid"), "same user must have same oid"


def test_same_user_identity_claims(journey):
    a, b = journey("v1", PASSWORD_ACCOUNT), journey("v2", PASSWORD_ACCOUNT)
    ident = lambda c: {str(c.get(k)).lower() for k in ("email", "preferred_username") if c.get(k)}
    assert ident(a.id_claims) & ident(b.id_claims), (ident(a.id_claims), ident(b.id_claims))


def test_both_issue_refresh_tokens(journey):
    a, b = journey("v1", PASSWORD_ACCOUNT), journey("v2", PASSWORD_ACCOUNT)
    assert a.flow.tokens.get("refresh_token") and b.flow.tokens.get("refresh_token")
