"""Second-factor behaviour (Conditional Access 'require MFA' + email/SMS OTP) on both APIs."""
import pytest

from src.claims_validator import hard_failures
from tests.conftest import MFA_ACCOUNTS, VERSIONS

pytestmark = pytest.mark.mfa


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("account", MFA_ACCOUNTS)
def test_mfa_journey_completes(journey, cfg, version, account):
    j = journey(version, account)
    assert j.flow.success, j.flow.error
    assert j.flow.mfa_performed, "no second factor was requested - is the CA policy scoped to this user/app?"
    assert j.flow.mfa_channel == cfg.accounts[account].mfa_channel


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("account", MFA_ACCOUNTS)
def test_mfa_tokens_and_claims(journey, record_property, version, account):
    j = journey(version, account)
    assert j.flow.success, j.flow.error
    assert j.flow.tokens.get("id_token") and j.flow.tokens.get("access_token")
    assert not hard_failures(j.checks), [(c.name, c.detail) for c in hard_failures(j.checks)]
    record_property("amr", j.id_claims.get("amr"))
    record_property("warnings", [c.name for c in j.checks if not c.passed])


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("account", MFA_ACCOUNTS)
def test_mfa_adds_calls_vs_single_factor(journey, version, account):
    mfa, base = journey(version, account), journey(version, "password_only")
    assert mfa.flow.http_calls > base.flow.http_calls
