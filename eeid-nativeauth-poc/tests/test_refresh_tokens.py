import pytest

from tests.conftest import PASSWORD_ACCOUNT, VERSIONS

pytestmark = pytest.mark.compare


@pytest.mark.parametrize("version", VERSIONS)
def test_refresh_token_grant_works(journey, record_property, version):
    j = journey(version, PASSWORD_ACCOUNT)
    assert j.flow.success, j.flow.error
    assert j.refresh is not None
    assert j.refresh.ok, j.refresh.error
    assert j.refresh.tokens.get("access_token")
    record_property("refresh_token_rotated", j.refresh.rotated)


@pytest.mark.parametrize("version", VERSIONS)
def test_refresh_keeps_same_subject(journey, version):
    j = journey(version, PASSWORD_ACCOUNT)
    assert j.refresh and j.refresh.ok, j.refresh and j.refresh.error
    if not j.refresh.has_id_token:
        pytest.skip("refresh response carried no id_token")
    assert j.refresh.same_subject is True


@pytest.mark.parametrize("version", VERSIONS)
def test_garbage_refresh_token_rejected(clients, version):
    r = clients[version].refresh("not-a-real-refresh-token")
    assert r.status in (400, 401)
    assert "access_token" not in r.json
