"""
CLI ("send email") tests.  The BFF runs in-process; `requests.post` is routed to it.
"""
import logging, sys, pathlib
import pytest
from conftest import OID, ADMIN_KEY

CLI_DIR = pathlib.Path(__file__).resolve().parents[2] / "b2c-invite"
sys.path.insert(0, str(CLI_DIR))
import graph_b2c_invite_jwtph as cli            # noqa: E402  (no SSH prompt at import any more)


@pytest.fixture()
def bff_http(client, monkeypatch):
    """Route requests.post(http://bff.test/...) to the in-process FastAPI app."""
    def fake_post(url, json=None, headers=None, timeout=None):
        assert url.startswith("http://bff.test")
        r = client.post(url.replace("http://bff.test", ""), json=json, headers=headers)
        r.text_ = r.text
        return r
    monkeypatch.setattr(cli.requests, "post", fake_post)
    return client


@pytest.fixture()
def cfg():
    return {"invite_api_base": "http://bff.test", "invite_api_key": ADMIN_KEY, "invite_ttl_hours": None,
            "email_provider": "gmail", "email_from_name": "EFM", "gmail_user": "u", "gmail_app_pass": "p"}


def test_register_invite_returns_spa_link(bff_http, cfg):
    d = cli.register_invite(cfg, "driver@example.com", OID)
    assert d["invite_url"].startswith("http://localhost:3085/invite?inv=") and d["ref"]


def test_register_invite_wrong_key_raises(bff_http, cfg):
    cfg["invite_api_key"] = "nope"
    with pytest.raises(RuntimeError, match="refused"):
        cli.register_invite(cfg, "driver@example.com", OID)


def test_dry_run_registers_and_returns_link_without_graph_or_smtp(bff_http, cfg, monkeypatch):
    sent = []
    monkeypatch.setitem(cli._EMAIL_SENDERS, "gmail", lambda **k: sent.append(k))
    out = cli.provision_b2c_user(cfg, "Jane", "Jane", "Doe", "driver@example.com", dry_run=True, dry_run_oid=OID)
    assert out["status"] == "dry_run_invite_registered" and "inv=" in out["invite_link"] and sent == []


def test_full_flow_registers_before_email_and_never_mails_a_password(bff_http, cfg, monkeypatch):
    import graph_clientph
    monkeypatch.setattr(graph_clientph, "get_access_token", lambda c: "tok")
    monkeypatch.setattr(graph_clientph, "upsert_b2c_account",
                        lambda **k: ({"id": OID}, "Tmp-SECRETPASS!", True))
    sent = []
    monkeypatch.setitem(cli._EMAIL_SENDERS, "gmail", lambda **k: sent.append(k))
    out = cli.provision_b2c_user(cfg, "Jane", "Jane", "Doe", "driver@example.com")
    assert out["status"] == "provisioned_and_invited" and "invite_link" not in out   # link not echoed/logged
    assert len(sent) == 1
    mail = sent[0]
    assert mail["invite_link"].startswith("http://localhost:3085/invite?inv=")
    assert "temp_password" not in mail and "Tmp-SECRETPASS!" not in repr(mail)
    assert mail["expires_at"]


def test_no_email_if_registration_fails(bff_http, cfg, monkeypatch):
    import graph_clientph
    monkeypatch.setattr(graph_clientph, "get_access_token", lambda c: "tok")
    monkeypatch.setattr(graph_clientph, "upsert_b2c_account", lambda **k: ({"id": OID}, "x", True))
    cfg["invite_api_key"] = "wrong"
    sent = []
    monkeypatch.setitem(cli._EMAIL_SENDERS, "gmail", lambda **k: sent.append(k))
    with pytest.raises(RuntimeError):
        cli.provision_b2c_user(cfg, "Jane", "Jane", "Doe", "driver@example.com")
    assert sent == []


def test_invite_id_never_written_to_logs(bff_http, cfg, caplog):
    caplog.set_level(logging.DEBUG)
    out = cli.provision_b2c_user(cfg, "Jane", "Jane", "Doe", "driver@example.com", dry_run=True, dry_run_oid=OID)
    raw = out["invite_link"].split("inv=")[1]
    assert raw not in caplog.text


def test_email_html_has_link_and_expiry_but_no_password_block():
    html = cli.build_email_html("Jane", "http://x/invite?inv=ABC", "December 14, 2026 22:47 UTC", "EFM")
    assert "http://x/invite?inv=ABC" in html and "December 14, 2026" in html
    assert "temporary password" not in html.lower() and "{{" not in html


def test_cli_args_backward_compatible():
    a = cli._parse_args(["Jane Doe", "Jane", "Doe", "j@x.com", "+14155552671", "--dry-run"])
    assert (a.display_name, a.email, a.mobile_e164, a.dry_run) == ("Jane Doe", "j@x.com", "+14155552671", True)
