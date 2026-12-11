from __future__ import annotations

import os
from dataclasses import replace

import pytest
from rich.prompt import Prompt

from src.auth_flows import OtpUnavailable, run_journey
from src.config_loader import ConfigError, load_config
from src.nativeauth_v1 import NativeAuthV1
from src.nativeauth_v2 import NativeAuthV2

VERSIONS = ["v1", "v2"]
PASSWORD_ACCOUNT = "password_only"
MFA_ACCOUNTS = ["password_mfa_email", "password_mfa_sms"]
OTP_ACCOUNT = "email_otp"


def pytest_addoption(parser):
    parser.addoption("--interactive", action="store_true",
                     help="prompt on the console for OTP codes (output capture is suspended automatically)")


def pytest_collection_modifyitems(config, items):
    for item in items:
        if "offline" not in item.keywords:
            item.add_marker(pytest.mark.live)


@pytest.fixture(scope="session")
def cfg():
    try:
        return load_config()
    except ConfigError as e:
        pytest.skip(f"live config not ready: {e}")


@pytest.fixture(scope="session")
def v1(cfg):
    return NativeAuthV1(cfg)


@pytest.fixture(scope="session")
def v2(cfg):
    return NativeAuthV2(cfg)


@pytest.fixture(scope="session")
def clients(v1, v2):
    return {"v1": v1, "v2": v2}


@pytest.fixture(scope="session")
def otp_provider(request):
    capman = request.config.pluginmanager.getplugin("capturemanager")
    interactive = request.config.getoption("--interactive")

    def provider(prompt: str, account_key: str) -> str:
        env = os.environ.get(f"EEID_OTP_{account_key.upper()}")
        if env:
            return env
        if not interactive:
            raise OtpUnavailable(prompt)
        with capman.global_and_fixture_disabled():
            return Prompt.ask(f"\n[bold cyan]{prompt}[/]").strip()

    return provider


@pytest.fixture(scope="session")
def journey(cfg, clients, otp_provider):
    """journey(version, account_key) -> Journey. Cached per session so each OTP is entered once."""
    cache: dict = {}

    def get(version: str, account_key: str):
        acct = cfg.accounts.get(account_key)
        if acct is None:
            pytest.skip(f"account {account_key!r} not in config")
        if not acct.usable:
            pytest.skip(f"account {account_key}: {acct.unusable_reason}")
        key = (version, account_key)
        if key not in cache:
            cache[key] = run_journey(version, clients[version], cfg, acct, otp_provider)
        j = cache[key]
        if j.flow.outcome == "otp_required":
            pytest.skip("needs an OTP: re-run with --interactive (and EEID_OTP_<ACCOUNT> if you have one)")
        if j.flow.outcome == "enroll_required":
            pytest.skip(f"{account_key}: user must have an MFA method registered ({j.flow.error})")
        return j

    return get


@pytest.fixture
def bad_client_cfg(cfg):
    """Config whose client IDs are random GUIDs (nonexistent apps)."""
    import uuid
    return replace(cfg, v1_client_id=str(uuid.uuid4()), v2_client_id=str(uuid.uuid4()))
