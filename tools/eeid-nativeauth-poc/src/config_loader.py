"""Load config/config.json + .env into typed objects."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
FIRST_FACTORS = {"password", "email_otp"}
MFA_CHANNELS = {"email", "sms"}


class ConfigError(Exception):
    pass


def is_placeholder(value: object) -> bool:
    if value is None:
        return True
    s = str(value).strip()
    return s == "" or "REPLACE" in s.upper()


@dataclass(frozen=True)
class Account:
    key: str
    username: str
    password: str | None
    first_factor: str
    mfa: bool
    mfa_channel: str
    enabled: bool = True

    @property
    def unusable_reason(self) -> str | None:
        if not self.enabled:
            return "disabled in config"
        if is_placeholder(self.username):
            return "username is still a placeholder"
        if self.first_factor == "password" and not self.password:
            return "password env var not set"
        return None

    @property
    def usable(self) -> bool:
        return self.unusable_reason is None


@dataclass(frozen=True)
class AppConfig:
    tenant_subdomain: str
    tenant_id: str
    scopes: str
    http_timeout: float
    verify_signature: bool
    v1_client_id: str
    v1_base: str
    v2_client_id: str
    v2_base: str
    oidc_metadata_url: str
    accounts: dict[str, Account] = field(default_factory=dict)

    def client_id(self, version: str) -> str:
        return self.v1_client_id if version == "v1" else self.v2_client_id


def load_config(path: str | os.PathLike | None = None) -> AppConfig:
    load_dotenv(ROOT / ".env")
    cfg_path = Path(path or os.environ.get("EEID_CONFIG") or ROOT / "config" / "config.json")
    if not cfg_path.exists():
        raise ConfigError(f"Config not found: {cfg_path}. Copy config.template.json to config.json.")
    raw = json.loads(cfg_path.read_text(encoding="utf-8"))

    sub = raw.get("tenant_subdomain", "")
    tenant_id = raw.get("tenant_id", "")
    problems = [n for n, v in (
        ("tenant_subdomain", sub), ("tenant_id", tenant_id),
        ("v1.client_id", raw.get("v1", {}).get("client_id")),
        ("v2.client_id", raw.get("v2", {}).get("client_id")),
    ) if is_placeholder(v)]
    if problems:
        raise ConfigError("Fill in config values: " + ", ".join(problems))

    v1_base = (raw["v1"].get("authority") or f"https://{sub}.ciamlogin.com/{sub}.onmicrosoft.com").rstrip("/")
    host = raw["v2"].get("authority_host") or f"{sub}.ciamlogin.com"
    v2_base = f"https://{host}/{tenant_id}"
    oidc = raw.get("oidc_metadata_url") or f"https://{sub}.ciamlogin.com/{tenant_id}/v2.0/.well-known/openid-configuration"

    accounts: dict[str, Account] = {}
    for key, a in raw.get("accounts", {}).items():
        ff = a.get("first_factor", "password")
        if ff not in FIRST_FACTORS:
            raise ConfigError(f"account {key}: first_factor must be one of {sorted(FIRST_FACTORS)}")
        ch = a.get("mfa_channel", "email")
        if ch not in MFA_CHANNELS:
            raise ConfigError(f"account {key}: mfa_channel must be one of {sorted(MFA_CHANNELS)}")
        pw_env = a.get("password_env")
        accounts[key] = Account(
            key=key, username=a.get("username", ""),
            password=os.environ.get(pw_env) if pw_env else None,
            first_factor=ff, mfa=bool(a.get("mfa", False)), mfa_channel=ch,
            enabled=bool(a.get("enabled", True)),
        )

    return AppConfig(
        tenant_subdomain=sub, tenant_id=tenant_id,
        scopes=raw.get("scopes", "openid profile offline_access"),
        http_timeout=float(raw.get("http_timeout_seconds", 30)),
        verify_signature=bool(raw.get("verify_id_token_signature", False)),
        v1_client_id=raw["v1"]["client_id"], v1_base=v1_base,
        v2_client_id=raw["v2"]["client_id"], v2_base=v2_base,
        oidc_metadata_url=oidc, accounts=accounts,
    )
