"""Native Authentication V1 (GA): form-encoded, continuation_token, initiate/challenge/token/introspect.

Authority: https://{sub}.ciamlogin.com/{sub}.onmicrosoft.com
"""
from __future__ import annotations

from .config_loader import AppConfig
from .http_client import ApiResponse, HttpClient

CAPABILITIES = "mfa_required registration_required"


class NativeAuthV1:
    version = "v1"

    def __init__(self, cfg: AppConfig, http: HttpClient | None = None):
        self.cfg = cfg
        self.base = cfg.v1_base
        self.client_id = cfg.v1_client_id
        self.http = http or HttpClient("v1", cfg.http_timeout)

    def _post(self, path: str, **form) -> ApiResponse:
        return self.http.request("POST", f"{self.base}/{path}",
                                 form={"client_id": self.client_id, **form},
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})

    def initiate(self, username: str, challenge_type: str = "password redirect",
                 capabilities: str | None = CAPABILITIES) -> ApiResponse:
        return self._post("oauth2/v2.0/initiate", username=username,
                          challenge_type=challenge_type, capabilities=capabilities)

    def challenge(self, continuation_token: str, challenge_type: str = "password redirect",
                  method_id: str | None = None) -> ApiResponse:
        """method_id is only used for the MFA challenge (id from /introspect)."""
        return self._post("oauth2/v2.0/challenge", continuation_token=continuation_token,
                          challenge_type=challenge_type, id=method_id)

    def introspect(self, continuation_token: str) -> ApiResponse:
        return self._post("oauth2/v2.0/introspect", continuation_token=continuation_token)

    def token(self, **form) -> ApiResponse:
        return self._post("oauth2/v2.0/token", **form)

    def token_password(self, continuation_token: str, password: str) -> ApiResponse:
        return self.token(grant_type="password", continuation_token=continuation_token,
                          password=password, scope=self.cfg.scopes)

    def token_oob(self, continuation_token: str, code: str) -> ApiResponse:
        return self.token(grant_type="oob", continuation_token=continuation_token,
                          oob=code, scope=self.cfg.scopes)

    def token_mfa_oob(self, continuation_token: str, code: str) -> ApiResponse:
        return self.token(grant_type="mfa_oob", continuation_token=continuation_token,
                          oob=code, scope=self.cfg.scopes)

    def refresh(self, refresh_token: str) -> ApiResponse:
        return self.token(grant_type="refresh_token", refresh_token=refresh_token, scope=self.cfg.scopes)
