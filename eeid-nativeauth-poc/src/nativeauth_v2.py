"""Native Authentication V2 (preview): response-driven HAL flow.

  POST {origin}/{tenant}/oauth2/v2.0/authorize-challenge   (form)  -> 401 + sign_in link + continuation_token
  POST <returned link>                                      (JSON)  -> HAL: state/action/_links/_embedded
  POST <continue link> (authorize-challenge, form)                  -> {"code": ...}
  POST {origin}/{tenant}/oauth2/v2.0/token                  (form)  -> tokens

Links are followed exactly as returned (never rebuilt); their authority is validated before any
secret is sent. Non-browser clients don't need a custom domain; browser/BYO-UX clients do.
"""
from __future__ import annotations

from urllib.parse import urljoin, urlparse

from .config_loader import AppConfig
from .http_client import ApiResponse, HttpClient

HAL_HEADERS = {"Content-Type": "application/json", "Accept": "application/hal+json"}


class UntrustedLink(Exception):
    pass


class NativeAuthV2:
    version = "v2"

    def __init__(self, cfg: AppConfig, http: HttpClient | None = None):
        self.cfg = cfg
        self.base = cfg.v2_base                      # https://{host}/{tenant_id}
        self.client_id = cfg.v2_client_id
        self.origin = f"{urlparse(self.base).scheme}://{urlparse(self.base).netloc}"
        self.http = http or HttpClient("v2", cfg.http_timeout)

    # -- link handling -------------------------------------------------
    def resolve(self, href: str) -> str:
        url = urljoin(self.origin + "/", href)
        if urlparse(url).netloc.lower() != urlparse(self.origin).netloc.lower():
            raise UntrustedLink(f"refusing to send secrets to unexpected authority: {urlparse(url).netloc}")
        return url

    # -- OAuth operations (form-encoded) -------------------------------
    def authorize_challenge(self, scope: str | None = None, claims: str | None = None) -> ApiResponse:
        return self.http.request(
            "POST", f"{self.base}/oauth2/v2.0/authorize-challenge",
            form={"client_id": self.client_id, "scope": scope or self.cfg.scopes,
                  "response_type": "code", "claims": claims},
            headers={"Content-Type": "application/x-www-form-urlencoded"})

    def resume_authorization(self, continue_href: str, continuation_token: str) -> ApiResponse:
        return self.http.request("POST", self.resolve(continue_href),
                                 form={"continuation_token": continuation_token},
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})

    def exchange_code(self, code: str) -> ApiResponse:
        return self.http.request(
            "POST", f"{self.base}/oauth2/v2.0/token",
            form={"client_id": self.client_id, "grant_type": "authorization_code", "code": code},
            headers={"Content-Type": "application/x-www-form-urlencoded"})

    def refresh(self, refresh_token: str) -> ApiResponse:
        # Standard OAuth refresh grant. The V2 reference documents only the authorization_code
        # exchange; this call is therefore part of what the harness is *testing*.
        return self.http.request(
            "POST", f"{self.base}/oauth2/v2.0/token",
            form={"client_id": self.client_id, "grant_type": "refresh_token",
                  "refresh_token": refresh_token, "scope": self.cfg.scopes},
            headers={"Content-Type": "application/x-www-form-urlencoded"})

    # -- native (JSON/HAL) operations ----------------------------------
    def post_link(self, href: str, body: dict, method: str = "POST") -> ApiResponse:
        return self.http.request(method, self.resolve(href), json_body=body, headers=HAL_HEADERS)
