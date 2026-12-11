"""Thin requests wrapper: never raises on HTTP errors, records a sanitized trace."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import requests

from .logger import get_logger, redact

log = get_logger("http")


@dataclass
class ApiResponse:
    method: str
    url: str
    status: int            # 0 = transport failure
    body: Any
    text: str
    elapsed_ms: float
    content_type: str

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def json(self) -> dict:
        return self.body if isinstance(self.body, dict) else {}

    def get(self, key: str, default: Any = None) -> Any:
        return self.json.get(key, default)

    @property
    def error_code(self) -> str | None:
        """V1/OAuth: `error` string. V2 native: `error.code`."""
        err = self.json.get("error")
        return err.get("code") if isinstance(err, dict) else err

    @property
    def sub_error(self) -> str | None:
        """V1: `suberror`. V2 native: `error.innerError.code`."""
        err = self.json.get("error")
        if isinstance(err, dict):
            return (err.get("innerError") or {}).get("code")
        return self.json.get("suberror")

    @property
    def correlation_id(self) -> str | None:
        err = self.json.get("error")
        if isinstance(err, dict):
            return err.get("correlationId")
        return self.json.get("correlation_id")


class HttpClient:
    def __init__(self, label: str, timeout: float = 30.0):
        self.label = label
        self.timeout = timeout
        self.session = requests.Session()
        self.trace: list[dict] = []
        self.flow_id = str(uuid.uuid4())

    def new_flow(self) -> str:
        self.flow_id = str(uuid.uuid4())
        return self.flow_id

    def request(self, method: str, url: str, *, form: dict | None = None,
                json_body: dict | None = None, headers: dict | None = None) -> ApiResponse:
        hdrs = {"Accept": "application/json", "client-request-id": self.flow_id}
        hdrs.update(headers or {})
        form = {k: v for k, v in (form or {}).items() if v is not None} or None
        t0 = time.perf_counter()
        try:
            r = self.session.request(method, url, data=form, json=json_body,
                                     headers=hdrs, timeout=self.timeout, allow_redirects=False)
            elapsed = (time.perf_counter() - t0) * 1000
            ctype = r.headers.get("Content-Type", "")
            try:
                body = r.json() if "json" in ctype.lower() else None
            except ValueError:
                body = None
            resp = ApiResponse(method, url, r.status_code, body, r.text if body is None else "", elapsed, ctype)
        except requests.RequestException as exc:
            elapsed = (time.perf_counter() - t0) * 1000
            resp = ApiResponse(method, url, 0, None, f"{type(exc).__name__}: {exc}", elapsed, "")

        path = urlparse(url).path
        self.trace.append({"method": method, "path": path, "status": resp.status,
                           "elapsed_ms": round(elapsed, 1), "correlation_id": resp.correlation_id})
        log.debug("%s %s -> %s (%.0f ms) %s", method, path, resp.status, elapsed,
                  redact(resp.json) if resp.body is not None else resp.text[:200])
        return resp
