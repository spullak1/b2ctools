"""Logging with secret redaction. Rich console + plain file under ./logs."""
from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from rich.logging import RichHandler

SECRET_KEYS = {
    "password", "continuation_token", "continuationToken", "access_token",
    "id_token", "refresh_token", "oob", "otp", "code", "client_secret",
}
_configured = False


def redact(value: Any) -> Any:
    """Recursively mask secret-bearing keys (tokens, passwords, OTPs, auth codes)."""
    if isinstance(value, dict):
        return {k: ("***" if k in SECRET_KEYS else redact(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def _configure() -> None:
    global _configured
    if _configured:
        return
    level = os.environ.get("EEID_LOG_LEVEL", "INFO").upper()
    root = logging.getLogger("eeid")
    root.setLevel(level)
    root.propagate = False
    root.addHandler(RichHandler(rich_tracebacks=True, show_path=False, markup=False))
    log_dir = Path(__file__).resolve().parent.parent / "logs"
    log_dir.mkdir(exist_ok=True)
    fh = logging.FileHandler(log_dir / "run.log", encoding="utf-8")
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root.addHandler(fh)
    _configured = True


def get_logger(name: str) -> logging.Logger:
    _configure()
    return logging.getLogger(f"eeid.{name}")
