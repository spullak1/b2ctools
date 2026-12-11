"""Console harness: runs the configured journeys against V1 and V2 and prints a comparison.

  python run_tests.py                          # all usable accounts, both versions
  python run_tests.py --version v2 --account password_mfa_email
  python run_tests.py --no-refresh --verify-signature
  python run_tests.py --pytest -k mfa --interactive -s     # delegate to pytest
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from rich.prompt import Prompt

from src.auth_flows import OtpUnavailable, run_journey
from src.config_loader import ROOT, ConfigError, load_config
from src.jwt_helper import verify_id_token
from src.nativeauth_v1 import NativeAuthV1
from src.nativeauth_v2 import NativeAuthV2
from src.reporting import Reporter, console


def console_otp(prompt: str, account_key: str) -> str:
    env = os.environ.get(f"EEID_OTP_{account_key.upper()}")
    if env:
        return env
    if not sys.stdin.isatty():
        raise OtpUnavailable(prompt)
    return Prompt.ask(f"[bold cyan]{prompt}[/]").strip()


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "--pytest":
        import pytest
        return int(pytest.main(argv[1:]))

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", choices=["v1", "v2", "both"], default="both")
    ap.add_argument("--account", action="append", help="account key (repeatable); default: all usable")
    ap.add_argument("--no-refresh", action="store_true")
    ap.add_argument("--verify-signature", action="store_true", help="verify id_token signature against tenant JWKS")
    ap.add_argument("--config")
    args = ap.parse_args(argv)

    try:
        cfg = load_config(args.config)
    except ConfigError as e:
        console.print(f"[red]Config error:[/] {e}")
        return 2

    versions = ["v1", "v2"] if args.version == "both" else [args.version]
    clients = {"v1": NativeAuthV1(cfg), "v2": NativeAuthV2(cfg)}
    rep = Reporter()
    accounts = [a for k, a in cfg.accounts.items() if not args.account or k in args.account]
    if not accounts:
        console.print("[red]No matching accounts in config.[/]")
        return 2

    for acct in accounts:
        if not acct.usable:
            console.print(f"[yellow]skip {acct.key}: {acct.unusable_reason}[/]")
            continue
        for v in versions:
            console.rule(f"{v.upper()} / {acct.key}")
            j = run_journey(v, clients[v], cfg, acct, console_otp, refresh=not args.no_refresh)
            if j.flow.success and (args.verify_signature or cfg.verify_signature):
                try:
                    verify_id_token(j.flow.tokens["id_token"], metadata_url=cfg.oidc_metadata_url,
                                    client_id=cfg.client_id(v), timeout=cfg.http_timeout)
                    console.print("[green]id_token signature verified[/]")
                except Exception as exc:  # noqa: BLE001 - report any verification failure
                    console.print(f"[red]id_token signature verification failed:[/] {exc}")
                    j.flow.outcome, j.flow.error = "error", f"signature verification failed: {exc}"
            rep.add(j)

    rep.build_comparisons(same_app=cfg.v1_client_id == cfg.v2_client_id)
    rep.print_summary()
    rep.print_comparison()
    jp, mp = rep.write_reports(Path(ROOT) / "reports")
    console.print(f"Reports: {jp}\n         {mp}")

    bad = [j for j in rep.journeys if j.flow.outcome not in ("tokens", "otp_required")
           or any(c.failed_hard for c in j.checks) or (j.refresh and not j.refresh.ok)]
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
