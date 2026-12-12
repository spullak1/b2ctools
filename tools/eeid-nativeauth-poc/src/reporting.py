"""Rich console tables + JSON/Markdown reports. Reports never contain tokens, passwords or OTPs."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console
from rich.table import Table

from .auth_flows import Journey
from .claims_validator import compare_claims

console = Console()
SHOW_CLAIMS = ("ver", "iss", "aud", "tid", "sub", "oid", "email", "emails", "preferred_username",
               "name", "amr", "acr", "idp", "iat", "exp")


@dataclass
class Reporter:
    journeys: list[Journey] = field(default_factory=list)
    comparisons: list[dict] = field(default_factory=list)

    def add(self, j: Journey) -> None:
        self.journeys.append(j)

    # ------------------------------------------------------------ console
    def print_summary(self) -> None:
        t = Table(title="Native Authentication journeys", show_lines=False)
        for c in ("Ver", "Account", "Outcome", "MFA", "Calls", "Total ms", "id", "access", "refresh", "Refresh grant", "Claim checks"):
            t.add_column(c)
        for j in self.journeys:
            f, tk = j.flow, j.flow.tokens
            hard = [c for c in j.checks if c.failed_hard]
            warn = [c for c in j.checks if not c.passed and c.severity == "warn"]
            style = {"tokens": "green", "otp_required": "yellow"}.get(f.outcome, "red")
            rf = "-" if j.refresh is None else ("ok" + (" (rotated)" if j.refresh.rotated else "")) if j.refresh.ok else "FAIL"
            t.add_row(f.version.upper(), f.account_key, f"[{style}]{f.outcome}[/]",
                      (f.mfa_channel or "yes") if f.mfa_performed else "-", str(f.http_calls), f"{f.total_ms:.0f}",
                      "Y" if tk.get("id_token") else "-", "Y" if tk.get("access_token") else "-",
                      "Y" if tk.get("refresh_token") else "-", rf,
                      f"[red]{len(hard)} fail[/]" if hard else (f"[yellow]{len(warn)} warn[/]" if warn else ("[green]ok[/]" if j.checks else "-")))
        console.print(t)
        for j in self.journeys:
            if j.flow.error:
                console.print(f"[red]{j.flow.version.upper()}/{j.flow.account_key}[/]: {j.flow.error}")

    def build_comparisons(self, same_app: bool) -> None:
        by = {(j.version, j.account.key): j for j in self.journeys if j.flow.success}
        self.comparisons = []
        for key in sorted({k for _, k in by}):
            a, b = by.get(("v1", key)), by.get(("v2", key))
            if not (a and b):
                continue
            self.comparisons.append({
                "account": key,
                "calls": (a.flow.http_calls, b.flow.http_calls),
                "total_ms": (a.flow.total_ms, b.flow.total_ms),
                "mfa": (a.flow.mfa_performed, b.flow.mfa_performed),
                "refresh_token": (bool(a.flow.tokens.get("refresh_token")), bool(b.flow.tokens.get("refresh_token"))),
                "claims": compare_claims(a.id_claims, b.id_claims, same_app=same_app),
            })

    def print_comparison(self) -> None:
        for c in self.comparisons:
            t = Table(title=f"V1 vs V2 - {c['account']}")
            for col in ("Metric", "V1", "V2"):
                t.add_column(col)
            t.add_row("HTTP calls", str(c["calls"][0]), str(c["calls"][1]))
            t.add_row("Total ms", f"{c['total_ms'][0]:.0f}", f"{c['total_ms'][1]:.0f}")
            t.add_row("MFA performed", str(c["mfa"][0]), str(c["mfa"][1]))
            t.add_row("refresh_token issued", str(c["refresh_token"][0]), str(c["refresh_token"][1]))
            cl = c["claims"]
            t.add_row("id_token claims only in", ", ".join(cl["only_v1"]) or "-", ", ".join(cl["only_v2"]) or "-")
            for k, (x, y) in cl["differing"].items():
                t.add_row(f"claim '{k}' differs", str(x), str(y))
            console.print(t)

    # ------------------------------------------------------------ files
    def _journey_dict(self, j: Journey) -> dict:
        f = j.flow
        return {
            "version": f.version, "account": f.account_key, "outcome": f.outcome, "error": f.error,
            "mfa_performed": f.mfa_performed, "mfa_channel": f.mfa_channel,
            "total_ms": f.total_ms, "steps": [vars(s) for s in f.steps],
            "token_types_issued": sorted(k for k in f.tokens if k.endswith("_token")),
            "id_token_header": j.id_jwt.header if j.id_jwt else None,
            "id_token_claims": {k: v for k, v in j.id_claims.items() if k in SHOW_CLAIMS},
            "access_token_header_alg": (j.access_jwt.header.get("alg") if j.access_jwt else None),
            "checks": [vars(c) for c in j.checks],
            "refresh": None if j.refresh is None else {k: v for k, v in vars(j.refresh).items() if k != "tokens"},
        }

    def write_reports(self, out_dir: Path) -> tuple[Path, Path]:
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        data = {"generated_utc": stamp, "journeys": [self._journey_dict(j) for j in self.journeys],
                "comparisons": self.comparisons}
        jp, mp = out_dir / f"report-{stamp}.json", out_dir / f"report-{stamp}.md"
        jp.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        lines = [f"# Native Auth V1 vs V2 report ({stamp})", "",
                 "| Ver | Account | Outcome | MFA | Calls | Total ms | Refresh |", "|---|---|---|---|---|---|---|"]
        for j in self.journeys:
            f = j.flow
            rf = "-" if j.refresh is None else ("ok" if j.refresh.ok else "FAIL")
            lines.append(f"| {f.version.upper()} | {f.account_key} | {f.outcome} | {f.mfa_channel or '-'} | {f.http_calls} | {f.total_ms:.0f} | {rf} |")
        for c in self.comparisons:
            cl = c["claims"]
            lines += ["", f"## {c['account']}", f"- HTTP calls: V1 {c['calls'][0]} / V2 {c['calls'][1]}",
                      f"- Claims only in V1: {cl['only_v1'] or '-'}; only in V2: {cl['only_v2'] or '-'}",
                      f"- Differing claims: {list(cl['differing']) or '-'}"]
        mp.write_text("\n".join(lines), encoding="utf-8")
        return jp, mp
