# eeid-nativeauth-poc

Console test harness that drives **Microsoft Entra External ID Native Authentication V1 (GA)** and
**V2 (preview)** with raw HTTP (`requests`, no MSAL), so engineers can compare journeys, MFA behaviour,
token issuance, refresh tokens and JWT claims side by side.

| | V1 (GA) | V2 (preview) |
|---|---|---|
| Style | `initiate` -> `challenge` -> `token`, form-encoded, `continuation_token` | `authorize-challenge`, then follow HAL links (JSON, `continuationToken`), resume, code exchange |
| Authority | `https://{sub}.ciamlogin.com/{sub}.onmicrosoft.com` | `https://{host}/{tenant-guid}` (custom domain required only for browser/BYO-UX clients) |
| MFA | `mfa_required` error -> `introspect` -> `challenge` -> `token (mfa_oob)` | server returns another `challenge` action; same verify operations |

## Quick start (Windows PowerShell)

```powershell
cd eeid-nativeauth-poc
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

Copy-Item config\config.template.json config\config.json   # then edit it (docs\setup.md)
Copy-Item .env.template .env                                # passwords live here, never in JSON

pytest -m offline -v          # harness self-test, mocked HTTP, no tenant needed
python run_tests.py           # all usable accounts x both versions, prompts for OTPs
pytest -v                     # live suite (OTP-dependent tests skip unless --interactive)
pytest -v --interactive -m mfa
python run_tests.py --version v2 --account password_mfa_email --verify-signature
python run_tests.py --pytest -k mfa --interactive
```

OTP codes: type them at the prompt, or set `EEID_OTP_<ACCOUNTKEY>` (for example `EEID_OTP_EMAIL_OTP`) for a
single run. Codes are single-use and short-lived, so this is a convenience, not an automation strategy.

Outputs: Rich tables on the console, `reports/report-<utc>.{json,md}` (no tokens/passwords/OTPs), `logs/run.log`
(secrets redacted).

## Layout

```
run_tests.py              CLI runner + V1/V2 comparison report
src/config_loader.py      config.json + .env -> typed config, placeholder detection
src/http_client.py        requests wrapper, never raises on HTTP errors, sanitized trace
src/nativeauth_v1.py      V1 endpoints
src/nativeauth_v2.py      V2 endpoints + link-authority validation
src/auth_flows.py         journey drivers (password / email-OTP first factor, email/SMS MFA), refresh, claim checks
src/jwt_helper.py         decode (unverified) / optional signature verification via tenant JWKS
src/claims_validator.py   claim checks (error vs warn severity) and V1/V2 claim diff
src/reporting.py          console + JSON/Markdown reports
tests/                    live suite + test_offline_mock.py (harness self-tests)
docs/                     setup, app registrations, Conditional Access, accounts, scenario catalogue
```

## Know before you trust a result

- **V2 is a preview API.** Request/response shapes here follow the Microsoft Learn V2 reference as of 2026-11-18
  (sign-in, challenge/verify, enrollment, token exchange). Expect drift; the driver follows returned links and
  `state`/`action` values rather than hard-coding paths, which limits but does not remove that risk.
- **V2 refresh-token grant** is standard OAuth; the V2 reference only documents the authorization-code exchange.
  `test_refresh_tokens.py` therefore tests an assumption, which is deliberate.
- **V1 MFA details** (`introspect` response fields `methods[].id / challenge_channel`, `mfa_oob` grant) come from the
  V1 contract as I know it; the portion of the V1 page covering MFA was not available when this was built. If the
  first MFA run fails at `introspect` or `challenge(mfa)`, compare against the V1 reference and adjust `_v1_mfa`.
- **Inline registration** (`enroll`/`activate` in V2, `registration_required` in V1) is *detected and reported* as
  `enroll_required`, not automated. MFA test users must already have a method registered.
- The `amr` claim check is a **warning**, because whether/how it appears depends on tenant and optional-claims setup.
- Use dedicated test users. The wrong-password tests make one attempt each, but smart lockout still applies.
