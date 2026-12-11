# Setup

## 1. Prerequisites
- An Entra **external tenant** with a sign-up/sign-in **user flow**.
- Windows 10/11, PowerShell 5.1+ or 7, Python 3.12+.
- Two app registrations (see `app-registrations.md`), test users (`user-accounts.md`), optional Conditional Access
  policy for MFA (`conditional-access.md`).

## 2. Values you need
| Config key | Where to find it |
|---|---|
| `tenant_subdomain` | external tenant primary domain `contoso.onmicrosoft.com` -> `contoso` |
| `tenant_id` | Entra admin center -> Overview -> Directory (tenant) ID (GUID) |
| `v1.client_id`, `v2.client_id` | each app registration's Application (client) ID |
| `v2.authority_host` | leave `null` to use `{sub}.ciamlogin.com`; set to your verified custom domain (for example `login.contoso.com`) to test the browser-style authority |

## 3. Configure
```powershell
Copy-Item config\config.template.json config\config.json
Copy-Item .env.template .env
notepad config\config.json
notepad .env
```
`config.json` and `.env` are gitignored. Passwords are referenced by env-var name (`password_env`) and never stored in JSON.
Accounts whose username still contains `REPLACE`, or whose password env var is empty, are skipped, not failed.

Account fields: `first_factor` = `password` | `email_otp`; `mfa` = expect a second factor; `mfa_channel` = `email` | `sms`
(which method the harness selects when more than one is offered); `enabled` = false to park an account.

## 4. Verify the install
```powershell
pytest -m offline -v     # must be green before touching the tenant
python run_tests.py --version v1 --account password_only --no-refresh
```
```
py -3.12 -m venv .venv; .\.venv\Scripts\Activate.ps1; pip install -r requirements.txt
pytest -m offline -v                 # works without a tenant
python run_tests.py                  # both versions, prompts for OTPs, prints a V1 vs V2 table
pytest -v --interactive              # live suite
```