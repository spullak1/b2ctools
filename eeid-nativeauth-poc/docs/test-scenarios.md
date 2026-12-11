# Test scenarios

Run all: `pytest -v --interactive`. Select: `-m v1`, `-m v2`, `-m mfa`, `-m negative`, `-m compare`, `-m offline`.

| ID | Scenario | V1 | V2 | Test | Needs OTP |
|---|---|---|---|---|---|
| S1 | Password sign-in issues id + access + refresh tokens | yes | yes | `test_v1_signin`, `test_v2_signin` | no |
| S2 | Password-only user sees no MFA step | yes | yes | same | no |
| S3 | Call sequence / HAL method selection shape | `initiate,challenge,token` | `signin/start` returns `challenge` + password method | same | no |
| S4 | Email-OTP first factor | yes | yes | `test_*_email_otp_signin` | email |
| S5 | MFA via email OTP | yes | yes | `test_mfa` | email |
| S6 | MFA via SMS OTP | yes | yes | `test_mfa` | SMS |
| S7 | Refresh-token grant, same subject, rotation (informational) | yes | yes (assumed standard) | `test_refresh_tokens` | no |
| S8 | id_token header/claims (`ver,aud,tid,iss,exp,iat,nbf,sub,oid`), optional JWKS signature check | yes | yes | `test_jwt_claims` | no |
| S9 | Same user: equivalent `ver/tid/iss/oid`, claim diff recorded | - | - | `test_v1_vs_v2_comparison` | no |
| N1 | Wrong password rejected, no tokens (one attempt) | `invalid_grant` | nested `error` envelope | `test_*_signin` | no |
| N2 | Unknown client id | rejected | rejected | `test_negative` | no |
| N3 | Garbage continuation token | rejected | rejected (400) | `test_negative` | no |
| N4 | V1 `challenge_type` missing `redirect` | 400 | n/a | `test_v1_signin` | no |
| N5 | Garbage refresh token | rejected | rejected | `test_refresh_tokens` | no |
| H1 | Harness: MFA flows, redirect/enroll handling, foreign-authority links refused, redaction | mocked | mocked | `test_offline_mock` | no |

Severity: claim checks are **error** (fail the test) or **warn** (reported only: `oid`, user identifier, `amr`).
Outcomes other than `tokens`: `otp_required` (skip), `enroll_required` (skip), `redirect` (fail: web fallback means the app's capabilities/config don't match the tenant policy).
