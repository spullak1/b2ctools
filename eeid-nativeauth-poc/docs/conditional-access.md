# Conditional Access / MFA

Native authentication supports **email OTP** and **SMS** as second factors, driven by policy (V2 docs call these
"system policies"). Reference: Microsoft Learn, *Add multifactor authentication (MFA) to an app* (external tenants).

Suggested setup for these tests:
1. Enable the second-factor methods you want to test in the tenant's authentication-methods settings
   (email OTP; SMS needs its own enablement and a phone number on the user).
2. Create a Conditional Access policy:
   - Users: a group containing **only** the `password_mfa_*` test users.
   - Target resources: the V1 and V2 app registrations.
   - Grant: **Require multifactor authentication**.
3. Leave `password_only` and `email_otp` users **outside** the group so the tests can assert "no MFA step".

Behaviour the harness expects
| | V1 | V2 |
|---|---|---|
| Trigger | `/token` returns `invalid_grant` + `suberror: mfa_required` and a new continuation token | after first-factor verify, response is `interactionRequired` + `action: challenge` listing second-factor methods |
| Method pick | `/introspect` -> choose `challenge_channel` == `mfa_channel` | choose `type` == `mfa_channel` from `_embedded.methods` |
| Complete | `/challenge` (with `id`), then `/token` `grant_type=mfa_oob` | challenge link, then verify link with `otp` |
| Capability gate | client must advertise `mfa_required` (the harness does) | not applicable; unsupported actions yield `state: redirect` |

Caveats from the V2 reference: an account whose *first factor* is email OTP cannot reuse email as its second factor;
use SMS for that case. If the user has no registered second-factor method, the service requires inline registration
(V1 `registration_required`, V2 `enroll`/`activate`); the harness reports `enroll_required` and the test skips.
