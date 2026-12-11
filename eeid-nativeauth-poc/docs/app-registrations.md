# App registrations

Create **two** public-client registrations in the external tenant, one for V1 and one for V2. Separate apps keep
`aud`/`azp` and the pairwise `sub` unambiguous, and let you toggle one without affecting the other.
(One shared registration also works: set both `client_id` values the same; the claim diff then compares `sub`/`aud` too.)

For each app:
1. **Register** (single-tenant / accounts in this organizational directory).
2. **Authentication** -> Advanced settings -> set **Enable the following mobile and desktop flows** = Yes and
   **Enable native authentication** = Yes -> Save. (This makes it a public client; no secret is used.)
3. **API permissions** -> Microsoft Graph delegated: `openid`, `offline_access`, (`profile`) -> **Grant admin consent**.
   Without `offline_access` no refresh token is issued and the refresh tests fail by design.
4. **Associate the app with the sign-up/sign-in user flow** (User flows -> your flow -> Applications).
5. Record the Application (client) ID.

V2 extras:
- V2 is in preview. Non-browser HTTP clients (this harness) don't need a custom domain; browser/BYO-UX clients do (a
  tenant-verified custom URL domain). If you want to exercise that authority, configure the custom domain and set
  `v2.authority_host`.
- Browser callers additionally need a CORS proxy; irrelevant to this console harness.

Troubleshooting: `invalid_client` / `nativeauthapi_disabled` (V1) = native authentication not enabled on the app;
V2 `authorize-challenge` returning no `sign_in` link = app not associated with a sign-in user flow.
