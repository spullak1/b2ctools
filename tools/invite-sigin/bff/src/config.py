from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    # B2C Tenant
    b2c_tenant_name: str = "efmnonprod"
    b2c_tenant_id: str                        # GUID of the tenant
    b2c_policy_name: str = "B2C_1A_SignIn"   # The RP policy SPA uses

    # BFF App Registration (the one SPA acquires a token FOR)
    bff_client_id: str                        # audience expected in incoming token

    # BFF → Graph credentials (client_credentials grant)
    graph_client_id: str                      # app reg with Graph permissions
    graph_client_secret: str
    graph_tenant_id: str                      # usually same as b2c_tenant_id

    # CORS
    allowed_origins: list[str] = ["http://localhost:3000"]

    # ── Token policy allow-list (NEW) ─────────────────────────────────────────
    # The API accepts bearer tokens issued by these B2C policies only.  Without
    # this, a token from ANY policy in the tenant (e.g. PasswordChange) would be
    # accepted.  Compared case-insensitively against the `tfp` (or `acr`) claim.
    allowed_policies: list[str] = [
        "B2C_1A_SIGNINADAPTIVE_Test",
        "B2C_1A_InvitePasswordSet_Test",
    ]
    # If a token carries no tfp/acr claim: reject (True) or allow with a warning.
    require_policy_claim: bool = True

    # ── Invitation service (NEW — "Choice 2") ─────────────────────────────────
    # Where invited drivers land.  The e-mail link is  <spa_invite_url>?inv=<id>
    spa_invite_url: str = "http://localhost:3085/invite"
    invite_db_path: str = "./invites.db"
    invite_ttl_seconds: int = 72 * 3600        # how long an invite stays redeemable
    invite_hint_ttl_seconds: int = 600         # lifetime of each minted id_token_hint
    invite_hint_max_per_hour: int = 6          # hints per invite per rolling hour
    invite_hint_ip_per_minute: int = 20        # hint requests per client IP per minute

    # id_token_hint signing (the key that used to live with the CLI tool)
    invite_hint_private_key_path: str = ""     # PEM, PKCS#8 or PKCS#1
    invite_hint_kid: str = "invite-hint-key-1"
    invite_hint_issuer: str = "https://invite-test.local"
    # = the InvitePasswordSet policy URL; must equal IdTokenAudience in the policy
    invite_hint_audience: str = (
        "https://efmnonprod.b2clogin.com/efmnonprod.onmicrosoft.com/"
        "B2C_1A_InvitePasswordSet_Test"
    )
    # Policies whose token proves "this user just completed the invite journey"
    invite_policies: list[str] = ["B2C_1A_InvitePasswordSet_Test"]

    # Shared secrets for the two machine callers (move to Key Vault / app roles)
    invite_admin_api_key: str = ""             # CLI / admin portal  -> /api/invites*
    b2c_rest_api_key: str = ""                 # B2C REST step       -> /api/b2c/validate-hint

    class Config:
        env_file = ".env"

    # ── Derived properties ────────────────────────────────────────────────────

    @property
    def b2c_issuer(self) -> str:
        """
        B2C token issuer for the specific policy.
        Format: https://<tenant>.b2clogin.com/<tenantId>/v2.0/
        """
        return (
            f"https://{self.b2c_tenant_name}.b2clogin.com/"
            f"{self.b2c_tenant_id}/v2.0/"
        )

    @property
    def b2c_jwks_uri(self) -> str:
        """JWKS endpoint for the signing policy."""
        return (
            f"https://{self.b2c_tenant_name}.b2clogin.com/"
            f"{self.b2c_tenant_name}.onmicrosoft.com/"
            f"{self.b2c_policy_name}/discovery/v2.0/keys"
        )

    @property
    def graph_token_url(self) -> str:
        return (
            f"https://login.microsoftonline.com/"
            f"{self.graph_tenant_id}/oauth2/v2.0/token"
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
