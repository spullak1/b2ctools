import os
import base64
import json
import datetime
import uuid
import hashlib
import logging

import jwt                         # pip install PyJWT
from flask import Flask, jsonify   # pip install flask
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from dotenv import load_dotenv     # pip install python-dotenv

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger(__name__)

# ── Load .env ─────────────────────────────────────────────────────────────────
load_dotenv()

app = Flask(__name__)

# ── Config — read from env ────────────────────────────────────────────────────
PRIVATE_KEY_PATH = os.environ.get("JWT_PRIVATE_KEY_PATH", "./private_key_pkcs8.pem")
JWT_KID          = os.environ.get("JWT_KID",     "password-reset-key-v1")
JWT_ISSUER       = os.environ.get("JWT_ISSUER",  "http://localhost:5000")
JWT_AUDIENCE     = os.environ.get("JWT_AUDIENCE", "https://efmnonprod.b2clogin.com/efmnonprod.onmicrosoft.com/B2C_1A_PasswordReset")
JWT_EXPIRY_SECS  = int(os.environ.get("JWT_EXPIRY_SECONDS", "3600"))


# ─────────────────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def load_private_key():
    """Load RSA private key from PEM file."""
    if not os.path.exists(PRIVATE_KEY_PATH):
        raise FileNotFoundError(
            f"Private key not found at: {PRIVATE_KEY_PATH}\n"
            f"Generate one with:\n"
            f"  openssl genrsa -out private_key.pem 2048\n"
            f"  openssl pkcs8 -topk8 -inform PEM -outform PEM -nocrypt \\\n"
            f"          -in private_key.pem -out private_key_pkcs8.pem"
        )
    with open(PRIVATE_KEY_PATH, "rb") as f:
        return load_pem_private_key(f.read(), password=None)


def int_to_base64url(n: int) -> str:
    """Convert a large integer (RSA modulus/exponent) to base64url string."""
    length = (n.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(
        n.to_bytes(length, "big")
    ).rstrip(b"=").decode()


def build_jwks() -> dict:
    """Build the JWKS JSON payload from the RSA public key."""
    private_key  = load_private_key()
    public_key   = private_key.public_key()
    pub_numbers  = public_key.public_numbers()

    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": JWT_KID,                          # Must match kid in signed JWTs
                "n":   int_to_base64url(pub_numbers.n),  # RSA modulus
                "e":   int_to_base64url(pub_numbers.e),  # RSA exponent (usually 65537)
            }
        ]
    }


def generate_test_jwt(email: str, object_id: str = None) -> tuple:
    """
    Generate a test RS256 password reset JWT.
    Same logic as generate_reset_jwt() in graph_b2c_invite_enhanced.py
    Returns (token_string, nonce, nonce_hash)
    """
    private_key = load_private_key()
    now         = datetime.datetime.now(datetime.timezone.utc)
    expiry      = now + datetime.timedelta(seconds=JWT_EXPIRY_SECS)
    nonce       = str(uuid.uuid4())
    nonce_hash  = hashlib.sha256(nonce.encode()).hexdigest()

    payload = {
        "iss":   JWT_ISSUER,
        "aud":   JWT_AUDIENCE,
        "iat":   int(now.timestamp()),
        "exp":   int(expiry.timestamp()),
        "email": email,
        "nonce": nonce,
        **({"sub": object_id} if object_id else {}),
    }

    token = jwt.encode(
        payload,
        private_key,
        algorithm="RS256",
        headers={"kid": JWT_KID, "alg": "RS256", "typ": "JWT"},
    )

    return token, nonce, nonce_hash


# ─────────────────────────────────────────────────────────────────────────────
# ROUTES
# ─────────────────────────────────────────────────────────────────────────────

@app.get("/.well-known/jwks.json")
def jwks_endpoint():
    """
    PUBLIC — B2C calls this to fetch your RSA public key.
    Returns JWKS JSON. No auth required — public key is safe to expose.
    """
    log.info("JWKS endpoint called — returning public key")
    return jsonify(build_jwks())


@app.get("/health")
def health():
    """Quick liveness check — also validates the key file is readable."""
    try:
        jwks = build_jwks()
        return jsonify({
            "status":  "ok",
            "kid":     JWT_KID,
            "issuer":  JWT_ISSUER,
            "audience": JWT_AUDIENCE,
            "key_n_preview": jwks["keys"][0]["n"][:20] + "...",
        })
    except FileNotFoundError as e:
        return jsonify({"status": "error", "detail": str(e)}), 500


@app.get("/test-jwt")
def test_jwt():
    """
    Generate a sample password reset JWT and immediately verify it
    using the local public key.

    Use this to confirm:
      1. The JWT is signed correctly with RS256
      2. The JWKS endpoint returns a key that can verify it
      3. iss / aud / exp claims are correct

    Visit: http://localhost:5000/test-jwt
    """
    test_email     = "testuser@example.com"
    test_object_id = "00000000-0000-0000-0000-000000000001"

    # Generate signed JWT
    token, nonce, nonce_hash = generate_test_jwt(test_email, test_object_id)

    # Verify immediately using the public key (simulates what B2C does)
    private_key = load_private_key()
    public_key  = private_key.public_key()

    try:
        decoded = jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],
            audience=JWT_AUDIENCE,
        )
        verification = "PASSED ✓"
        verify_error = None
    except jwt.PyJWTError as e:
        verification = "FAILED ✗"
        verify_error = str(e)
        decoded = {}

    # Decode header (without verifying) so we can show kid
    header = jwt.get_unverified_header(token)

    result = {
        "verification":      verification,
        "verify_error":      verify_error,
        "jwt_header":        header,
        "jwt_payload":       decoded,
        "nonce_hash":        nonce_hash,
        "raw_token_preview": token[:60] + "...",
        "b2c_reset_url": (
            f"https://efmnonprod.b2clogin.com/efmnonprod.onmicrosoft.com/oauth2/v2.0/authorize"
            f"?p=B2C_1A_PasswordReset"
            f"&client_id=YOUR_CLIENT_ID"
            f"&response_type=code"
            f"&response_mode=form_post"
            f"&redirect_uri=https%3A%2F%2Fyourapp.example.com%2Fcallback"
            f"&scope=openid"
            f"&id_token_hint={token}"
        )
    }

    log.info("Test JWT verification: %s", verification)
    return jsonify(result)


# ─────────────────────────────────────────────────────────────────────────────
# STARTUP
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("\n" + "="*60)
    print("  JWKS Test Server")
    print("="*60)
    print(f"  Private key : {PRIVATE_KEY_PATH}")
    print(f"  KID         : {JWT_KID}")
    print(f"  Issuer      : {JWT_ISSUER}")
    print(f"  Audience    : {JWT_AUDIENCE}")
    print(f"  Expiry      : {JWT_EXPIRY_SECS}s")
    print("="*60)
    print("\n  Endpoints:")
    print("  → http://localhost:5000/.well-known/jwks.json  (B2C fetches this)")
    print("  → http://localhost:5000/health                 (sanity check)")
    print("  → http://localhost:5000/test-jwt               (generate + verify JWT)")
    print("\n  To expose publicly for B2C:")
    print("  → ngrok http 5000")
    print("  → copy HTTPS URL into your B2C XML + .env JWT_ISSUER")
    print("="*60 + "\n")

    app.run(host="localhost", port=5000, debug=True)