"""
JWT RS256 Verify / Decode Utility
==================================
Decodes and verifies a JWT signed with RS256 using a public key
extracted from a .cer certificate (PEM or DER format).

Usage (interactive):
    python jwt_verify.py

Usage (CLI):
    python jwt_verify.py <cert_file> <jwt_token>

The certificate can be:
  - PEM  (.pem / .cer)  -----BEGIN CERTIFICATE-----
  - DER  (.cer / .der)  binary format
"""

import sys
import json
import datetime
from pathlib import Path

try:
    import jwt                                           # pip install PyJWT
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat
    )
except ImportError:
    print("Missing dependencies. Install with:")
    print("  pip install PyJWT cryptography")
    sys.exit(1)


# ── Certificate / Key Loading ─────────────────────────────────────────────────

def load_public_key_from_cer(cer_path: str):
    """
    Extract the RSA public key from a .cer certificate.
    Auto-detects PEM (-----BEGIN CERTIFICATE-----) or DER (binary).
    Returns a cryptography public key object usable by PyJWT.
    """
    raw = Path(cer_path).read_bytes()

    # PEM certificate
    if b"BEGIN CERTIFICATE" in raw:
        cert = x509.load_pem_x509_certificate(raw)
    else:
        # DER binary certificate
        cert = x509.load_der_x509_certificate(raw)

    return cert.public_key()


def get_cert_info(cer_path: str) -> dict:
    """Return human-readable metadata about the certificate."""
    raw = Path(cer_path).read_bytes()
    cert = (
        x509.load_pem_x509_certificate(raw)
        if b"BEGIN CERTIFICATE" in raw
        else x509.load_der_x509_certificate(raw)
    )
    return {
        "subject"   : cert.subject.rfc4514_string(),
        "issuer"    : cert.issuer.rfc4514_string(),
        "valid_from": cert.not_valid_before_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "valid_to"  : cert.not_valid_after_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "serial"    : str(cert.serial_number),
        "key_size"  : cert.public_key().key_size,
    }


# ── JWT Decode / Verify ───────────────────────────────────────────────────────

def decode_jwt(
    token: str,
    cer_path: str,
    audience: str = None,
    issuer: str = None,
    verify: bool = True,
) -> dict:
    """
    Decode and verify a JWT signed with RS256.

    Parameters
    ----------
    token    : The raw JWT string (3 dot-separated base64 segments).
    cer_path : Path to the .cer certificate that holds the signer's public key.
    audience : Expected 'aud' claim. Pass None to skip audience check.
    issuer   : Expected 'iss' claim. Pass None to skip issuer check.
    verify   : If False, decode without signature/expiry verification
               (useful for debugging a malformed token).

    Returns
    -------
    dict with keys:
        header   — JWT header (alg, kid, typ)
        payload  — decoded claims
        verified — bool, True if signature + claims validated
        error    — None or error message string
    """
    result = {
        "header"  : None,
        "payload" : None,
        "verified": False,
        "error"   : None,
    }

    # Always decode header without verification first
    try:
        result["header"] = jwt.get_unverified_header(token)
    except Exception as exc:
        result["error"] = f"Invalid JWT structure: {exc}"
        return result

    if not verify:
        # Decode payload without any checks — debug mode
        try:
            result["payload"] = jwt.decode(
                token,
                options={"verify_signature": False},
            )
            result["verified"] = False
            result["error"]    = "Signature verification skipped (debug mode)"
        except Exception as exc:
            result["error"] = str(exc)
        return result

    # Load public key from certificate
    try:
        public_key = load_public_key_from_cer(cer_path)
    except Exception as exc:
        result["error"] = f"Failed to load certificate: {exc}"
        return result

    # Build PyJWT options
    options = {"require": ["exp", "iat", "iss", "aud"] if (audience and issuer) else []}
    decode_kwargs = {
        "algorithms": ["RS256"],
        "options"   : options,
    }
    if audience:
        decode_kwargs["audience"] = audience
    if issuer:
        decode_kwargs["issuer"] = issuer

    try:
        result["payload"]  = jwt.decode(token, public_key, **decode_kwargs)
        result["verified"] = True
    except jwt.ExpiredSignatureError:
        result["error"] = "Token has EXPIRED (exp claim is in the past)"
        # Still decode payload for inspection
        result["payload"] = jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],
            options={"verify_exp": False, "verify_aud": False, "verify_iss": False},
        )
    except jwt.InvalidAudienceError:
        result["error"] = "Audience mismatch (aud claim does not match expected value)"
    except jwt.InvalidIssuerError:
        result["error"] = "Issuer mismatch (iss claim does not match expected value)"
    except jwt.InvalidSignatureError:
        result["error"] = "Invalid signature — token may have been tampered with or signed with a different key"
    except jwt.DecodeError as exc:
        result["error"] = f"Decode error: {exc}"
    except Exception as exc:
        result["error"] = f"Unexpected error: {exc}"

    return result


# ── Pretty Print ──────────────────────────────────────────────────────────────

def _pretty_claims(payload: dict) -> str:
    """Format claims with human-readable timestamps for iat/exp."""
    out = {}
    for k, v in payload.items():
        if k in ("iat", "exp") and isinstance(v, int):
            dt = datetime.datetime.fromtimestamp(v, tz=datetime.timezone.utc)
            out[k] = f"{v}  ({dt.strftime('%Y-%m-%d %H:%M:%S UTC')})"
        else:
            out[k] = v
    return json.dumps(out, indent=4)


def print_result(result: dict, cert_info: dict = None):
    """Print a nicely formatted decode result to stdout."""
    sep = "─" * 60

    print(f"\n{sep}")
    print("  CERTIFICATE INFO")
    print(sep)
    if cert_info:
        for k, v in cert_info.items():
            print(f"  {k:<12}: {v}")

    print(f"\n{sep}")
    print("  JWT HEADER")
    print(sep)
    print(json.dumps(result["header"], indent=4) if result["header"] else "  N/A")

    print(f"\n{sep}")
    print("  JWT PAYLOAD (CLAIMS)")
    print(sep)
    if result["payload"]:
        print(_pretty_claims(result["payload"]))
    else:
        print("  Could not decode payload")

    print(f"\n{sep}")
    status = "✓  VERIFIED" if result["verified"] else "✗  NOT VERIFIED"
    print(f"  SIGNATURE STATUS : {status}")
    if result["error"]:
        print(f"  REASON           : {result['error']}")
    print(sep)


# ── Interactive Mode ──────────────────────────────────────────────────────────

def interactive():
    print("\n╔══════════════════════════════════════════╗")
    print("║   JWT RS256 Decode & Verify Tool         ║")
    print("╚══════════════════════════════════════════╝\n")

    # Certificate path
    while True:
        cer_path = input("Certificate file path (.cer / .pem): ").strip()
        if Path(cer_path).exists():
            break
        print(f"  [!] File not found: {cer_path}. Try again.")

    # JWT token
    print("\nPaste the JWT token (press Enter twice when done):")
    lines = []
    while True:
        line = input()
        if line == "" and lines:
            break
        lines.append(line.strip())
    token = "".join(lines)

    # Optional aud/iss
    print("\n[Optional] Press Enter to skip audience/issuer checks.")
    audience = input("Expected audience (aud): ").strip() or None
    issuer   = input("Expected issuer   (iss): ").strip() or None

    # Verify mode
    verify_input = input("\nVerify signature? [Y/n]: ").strip().lower()
    verify = verify_input != "n"

    # Run
    try:
        cert_info = get_cert_info(cer_path)
    except Exception as e:
        cert_info = {"error": str(e)}

    result = decode_jwt(token, cer_path, audience=audience, issuer=issuer, verify=verify)
    print_result(result, cert_info)


# ── CLI Mode ──────────────────────────────────────────────────────────────────

def cli(cer_path: str, token: str):
    try:
        cert_info = get_cert_info(cer_path)
    except Exception as e:
        cert_info = {"error": str(e)}

    result = decode_jwt(token, cer_path)
    print_result(result, cert_info)


# ── Entry Point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    if len(sys.argv) == 3:
        cli(sys.argv[1], sys.argv[2])
    elif len(sys.argv) == 1:
        interactive()
    else:
        print("Usage:")
        print("  python jwt_verify.py                          # interactive")
        print("  python jwt_verify.py <cert.cer> <jwt_token>  # CLI")
        sys.exit(1)
