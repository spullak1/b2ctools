"""
Encode and Decode a string using SSH agent keys.

- ENCODE : Signs/encrypts the input string using the private key from SSH agent
- DECODE : Verifies/decrypts using the public key from SSH agent

Requires:
    pip install paramiko cryptography PyJWT

Usage:
    1. Make sure your SSH key is added to the agent:  ssh-add ~/.ssh/id_rsa
    2. Run:  python ssh_encode_decode.py
"""

import os
import base64
import getpass
import paramiko
import argparse
import sys

from io import StringIO, BytesIO
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey


def load_private_key_from_ssh(key_path: str = "~/.ssh/id_rsa") -> RSAPrivateKey:
    """
    Load the private key from .ssh by prompting for passphrase.
    Returns a cryptography RSAPrivateKey object.
    """
    key_path = os.path.expanduser(key_path)
    passphrase = getpass.getpass(f"🔑 Enter passphrase for [{key_path}] (press Enter if none): ")
    passphrase = passphrase if passphrase else None

    print(f"   Loading private key from: {key_path}")

    # Load via paramiko (handles encrypted keys)
    paramiko_key = paramiko.RSAKey.from_private_key_file(
        key_path,
        password=passphrase
    )

    # Export to PEM and re-import via cryptography library
    pem_buffer = StringIO()
    paramiko_key.write_private_key(pem_buffer, password=None)   # decrypted PEM in memory
    pem_bytes = pem_buffer.getvalue().encode()

    private_key = serialization.load_pem_private_key(pem_bytes, password=None)
    print("Private key loaded successfully\n")
    return private_key


# ──────────────────────────────────────────────
# STEP 2: Derive public key from private key
# ──────────────────────────────────────────────

def get_public_key(private_key: RSAPrivateKey) -> RSAPublicKey:
    """Extract the public key from a private key."""
    return private_key.public_key()


# ──────────────────────────────────────────────
# STEP 3: ENCODE  — sign + encrypt input string
# ──────────────────────────────────────────────

def encode(input_string: str, private_key: RSAPrivateKey) -> str:
    """
    Encode (encrypt) a string using the RSA private key.
    Returns a base64-encoded ciphertext string.

    NOTE: RSA private key encryption is non-standard (private keys normally
    sign, public keys encrypt). Here we use PKCS1v15 signing as 'encoding'
    which can be verified (decoded) with the public key — a common SSH pattern.
    """
    message_bytes = input_string.encode("utf-8")

    # Sign with private key (this IS the standard SSH/JWT pattern)
    signature = private_key.sign(
        message_bytes,
        padding.PKCS1v15(),
        hashes.SHA256()
    )

    # Encode original message + signature together as base64 payload
    payload = base64.b64encode(message_bytes).decode() + "." + base64.b64encode(signature).decode()
    encoded = base64.b64encode(payload.encode()).decode()
    return encoded


# ──────────────────────────────────────────────
# STEP 4: DECODE  — verify + recover input string
# ──────────────────────────────────────────────
def decode(encoded_string: str, public_key: RSAPublicKey) -> str:
    """
    Decode (verify) the encoded string using the RSA public key.
    Returns the original plaintext string if signature is valid.
    Raises ValueError if verification fails (tampered or wrong key).
    """
    from cryptography.exceptions import InvalidSignature

    try:
        payload = base64.b64decode(encoded_string.encode()).decode()
        msg_b64, sig_b64 = payload.split(".", 1)

        message_bytes = base64.b64decode(msg_b64)
        signature     = base64.b64decode(sig_b64)

        # Verify signature with public key
        public_key.verify(
            signature,
            message_bytes,
            padding.PKCS1v15(),
            hashes.SHA256()
        )

        return message_bytes.decode("utf-8")

    except InvalidSignature:
        raise ValueError("Signature verification failed — data tampered or wrong key!")
    except Exception as e:
        raise ValueError(f" Decode error: {e}")


def _prompt_mode() -> str:
    print("\n  Modes:")
    print("    [1] encode  — sign a string and produce a token")
    print("    [2] decode  — verify a token and recover the original string\n")
    choice = input("  Choose mode [1/2 or encode/decode]: ").strip().lower()
    if choice in ("1", "encode"):
        return "encode"
    if choice in ("2", "decode"):
        return "decode"
    print(" Unrecognised choice — defaulting to 'encode'.")
    return "encode"

def mainMode() :
    print("=" * 55)
    print("   SSH RSA — Encode & Decode")
    print("=" * 55)
    print()
    
    mode = _prompt_mode()
    print()

    if mode == "encode":
        private_key = load_private_key_from_ssh()
        plaintext = input("📝 Enter string to encode: ").strip()
        if not plaintext:
            plaintext = "Hello from SSH!"

        token = encode(plaintext, private_key)

        print()
        print("─" * 55)
        print(f"ENCODED TOKEN ({len(token)} chars):\n{token}")
        print("─" * 55)

    else:  # decode
        public_key = get_public_key(load_private_key_from_ssh())
        token = input("Paste token to decode: ").strip()
        if not token:
            print(" No token provided — exiting.")
            sys.exit(1)

        try:
            plaintext = decode(token, public_key)
            print()
            print("─" * 55)
            print(f"DECODED TEXT:\n{plaintext}")
            print()
            print("  Signature verified successfully")
            print("─" * 55)
        except ValueError as exc:
            print(f"\n  {exc}")
            sys.exit(2)


# ──────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────

if __name__ == "__main__":

    print("=" * 55)
    print("   SSH Agent — Encode & Decode Demo")
    print("=" * 55)

    parser = argparse.ArgumentParser(
        description="Encode/decode strings using SSH RSA keys.",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "--mode", choices=["encode", "decode"],
        help="Operation mode (default: interactive prompt)",
    )
    
    parser.add_argument("--key",     default="~/.ssh/id_rsa",     help="Path to RSA private key")
    parser.add_argument("--pubkey",  default="~/.ssh/id_rsa.pub", help="Path to RSA public key (.pub)")
    args = parser.parse_args()
    mainMode()
    '''
    # Input string
    input_text = input("\nEnter string to encode: ").strip()
    if not input_text:
        input_text = "Hello from SSH Agent!"

    # Load keys
    private_key = load_private_key_from_ssh("~/.ssh/id_rsa")
    public_key  = get_public_key(private_key)

    # ── ENCODE ──
    print("─" * 55)
    encoded = encode(input_text, private_key)
    print(f" ENCODED (base64):\n{encoded}\n")

    # ── DECODE ──
    print("─" * 55)
    decoded = decode(encoded, public_key)
    print(f" DECODED (original):\n{decoded}\n")

    # ── VERIFY ──
    print("─" * 55)
    status = "MATCH" if decoded == input_text else "MISMATCH"
    print(f"   Integrity check: {status}")
    print("=" * 55)'''