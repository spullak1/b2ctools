"""
RSA Encode/Decode Utility
Usage:
  python rsa_encode_decode.py generate                                    # Generate a new key pair
  python rsa_encode_decode.py encode   <public_key_file>  <text>         # Encrypt text
  python rsa_encode_decode.py decode   <private_key_file> <encoded_text> # Decrypt text
  python rsa_encode_decode.py identify <key_file>                        # Identify key type
  python rsa_encode_decode.py check-pair <private_key_file> <public_key_file>  # Verify key pair match
"""

import sys
import base64
from pathlib import Path

try:
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import serialization, hashes
except ImportError:
    print("Missing dependency. Install with: pip install cryptography")
    sys.exit(1)


# ── Key Generation ────────────────────────────────────────────────────────────

def generate_keys(private_key_path="private_key.pem", public_key_path="public_key.pem"):
    """Generate an RSA key pair and save to PEM files."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()

    # Save private key
    with open(private_key_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))

    # Save public key
    with open(public_key_path, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))

    print(f"[+] Private key saved to: {private_key_path}")
    print(f"[+] Public key saved to:  {public_key_path}")
    return private_key_path, public_key_path


# ── Key Loading ───────────────────────────────────────────────────────────────

def load_public_key(source: str):
    """
    Load an RSA public key from any of these sources:
      - PEM public key file or inline string  (-----BEGIN PUBLIC KEY-----)
      - PEM X.509 certificate file or string  (-----BEGIN CERTIFICATE-----)
      - DER X.509 certificate (.cer / .der / .crt binary)
    The public key embedded in a certificate is extracted automatically.
    """
    from cryptography import x509

    pem = _resolve_pem(source)

    # 1. Bare PEM public key
    if b"BEGIN PUBLIC KEY" in pem or b"BEGIN RSA PUBLIC KEY" in pem:
        return serialization.load_pem_public_key(pem)

    # 2. PEM certificate (-----BEGIN CERTIFICATE-----)
    if b"BEGIN CERTIFICATE" in pem:
        cert = x509.load_pem_x509_certificate(pem)
        return cert.public_key()

    # 3. DER-encoded binary certificate (.cer / .der / .crt)
    try:
        cert = x509.load_der_x509_certificate(pem)
        return cert.public_key()
    except Exception:
        pass

    # 4. Last resort — try bare PEM public key
    return serialization.load_pem_public_key(pem)


def load_private_key(path: str, password: bytes = None):
    """Load a PEM private key from file or raw PEM string."""
    pem = _resolve_pem(path)
    return serialization.load_pem_private_key(pem, password=password)


def _resolve_pem(source: str) -> bytes:
    """Return raw PEM bytes from a file path or an inline PEM string."""
    p = Path(source)
    if p.exists():
        return p.read_bytes()
    # Treat as inline PEM (replace literal \n with real newlines if needed)
    return source.replace("\\n", "\n").encode()


# ── Encrypt / Decrypt ─────────────────────────────────────────────────────────

def encode(public_key_source: str, plaintext: str) -> str:
    """
    Encrypt *plaintext* with an RSA public key.
    Returns a Base64-encoded ciphertext string.
    """
    public_key = load_public_key(public_key_source)
    ciphertext = public_key.encrypt(
        plaintext.encode("utf-8"),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return base64.b64encode(ciphertext).decode("utf-8")


def decode(private_key_source: str, encoded_text: str, password: str = None) -> str:
    """
    Decrypt a Base64-encoded ciphertext with an RSA private key.
    Returns the original plaintext string.
    """
    private_key = load_private_key(
        private_key_source,
        password=password.encode() if password else None,
    )
    ciphertext = base64.b64decode(encoded_text)
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return plaintext.decode("utf-8")


# ── Key Inspection ────────────────────────────────────────────────────────────

def identify_key(source: str) -> dict:
    """
    Identify whether a PEM key is a public or private RSA key.

    Returns a dict with:
        type        : "RSA Private Key" | "RSA Public Key" | "Unknown"
        key_size    : int (bits) or None
        public_exp  : int (e) -- always 65537 for well-formed RSA keys
        fingerprint : SHA-256 hex digest of the DER-encoded public key
    """
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
    import hashlib

    pem = _resolve_pem(source)
    result = {"type": "Unknown", "key_size": None, "public_exp": None, "fingerprint": None}

    # Try private key first
    try:
        key = serialization.load_pem_private_key(pem, password=None)
        if isinstance(key, RSAPrivateKey):
            pub = key.public_key()
            der = pub.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            result.update({
                "type"       : "RSA Private Key",
                "key_size"   : key.key_size,
                "public_exp" : key.private_numbers().public_numbers.e,
                "fingerprint": hashlib.sha256(der).hexdigest(),
            })
            return result
    except Exception:
        pass

    # Try bare PEM public key
    try:
        key = serialization.load_pem_public_key(pem)
        if isinstance(key, RSAPublicKey):
            der = key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            result.update({
                "type"       : "RSA Public Key",
                "key_size"   : key.key_size,
                "public_exp" : key.public_numbers().e,
                "fingerprint": hashlib.sha256(der).hexdigest(),
            })
            return result
    except Exception:
        pass

    # Try PEM certificate
    try:
        from cryptography import x509
        if b"BEGIN CERTIFICATE" in pem:
            cert = x509.load_pem_x509_certificate(pem)
        else:
            cert = x509.load_der_x509_certificate(pem)
        key = cert.public_key()
        if isinstance(key, RSAPublicKey):
            der = key.public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            subject = cert.subject.rfc4514_string()
            not_before = cert.not_valid_before_utc.strftime("%Y-%m-%d")
            not_after  = cert.not_valid_after_utc.strftime("%Y-%m-%d")
            result.update({
                "type"       : f"X.509 Certificate (RSA Public Key inside)",
                "key_size"   : key.key_size,
                "public_exp" : key.public_numbers().e,
                "fingerprint": hashlib.sha256(der).hexdigest(),
                "subject"    : subject,
                "valid_from" : not_before,
                "valid_to"   : not_after,
            })
            return result
    except Exception:
        pass

    return result


def is_key_pair(private_key_source: str, public_key_source: str, password: str = None) -> dict:
    """
    Check whether a private key and a public key belong to the same RSA key pair.

    Strategy: extract the public key embedded inside the private key and compare
    its public numbers (n, e) against the standalone public key. If they match,
    they are a valid pair.

    Returns a dict with:
        match       : bool
        reason      : human-readable explanation
        private_fp  : SHA-256 fingerprint derived from the private key's public half
        public_fp   : SHA-256 fingerprint of the standalone public key
    """
    import hashlib

    def _pub_numbers_and_fp(pub_key):
        nums = pub_key.public_numbers()
        der  = pub_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return nums, hashlib.sha256(der).hexdigest()

    result = {"match": False, "reason": "", "private_fp": None, "public_fp": None}

    # Load private key
    try:
        priv = load_private_key(private_key_source,
                                password=password.encode() if password else None)
    except Exception as exc:
        result["reason"] = f"Failed to load private key: {exc}"
        return result

    # Load public key
    try:
        pub = load_public_key(public_key_source)
    except Exception as exc:
        result["reason"] = f"Failed to load public key: {exc}"
        return result

    # Extract the public half embedded inside the private key
    priv_pub = priv.public_key()
    priv_nums, priv_fp = _pub_numbers_and_fp(priv_pub)
    pub_nums,  pub_fp  = _pub_numbers_and_fp(pub)

    result["private_fp"] = priv_fp
    result["public_fp"]  = pub_fp

    if priv_nums.n == pub_nums.n and priv_nums.e == pub_nums.e:
        result["match"]  = True
        result["reason"] = "Modulus (n) and exponent (e) match -- keys belong to the same pair."
    else:
        result["reason"] = "Modulus (n) or exponent (e) differ -- keys do NOT belong to the same pair."

    return result


# ── Interactive Helpers ───────────────────────────────────────────────────────

def _prompt(label: str, secret: bool = False) -> str:
    """Prompt the user and return a non-empty stripped string."""
    import getpass
    while True:
        value = (getpass.getpass(f"{label}: ") if secret else input(f"{label}: ")).strip()
        if value:
            return value
        print("  [!] Input cannot be empty. Please try again.")


def _read_multiline(label: str) -> str:
    """
    Read a multi-line PEM block or a long Base64 string from stdin.
    User signals end of input with a blank line.
    """
    print(f"{label} (paste content, then press Enter twice to finish):")
    lines = []
    while True:
        line = input()
        if line == "" and lines:
            break
        lines.append(line)
    return "\n".join(lines)


def _print_key_info(source: str, label: str = "Key"):
    info = identify_key(source)
    print(f"\n  [{label}]")
    print(f"  Type        : {info['type']}")
    print(f"  Key Size    : {info['key_size']} bits" if info['key_size'] else "  Key Size    : N/A")
    print(f"  Public Exp  : {info['public_exp']}"   if info.get('public_exp') else "  Public Exp  : N/A")
    print(f"  Fingerprint : {info['fingerprint']}"  if info['fingerprint'] else "  Fingerprint : N/A")
    if info.get('subject'):
        print(f"  Subject     : {info['subject']}")
        print(f"  Valid From  : {info['valid_from']}")
        print(f"  Valid To    : {info['valid_to']}")



# ── Interactive Menu ──────────────────────────────────────────────────────────

MENU = """
╔══════════════════════════════════════╗
║       RSA Encode / Decode Tool       ║
╠══════════════════════════════════════╣
║  1. Encode  (encrypt with pub key)   ║
║  2. Decode  (decrypt with priv key)  ║
║  3. Identify key type                ║
║  4. Check key pair match             ║
║  5. Generate new key pair            ║
║  0. Exit                             ║
╚══════════════════════════════════════╝
"""

def _handle_encode():
    print("\n── Encode (Encrypt) ──────────────────────")
    key_input = _prompt("Public key — file path or paste PEM inline")

    # If the user typed something that doesn't look like a file path, read multiline
    if not Path(key_input).exists() and "BEGIN" not in key_input:
        key_input = _read_multiline("Public key PEM")

    _print_key_info(key_input, "Public Key provided")

    plaintext = _prompt("String to encrypt")
    try:
        result = encode(key_input, plaintext)
        print(f"\n[+] Encrypted (Base64):\n{result}")
    except Exception as e:
        print(f"\n[!] Encode failed: {e}")


def _handle_decode():
    print("\n── Decode (Decrypt) ──────────────────────")
    key_input = _prompt("Private key — file path or paste PEM inline")

    if not Path(key_input).exists() and "BEGIN" not in key_input:
        key_input = _read_multiline("Private key PEM")

    _print_key_info(key_input, "Private Key provided")

    encoded_text = _prompt("Base64 encoded string to decrypt")
    password_input = input("Key password (press Enter if none): ").strip() or None

    try:
        result = decode(key_input, encoded_text, password_input)
        print(f"\n[+] Decrypted text:\n{result}")
    except Exception as e:
        print(f"\n[!] Decode failed: {e}")


def _handle_identify():
    print("\n── Identify Key ──────────────────────────")
    key_input = _prompt("Key file path or paste PEM inline")

    if not Path(key_input).exists() and "BEGIN" not in key_input:
        key_input = _read_multiline("Key PEM")

    info = identify_key(key_input)
    _print_key_info.__wrapped__ = True  # reuse display logic
    print(f"\n  Type        : {info['type']}")
    print(f"  Key Size    : {info['key_size']} bits" if info['key_size'] else "  Key Size    : N/A")
    print(f"  Public Exp  : {info['public_exp']}"   if info.get('public_exp') else "  Public Exp  : N/A")
    print(f"  Fingerprint : {info['fingerprint']}"  if info['fingerprint'] else "  Fingerprint : N/A")
    if info.get('subject'):
        print(f"  Subject     : {info['subject']}")
        print(f"  Valid From  : {info['valid_from']}")
        print(f"  Valid To    : {info['valid_to']}")


def _handle_check_pair():
    print("\n── Check Key Pair ────────────────────────")
    priv_input = _prompt("Private key — file path or paste PEM inline")
    if not Path(priv_input).exists() and "BEGIN" not in priv_input:
        priv_input = _read_multiline("Private key PEM")

    pub_input = _prompt("Public key — file path or paste PEM inline")
    if not Path(pub_input).exists() and "BEGIN" not in pub_input:
        pub_input = _read_multiline("Public key PEM")

    password_input = input("Private key password (press Enter if none): ").strip() or None

    result = is_key_pair(priv_input, pub_input, password_input)
    status = "[✓] MATCH" if result["match"] else "[✗] NO MATCH"
    print(f"\n  {status}")
    print(f"  {result['reason']}")
    print(f"  Private key fingerprint : {result['private_fp']}")
    print(f"  Public  key fingerprint : {result['public_fp']}")


def _handle_generate():
    print("\n── Generate Key Pair ─────────────────────")
    priv_path = input("Private key output path [private_key.pem]: ").strip() or "private_key.pem"
    pub_path  = input("Public key output path  [public_key.pem]:  ").strip() or "public_key.pem"
    generate_keys(priv_path, pub_path)


def interactive_menu():
    """Run the interactive prompt loop."""
    print(MENU)
    handlers = {
        "1": _handle_encode,
        "2": _handle_decode,
        "3": _handle_identify,
        "4": _handle_check_pair,
        "5": _handle_generate,
    }
    while True:
        try:
            choice = input("\nSelect option [0-5]: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\n\nBye!")
            break

        if choice == "0":
            print("Bye!")
            break
        elif choice in handlers:
            handlers[choice]()
        else:
            print("  [!] Invalid option. Please enter a number between 0 and 5.")


# ── Entry Point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    interactive_menu()
