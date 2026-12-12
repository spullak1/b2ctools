"""
graph_b2c_invite_jwtph.py — B2C Account Provisioning + Invite Email   ("Choice 2")
-------------------------------------------------------------------------------
Orchestrates the invite flow:
  1. Load config from .env
  2. Acquire Graph token
  3. Upsert B2C account (create OR update if already exists)
  4. Optionally set phone attributes
  5. Register the invite with the BFF           <- CHANGED (was: sign a JWT here)
  6. Send invitation email (Office 365 or Gmail)

What changed vs. the previous version
  * The tool NO LONGER signs the id_token_hint and no longer holds the signing key.
    The BFF owns the key and mints a ~10 minute hint each time the driver clicks.
  * The e-mail link is  https://<spa>/invite?inv=<opaque id>  (not a B2C URL with a
    30-day JWT).  The id is useless without the BFF, and the BFF can expire / revoke it.
  * The nonce stub (store_nonce) is gone: the BFF invite store does replay control.
  * The temporary password is no longer passed around or e-mailed.
  * --dry-run registers the invite and prints the link without touching Graph or SMTP.

Required .env variables
  INVITE_API_BASE_URL         BFF base URL,  e.g. https://bff.example.com
  INVITE_ADMIN_API_KEY        shared secret for POST /api/invites (keep in a vault)
  (not needed with --dry-run)
  TENANT_ID, CLIENT_ID, CLIENT_SECRET, B2C_DOMAIN
  EMAIL_PROVIDER              (office365 | gmail)
  SMTP_USER, SMTP_PASS        (office365)
  GMAIL_USER, GMAIL_APP_PASS  (gmail)

Install:
  pip install msal requests python-dotenv
"""

import os
import sys
import json
import uuid
import smtplib
import logging
import argparse
import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

import requests
from dotenv import load_dotenv

_ssh_public_key_cache = None


def decode(value, public_key):
    """Thin wrapper so the lazy SSH helper is only imported when a secret is decoded."""
    from ssh_encode_decode import decode as _decode
    return _decode(value, public_key)


def _ssh_public_key():
    """
    Load the operator's SSH key (passphrase prompt) ONLY when an encrypted secret
    must be decoded.  Previously this ran at import time, so even --help or tests
    prompted for a passphrase.  `ssh_encode_decode` is your local helper module.
    """
    global _ssh_public_key_cache
    if _ssh_public_key_cache is None:
        from ssh_encode_decode import get_public_key, load_private_key_from_ssh
        _ssh_public_key_cache = get_public_key(load_private_key_from_ssh("~/.ssh/id_rsa"))
    return _ssh_public_key_cache


# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger(__name__)


# =============================================================================
# CONFIG
# =============================================================================

def load_config(dry_run: bool = False) -> dict:
    """
    Load and validate environment variables from .env.
    With dry_run=True only the BFF invite settings are required.
    """
    load_dotenv()

    required = ["INVITE_API_BASE_URL", "INVITE_ADMIN_API_KEY"]
    email_provider = os.environ.get("EMAIL_PROVIDER", "office365").lower()
    required_email = {
        "office365": ["SMTP_USER",  "SMTP_PASS"],
        "gmail":     ["GMAIL_USER", "GMAIL_APP_PASS"],
    }
    if not dry_run:
        if email_provider not in required_email:
            raise EnvironmentError(
                f"Unknown EMAIL_PROVIDER '{email_provider}'. Valid options: office365, gmail"
            )
        required += ["TENANT_ID", "CLIENT_ID", "CLIENT_SECRET", "B2C_DOMAIN"] + required_email[email_provider]

    missing = [k for k in required if not os.environ.get(k)]
    if missing:
        raise EnvironmentError(
            f"Missing required environment variables: {', '.join(missing)}\n"
            f"Please check your .env file."
        )

    config = {
        "tenant_id":        os.environ.get("TENANT_ID", ""),
        "client_id":        os.environ.get("CLIENT_ID", ""),
        "client_secret":    os.environ.get("CLIENT_SECRET", ""),
        "b2c_domain":       os.environ.get("B2C_DOMAIN", ""),
        "email_provider":   email_provider,
        "email_from_name":  os.environ.get("EMAIL_FROM_NAME", "Admin"),
        "smtp_user":        os.environ.get("SMTP_USER",      ""),
        "smtp_pass":        os.environ.get("SMTP_PASS",      ""),
        "gmail_user":       os.environ.get("GMAIL_USER",     ""),
        "gmail_app_pass":   os.environ.get("GMAIL_APP_PASS", ""),
        "graph_base":       "https://graph.microsoft.com/v1.0",
        "graph_scopes":     ["https://graph.microsoft.com/.default"],
        "invite_api_base":  os.environ["INVITE_API_BASE_URL"].rstrip("/"),
        "invite_api_key":   os.environ["INVITE_ADMIN_API_KEY"],
        "invite_ttl_hours": int(os.environ["INVITE_TTL_HOURS"]) if os.environ.get("INVITE_TTL_HOURS") else None,
    }
    if not dry_run:
        try:
            config["gmail_app_pass"] = decode(config["gmail_app_pass"], _ssh_public_key()) if config["gmail_app_pass"] else ""
            config["client_secret"]  = decode(config["client_secret"],  _ssh_public_key())
        except ValueError as exc:
            raise RuntimeError(f"Failed to decrypt secret: {exc}")
    log.info("Configuration loaded — email provider: %s%s", email_provider, "  [DRY RUN]" if dry_run else "")
    return config


# =============================================================================
# INVITE REGISTRATION  (replaces local JWT signing + nonce stub)
# =============================================================================

def register_invite(config: dict, email: str, object_id: str) -> dict:
    """
    Ask the BFF to create an invite for an already-provisioned B2C user.

    Returns {"invite_url", "ref", "expires_at"}.  The URL contains the opaque
    invite id — treat it like a credential (do not log it).  Creating a new invite
    for the same user automatically revokes any older still-open one.
    """
    body = {"email": email, "oid": object_id}
    if config.get("invite_ttl_hours"):
        body["ttl_hours"] = config["invite_ttl_hours"]
    try:
        resp = requests.post(
            f"{config['invite_api_base']}/api/invites",
            json=body,
            headers={"X-Api-Key": config["invite_api_key"]},
            timeout=15,
        )
    except requests.RequestException as exc:
        raise RuntimeError(f"Could not reach the invite service: {exc}")
    if resp.status_code != 201:
        raise RuntimeError(f"Invite service refused the request ({resp.status_code}): {resp.text[:200]}")
    data = resp.json()
    log.info("Invite registered — ref: %s  expires: %s", data["ref"],
             datetime.datetime.fromtimestamp(data["expires_at"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%MZ"))
    return data


# =============================================================================
# EMAIL  (template + MIME helpers)
# =============================================================================

EMAIL_TEMPLATE_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "email_template.html"
)


def load_email_template(template_path: str = None) -> str:
    path = template_path or EMAIL_TEMPLATE_PATH
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"Email template not found: {path}\n"
            f"Make sure email_template.html is alongside this script."
        )
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def build_email_html(
    display_name: str,
    invite_link: str,
    expires_at: str,
    from_name: str = "Admin",
    template_path: str = None,
) -> str:
    template = load_email_template(template_path)
    return (
        template
        .replace("{{display_name}}",  display_name)
        .replace("{{invite_link}}",   invite_link)
        .replace("{{expires_at}}",    expires_at)
        .replace("{{from_name}}",     from_name)
    )


def build_email_message(
    smtp_user: str,
    to_email: str,
    display_name: str,
    invite_link: str,
    expires_at: str,
    from_name: str = "Admin",
) -> MIMEMultipart:
    msg = MIMEMultipart("alternative")
    msg["Subject"] = "You're invited – activate your account"
    msg["From"]    = f"{from_name} <{smtp_user}>"
    msg["To"]      = to_email
    msg.attach(MIMEText(
        build_email_html(display_name, invite_link, expires_at, from_name),
        "html",
    ))
    return msg


# =============================================================================
# EMAIL SENDERS  (Office 365 + Gmail)
# =============================================================================

def send_invite_email_smtp(
    config: dict,
    to_email: str,
    display_name: str,
    invite_link: str,
    expires_at: str,
) -> None:
    """Send invite email via Office 365 SMTP (TLS on port 587)."""
    smtp_user = config["smtp_user"]
    smtp_pass = config["smtp_pass"]
    msg = build_email_message(
        smtp_user, to_email, display_name, invite_link,
        expires_at, from_name=config.get("email_from_name", "Admin"),
    )
    try:
        log.info("Connecting to Office 365 SMTP (smtp.office365.com:587)…")
        with smtplib.SMTP("smtp.office365.com", 587, timeout=30) as server:
            server.ehlo(); server.starttls(); server.ehlo()
            server.login(smtp_user, smtp_pass)
            server.sendmail(smtp_user, to_email, msg.as_string())
        log.info("Invite email sent via Office 365 to %s", to_email)
    except smtplib.SMTPAuthenticationError:
        raise RuntimeError(
            "SMTP auth failed. Check SMTP_USER / SMTP_PASS.\n"
            "If MFA is on, generate an App Password at portal.office.com."
        )
    except smtplib.SMTPConnectError:
        raise RuntimeError("Could not connect to smtp.office365.com:587.")
    except smtplib.SMTPException as exc:
        raise RuntimeError(f"SMTP error: {exc}")


def send_invite_email_gmail(
    config: dict,
    to_email: str,
    display_name: str,
    invite_link: str,
    expires_at: str,
) -> None:
    """Send invite email via Gmail SMTP SSL (port 465)."""
    gmail_user     = config["gmail_user"]
    gmail_app_pass = config["gmail_app_pass"]

    

    msg = build_email_message(
        gmail_user, to_email, display_name, invite_link,
        expires_at, from_name=config.get("email_from_name", "Admin"),
    )
    try:
        log.info("Connecting to Gmail SMTP (smtp.gmail.com:465)…")
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=30) as server:
            server.ehlo()
            server.login(gmail_user, gmail_app_pass)
            server.sendmail(gmail_user, to_email, msg.as_string())
        log.info("Invite email sent via Gmail to %s", to_email)
    except smtplib.SMTPAuthenticationError:
        raise RuntimeError(
            "Gmail auth failed — use an App Password.\n"
            "myaccount.google.com → Security → 2-Step Verification → App Passwords"
        )
    except smtplib.SMTPConnectError:
        raise RuntimeError("Could not connect to smtp.gmail.com:465.")
    except smtplib.SMTPException as exc:
        raise RuntimeError(f"Gmail SMTP error: {exc}")


_EMAIL_SENDERS = {
    "office365": send_invite_email_smtp,
    "gmail":     send_invite_email_gmail,
}


# =============================================================================
# MAIN PROVISIONING FLOW
# =============================================================================

def provision_b2c_user(
    config: dict,
    display_name: str,
    given_name: str,
    surname: str,
    email: str,
    mobile_phone_mfa: str = None,
    mobile_phone: str = None,
    business_phones: list[str] = None,
    dry_run: bool = False,
    dry_run_oid: str = None,
) -> dict:
    """
    Full provisioning flow for a new or returning user.

    Steps:
      1. Validate phone / acquire Graph token
      2. Upsert B2C account (+ optional MFA phone so the journey pre-fills it)
      3. Optional directory phone attributes
      4. Register the invite with the BFF   (BFF signs hints; link = SPA /invite?inv=…)
      5. Send the invitation e-mail

    dry_run: skip Graph and SMTP; register the invite for `dry_run_oid` (or a random
             GUID) and return the link so the flow can be demoed end-to-end.
    """
    from graph_clientph import validate_e164       # lazy: pure helper

    if mobile_phone_mfa is not None:
        try:
            mobile_phone_mfa = validate_e164(mobile_phone_mfa)
        except ValueError as exc:
            raise ValueError(
                f"Invalid mobile_phone_mfa — {exc}\n"
                f"Correct format: +<country_code><number>  e.g. +14155552671"
            )

    log.info("=== Starting B2C provisioning for: %s%s ===", email, "  [DRY RUN]" if dry_run else "")

    if dry_run:
        object_id, action = dry_run_oid or str(uuid.uuid4()), "dry-run"
    else:
        from graph_clientph import get_access_token, upsert_b2c_account, set_phone_attributes
        token = get_access_token(config)
        user, _temp_password, was_created = upsert_b2c_account(     # temp password is never e-mailed or logged
            config=config, token=token, display_name=display_name, given_name=given_name,
            surname=surname, email=email, mobile_phone_mfa=mobile_phone_mfa,
        )
        object_id = user["id"]
        action = "created" if was_created else "updated"
        log.info("B2C account %s — id: %s", action, object_id)
        if mobile_phone is not None or business_phones is not None:
            set_phone_attributes(config=config, token=token, user_id=object_id,
                                 mobile_phone=mobile_phone, business_phones=business_phones)

    # Register BEFORE sending: if this fails nothing has been e-mailed.
    invite = register_invite(config, email=email, object_id=object_id)
    expires_txt = datetime.datetime.fromtimestamp(invite["expires_at"], datetime.timezone.utc).strftime("%B %d, %Y %H:%M UTC")

    if not dry_run:
        provider  = config.get("email_provider", "office365")
        sender_fn = _EMAIL_SENDERS.get(provider)
        if not sender_fn:
            raise ValueError(f"Unknown email provider '{provider}'. Valid: office365, gmail")
        log.info("Sending invite email via: %s", provider)
        sender_fn(config=config, to_email=email, display_name=display_name,
                  invite_link=invite["invite_url"], expires_at=expires_txt)

    result = {
        "user_id":        object_id,
        "email":          email,
        "invite_ref":     invite["ref"],                 # safe to log / use for status + revoke
        "invite_expires": invite["expires_at"],
        "account_action": action,
        "email_provider": None if dry_run else config.get("email_provider"),
        "mfa_phone_set":  mobile_phone_mfa is not None,
        "status":         "dry_run_invite_registered" if dry_run else "provisioned_and_invited",
    }
    if dry_run:
        result["invite_link"] = invite["invite_url"]     # only printed in dry-run; never logged otherwise
    log.info("=== Provisioning complete ===")
    return result


# =============================================================================
# CLI Entry Point
# =============================================================================

def _parse_args(argv=None):
    ap = argparse.ArgumentParser(description="Provision a B2C user and send a driver invitation.")
    ap.add_argument("display_name")
    ap.add_argument("first_name")
    ap.add_argument("last_name")
    ap.add_argument("email")
    ap.add_argument("mobile_e164", nargs="?", default=None,
                    help="optional MFA phone, +<country><number>; pre-fills the phone step")
    ap.add_argument("--dry-run", action="store_true",
                    help="register the invite and print the link; no Graph calls, no e-mail")
    ap.add_argument("--oid", default=None, help="(dry-run) objectId to bind the invite to")
    return ap.parse_args(argv)


if __name__ == "__main__":
    args = _parse_args()
    cfg = load_config(dry_run=args.dry_run)

    mfa_phone = None
    if args.mobile_e164:
        from graph_clientph import validate_e164
        try:
            mfa_phone = validate_e164(args.mobile_e164)
            log.info("MFA phone accepted (E.164): %s", mfa_phone)
        except ValueError as exc:
            log.error("Invalid phone number: %s\nProceeding WITHOUT phone — user will enter it during onboarding.", exc)

    summary = provision_b2c_user(
        config=cfg, display_name=args.display_name, given_name=args.first_name,
        surname=args.last_name, email=args.email, mobile_phone_mfa=mfa_phone,
        dry_run=args.dry_run, dry_run_oid=args.oid,
    )
    print(json.dumps(summary, indent=4))
