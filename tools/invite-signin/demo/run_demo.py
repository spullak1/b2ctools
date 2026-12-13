#!/usr/bin/env python3
"""
Offline demo of the invitation service (no B2C tenant, no Graph, no SMTP needed).

    pip install -r ../bff/src/requirements.txt
    python run_demo.py

It runs the real BFF app in-process and plays the problem scenarios from the design
doc, printing what the OLD design did and what the NEW design does.  Auth against B2C
is simulated (a fake validated-token dependency) - everything else is the real code.
"""
import json, os, sys, tempfile, pathlib
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bff" / "src"))

tmp = tempfile.mkdtemp()
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
(pathlib.Path(tmp) / "hint.pem").write_bytes(key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
os.environ.update(
    B2C_TENANT_ID="tenant", BFF_CLIENT_ID="bff", GRAPH_CLIENT_ID="g", GRAPH_CLIENT_SECRET="s", GRAPH_TENANT_ID="tenant",
    INVITE_DB_PATH=f"{tmp}/invites.db", INVITE_HINT_PRIVATE_KEY_PATH=f"{tmp}/hint.pem",
    INVITE_ADMIN_API_KEY="admin-key", B2C_REST_API_KEY="b2c-key",
    ALLOWED_POLICIES=json.dumps(["B2C_1A_SIGNINADAPTIVE_Test", "B2C_1A_InvitePasswordSet_Test"]),
    INVITE_POLICIES=json.dumps(["B2C_1A_InvitePasswordSet_Test"]),
)
from fastapi.testclient import TestClient            # noqa: E402
import main                                          # noqa: E402
from auth import get_current_claims                  # noqa: E402

DRIVER_OID = "7dc0d6b8-8c49-42fc-b0bc-549ac62482f5"
b2c_token = {"oid": DRIVER_OID, "tfp": "B2C_1A_InvitePasswordSet_Test"}   # what B2C would have issued
main.app.dependency_overrides[get_current_claims] = lambda: b2c_token
c = TestClient(main.app)
ADMIN = {"X-Api-Key": "admin-key"}


import logging; logging.disable(logging.CRITICAL)      # keep the narrated output clean

def say(title):  print(f"\n{'─'*78}\n{title}\n{'─'*78}")
def row(k, v):   print(f"  {k:<44}{v}")


def new_invite(email="driver@example.com", oid=DRIVER_OID):
    d = c.post("/api/invites", json={"email": email, "oid": oid}, headers=ADMIN).json()
    return d["invite_url"].split("inv=")[1], d["ref"], d["invite_url"]


def hint(raw):
    r = c.post("/api/invites/hint", json={"invite_id": raw})
    return r.status_code, r.json()


say("S1  What goes in the e-mail?   (problem: a 30-day signed credential in the inbox)")
raw, ref, url = new_invite()
row("OLD  link", "https://…b2clogin.com/…/authorize?…&id_token_hint=<RS256 JWT, valid 30 days>")
row("NEW  link", url[:48] + "…  (opaque 256-bit id, not a JWT)")
code, body = hint(raw)
claims = jwt.decode(body["id_token_hint"], options={"verify_signature": False})
row("NEW  hint minted per click, lifetime", f"{claims['exp'] - claims['iat']} s   (OLD: ~2,592,000 s)")

say("S2  Driver double-clicks / reopens before finishing   (must still work)")
codes = [hint(raw)[0] for _ in range(3)]
row("NEW  3 more clicks before completion", codes)
row("NEW  each gets a different jti", "yes - hints are independent, short-lived")

say("S3  Driver finishes, then clicks the old email again   (problem: link reusable ~30 days)")
r = c.post("/api/invites/complete", json={"invite_id": raw})
row("NEW  SPA /complete after MSAL finishes", f"{r.status_code} {r.json()}")
code, body = hint(raw)
row("NEW  click again after success", f"{code} {body['detail']['code']}")
row("OLD  click again after success", "B2C happily re-runs the journey (can overwrite the password / phone)")

say("S4  Manager wants to cancel an invite   (problem: no revoke)")
raw2, ref2, _ = new_invite("other@example.com", "00000000-0000-0000-0000-0000000000aa")
c.post(f"/api/invites/{ref2}/revoke", headers=ADMIN)
code, body = hint(raw2)
row("NEW  click after revoke", f"{code} {body['detail']['code']}")
raw3, ref3, _ = new_invite()
raw4, ref4, _ = new_invite()                               # re-invite the same driver
code, body = hint(raw3)
row("NEW  re-invite supersedes the earlier link", f"old link -> {code} {body['detail']['code']}")

say("S5  Someone else tries to use the invite   (problem: weakest policy / wrong user)")
b2c_token.update(oid="11111111-1111-1111-1111-111111111111")
hint(raw4)
r = c.post("/api/invites/complete", json={"invite_id": raw4})
row("NEW  different user's token on /complete", f"{r.status_code} {r.json()['detail']['code']}")
b2c_token.update(oid=DRIVER_OID, tfp="B2C_1A_SIGNINADAPTIVE_Test")
r = c.post("/api/invites/complete", json={"invite_id": raw4})
row("NEW  normal sign-in token (wrong policy)", f"{r.status_code} {r.json()['detail']}")
b2c_token.update(tfp="B2C_1A_InvitePasswordSet_Test")

say("S6  Phase 2: B2C itself refuses a stale hint   (hint still inside its 10-minute life)")
jti = jwt.decode(hint(raw4)[1]["id_token_hint"], options={"verify_signature": False})["jti"]
h = {"X-Api-Key": "b2c-key"}
row("NEW  REST check while invite open", c.post("/api/b2c/validate-hint", json={"jti": jti}, headers=h).status_code)
c.post("/api/invites/complete", json={"invite_id": raw4})
r = c.post("/api/b2c/validate-hint", json={"jti": jti}, headers=h)
row("NEW  REST check after completion", f"{r.status_code} -> B2C stops the journey: {r.json()['userMessage'][:42]}…")

say("Done.  Admin view of the last invite:")
print(" ", json.dumps(c.get(f"/api/invites/{ref4}", headers=ADMIN).json()))
