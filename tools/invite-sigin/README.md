# Driver invite auto sign-in: refactor ("Choice 2")

The e-mail link now opens the **SPA**; the SPA gets a short-lived `id_token_hint` from the **BFF**, and
**MSAL** starts the InvitePasswordSet journey itself. The BFF stores every invite (single use, expiry,
revoke). Design document (diagrams, problems to demo, rollout):
https://claude.ai/artifact/9hsQDesnuRWxPbUWL5gjKd

## Layout
| Path | What |
| --- | --- |
| `bff/src/` | FastAPI BFF. New: `invites.py`, `hint_service.py`, `invite_routes.py`; changed: `auth.py`, `config.py`, `models.py`, `main.py` |
| `efmdemo2/` | SPA. New: `js/invite.js`; changed: `js/app.js`, `js/config.js`, `js/logger.js`, `index.html`, `server.js` |
| `b2c-invite/` | CLI. No more JWT signing: registers the invite at the BFF and e-mails the SPA link; `--dry-run` |
| `b2c-policy/phase1` | Required policy changes (`tfp` + `email` claims, hint profile override). Upload TestExtensions first |
| `b2c-policy/phase2` | Optional: B2C REST step that asks the BFF whether the hint is still valid |
| `tests/` | `bff` + `cli` (pytest, 35) and `spa` (node + jsdom, 14) |
| `demo/run_demo.py` | Offline walkthrough of every problem scenario, no tenant needed |
| `docs/` | `refactor.patch` (diff vs the original code), diagram images |

## Run
    pip install -r bff/src/requirements.txt pytest
    python -m pytest tests -q                 # 35 tests
    (cd tests/spa && npm install && npm test) # 14 tests
    python demo/run_demo.py                   # narrated scenarios

Live: copy `bff/src/.env.template` and `b2c-invite/.env.template`, fill in values (never commit them), then
`cd bff/src && python main.py`, `cd efmdemo2 && npm start`, and
`python b2c-invite/graph_b2c_invite_jwtph.py "Jane Driver" Jane Driver driver@example.com --dry-run --oid <objectId>`.

## Notes
* `.env` files and `certs/` from the original archive were intentionally not copied. The archive contained live
  secrets (Graph client secret, mail app password): rotate them.
* Line endings were normalised to LF.
* Not yet run against a live B2C tenant: see "Not yet verified" in the design document.
