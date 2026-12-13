// Pure helper tests for efmdemo2/js/invite.js  (run: npm test)
const test = require("node:test");
const assert = require("node:assert/strict");
const F = require("../../efmdemo2/js/invite.js");

const ID = "A".repeat(43);

test("parseInviteRoute: only /invite with a well-formed id", () => {
  assert.deepEqual(F.parseInviteRoute({ pathname: "/invite", search: `?inv=${ID}` }), { onRoute: true, inviteId: ID });
  assert.deepEqual(F.parseInviteRoute({ pathname: "/invite/", search: `?inv=${ID}` }), { onRoute: true, inviteId: ID });
  assert.deepEqual(F.parseInviteRoute({ pathname: "/invite", search: "" }), { onRoute: true, inviteId: null });
  assert.deepEqual(F.parseInviteRoute({ pathname: "/invite", search: "?inv=<script>" }), { onRoute: true, inviteId: null });
  assert.deepEqual(F.parseInviteRoute({ pathname: "/", search: `?inv=${ID}` }), { onRoute: false, inviteId: null });
});

const resp = (status, body) => ({ ok: status < 400, status, json: async () => body });

test("requestHint: success", async () => {
  const r = await F.requestHint("http://bff", ID, async (url, o) => {
    assert.equal(url, "http://bff/api/invites/hint"); assert.equal(o.method, "POST");
    assert.deepEqual(JSON.parse(o.body), { invite_id: ID });          // id in the body, not the URL
    return resp(200, { id_token_hint: "H", expires_in: 600, email_masked: "d***@x.com" });
  });
  assert.deepEqual(r, { ok: true, hint: "H", expiresIn: 600, emailMasked: "d***@x.com" });
});

test("requestHint: 410 used / network failure / 429", async () => {
  let r = await F.requestHint("http://bff", ID, async () => resp(410, { detail: { code: "invite_used", message: "m" } }));
  assert.equal(r.ok, false); assert.equal(r.code, "invite_used"); assert.equal(r.retryable, false);
  r = await F.requestHint("http://bff", ID, async () => { throw new Error("down"); });
  assert.equal(r.code, "network"); assert.equal(r.retryable, true);
  r = await F.requestHint("http://bff", ID, async () => resp(429, { detail: { code: "rate_limited", message: "m" } }));
  assert.equal(r.retryable, true);
});

test("describeFailure: friendly text and the right action", () => {
  assert.equal(F.describeFailure({ code: "invite_used" }).action, "signin");
  assert.equal(F.describeFailure({ code: "invite_expired" }).action, "none");
  assert.equal(F.describeFailure({ code: "rate_limited" }).action, "retry");
  assert.equal(F.describeFailure({ code: "weird", retryable: true }).action, "retry");
});

test("completeInvite: sends bearer, retries 5xx, stops on 4xx", async () => {
  let calls = 0;
  let r = await F.completeInvite("http://bff", ID, "AT", {
    sleep: async () => {}, fetchImpl: async (url, o) => {
      calls++; assert.equal(o.headers.Authorization, "Bearer AT"); assert.equal(url, "http://bff/api/invites/complete"); assert.equal(JSON.parse(o.body).invite_id, ID);
      return calls < 3 ? resp(503, {}) : resp(200, { already_completed: false });
    } });
  assert.deepEqual(r, { ok: true, alreadyCompleted: false }); assert.equal(calls, 3);

  calls = 0;
  r = await F.completeInvite("http://bff", ID, "AT", { sleep: async () => {}, fetchImpl: async () => { calls++; return resp(403, { detail: { code: "invite_user_mismatch" } }); } });
  assert.equal(r.ok, false); assert.equal(r.code, "invite_user_mismatch"); assert.equal(calls, 1);
});

test("isInviteResponse: case-insensitive tfp/acr match", () => {
  assert.equal(F.isInviteResponse({ tfp: "b2c_1a_invitepasswordset_test" }, "B2C_1A_InvitePasswordSet_Test"), true);
  assert.equal(F.isInviteResponse({ acr: "B2C_1A_InvitePasswordSet_Test" }, "B2C_1A_InvitePasswordSet_Test"), true);
  assert.equal(F.isInviteResponse({ tfp: "B2C_1A_SIGNINADAPTIVE_Test" }, "B2C_1A_InvitePasswordSet_Test"), false);
  assert.equal(F.isInviteResponse({}, "x"), false);
});

test("pending marker: save/read/clear/expire", () => {
  const mem = {}; const st = { getItem: k => mem[k] ?? null, setItem: (k, v) => { mem[k] = v; }, removeItem: k => { delete mem[k]; } };
  const p = F.makePending(st);
  assert.equal(p.read(), null);
  p.save(ID); assert.equal(p.read(), ID);
  assert.equal(p.read(Date.now() + 3 * 3600 * 1000), null);   // older than 2h -> ignored
  p.clear(); assert.equal(p.read(), null);
});
