// Control 02 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/consent/consent.test.mjs
// UI, database, configuration and Consent Manager cases (T02, T04–T06, T11, T16, T19, T21) are tested in the host project.

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ConsentError, REQUIRED_FIELDS, computeRowHash, createConsentCapture, createConsentStore, createMemoryAdapter,
  createMemoryAnchorStore, keyBytes, toHttp, verifyAndAnchor,
} from "./consent.mjs";

const KEY = "test-only-key-0123456789abcdef0123456789abcdef";
const NOTICE = { version: "3", hash: "n3hash", language: "en" };

function setup({ adapter = createMemoryAdapter(), profiles = {}, denyAuth = false, failAudit = false, key = KEY } = {}) {
  const alerts = [];
  const audit = [];
  const deps = {
    adapter, alerts, audit,
    secretStore: { read: async () => key },
    alertSink: { raise: async (name, details) => { alerts.push({ name, ...details }); } },
    clockSource: { now: () => new Date("2026-12-24T10:00:00.000Z") },
    noticeRegistry: { current: async (language) => ({ ...NOTICE, language }) },
    purposeRegister: {
      list: async ({ ground }) => (ground === "consent"
        ? [{ id: "course-offers", channels: ["email", "sms"] }, { id: "partner-offers", channels: ["email"] }, { id: "partner-sharing" }]
        : []),
    },
    guardCalls: [],
    authorizationGuard: {
      require: async (...args) => {
        deps.guardCalls.push(args);
        if (denyAuth) throw Object.assign(new Error("not found"), { status: 404, code: "not_found" });
      },
    },
    auditRecorder: { write: async (_tx, event) => { if (failAudit) throw new Error("audit store down"); audit.push(event); } },
    subjectProfile: { get: async (subjectId) => profiles[subjectId] ?? null },
  };
  deps.consentStore = createConsentStore(deps);
  deps.capture = createConsentCapture(deps).capture;
  return deps;
}

const session = (over = {}) => ({
  subjectId: "subj-1", actorId: "subj-1", actorType: "user", language: "en",
  shownNoticeVersion: NOTICE.version, shownNoticeHash: NOTICE.hash, ...over,
});
const offers = (state = "granted") => ({ purposeId: "course-offers", channel: "email", state });
const partners = (state = "denied") => ({ purposeId: "partner-offers", channel: "email", state });
const rejectsWith = (p, status, code) => assert.rejects(p, (e) => e.status === status && (!code || e.code === code));
const stored = (d, subjectId = "subj-1") => d.consentStore.history(subjectId);

test("T01 capture before the current notice is shown: 409 and nothing stored", async () => {
  const d = setup();
  await rejectsWith(d.capture(session({ shownNoticeVersion: undefined }), { choices: [offers()] }), 409, "notice_not_shown");
  await rejectsWith(d.capture(session({ shownNoticeHash: "older-text" }), { choices: [offers()] }), 409, "notice_not_shown");
  assert.equal((await stored(d)).length, 0);
});

test("T03 an item that is not a consent purpose and channel in purposeRegister is refused", async () => {
  const d = setup();
  await rejectsWith(d.capture(session(), { choices: [{ purposeId: "partner-offers", channel: "sms", state: "granted" }] }), 400, "unknown_item");
  assert.equal((await stored(d)).length, 0);
});

test("T07 no choices (skip or close) stores nothing, never a grant", async () => {
  const d = setup();
  await rejectsWith(d.capture(session(), { choices: [] }), 400, "no_choices");
  await rejectsWith(d.capture(session(), {}), 400, "no_choices");
  await rejectsWith(d.capture(session(), { choices: [{ purposeId: "course-offers", channel: "email" }] }), 400, "bad_choice");
  assert.equal((await stored(d)).length, 0);
});

test("T08 a new purpose is not covered by an older grant", async () => {
  const d = setup();
  await d.capture(session(), { choices: [offers()] });
  assert.equal(await d.consentStore.hasConsent("subj-1", "course-offers", "email"), true);
  assert.equal(await d.consentStore.hasConsent("subj-1", "new-webinar-invites", "email"), false);
});

test("T09 each decision adds a record and the earlier one is unchanged", async () => {
  const d = setup();
  await d.capture(session(), { choices: [offers("granted")] });
  const [first] = await stored(d);
  await d.capture(session(), { choices: [offers("denied")] });
  const rows = await stored(d);
  assert.equal(rows.length, 2);
  assert.deepEqual(rows[0], first);
  assert.equal(rows[1].prevHash, rows[0].rowHash);
});

test("T10 every required field is stored; client values for identity, time and notice are ignored", async () => {
  const d = setup();
  const forged = { subjectId: "someone-else", at: "2020-01-01T00:00:00Z", noticeVersion: "0", actorType: "staff", proxy: true, source: "consentManager" };
  await d.capture(session(), { ...forged, choices: [{ ...offers(), ...forged }] });
  const [row] = await stored(d);
  for (const f of REQUIRED_FIELDS) assert.notEqual(row[f] ?? null, null, `field ${f} missing`);
  assert.deepEqual(
    [row.subjectId, row.at, row.noticeVersion, row.actorType, row.proxy, row.source],
    ["subj-1", "2026-12-24T10:00:00.000Z", NOTICE.version, "user", false, "direct"],
  );
  assert.equal((await stored(d, "someone-else")).length, 0);
});

test("T12 an edited record fails the keyed check and raises an alert; a wrong key also fails", async () => {
  const adapter = createMemoryAdapter();
  const d = setup({ adapter });
  await d.capture(session(), { choices: [offers("denied"), partners("denied")] });
  assert.equal((await d.consentStore.verifyChain()).ok, true);
  adapter._tamper(1, { state: "granted" });
  const result = await d.consentStore.verifyChain();
  assert.deepEqual([result.ok, result.brokenAt, result.reason], [false, 1, "hash"]);
  assert.equal(d.alerts[0]?.name, "consent-ledger-tampered");

  const clean = setup();
  await clean.capture(session(), { choices: [offers()] });
  const wrongKey = createConsentStore({ ...clean, secretStore: { read: async () => "a-different-key-of-at-least-32-bytes!!" } });
  assert.equal((await wrongKey.verifyChain()).ok, false);
});

test("T12 deleting the newest rows passes the links but fails against the anchored head", async () => {
  const adapter = createMemoryAdapter();
  const d = setup({ adapter });
  await d.capture(session(), { choices: [offers("denied")] });
  await d.capture(session(), { choices: [offers("granted")] });
  const { head } = await d.consentStore.verifyChain();
  adapter._dropNewest(1);                                   // removes the "granted": every remaining link is valid
  assert.equal((await d.consentStore.verifyChain()).ok, true);
  const result = await d.consentStore.verifyChain({ anchoredHead: head });
  assert.deepEqual([result.ok, result.reason], [false, "anchor_missing"]);
  assert.equal(d.alerts.at(-1)?.name, "consent-ledger-tampered");
});

test("T12 verifyAndAnchor anchors only a clean head and catches deletion on the next run", async () => {
  const adapter = createMemoryAdapter();
  const d = setup({ adapter });
  const anchors = createMemoryAnchorStore();
  await d.capture(session(), { choices: [offers("denied")] });
  await d.capture(session(), { choices: [offers("granted")] });
  assert.equal((await verifyAndAnchor(d.consentStore, anchors)).ok, true);
  assert.equal(anchors.heads.length, 1);
  assert.equal((await verifyAndAnchor(d.consentStore, anchors)).ok, true);   // unchanged chain: no duplicate anchor
  assert.equal(anchors.heads.length, 1);
  adapter._dropNewest(1);
  const result = await verifyAndAnchor(d.consentStore, anchors);
  assert.deepEqual([result.ok, result.reason, anchors.heads.length], [false, "anchor_missing", 1]);   // bad head not anchored
  assert.equal(d.alerts.at(-1)?.name, "consent-ledger-tampered");
});

test("a key under 32 bytes is refused, counting hex strings as bytes", () => {
  const rec = { subjectId: "s" };
  assert.throws(() => computeRowHash("0123456789abcdef0123456789abcdef", "genesis", rec), /32 bytes/);   // 16 bytes
  assert.doesNotThrow(() => computeRowHash("ab".repeat(32), "genesis", rec));                         // 32 bytes
  assert.doesNotThrow(() => computeRowHash(Buffer.alloc(32, 7), "genesis", rec));
  assert.deepEqual([keyBytes("ab".repeat(16)), keyBytes("x".repeat(40)), keyBytes(Buffer.alloc(32))], [16, 40, 32]);
});

test("T13 one invalid item among several: nothing stored", async () => {
  const d = setup();
  await rejectsWith(d.capture(session(), { choices: [offers(), { purposeId: "bogus", channel: "email", state: "granted" }] }), 400);
  assert.equal((await stored(d)).length, 0);
});

test("T13 a database failure part-way through rolls back every item and reports an error", async () => {
  const d = setup({ adapter: createMemoryAdapter({ failInsertAt: 2 }) });
  const err = await d.capture(session(), { choices: [offers(), partners()] }).catch((e) => e);
  assert.equal(toHttp(err).status, 500);
  assert.equal((await stored(d)).length, 0);
  assert.equal(d.audit.length, 0);
});

test("T13 the ledger key is read before the consent transaction opens (one shared connection: no deadlock)", async () => {
  const within = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("no answer within 2 s: deadlock?")), 2000).unref())]);
  const adapter = createMemoryAdapter();
  const d = setup({ adapter });
  d.secretStore.read = async () => { await adapter.transaction(async () => {}); return KEY; };   // a secret store on the same connection
  assert.deepEqual(await within(d.capture(session(), { choices: [offers()] })), { status: 201, body: { saved: 1 } });
  assert.equal((await stored(d)).length, 1);
});

test("T13 an audit-write failure rolls back the consent records too", async () => {
  const d = setup({ failAudit: true });
  await assert.rejects(d.capture(session(), { choices: [offers()] }));
  assert.equal((await stored(d)).length, 0);
});

test("T14 hasConsent is false for no record, denied, withdrawn and expired", async () => {
  const d = setup();
  const rec = (state, purposeId) => ({
    subjectId: "subj-1", purposeId, channel: "email", state, noticeVersion: "3", noticeHash: "n3hash", language: "en",
    source: "direct", proxy: false, actorId: "subj-1", actorType: "user", at: "2026-12-24T10:00:00.000Z",
  });
  assert.equal(await d.consentStore.hasConsent("subj-1", "none", "email"), false);
  for (const state of ["denied", "withdrawn", "expired"]) {
    await d.consentStore.append(rec("granted", `p-${state}`));
    await d.consentStore.append(rec(state, `p-${state}`));
    assert.equal(await d.consentStore.hasConsent("subj-1", `p-${state}`, "email"), false, state);
  }
});

test("T14 hasConsent without a channel reads only the per-purpose record, never another channel's grant", async () => {
  const d = setup();
  await d.capture(session(), { choices: [offers("granted")] });                       // course-offers on email
  assert.equal(await d.consentStore.hasConsent("subj-1", "course-offers", "email"), true);
  assert.equal(await d.consentStore.hasConsent("subj-1", "course-offers", "sms"), false);
  assert.equal(await d.consentStore.hasConsent("subj-1", "course-offers"), false);
  await d.capture(session(), { choices: [{ purposeId: "partner-sharing", channel: "any", state: "granted" }] });
  assert.equal(await d.consentStore.hasConsent("subj-1", "partner-sharing"), true);
});

test("T15 another person's records: the authorization guard's refusal is passed through", async () => {
  const d = setup({ denyAuth: true });
  await rejectsWith(d.capture(session(), { choices: [offers()] }), 404);
  assert.equal((await stored(d)).length, 0);
});

test("T17 consent for a child is refused until a verified guardian is supplied", async () => {
  const d = setup({ profiles: { "subj-1": { isChild: true } } });
  await rejectsWith(d.capture(session(), { choices: [offers()] }), 403, "guardian_unverified");
  const guardian = { guardianSubjectId: "g-9", verificationMethod: "token", verificationRef: "v-77", verifiedBy: "guardianVerifier", subjectId: "subj-1" };
  await d.capture(session({ actorId: "g-9" }), { choices: [offers()] }, { guardian });
  const [row] = await stored(d);
  assert.deepEqual(
    [row.guardianSubjectId, row.verificationMethod, row.verificationRef, row.verifiedBy, row.proxy, row.actorId],
    ["g-9", "token", "v-77", "guardianVerifier", true, "g-9"],
  );
});

test("T17 a guardian result cannot overwrite server fields, and must belong to the person acting", async () => {
  const d = setup({ profiles: { "subj-1": { isChild: true } } });
  const verified = { guardianSubjectId: "g-9", verificationMethod: "token", verificationRef: "v-77", verifiedBy: "guardianVerifier", subjectId: "subj-1" };
  const extra = { ...verified, actorId: "someone", actorType: "service", proxy: false, at: "2020-01-01T00:00:00Z", state: "granted" };
  await d.capture(session({ actorId: "g-9" }), { choices: [offers("denied")] }, { guardian: extra });
  const [row] = await stored(d);
  assert.deepEqual([row.actorId, row.actorType, row.proxy, row.subjectId, row.at, row.state],
    ["g-9", "user", true, "subj-1", "2026-12-24T10:00:00.000Z", "denied"]);
  await rejectsWith(d.capture(session({ actorId: "intruder" }), { choices: [offers()] }, { guardian: verified }), 403, "guardian_mismatch");
  await rejectsWith(d.capture(session({ actorId: "g-9" }), { choices: [offers()] }, { guardian: { guardianSubjectId: "g-9" } }), 403, "guardian_unverified");
});

test("T17 a guardian verified for one child cannot consent for another child", async () => {
  const d = setup({ profiles: { "child-a": { isChild: true }, "child-b": { isChild: true } } });
  const forA = { guardianSubjectId: "g-9", verificationMethod: "token", verificationRef: "v-77", verifiedBy: "guardianVerifier", subjectId: "child-a" };
  await rejectsWith(d.capture(session({ subjectId: "child-b", actorId: "g-9" }), { choices: [offers()] }, { guardian: forA }), 403, "guardian_mismatch");
  const { subjectId: _drop, ...noSubject } = forA;
  await rejectsWith(d.capture(session({ subjectId: "child-a", actorId: "g-9" }), { choices: [offers()] }, { guardian: noSubject }), 403, "guardian_mismatch");
  assert.equal((await stored(d, "child-b")).length, 0);
  await d.capture(session({ subjectId: "child-a", actorId: "g-9" }), { choices: [offers()] }, { guardian: forA });
  const [row] = await stored(d, "child-a");
  assert.equal(row.guardianSubjectId, "g-9");
  assert.equal("subjectId" in row && row.subjectId, "child-a");
});

test("T18 staff capture stores actor, person and proxy marker; other proxies are refused", async () => {
  const d = setup();
  await d.capture(session({ actorId: "staff-4", actorType: "staff" }), { choices: [offers()] });
  const [row] = await stored(d);
  assert.deepEqual([row.actorId, row.actorType, row.subjectId, row.proxy], ["staff-4", "staff", "subj-1", true]);
  await rejectsWith(d.capture(session({ actorId: "friend-2", actorType: "user" }), { choices: [offers()] }), 403, "proxy_not_allowed");
  const noAssist = createConsentCapture(d, { allowAssisted: false }).capture;
  await rejectsWith(noAssist(session({ actorId: "staff-4", actorType: "staff" }), { choices: [offers()] }), 403, "proxy_not_allowed");
});

test("T20 every capture path (screen, staff, guardian) writes every required field", async () => {
  const d = setup({ profiles: { "child-1": { isChild: true } } });
  const guardian = { guardianSubjectId: "g-1", verificationMethod: "m", verificationRef: "r", verifiedBy: "v", subjectId: "child-1" };
  const paths = {
    a: () => d.capture(session({ subjectId: "a", actorId: "a" }), { choices: [offers()] }),
    b: () => d.capture(session({ subjectId: "b", actorId: "staff-1", actorType: "staff" }), { choices: [offers()] }),
    "child-1": () => d.capture(session({ subjectId: "child-1", actorId: "g-1" }), { choices: [offers()] }, { guardian }),
  };
  for (const [subjectId, run] of Object.entries(paths)) {
    await run();
    const [row] = await stored(d, subjectId);
    const missing = REQUIRED_FIELDS.filter((f) => row?.[f] === null || row?.[f] === undefined || row?.[f] === "");
    assert.deepEqual(missing, [], `${subjectId} is missing ${missing.join(", ")}`);
  }
});

test("audit events use only names from the closed list and carry no personal data", async () => {
  const d = setup();
  await d.capture(session(), { choices: [offers("granted"), partners("denied")] });
  assert.deepEqual(d.audit.map((e) => e.eventType), ["consent.grant", "consent.deny"]);
  for (const e of d.audit)
    assert.deepEqual(Object.keys(e).sort(), ["actorId", "actorType", "eventType", "outcome", "purposeId", "resourceId", "resourceType", "subjectId"]);
});

test("T10 the request's requestId and sourceAddress reach every audit event and the guard", async () => {
  const d = setup();
  await d.capture(session({ requestId: "req-7", sourceAddress: "203.0.113.9" }), { choices: [offers("granted"), partners("denied")] });
  assert.deepEqual(d.audit.map((e) => [e.requestId, e.sourceAddress]), [["req-7", "203.0.113.9"], ["req-7", "203.0.113.9"]]);
  assert.deepEqual(d.guardCalls.at(-1), ["subj-1", "consent:write", "subj-1", { requestId: "req-7", sourceAddress: "203.0.113.9" }]);
});

test("T03 a purposeRegister whose list() is synchronous and frozen (loadRegisters) works as it is", async () => {
  const d = setup();
  const frozen = Object.freeze([Object.freeze({ id: "course-offers", ground: "consent", channels: Object.freeze(["email"]) })]);
  const capture = createConsentCapture({ ...d, purposeRegister: { list: ({ ground }) => (ground === "consent" ? frozen : []) } }).capture;
  assert.deepEqual(await capture(session(), { choices: [offers()] }), { status: 201, body: { saved: 1 } });
  await rejectsWith(capture(session(), { choices: [partners()] }), 400, "unknown_item");
});

test("concurrent saves keep one unbroken chain", async () => {
  const d = setup();
  await Promise.all(Array.from({ length: 10 }, (_, i) => d.capture(session({ subjectId: `s${i}`, actorId: `s${i}` }), { choices: [offers()] })));
  assert.deepEqual(await d.consentStore.verifyChain().then((r) => [r.ok, r.checked]), [true, 10]);
});

test("toHttp maps ConsentError to its status and hides unexpected errors", () => {
  assert.equal(toHttp(new ConsentError(409, "notice_not_shown", "show the notice")).status, 409);
  const internal = toHttp(new Error("SQLITE_BUSY at /var/db/secret-path"));
  assert.equal(internal.status, 500);
  assert.ok(!JSON.stringify(internal.body).includes("secret-path"));
});

test("the ledger refuses to run without its key", async () => {
  const d = setup({ key: null });
  await assert.rejects(d.consentStore.verifyChain(), /missing/);
});
