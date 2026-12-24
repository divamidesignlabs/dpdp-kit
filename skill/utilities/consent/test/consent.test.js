// Control 02 verification cases (section 9) that a unit test can prove. Names start with the T-ID they cover.
// UI cases (T02, T05 screen part, T06, T07 step count, T21) and T16 (configuration) are tested in the host project.

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ConsentError, REQUIRED_FIELDS, createConsentCapture, createConsentManagerIntake, createConsentStore, toHttp,
} from "../src/index.js";
import { createMemoryAdapter } from "../adapters/memory-adapter.js";
import { fakeDeps, userSession, NOTICE } from "./fakes.js";

const offers = (state = "granted", channel = "email") => ({ purposeId: "course-offers", channel, state });
const partners = (state = "denied") => ({ purposeId: "partner-offers", channel: "email", state });
const CLOSED_CONSENT_EVENTS = new Set(["consent.grant", "consent.deny", "consent.withdraw"]);

const setup = (opts) => { const deps = fakeDeps(opts); return { deps, capture: createConsentCapture(deps).capture }; };
const rejectsWith = (promise, status, code) => assert.rejects(promise, (e) => e.status === status && (!code || e.code === code));

test("T01 capture before the current notice is shown: 409 and nothing stored", async () => {
  const { deps, capture } = setup();
  await rejectsWith(capture(userSession({ shownNoticeVersion: undefined }), { choices: [offers()] }), 409, "notice_not_shown");
  await rejectsWith(capture(userSession({ shownNoticeHash: "older-text" }), { choices: [offers()] }), 409, "notice_not_shown");
  assert.equal((await deps.consentStore.history("subj-1")).length, 0);
});

test("T03 an item that is not a consent purpose and channel in purposeRegister is refused", async () => {
  const { deps, capture } = setup();
  await rejectsWith(capture(userSession(), { choices: [{ purposeId: "partner-offers", channel: "sms", state: "granted" }] }), 400, "unknown_item");
  assert.equal((await deps.consentStore.history("subj-1")).length, 0);
});

test("T07 no choices (skip or close) stores nothing, never a grant", async () => {
  const { deps, capture } = setup();
  await rejectsWith(capture(userSession(), { choices: [] }), 400, "no_choices");
  await rejectsWith(capture(userSession(), {}), 400, "no_choices");
  await rejectsWith(capture(userSession(), { choices: [{ purposeId: "course-offers", channel: "email" }] }), 400, "bad_choice");
  assert.equal((await deps.consentStore.history("subj-1")).length, 0);
});

test("T08 a new purpose is not covered by an older grant", async () => {
  const { deps, capture } = setup();
  await capture(userSession(), { choices: [offers("granted")] });
  assert.equal(await deps.consentStore.hasConsent("subj-1", "course-offers", "email"), true);
  assert.equal(await deps.consentStore.hasConsent("subj-1", "new-webinar-invites", "email"), false);
});

test("T09 each decision adds a record and the earlier one is unchanged", async () => {
  const { deps, capture } = setup();
  await capture(userSession(), { choices: [offers("granted")] });
  const [first] = await deps.consentStore.history("subj-1");
  await capture(userSession(), { choices: [offers("denied")] });
  const rows = await deps.consentStore.history("subj-1");
  assert.equal(rows.length, 2);
  assert.deepEqual(rows[0], first);
  assert.equal(rows[1].prevHash, rows[0].rowHash);
});

test("T10 every required field is stored and client values for identity, time and notice are ignored", async () => {
  const { deps, capture } = setup();
  await capture(userSession(), {
    subjectId: "someone-else", at: "2020-01-01T00:00:00Z", noticeVersion: "0", actorType: "staff",
    choices: [{ ...offers(), subjectId: "someone-else", at: "2020-01-01T00:00:00Z", noticeVersion: "0", proxy: true, source: "consentManager" }],
  });
  const [row] = await deps.consentStore.history("subj-1");
  for (const f of REQUIRED_FIELDS) assert.notEqual(row[f] ?? null, null, `field ${f} missing`);
  assert.equal(row.subjectId, "subj-1");
  assert.equal(row.at, "2026-12-24T10:00:00.000Z");
  assert.equal(row.noticeVersion, NOTICE.version);
  assert.equal(row.actorType, "user");
  assert.equal(row.proxy, false);
  assert.equal(row.source, "direct");
  assert.equal((await deps.consentStore.history("someone-else")).length, 0);
});

test("T12 an edited record fails the keyed check and raises an alert; a wrong key also fails", async () => {
  const adapter = createMemoryAdapter();
  const { deps, capture } = setup({ adapter });
  await capture(userSession(), { choices: [offers("denied"), partners("denied")] });
  assert.equal((await deps.consentStore.verifyChain()).ok, true);
  adapter._tamper(1, { state: "granted" });
  const result = await deps.consentStore.verifyChain();
  assert.deepEqual([result.ok, result.brokenAt, result.reason], [false, 1, "hash"]);
  assert.equal(deps.alerts.length, 1);
  assert.equal(deps.alerts[0].name, "consent-ledger-tampered");

  const clean = createMemoryAdapter();
  const good = fakeDeps({ adapter: clean });
  await createConsentCapture(good).capture(userSession(), { choices: [offers()] });
  const wrongKey = createConsentStore({ ...good, secretStore: { read: async () => "a-different-key-of-at-least-32-bytes!!" } });
  assert.equal((await wrongKey.verifyChain()).ok, false);
});

test("T13 one invalid item among several: nothing stored", async () => {
  const { deps, capture } = setup();
  await rejectsWith(capture(userSession(), { choices: [offers(), { purposeId: "bogus", channel: "email", state: "granted" }] }), 400);
  assert.equal((await deps.consentStore.history("subj-1")).length, 0);
});

test("T13 a database failure part-way through rolls back every item and reports an error", async () => {
  const { deps, capture } = setup({ adapter: createMemoryAdapter({ failInsertAt: 2 }) });
  const err = await capture(userSession(), { choices: [offers(), partners()] }).catch((e) => e);
  assert.ok(err instanceof Error);
  assert.equal(toHttp(err).status, 500);
  assert.equal((await deps.consentStore.history("subj-1")).length, 0);
  assert.equal(deps.audit.length, 0);
});

test("T13 an audit-write failure rolls back the consent records too", async () => {
  const { deps, capture } = setup({ failAudit: true });
  await assert.rejects(capture(userSession(), { choices: [offers()] }));
  assert.equal((await deps.consentStore.history("subj-1")).length, 0);
});

test("T14 hasConsent is false for no record, denied, withdrawn and expired", async () => {
  const { deps } = setup();
  const store = deps.consentStore;
  const rec = (state, purposeId) => ({
    subjectId: "subj-1", purposeId, channel: "email", state, noticeVersion: "3", noticeHash: "n3hash", language: "en",
    source: "direct", proxy: false, actorId: "subj-1", actorType: "user", at: "2026-12-24T10:00:00.000Z",
  });
  assert.equal(await store.hasConsent("subj-1", "none", "email"), false);
  for (const state of ["denied", "withdrawn", "expired"]) {
    await store.append(rec("granted", `p-${state}`));
    await store.append(rec(state, `p-${state}`));
    assert.equal(await store.hasConsent("subj-1", `p-${state}`, "email"), false, state);
  }
});

test("T15 another person's records: the authorization guard's refusal is passed through", async () => {
  const { deps, capture } = setup({ denyAuth: true });
  await rejectsWith(capture(userSession(), { choices: [offers()] }), 404);
  assert.equal((await deps.consentStore.history("subj-1")).length, 0);
});

test("T17 consent for a child or guarded adult is refused until a verified guardian is supplied", async () => {
  const { deps, capture } = setup({ profiles: { "subj-1": { isChild: true } } });
  await rejectsWith(capture(userSession(), { choices: [offers()] }), 403, "guardian_unverified");
  const guardian = { guardianSubjectId: "g-9", verificationMethod: "digilocker-token", verificationRef: "v-77", verifiedBy: "guardianVerifier" };
  await capture(userSession({ actorId: "g-9" }), { choices: [offers()] }, { guardian });
  const [row] = await deps.consentStore.history("subj-1");
  assert.deepEqual(
    [row.guardianSubjectId, row.verificationMethod, row.verificationRef, row.verifiedBy, row.proxy, row.actorId],
    ["g-9", "digilocker-token", "v-77", "guardianVerifier", true, "g-9"],
  );
});

test("T18 staff capture stores the actor, the person and the proxy marker; other proxies are refused", async () => {
  const { deps, capture } = setup();
  await capture(userSession({ actorId: "staff-4", actorType: "staff" }), { choices: [offers()] });
  const [row] = await deps.consentStore.history("subj-1");
  assert.deepEqual([row.actorId, row.actorType, row.subjectId, row.proxy], ["staff-4", "staff", "subj-1", true]);
  await rejectsWith(capture(userSession({ actorId: "friend-2", actorType: "user" }), { choices: [offers()] }), 403, "proxy_not_allowed");
  const noAssist = createConsentCapture(deps, { allowAssisted: false }).capture;
  await rejectsWith(noAssist(userSession({ actorId: "staff-4", actorType: "staff" }), { choices: [offers()] }), 403, "proxy_not_allowed");
});

test("T19 an unregistered Consent Manager is refused; a registered one is stored with its source", async () => {
  const deps = fakeDeps();
  const intake = createConsentManagerIntake({
    ...deps,
    consentManagerGateway: { verify: async (m) => (m.from === "cm-registered" ? { consentManagerId: "CM-001", actorId: "svc-cm-001" } : null) },
  });
  const msg = { subjectId: "subj-1", purposeId: "course-offers", channel: "email", state: "granted" };
  await rejectsWith(intake.receive({ ...msg, from: "cm-unknown" }), 403, "consent_manager_unregistered");
  await intake.receive({ ...msg, from: "cm-registered" });
  const [row] = await deps.consentStore.history("subj-1");
  assert.deepEqual([row.source, row.consentManagerId, row.actorType], ["consentManager", "CM-001", "service"]);
});

test("T20 every capture channel (screen, staff, guardian, Consent Manager) writes every required field", async () => {
  const deps = fakeDeps({ profiles: { "child-1": { isChild: true } } });
  const { capture } = createConsentCapture(deps);
  const intake = createConsentManagerIntake({ ...deps, consentManagerGateway: { verify: async () => ({ consentManagerId: "CM-001", actorId: "svc-cm" }) } });
  const guardian = { guardianSubjectId: "g-1", verificationMethod: "m", verificationRef: "r", verifiedBy: "v" };
  const channels = {
    screen: () => capture(userSession({ subjectId: "a", actorId: "a" }), { choices: [offers()] }),
    staff: () => capture(userSession({ subjectId: "b", actorId: "staff-1", actorType: "staff" }), { choices: [offers()] }),
    guardian: () => capture(userSession({ subjectId: "child-1", actorId: "g-1" }), { choices: [offers()] }, { guardian }),
    consentManager: () => intake.receive({ subjectId: "c", purposeId: "course-offers", channel: "email", state: "granted" }),
  };
  for (const [name, run] of Object.entries(channels)) {
    await run();
    const rows = await deps.consentStore.history({ screen: "a", staff: "b", guardian: "child-1", consentManager: "c" }[name]);
    assert.equal(rows.length, 1, name);
    const missing = REQUIRED_FIELDS.filter((f) => rows[0][f] === null || rows[0][f] === undefined || rows[0][f] === "");
    assert.deepEqual(missing, [], `${name} is missing ${missing.join(", ")}`);
  }
});

test("audit events use only names from the closed list and carry no personal data", async () => {
  const { deps, capture } = setup();
  await capture(userSession(), { choices: [offers("granted"), partners("denied")] });
  assert.deepEqual(deps.audit.map((e) => e.eventType), ["consent.grant", "consent.deny"]);
  for (const e of deps.audit) {
    assert.ok(CLOSED_CONSENT_EVENTS.has(e.eventType));
    assert.deepEqual(Object.keys(e).sort(), ["actorId", "actorType", "eventType", "outcome", "purposeId", "resourceId", "resourceType", "subjectId"]);
  }
});

test("toHttp maps ConsentError to its status and hides unexpected errors", () => {
  assert.deepEqual(toHttp(new ConsentError(409, "notice_not_shown", "show the notice")).status, 409);
  const internal = toHttp(new Error("SQLITE_BUSY at /var/db/secret-path"));
  assert.equal(internal.status, 500);
  assert.ok(!JSON.stringify(internal.body).includes("secret-path"));
});

test("the ledger refuses to run without its key", async () => {
  const deps = fakeDeps();
  deps.secretStore.read = async () => null;
  const store = createConsentStore(deps);
  await assert.rejects(store.verifyChain(), /missing/);
});
