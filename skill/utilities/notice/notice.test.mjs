// Control 01 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/notice/notice.test.mjs
// Wired with the REAL audit recorder (13, default options), guard (07), registers (27) and consent capture (02).
// Host-tested: T03 (each link opens a working screen), T07 (each named right and route works), T09 (short layer at
// every collection point, crawl for the full-notice link), T10 (plain-language review), T11 (preferredLanguage saved
// and used by notifier), T12 (translation request tracked to the D4 period), T16 (public page and app show the same
// version), T18 (rendered as text in the host's templates), T19 (keyboard, zoom, lang attribute, link names).

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { createConsentCapture, createConsentStore, createMemoryAdapter as createConsentAdapter } from "../consent/consent.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createRetentionSchedule } from "../erasure/erasure.mjs";
import {
  EIGHTH_SCHEDULE_LANGUAGES, NoticeError, ROUTES, canonicalJson, createMemoryAdapter, createNoticeRegistry, hashDocument,
  isLegalLanguage, safeHref, toHttp,
} from "./notice.mjs";

const PROOF = "privacy-compliance";
const row = (cls, purposeIds, retentionClass = "account") => ({
  class: cls, principal: "learner", child: false, collectedAt: "signup form", services: ["api"],
  store: { name: "postgres-main", country: "IN", region: "ap-south-1", encrypted: true }, fields: [cls.split(".")[1]],
  purposeIds, retentionClass, deletion: "hard delete by 17", codeRef: "src/db/schema.ts",
});
const purpose = (id, ground, kind, dataClasses, recipients = [], extra = {}) => ({
  id, description: id, ground, kind, dataClasses, recipients, exemption: null, owner: "product owner", ...extra,
});
const mailer = (purposeIds = ["learner-support", "course-offers"]) => ({
  id: "mail-provider", name: "Example Mail Pvt Ltd", role: "processor", dataClasses: ["contact.email"], purposeIds,
  ground: "s.7(a)", country: "IN", region: "ap-south-1", codeRef: "src/mail.ts",
  contract: { ref: "DPA-1", date: "2026-10-01", securityClauses: true, eraseOnInstruction: true },
});
function registerFiles({ extraClass = false, dropMailer = false } = {}) {
  return {
    dataInventory: [
      row("contact.email", ["learner-support", "course-offers"]), row("learning.notes", ["learner-support"], "learning-record"),
      row("account.id", ["learner-support", PROOF]), ...(extraClass ? [row("contact.phone", ["course-offers"])] : []),
    ],
    purposeRegister: [
      purpose("learner-support", "s.7(a)", "service", ["contact.email", "learning.notes", "account.id"], dropMailer ? [] : ["mail-provider"]),
      purpose("course-offers", "consent", "marketing", ["contact.email", ...(extraClass ? ["contact.phone"] : [])],
        dropMailer ? [] : ["mail-provider"], { channels: ["email"] }),
      purpose(PROOF, "s.7(a)", "legal", ["account.id"]),
    ],
    recipientRegister: dropMailer ? [] : [mailer()],
  };
}
const CATALOGUE = {
  version: "2026-12-28",
  permissions: { "notice:publish": { event: null, purposeId: PROOF }, "consent:write": { self: true, event: null } },
  roles: { "notice-editor": { permissions: ["notice:publish"] }, "support-agent": { permissions: ["consent:write"] } },
};
const LINKS = { notice: "/privacy", withdraw: "/privacy/consents", rights: "/privacy/requests", grievance: "/privacy/grievance",
  board: "https://board.example.in/complaints" };

function content(lang, over = {}) {
  const t = (s) => `${s} [${lang}]`;
  return {
    title: t("Privacy notice"), summary: t("We use your email to support you and, if you agree, to send course offers."),
    purposes: {
      "learner-support": { purpose: t("Support your learning"), uses: t("Course access and help desk replies") },
      "course-offers": { purpose: t("Course offers by email"), uses: t("Emails about new courses") },
      [PROOF]: { purpose: t("Prove what we told you"), uses: t("Records of the notice you saw") },
    },
    dataClasses: { "contact.email": t("Email address"), "learning.notes": t("Your notes"), "account.id": t("Account number"),
      "contact.phone": t("Phone number") },
    retention: { days: t("Kept {days} days after we last use it ({basis})"), none: t("Erased when no longer needed, after any legal minimum"),
      provisional: t("The period is being decided by {decidedBy}") },
    recipients: { "mail-provider": t("Email delivery service in India") },
    routes: { withdraw: t("Change or withdraw consent"), rights: t("Access, correct or erase your data"),
      grievance: t("Raise a grievance"), board: t("Complain to the Data Protection Board of India") },
    ...over,
  };
}
const both = (over = {}) => ({ en: content("en", over), hi: content("hi", over) });

const SCHEDULE = [
  { classId: "contact.email", retainDays: null, owner: "DPO" },
  { classId: "learning.notes", retainDays: 365, basis: "course records policy", owner: "Academic lead" },
  { classId: "account.id", retainDays: null, owner: "DPO" },
  { classId: "contact.phone", retainDays: null, owner: "DPO" },
];

function setup({ files = registerFiles(), adapter = createMemoryAdapter(), options = {}, contact, schedule = SCHEDULE, sharedConnection = false } = {}) {
  const alerts = [];
  const sent = [];
  const clockSource = { now: () => new Date("2026-12-28T10:00:00.000Z") };
  // sharedConnection: an alert sink that writes to the app's single database connection (it queues there)
  const alertSink = { raise: async (name, details) => { if (sharedConnection) await adapter.transaction(async () => {}); alerts.push({ name, ...details }); } };
  const registers = loadRegisters(files);
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });     // defaults
  const roleStore = createMemoryRoleStore({ actors: { u1: "user", ed1: "staff", s1: "staff", x1: "staff" },
    assignments: [["ed1", "notice-editor"], ["s1", "support-agent"]] });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE), roleStore, auditRecorder, alertSink,
    clockSource, securityPurposeId: PROOF, purposeRegister: registers.purposeRegister });
  const contactRef = { value: contact ?? { role: "DPO", name: "Data Protection Officer", email: "dpo@example.in", isDpo: true, internalNote: "x" } };
  const notifier = { fail: false, send: async (...args) => { if (notifier.fail) throw new Error("smtp down"); sent.push(args); } };
  const noticeRegistry = createNoticeRegistry({
    adapter, ...registers, retentionSchedule: createRetentionSchedule(schedule), contactSource: { current: async () => contactRef.value },
    authorizationGuard, auditRecorder, alertSink, clockSource, notifier,
  }, { noticePurposeId: PROOF, links: LINKS, languages: ["en", "hi"], channels: ["email", "inapp"], ...options });
  const consentStore = createConsentStore({ adapter: createConsentAdapter(), secretStore: { read: async () => "ab".repeat(32) }, alertSink, clockSource });
  const consent = createConsentCapture({ consentStore, noticeRegistry, purposeRegister: registers.purposeRegister, authorizationGuard,
    auditRecorder, clockSource });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { adapter, alerts, sent, auditAdapter, records, noticeRegistry, consent, consentStore, contactRef, notifier, registers };
}

const user = (over = {}) => ({ subjectId: "u1", actorId: "u1", actorType: "user", language: "en", requestId: "req-1", sourceAddress: "203.0.113.9", ...over });
const offer = { choices: [{ purposeId: "course-offers", channel: "email", state: "granted" }] };
const rejectsWith = (p, status, code) => assert.rejects(p, (e) => e.status === status && (!code || e.code === code));

test("T01 a published notice holds every r.3 item on its own; a missing item is refused and nothing is stored", async () => {
  const a = setup();
  const { document: d } = await (async () => { await a.noticeRegistry.publish("ed1", both()); return a.noticeRegistry.current("en"); })();
  assert.ok(d.title && d.summary && d.publishedAt === "2026-12-28T10:00:00.000Z" && d.version === "1");
  for (const p of d.purposes) assert.ok(p.purpose && p.uses && p.data.length > 0, p.id);
  for (const k of ROUTES) assert.ok(d.routes[k].href && d.routes[k].text, k);
  assert.equal(d.contact.email, "dpo@example.in");
  const b = setup();
  const broken = both();
  delete broken.en.purposes["course-offers"].uses;
  delete broken.en.routes.withdraw;
  const err = await b.noticeRegistry.publish("ed1", broken).catch((e) => e);
  assert.deepEqual([err.status, err.code], [400, "notice_incomplete"]);
  assert.deepEqual(err.problems, ["en: purposes.course-offers.uses is missing", "en: routes.withdraw is missing"]);
  assert.deepEqual(await b.noticeRegistry.versions(), []);
});

test("T02 every data class of every purpose is itemised; a data class added to the register fails the release check", async () => {
  const adapter = createMemoryAdapter();
  const a = setup({ adapter });
  await a.noticeRegistry.publish("ed1", both());
  const d = (await a.noticeRegistry.current("en")).document;
  for (const p of a.registers.purposeRegister.list())
    assert.deepEqual(d.purposes.find((x) => x.id === p.id).data.map((x) => x.classId), [...p.dataClasses]);
  assert.deepEqual(await a.noticeRegistry.checkCoverage(), { ok: true, version: "1", problems: [], provisional: false });
  const later = setup({ adapter, files: registerFiles({ extraClass: true }) });       // register changed, notice not
  const check = await later.noticeRegistry.checkCoverage();
  assert.equal(check.ok, false);
  assert.ok(check.problems.includes("missing data:course-offers:contact.phone"), check.problems.join("; "));
  const tbd = registerFiles();
  tbd.purposeRegister[1].dataClasses = ["contact.email", "TBD — product owner"];
  const err = await setup({ files: tbd }).noticeRegistry.publish("ed1", both()).catch((e) => e);
  assert.deepEqual([err.status, err.problems], [400, ["purpose course-offers: a data class is TBD"]]);
});

test("T03 every variant links to withdraw, rights, grievance and the Board; an unsafe link stops start-up", async () => {
  const a = setup();
  await a.noticeRegistry.publish("ed1", both());
  for (const lang of ["en", "hi"]) {
    const { routes } = (await a.noticeRegistry.current(lang)).document;
    assert.deepEqual(Object.fromEntries(ROUTES.map((k) => [k, routes[k].href])), Object.fromEntries(ROUTES.map((k) => [k, LINKS[k]])));
  }
  assert.throws(() => setup({ options: { links: { ...LINKS, withdraw: "javascript:alert(1)" } } }), /links.withdraw/);
  assert.throws(() => setup({ options: { links: { ...LINKS, rights: undefined } } }), /links.rights/);
});

test("T04 the Board complaint route is required in every language variant", async () => {
  const a = setup();
  const c = both();
  delete c.hi.routes.board;
  const err = await a.noticeRegistry.publish("ed1", c).catch((e) => e);
  assert.deepEqual(err.problems, ["hi: routes.board is missing"]);
  const noHi = await a.noticeRegistry.publish("ed1", { en: content("en") }).catch((e) => e);   // hi is a D4 language
  assert.deepEqual(noHi.problems, ["hi: content is missing"]);
  await a.noticeRegistry.publish("ed1", both());
  assert.match((await a.noticeRegistry.current("hi")).document.routes.board.text, /Data Protection Board.*\[hi\]/);
});

test("T05 the contact is contactSource's, allow-listed; a change there fails the release check until republished", async () => {
  const a = setup();
  await a.noticeRegistry.publish("ed1", both());
  assert.deepEqual((await a.noticeRegistry.current("en")).document.contact,
    { role: "DPO", name: "Data Protection Officer", email: "dpo@example.in", isDpo: true });   // internalNote dropped
  a.contactRef.value = { role: "DPO", email: "privacy@example.in", isDpo: true };
  assert.deepEqual((await a.noticeRegistry.checkCoverage()).problems, ["stale contact: contactSource has changed"]);
  const v2 = await a.noticeRegistry.publish("ed1", both());
  assert.equal(v2.material, false);                                                 // D5: not a material change
  assert.equal((await a.noticeRegistry.current("en")).document.contact.email, "privacy@example.in");
  a.contactRef.value = null;
  await rejectsWith(a.noticeRegistry.publish("ed1", both()), 400, "notice_incomplete");
});

test("T06 recipients come from recipientRegister and retention from 17's retentionSchedule, keyed by data class", async () => {
  const adapter = createMemoryAdapter();
  const a = setup({ adapter });
  await a.noticeRegistry.publish("ed1", both());
  const doc = (await a.noticeRegistry.current("en")).document;
  const offers = doc.purposes.find((p) => p.id === "course-offers");
  assert.deepEqual(offers.recipients, [{ id: "mail-provider", role: "processor", country: "IN", label: "Email delivery service in India [en]" }]);
  assert.deepEqual(offers.data[0].retention, { retainDays: null, basis: null, text: "Erased when no longer needed, after any legal minimum [en]" });
  const notes = doc.purposes.find((p) => p.id === "learner-support").data.find((d) => d.classId === "learning.notes");
  assert.equal(notes.retention.text, "Kept 365 days after we last use it (course records policy) [en]");
  // one source: a period changed in the schedule (17) fails the release check until the notice is republished
  const changed = setup({ adapter, schedule: SCHEDULE.map((r) => (r.classId === "learning.notes" ? { ...r, retainDays: 730 } : r)) });
  const check = await changed.noticeRegistry.checkCoverage();
  assert.ok(check.problems.includes("missing retention:learner-support:learning.notes:730"), check.problems.join("; "));
  // no row for a class, or a frame without its placeholder, refuses the publish
  const noRow = await setup({ schedule: SCHEDULE.filter((r) => r.classId !== "account.id") }).noticeRegistry.publish("ed1", both()).catch((e) => e);
  assert.ok(noRow.problems.includes("data class account.id: no retentionSchedule row (see 17)"), noRow.problems.join("; "));
  const badFrame = both();
  badFrame.hi.retention = { ...badFrame.hi.retention, days: "Kept for a while" };
  const fe = await setup().noticeRegistry.publish("ed1", badFrame).catch((e) => e);
  assert.deepEqual(fe.problems, ["hi: retention.days is missing or lacks {days}"]);
  const named = setup({ options: { recipients: "named", retention: "omit" } });
  const c = both();
  delete c.en.recipients;
  delete c.hi.recipients;
  await named.noticeRegistry.publish("ed1", c);
  const p = (await named.noticeRegistry.current("en")).document.purposes.find((x) => x.id === "course-offers");
  assert.equal(p.recipients[0].label, "Example Mail Pvt Ltd");                     // D3 named: the register's name
  assert.equal(p.data[0].retention, null);                                          // D2 omit
  const missing = both();
  delete missing.en.retention.none;
  const err = await setup().noticeRegistry.publish("ed1", missing).catch((e) => e);
  assert.deepEqual(err.problems, ["en: retention.none is missing"]);
});

test("T06 a TBD retention period is refused unless allowProvisional; then the notice says who decides and the version is flagged", async () => {
  const tbd = SCHEDULE.map((r) => (r.classId === "learning.notes" ? { ...r, retainDays: "TBD — counsel" } : r));
  const a = setup({ schedule: tbd });
  const err = await a.noticeRegistry.publish("ed1", both()).catch((e) => e);
  assert.equal(err.code, "notice_incomplete");
  assert.ok(err.problems[0].startsWith("data class learning.notes: retention period is TBD"), err.problems.join("; "));
  assert.deepEqual(await a.noticeRegistry.versions(), []);
  const res = await a.noticeRegistry.publish("ed1", both(), {}, { allowProvisional: true });
  assert.equal(res.provisional, true);
  const cur = await a.noticeRegistry.current("hi");
  assert.equal(cur.provisional, true);
  assert.deepEqual(cur.languages, ["en", "hi"]);                                              // for the client's language picker
  const notes = cur.document.purposes.find((p) => p.id === "learner-support").data.find((d) => d.classId === "learning.notes");
  assert.deepEqual(notes.retention, { retainDays: null, basis: null, provisional: true, decidedBy: "counsel", text: "The period is being decided by counsel [hi]" });
  assert.deepEqual((await a.noticeRegistry.versions()).map((v) => v.provisional), [true]);
  assert.deepEqual(await a.noticeRegistry.checkCoverage(), { ok: true, version: "1", problems: [], provisional: true });
  const decided = setup();
  assert.equal((await decided.noticeRegistry.publish("ed1", both(), {}, { allowProvisional: true })).provisional, false);
});

test("T15 a notice published before the kit is imported: its consent records keep their proof and its id is never reused", async () => {
  const a = setup();
  const old = await a.noticeRegistry.importVersion("ed1", { version: "3", publishedAt: "2025-01-10T00:00:00.000Z",
    documents: { en: { text: "Our old privacy notice ...", hash: "old-system-hash-abc" } } });
  assert.deepEqual([old.version, old.seq], ["3", 3]);
  const legacyRecord = { noticeVersion: "3", noticeHash: "old-system-hash-abc", language: "en" };
  assert.equal((await a.noticeRegistry.proofFor(legacyRecord)).legacy, true);                 // no tamper alert
  await rejectsWith(a.noticeRegistry.proofFor({ ...legacyRecord, noticeHash: "forged" }), 500, "notice_integrity");
  await rejectsWith(a.noticeRegistry.importVersion("ed1", { version: "3", publishedAt: "2025-02-01T00:00:00.000Z", documents: { en: { text: "x" } } }), 409, "version_exists");
  await rejectsWith(a.noticeRegistry.importVersion("x1", { version: "2", publishedAt: "2025-01-01T00:00:00.000Z", documents: { en: { text: "x" } } }), 403);
  const err = await a.noticeRegistry.publish("ed1", both()).catch((e) => e);                // moving from it is a material change
  assert.equal(err.code, "change_summary_missing");
  const res = await a.noticeRegistry.publish("ed1", both({ changeSummary: "New notice built from our registers" }));
  assert.deepEqual([res.version, res.material], ["4", true]);                                 // never "1", "2" or "3" again
  assert.deepEqual((await a.noticeRegistry.changesSince("3", "en")).map((c) => c.version), ["4"]);
  await rejectsWith(a.noticeRegistry.importVersion("ed1", { version: "1", publishedAt: "2024-01-01T00:00:00.000Z", documents: { en: { text: "x" } } }), 409, "kit_versions_exist");
  assert.equal(a.records("notice.published").length, 2);
  assert.deepEqual(a.alerts.filter((x) => x.name === "notice-tampered").map((x) => x.reason), ["consent_hash_mismatch"]);
});

test("T07 a recipient the registers no longer have is reported stale by the release check", async () => {
  const adapter = createMemoryAdapter();
  await setup({ adapter }).noticeRegistry.publish("ed1", both());
  const check = await setup({ adapter, files: registerFiles({ dropMailer: true }) }).noticeRegistry.checkCoverage();
  assert.deepEqual(check.problems, ["stale recipient:course-offers:mail-provider:processor:IN", "stale recipient:learner-support:mail-provider:processor:IN"]);
});

test("T08 with the notice store down, the consent request cannot be shown or saved and nothing is recorded", async () => {
  const a = setup();
  await a.noticeRegistry.publish("ed1", both());
  await rejectsWith(a.consent.capture(user(), offer), 409, "notice_not_shown");    // never shown: refused
  const shown = await a.noticeRegistry.markShown(user(), await a.noticeRegistry.current("en"));
  const before = a.records().length;
  a.adapter._setDown(true);
  await rejectsWith(a.noticeRegistry.current("en"), 503, "notice_unavailable");
  await rejectsWith(a.noticeRegistry.markShown(user(), { version: "1", hash: shown.shownNoticeHash }), 503);
  await rejectsWith(a.consent.capture(user(shown), offer), 503, "notice_unavailable");
  assert.equal((await a.consentStore.history("u1")).length, 0);
  assert.equal(a.records().length, before);
  assert.equal(toHttp(new NoticeError(503, "notice_unavailable", "x")).status, 503);
});

test("T11 each D4 language has its own variant and hash, and consent records the language shown", async () => {
  const a = setup();
  await a.noticeRegistry.publish("ed1", both());
  const en = await a.noticeRegistry.current("en");
  const hi = await a.noticeRegistry.current("hi-IN");
  assert.deepEqual([hi.version, hi.language], ["1", "hi"]);
  assert.notEqual(en.hash, hi.hash);
  assert.match(hi.document.title, /\[hi\]/);
  const shown = await a.noticeRegistry.markShown(user({ language: "hi" }), hi);
  await a.consent.capture(user({ language: "hi", ...shown }), offer);
  const [rec] = await a.consentStore.history("u1");
  assert.deepEqual([rec.language, rec.noticeHash], ["hi", hi.hash]);
});

test("T12 an Eighth Schedule language not pre-translated falls back to English and is flagged as owed", async () => {
  const a = setup();
  await a.noticeRegistry.publish("ed1", both());
  const ta = await a.noticeRegistry.current("ta");
  assert.deepEqual([ta.language, ta.fallbackFrom, ta.translationOwed], ["en", "ta", true]);
  const fr = await a.noticeRegistry.current("fr");
  assert.deepEqual([fr.language, fr.translationOwed], ["en", false]);
  assert.equal("fallbackFrom" in (await a.noticeRegistry.current(undefined)), false);
  assert.equal(Object.keys(EIGHTH_SCHEDULE_LANGUAGES).length, 22);
  assert.deepEqual(["en", "en-IN", "hi", "sat", "ur", "fr", "", null].map(isLegalLanguage), [true, true, true, true, true, false, false, false]);
});

test("T13 pre-commencement and older-version consents are sent the notice by the D7 channels, and each send is recorded", async () => {
  const a = setup();
  await a.noticeRegistry.publish("ed1", both());
  const job = { actorId: "renotice-job", actorType: "service", requestId: "job-1", sourceAddress: null };
  await a.noticeRegistry.sendNotice(job, "u1", "pre-commencement");
  await a.noticeRegistry.sendNotice(job, "u2", "older-version");
  assert.deepEqual(a.sent[0], ["u1", "privacy-notice", { version: "1", publishedAt: "2026-12-28T10:00:00.000Z", link: "/privacy",
    reason: "pre-commencement" }, { channels: ["email", "inapp"] }]);
  assert.deepEqual(a.records("notice.sent").map((r) => [r.subjectId, r.actorId, r.actorType, r.outcome, r.resourceId, r.purposeId, r.requestId]),
    [["u1", "renotice-job", "service", "success", "1", PROOF, "job-1"], ["u2", "renotice-job", "service", "success", "1", PROOF, "job-1"]]);
  a.notifier.fail = true;
  await rejectsWith(a.noticeRegistry.sendNotice(job, "u3", "older-version"), 502, "notice_not_sent");
  assert.deepEqual(a.records("notice.sent").at(-1).failureCategory, "notifier_error");
  await rejectsWith(a.noticeRegistry.sendNotice(job, "u3", "because"), 400, "bad_reason");
});

test("T14 a material change needs a 'what changed' summary and is listed for existing users; a wording fix is not", async () => {
  const adapter = createMemoryAdapter();
  const a = setup({ adapter });
  assert.equal((await a.noticeRegistry.publish("ed1", both())).material, true);    // first version
  assert.equal((await a.noticeRegistry.publish("ed1", both({ title: "Our privacy notice" }))).material, false);
  assert.deepEqual(await a.noticeRegistry.changesSince("1", "en"), []);           // wording fix: no re-prompt
  const b = setup({ adapter, files: registerFiles({ extraClass: true }) });
  const err = await b.noticeRegistry.publish("ed1", both()).catch((e) => e);
  assert.deepEqual([err.code, err.problems], ["change_summary_missing", ["en: changeSummary is missing", "hi: changeSummary is missing"]]);
  const v3 = await b.noticeRegistry.publish("ed1", { en: content("en", { changeSummary: "We now use your phone number" }),
    hi: content("hi", { changeSummary: "phone [hi]" }) });
  assert.equal(v3.material, true);
  assert.deepEqual(await b.noticeRegistry.changesSince("2", "hi"),
    [{ version: "3", publishedAt: "2026-12-28T10:00:00.000Z", language: "hi", changeSummary: "phone [hi]" }]);
  const any = setup({ options: { materialChange: "any" } });
  await any.noticeRegistry.publish("ed1", both());
  await rejectsWith(any.noticeRegistry.publish("ed1", both({ title: "x" })), 400, "change_summary_missing");   // D5 any edit
});

test("T15 a published version cannot be changed; its pinned hash is checked on every load and against consent records", async () => {
  const a = setup();
  const v1 = await a.noticeRegistry.publish("ed1", both());
  const n = await a.noticeRegistry.current("en");
  assert.equal(n.hash, v1.hashes.en);
  assert.equal(hashDocument(n.document), n.hash);
  assert.equal(typeof a.adapter.update, "undefined");
  assert.throws(() => { n.document.title = "edited"; }, TypeError);                // frozen
  const shown = await a.noticeRegistry.markShown(user(), n);
  await a.consent.capture(user(shown), offer);
  const [rec] = await a.consentStore.history("u1");
  assert.equal((await a.noticeRegistry.proofFor(rec)).document.title, "Privacy notice [en]");   // the exact text shown
  a.adapter._tamper("1", "en", (d) => { d.purposes[0].purpose = "edited in place"; });
  await rejectsWith(a.noticeRegistry.current("en"), 500, "notice_integrity");
  assert.equal(a.alerts.at(-1).name, "notice-tampered");
  a.adapter._tamper("1", "en", (d) => { d.purposes[0].purpose = "edited and rehashed"; }, { rehash: true });
  assert.ok(await a.noticeRegistry.current("en"));                                 // a recomputed hash passes alone...
  await rejectsWith(a.noticeRegistry.proofFor(rec), 500, "notice_integrity");     // ...but not against the consent ledger
  assert.equal(a.alerts.at(-1).reason, "consent_hash_mismatch");
  assert.notEqual(canonicalJson({ b: 1, a: 2 }), JSON.stringify({ b: 1, a: 2 }));
  assert.equal(canonicalJson({ b: 1, a: 2 }), canonicalJson({ a: 2, b: 1 }));
});

test("T15 a tampered previous version stops a publish; the alert is raised after the transaction (one shared connection: no deadlock)", async () => {
  const within = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("no answer within 2 s: deadlock?")), 2000).unref())]);
  const a = setup({ sharedConnection: true });
  await a.noticeRegistry.publish("ed1", both());
  a.adapter._tamper("1", "en", (d) => { d.purposes[0].purpose = "edited in place"; });
  await rejectsWith(within(a.noticeRegistry.publish("ed1", both())), 500, "notice_integrity");
  assert.deepEqual(a.alerts.filter((x) => x.name === "notice-tampered").map((x) => [x.version, x.language]), [["1", "en"]]);
  assert.equal(a.records("notice.published").length, 1, "nothing published over a tampered version");
});

test("T17 only the editor role publishes; a refusal is 403 with an authz.denied record, a publish writes notice.published", async () => {
  const a = setup();
  await rejectsWith(a.noticeRegistry.publish("x1", both(), { requestId: "req-x" }), 403);
  const [denied] = a.records("authz.denied");
  assert.deepEqual([denied.actorId, denied.outcome, denied.requestId], ["x1", "denied", "req-x"]);
  assert.deepEqual(await a.noticeRegistry.versions(), []);
  await a.noticeRegistry.publish("ed1", both(), { requestId: "req-e", sourceAddress: "203.0.113.5" });
  const [pub] = a.records("notice.published");
  assert.deepEqual([pub.actorId, pub.actorType, pub.resourceType, pub.resourceId, pub.purposeId, pub.requestId, pub.outcome],
    ["ed1", "staff", "notice", "1", PROOF, "req-e", "success"]);
  a.auditAdapter._setDown(true);
  await rejectsWith(a.noticeRegistry.publish("ed1", both({ title: "x" })), 503, "audit_unavailable");   // no record, no version
  a.auditAdapter._setDown(false);
  assert.deepEqual((await a.noticeRegistry.versions()).map((v) => v.version), ["1"]);
});

test("T18 notice text is stored as plain text and only same-site or https links are accepted", async () => {
  const a = setup();
  await a.noticeRegistry.publish("ed1", both({ title: "<script>alert(1)</script>" }));
  assert.equal((await a.noticeRegistry.current("en")).document.title, "<script>alert(1)</script>");   // the host renders it as text
  assert.deepEqual(["/privacy", "https://x.in/a", "//evil.example", "javascript:alert(1)", "http://x.in", "/a b", "data:text/html,x"].map(safeHref),
    [true, true, false, false, false, false, false]);
});

test("T20 shown means the server recorded this exact version for this session: stale or unrecorded is never shown", async () => {
  const a = setup();
  await a.noticeRegistry.publish("ed1", both());
  const n = await a.noticeRegistry.current("en");
  await rejectsWith(a.noticeRegistry.markShown(user(), { version: "1", hash: "made-up" }), 409, "notice_outdated");
  await rejectsWith(a.noticeRegistry.markShown(user(), {}), 400, "bad_shown");
  await rejectsWith(a.noticeRegistry.markShown({ language: "en" }, n), 401);
  assert.equal(a.records("notice.shown").length, 0);
  const shown = await a.noticeRegistry.markShown(user(), { version: n.version, hash: n.hash, extra: "ignored" });
  assert.deepEqual(shown, { shownNoticeVersion: "1", shownNoticeHash: n.hash, shownNoticeLanguage: "en" });
  const [ev] = a.records("notice.shown");
  assert.deepEqual([ev.actorId, ev.subjectId, ev.resourceId, ev.purposeId, ev.requestId, ev.sourceAddress], ["u1", "u1", "1:en", PROOF, "req-1", "203.0.113.9"]);
  assert.deepEqual((await a.consent.capture(user(shown), offer)).status, 201);
  await a.noticeRegistry.publish("ed1", both({ title: "v2" }));                    // a new version replaces the shown one
  await rejectsWith(a.consent.capture(user(shown), offer), 409, "notice_not_shown");
  a.auditAdapter._setDown(true);
  const n2 = await a.noticeRegistry.current("en");
  await rejectsWith(a.noticeRegistry.markShown(user(), n2), 503, "audit_unavailable");   // not recorded: not shown
  a.auditAdapter._setDown(false);
  await rejectsWith(a.noticeRegistry.markShown(user({ actorId: "x1", actorType: "staff" }), n2), 404);   // proxy without consent:write: the guard's object-level 404
  const assisted = await a.noticeRegistry.markShown(user({ actorId: "s1", actorType: "staff" }), n2);
  assert.equal(assisted.shownNoticeVersion, "2");
});

test("T21 a person whose data someone else entered can be sent the notice (D6), recorded like any send", async () => {
  const a = setup();
  await a.noticeRegistry.publish("ed1", both());
  await a.noticeRegistry.sendNotice({ actorId: "s1", actorType: "staff", requestId: "req-s1" }, "dep-7", "third-party");
  assert.equal(a.sent[0][2].reason, "third-party");
  assert.deepEqual(a.records("notice.sent").map((r) => [r.subjectId, r.actorId]), [["dep-7", "s1"]]);
});
