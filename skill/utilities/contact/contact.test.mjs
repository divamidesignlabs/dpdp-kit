// Control 20 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/contact/contact.test.mjs
// Wired with the REAL audit recorder (13, default options), guard (07) and registers (27). T05, T06, T15 and T16 pass
// this contactSource into the REAL notice (01), access export (19), breach notices (30) and request register (31),
// each on its default options.
// Host-tested: T01 (signed out, the footer link on the home, sign-in and privacy pages), T02 (the in-app privacy or
// profile page), T03's run over the host's real pages and templates (findHardCoded is the check; the file list is
// the host's), T05's real template set (checkReplies is the check; the templates are the host's), T07's review that
// the mailbox is a role mailbox and not a person's (Examine against D3; the utility only refuses consumer domains).

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createRetentionSchedule } from "../erasure/erasure.mjs";
import { createMemoryAdapter as createNoticeAdapter, createNoticeRegistry } from "../notice/notice.mjs";
import { createMemoryAdapter as createRequestAdapter, createRequestRegister } from "../requests/requests.mjs";
import { createAccessExport, createMemoryFileStore, createMemoryLinkStore } from "../export/export.mjs";
import { createBreachNotices, createMemoryAdapter as createBreachAdapter } from "../breach/breach.mjs";
import {
  ALERTS, CONTACT_FIELDS, ContactError, MANAGE_PERMISSION, checkReplies, contactLinks, createContactSource, createMemoryAdapter,
  escapeHtml, findHardCoded, renderContactHtml, renderContactText, safeHref, toHttp, validateContact,
} from "./contact.mjs";

const PRIVACY = "privacy-duties";
const SECURITY = "security-monitoring";
const row = (cls, purposeIds) => ({
  class: cls, principal: "learner", child: false, collectedAt: "signup form", services: ["api"],
  store: { name: "postgres-main", country: "IN", region: "ap-south-1", encrypted: true }, fields: [cls.split(".")[1]],
  purposeIds, retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db/schema.ts",
});
const purpose = (id, ground, kind, dataClasses, extra = {}) => ({
  id, description: id, ground, kind, dataClasses, recipients: [], exemption: null, owner: "DPO", ...extra,
});
const REGISTERS = {
  dataInventory: [row("contact.email", ["learner-support", "course-offers", PRIVACY, SECURITY])],
  purposeRegister: [
    purpose("learner-support", "s.7(a)", "service", ["contact.email"]),
    purpose("course-offers", "consent", "marketing", ["contact.email"], { channels: ["email"] }),
    purpose(PRIVACY, "s.7(d)", "legal", ["contact.email"], { groundBasis: "DPDP Act s.8(9), s.11 to s.14; r.9" }),
    purpose(SECURITY, "s.7(a)", "service", ["contact.email"]),
  ],
  recipientRegister: [],
};
const CATALOGUE = {
  version: "2026-12-29",
  permissions: {
    [MANAGE_PERMISSION]: { event: null, purposeId: PRIVACY }, "notice:publish": { event: null, purposeId: PRIVACY },
    "personal-data:export": { self: true, purposeId: PRIVACY },
    "breach:manage": { event: null, purposeId: PRIVACY }, "breach:approve": { event: null, purposeId: PRIVACY },
    "breach:report": { event: null, purposeId: PRIVACY },
  },
  roles: {
    "privacy-admin": { permissions: [MANAGE_PERMISSION], privileged: true }, "notice-editor": { permissions: ["notice:publish"] },
    "incident-manager": { permissions: ["breach:manage", "breach:report"] }, dpo: { permissions: ["breach:approve"] },
  },
};
const FALLBACK = { role: "Privacy Team", name: "Privacy Team", email: "privacy@example.in",
  address: "Example Learning Pvt Ltd, 1 MG Road, Bengaluru 560001", isDpo: false };
const DPO = { role: "Data Protection Officer", name: "Data Protection Officer", email: "dpo@example.in", phone: "+91 80 4000 0000",
  address: "Example Learning Pvt Ltd\n1 MG Road, Bengaluru 560001", isDpo: true, basedInIndia: true };
const VALUES = ["dpo@example.in", "4000 0000", "MG Road", "privacy@example.in"];
const LINKS = { notice: "/privacy", withdraw: "/privacy/consents", rights: "/privacy/requests", grievance: "/privacy/grievance",
  board: "https://board.example.in/complaints" };
const NOTICE_TEXT = {
  title: "Privacy notice", summary: "We use your email to support you and, if you agree, to send course offers.",
  purposes: {
    "learner-support": { purpose: "Support your learning", uses: "Help desk replies" },
    "course-offers": { purpose: "Course offers by email", uses: "Emails about new courses" },
    [PRIVACY]: { purpose: "Meet our legal duties", uses: "Answer your requests" },
    [SECURITY]: { purpose: "Keep the service secure", uses: "Detect misuse" },
  },
  dataClasses: { "contact.email": "Email address" },
  retention: { days: "Kept {days} days after we last use it ({basis})", none: "Erased when no longer needed",
    provisional: "Being decided by {decidedBy}" },
  recipients: {},
  routes: { withdraw: "Change or withdraw consent", rights: "Access, correct or erase your data", grievance: "Raise a grievance",
    board: "Complain to the Data Protection Board of India" },
};

function setup({ options = {}, adapter = createMemoryAdapter(), sharedConnection = false } = {}) {
  let now = new Date("2026-12-29T10:00:00.000Z");
  const clockSource = { now: () => new Date(now) };
  const alerts = [], warnings = [];
  // sharedConnection: the alert sink and the logger write through the app's one database connection (they queue there).
  const touch = async () => { if (sharedConnection) await adapter.transaction(async () => {}); };
  const alertSink = { raise: async (name, details) => { await touch(); alerts.push({ name, ...details }); } };
  const eventLogger = { warn: async (message, fields) => { await touch(); warnings.push({ message, ...fields }); } };
  const registers = loadRegisters(REGISTERS);
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });               // defaults
  const roleStore = createMemoryRoleStore({ actors: { a1: "staff", x1: "staff", ed1: "staff", im1: "staff", u1: "user" },
    assignments: [["a1", "privacy-admin"], ["ed1", "notice-editor"], ["im1", "incident-manager"]] });
  const realGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE), roleStore, auditRecorder, alertSink, clockSource,
    securityPurposeId: SECURITY, purposeRegister: registers.purposeRegister });
  // sharedConnection: the guard's own reads go through the same connection too.
  const authorizationGuard = sharedConnection
    ? { ...realGuard, require: async (...a) => { await touch(); return realGuard.require(...a); } }
    : realGuard;
  const contactSource = createContactSource({ adapter, authorizationGuard, auditRecorder, alertSink, clockSource, eventLogger,
    purposeRegister: registers.purposeRegister }, { fallback: FALLBACK, purposeId: PRIVACY, ...options });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  const ctx = (actorId, actorType = "staff") => ({ actorId, actorType, requestId: `req-${actorId}`, sourceAddress: "203.0.113.9" });
  return { contactSource, adapter, auditAdapter, alerts, warnings, records, ctx, registers, auditRecorder, authorizationGuard: realGuard,
    clockSource, alertSink, setNow: (d) => { now = new Date(d); } };
}

/** The real 01, 19, 30 and 31 utilities on their default options, all given this contactSource. */
function neighbours(s) {
  const { registers, auditRecorder, authorizationGuard, clockSource, alertSink, contactSource } = s;
  const noticeRegistry = createNoticeRegistry({ adapter: createNoticeAdapter(), purposeRegister: registers.purposeRegister,
    recipientRegister: registers.recipientRegister, retentionSchedule: createRetentionSchedule([
      { classId: "contact.email", retainDays: 365, basis: "r.8(3) minimum", owner: "DPO" }]),
    contactSource, authorizationGuard, auditRecorder, alertSink, clockSource }, { noticePurposeId: PRIVACY, links: LINKS });
  const identityVerifier = { verify: async ({ subjectId, strength, session }) =>
    ({ verified: strength === "step-up" && session?.recentStepUp === true, subjectId, method: strength, ref: "su-1" }) };
  const requestRegister = createRequestRegister({ adapter: createRequestAdapter(), clockSource, auditRecorder, alertSink, identityVerifier,
    contactSource, purposeRegister: registers.purposeRegister, purposeId: PRIVACY, serviceActorId: "rights-desk", deadlines: { grievance: 30 } });
  const exporter = createAccessExport({ identityVerifier, authorizationGuard, rateLimiter: { consume: async () => ({ allowed: true }) },
    requestRegister, auditRecorder, clockSource, alertSink, ...registers, disclosureLog: { forSubject: async () => [] }, contactSource,
    storeReaders: { "postgres-main": async (subjectId) => [{ data: { email: `${subjectId}@example.in` } }] },
    linkStore: createMemoryLinkStore(), fileStore: createMemoryFileStore() }, { purposeId: PRIVACY });
  const breach = createBreachNotices({ adapter: createBreachAdapter(), dataInventory: registers.dataInventory,
    storeScanners: { "postgres-main": { subjectsWith: async () => ({ subjectIds: ["u1"], query: "SELECT DISTINCT user_id FROM users" }) } },
    subjectProfile: { get: async () => ({ preferredLanguage: "en", isChild: false, registeredChannels: ["email"] }) },
    disclosureLog: { forSubject: async () => [] }, notifier: { send: async () => ({ status: "sent" }) }, contactSource, auditRecorder,
    alertSink, clockSource, authorizationGuard, requestRegister, purposeRegister: registers.purposeRegister,
    breachTemplates: { get: async (id, lang) => ({ templateId: id, language: lang, version: "1", approvedBy: "dpo1",
      approvedAt: "2026-12-01T00:00:00.000Z", slots: ["description", "consequences", "mitigation", "safetySteps", "contact"] }) } },
  { purposeId: PRIVACY, languages: ["en"], allowedOrigins: ["https://app.example.in"], templateIds: ["export-leak"], deadlines: { noticeHours: 24 } });
  return { noticeRegistry, requestRegister, exporter, breach };
}

const rejectsWith = (p, status, code) => assert.rejects(p, (e) => { assert.equal(e.status, status, `${e.status} ${e.code} ${e.message}`); if (code) assert.equal(e.code, code); return true; });
const shapeOnly = (c) => Object.keys(c).every((k) => CONTACT_FIELDS.includes(k));
const strip = ({ basedInIndia, translations, ...c }) => c;                // the stored extras never leave current()
const withTimeout = (p, ms = 2000) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("deadlock: timed out")), ms))]);

// ---- T03 One source ----------------------------------------------------------------------------------------------

test("T03 findHardCoded flags every page or template holding the contact email, case-insensitively, except the seed", () => {
  const files = {
    "web/footer.tsx": "<ContactBlock contact={contact} />",
    "mail/refusal.hbs": "Write to DPO@Example.in if you disagree",
    "web/help.tsx": "mailto:privacy@example.in",
    "config/contact-seed.json": JSON.stringify(DPO),
  };
  assert.deepEqual(findHardCoded(files, [DPO.email, FALLBACK.email], { allow: ["config/contact-seed.json"] }), ["mail/refusal.hbs", "web/help.tsx"]);
  assert.deepEqual(findHardCoded({ "web/footer.tsx": files["web/footer.tsx"] }, [DPO.email]), []);
});

// ---- T04 Fallback ----------------------------------------------------------------------------------------------------

test("T04 an empty, unreadable or tampered contactSource serves the fallback with an eventLogger warning; never an empty block", async () => {
  const s = setup();
  assert.deepEqual(await s.contactSource.current(), strip(FALLBACK));                                     // empty
  assert.equal(s.warnings.at(-1).reason, "empty");
  await s.contactSource.update("a1", DPO, s.ctx("a1"));
  assert.equal((await s.contactSource.current()).email, DPO.email);
  const before = s.warnings.length;
  s.adapter._tamper((r) => { r.contact.email = ""; });                                                    // invalid row
  s.setNow("2026-12-29T10:01:00.000Z");                                                                   // past current()'s 30 s cache
  assert.deepEqual(await s.contactSource.current(), strip(FALLBACK));
  assert.equal(s.warnings.length, before + 1);
  assert.equal(s.warnings.at(-1).reason, "invalid");
  s.adapter._setDown(true);                                                                               // unreadable
  s.setNow("2026-12-29T10:02:00.000Z");
  assert.deepEqual(await s.contactSource.current(), strip(FALLBACK));
  assert.equal(s.warnings.at(-1).reason, "store_unreadable");
  for (const w of s.warnings) for (const v of VALUES) assert.ok(!JSON.stringify(w).includes(v), "no contact values in a warning");
  // The fallback itself must be a valid contact, or the app does not start.
  assert.throws(() => setup({ options: { fallback: { role: "Privacy Team", name: "Privacy Team", email: "", isDpo: false } } }), /fallback/);
  assert.throws(() => setup({ options: { fallback: undefined } }), /fallback/);
});

// ---- T05 Every reply ---------------------------------------------------------------------------------------------------

test("T05 checkReplies renders every kind x outcome and names each one that drops the contact or fails to render", async () => {
  const s = setup();
  await s.contactSource.update("a1", DPO, s.ctx("a1"));
  const contact = await s.contactSource.current();
  const kinds = ["access", "correction", "erasure", "grievance", "nomination"];
  const outcomes = ["accepted", "fulfilled", "refused", "needs_information", "failed"];
  const good = (kind, outcome, d) => `<p>${kind} ${outcome}</p>${renderContactHtml(d.contact, { deskHref: "/privacy/requests" })}`;
  assert.deepEqual(await checkReplies(good, { kinds, outcomes, contact }), { ok: true, missing: [] });
  const bad = (kind, outcome, d) => {                                                                   // BAD: refusals skip the contact
    if (outcome === "failed" && kind === "erasure") throw new Error("template missing");
    return outcome === "refused" ? "Request rejected" : renderContactText(d.contact);
  };
  const r = await checkReplies(bad, { kinds, outcomes, contact });
  assert.equal(r.ok, false);
  assert.deepEqual(r.missing.filter((m) => m.outcome === "refused").map((m) => m.kind), kinds);
  assert.deepEqual(r.missing.filter((m) => m.why === "render failed"), [{ kind: "erasure", outcome: "failed", why: "render failed" }]);
  await assert.rejects(checkReplies(good, { kinds: [], outcomes, contact }));
});

test("T05 the real 31 desk puts this contact in the acknowledgement and in a refusal, read now", async () => {
  const s = setup();
  const { requestRegister } = neighbours(s);
  const id = await requestRegister.open({ type: "access", subjectId: "u1", channel: "in-app" }, s.ctx("u1", "user"));
  assert.deepEqual((await requestRegister.acknowledgement(id)).contact, strip(FALLBACK));                // provisional fallback
  await s.contactSource.update("a1", DPO, s.ctx("a1"));
  await requestRegister.close(id, "refused", { reasonCode: "ground_not_covered", basis: "s.11(1)" }, s.ctx("u1", "user"));
  const reply = await requestRegister.reply(id);
  assert.deepEqual(reply.contact, await s.contactSource.current());
  assert.equal(reply.contact.email, DPO.email);
});

// ---- T06 Breach notice ----------------------------------------------------------------------------------------------------

test("T06 the real 30 breach notice carries the same contact, and the changed one after an update", async () => {
  const s = setup();
  const { breach } = neighbours(s);
  await s.contactSource.update("a1", DPO, s.ctx("a1"));
  const facts = { description: "An export file was readable by others", consequences: "Phishing emails", mitigation: "File removed",
    safetySteps: "Be careful with emails asking you to sign in" };
  const inc = await breach.open(s.ctx("im1"), { scope: { classIds: ["contact.email"], from: "2026-12-01T00:00:00.000Z",
    to: "2026-12-28T00:00:00.000Z" }, templateId: "export-leak", facts: { en: facts } });
  assert.deepEqual((await breach.preview(s.ctx("im1"), inc.incidentId, "en")).contact, await s.contactSource.current());
  await s.contactSource.update("a1", { ...DPO, email: "dpo-desk@example.in" }, s.ctx("a1"));
  assert.equal((await breach.preview(s.ctx("im1"), inc.incidentId, "en")).contact.email, "dpo-desk@example.in");
});

// ---- T07, T08 Who is published --------------------------------------------------------------------------------------------

test("T07 a consumer mailbox is refused as a business contact; emailDomains narrows to the team's own domains", async () => {
  assert.ok(validateContact({ ...DPO, email: "asha.rao@gmail.com" }).problems.includes("email is not a business mailbox (R07)"));
  assert.ok(validateContact({ ...DPO, email: "dpo@Yahoo.co.in" }).problems.includes("email is not a business mailbox (R07)"));
  assert.deepEqual(validateContact(DPO).problems, []);
  const only = { emailDomains: ["example.in"] };
  assert.deepEqual(validateContact({ ...DPO, email: "dpo@mail.example.in" }, only).problems, []);
  assert.ok(validateContact({ ...DPO, email: "dpo@other.in" }, only).problems.some((p) => p.includes("business mailbox")));
  const s = setup();
  await rejectsWith(s.contactSource.update("a1", { ...DPO, email: "someone@gmail.com" }, s.ctx("a1")), 400, "invalid_contact");
});

test("T08 a Significant Data Fiduciary publishes only its DPO based in India; basedInIndia never leaves the source", async () => {
  const sdf = { significantDataFiduciary: true, fallback: { ...DPO, email: "privacy@example.in" } };
  const s = setup({ options: sdf });
  await rejectsWith(s.contactSource.update("a1", { ...DPO, isDpo: false }, s.ctx("a1")), 400, "invalid_contact");
  await rejectsWith(s.contactSource.update("a1", { ...DPO, basedInIndia: undefined }, s.ctx("a1")), 400, "invalid_contact");
  await rejectsWith(s.contactSource.update("a1", { ...DPO, basedInIndia: false }, s.ctx("a1")), 400, "invalid_contact");
  await s.contactSource.update("a1", DPO, s.ctx("a1"));
  const c = await s.contactSource.current();
  assert.equal(c.isDpo, true);
  assert.ok(!("basedInIndia" in c));
  assert.throws(() => setup({ options: { significantDataFiduciary: true } }), /fallback/);               // a non-DPO fallback
  assert.throws(() => setup({ options: { significantDataFiduciary: "TBD — owner" } }), /significantDataFiduciary/);
});

// ---- T09, T10 Rendering ---------------------------------------------------------------------------------------------------

test("T09 links are only mailto:, tel:, https: or a same-site path; a javascript: link renders as plain text; values are escaped", () => {
  for (const ok of ["mailto:dpo@example.in", "tel:+918040000000", "https://example.in/privacy", "/privacy/requests"]) assert.equal(safeHref(ok), ok);
  for (const no of ["javascript:alert(1)", "JaVaScRiPt:alert(1)", " javascript:alert(1)", "data:text/html,x", "http://example.in",
    "//evil.example", "/\\evil.example", "https:", "mailto:", "vbscript:x", "java\nscript:alert(1)", null, 42]) assert.equal(safeHref(no), null, String(no));
  const html = renderContactHtml({ ...strip(DPO), role: "<script>alert(1)</script>", address: "1 \"MG\" Road\n<b>x</b>" },
    { deskHref: "javascript:alert(1)" });
  assert.ok(!html.includes("<script>") && html.includes("&lt;script&gt;"));
  assert.ok(!html.includes("<b>x</b>") && html.includes("&quot;MG&quot;"));
  assert.ok(!/href="javascript/i.test(html), "the unsafe desk link is text, not a link");
  assert.ok(html.includes("Make a request or raise a grievance"));
  assert.ok(validateContact({ ...DPO, email: "javascript:alert(1)" }).problems.includes("email is not a valid address"));
  assert.deepEqual(contactLinks({ email: "javascript:alert(1)", phone: "javascript:1" }), {});
  assert.deepEqual(contactLinks(DPO), { email: "mailto:dpo@example.in", phone: "tel:+918040000000" });
  assert.equal(escapeHtml(`<a href='x'>&`), "&lt;a href=&#39;x&#39;&gt;&amp;");
});

test("T10 the contact block links to the 31 desk beside the contact; a block without the desk link is refused", () => {
  const html = renderContactHtml(strip(DPO), { deskHref: "/privacy/requests" });
  assert.ok(html.includes('<a href="mailto:dpo@example.in">dpo@example.in</a>'));
  assert.ok(html.includes('<a href="tel:+918040000000">'));
  assert.ok(html.includes('<a href="/privacy/requests">Make a request or raise a grievance</a>'));
  assert.ok(renderContactText(strip(DPO), { deskHref: "https://app.example.in/privacy/requests" }).includes("https://app.example.in/privacy/requests"));
  assert.throws(() => renderContactHtml(strip(DPO), {}), (e) => e instanceof ContactError && e.code === "desk_link_missing");
});

// ---- T11, T12 Changes -----------------------------------------------------------------------------------------------------

test("T11 only the manage role changes the contact; each change is a version with who and when and one config.change without values", async () => {
  const s = setup();
  await rejectsWith(s.contactSource.update("x1", DPO, s.ctx("x1")), 403);
  assert.equal((await s.contactSource.status()).version, null);
  const first = await s.contactSource.update("a1", { ...DPO, version: 99, changedBy: "x1", changedAt: "2020-01-01", website: "javascript:x" }, s.ctx("a1"));
  assert.deepEqual([first.version, first.saved, first.republish], [1, true, ["notice"]]);
  s.setNow("2026-12-30T09:00:00.000Z");
  const second = await s.contactSource.update("a1", { ...DPO, phone: "+91 80 4000 0001" }, s.ctx("a1"));
  assert.deepEqual([second.version, second.changedFields], [2, ["phone"]]);
  const same = await s.contactSource.update("a1", { ...DPO, phone: "+91 80 4000 0001" }, s.ctx("a1"));   // no change, no version
  assert.deepEqual([same.version, same.saved, same.republish], [2, false, []]);
  const h = await s.contactSource.history("a1", s.ctx("a1"));
  assert.deepEqual(h.map((v) => [v.version, v.changedBy, v.changedAt]), [[1, "a1", "2026-12-29T10:00:00.000Z"], [2, "a1", "2026-12-30T09:00:00.000Z"]]);
  assert.ok(!("website" in h[0].contact) && h[0].contact.email === DPO.email);                            // allow-listed copy only
  await rejectsWith(s.contactSource.history("x1", s.ctx("x1")), 403);
  const events = s.records("config.change");
  assert.equal(events.length, 2);
  assert.deepEqual([events[0].actorId, events[0].actorType, events[0].resourceType, events[0].purposeId, events[0].requestId, events[0].outcome],
    ["a1", "staff", "contact", PRIVACY, "req-a1", "success"]);
  assert.deepEqual(events[1].changedFields, ["phone"]);
  for (const v of VALUES) assert.ok(!JSON.stringify(s.auditAdapter.records()).includes(v), `no contact value in the audit trail: ${v}`);
});

test("T11 with the audit store down nothing is saved (503) and the published contact stays", async () => {
  const s = setup();
  await s.contactSource.update("a1", DPO, s.ctx("a1"));
  s.auditAdapter._setDown(true);
  await rejectsWith(s.contactSource.update("a1", { ...DPO, email: "new-dpo@example.in" }, s.ctx("a1")), 503, "contact_store_unavailable");
  s.auditAdapter._setDown(false);
  assert.equal((await s.contactSource.current()).email, DPO.email);
  assert.equal((await s.contactSource.history("a1", s.ctx("a1"))).length, 1);
  assert.deepEqual(toHttp(new ContactError(503, "contact_store_unavailable", "x")).body.error, "contact_store_unavailable");
});

test("T11 the version and its config.change record are written in the same transaction", async () => {
  const inner = createMemoryAdapter();
  const seen = { append: [], audit: [] };
  const adapter = { ...inner, append: (tx, row) => { seen.append.push(tx); return inner.append(tx, row); } };
  const s = setup({ adapter });
  const insert = s.auditAdapter.insert.bind(s.auditAdapter);
  s.auditAdapter.insert = (tx, record) => { seen.audit.push(tx); return insert(tx, record); };
  await s.contactSource.update("a1", DPO, s.ctx("a1"));
  assert.equal(seen.append.length, 1);
  assert.ok(seen.append[0] && typeof seen.append[0] === "object", "append got the open transaction");
  assert.deepEqual(seen.audit.filter((tx) => tx === seen.append[0]).length, 1, "config.change written with the same tx");
});

test("T11 no deadlock: guard, alert sink and logger on the same single connection as the contact store", async () => {
  const s = setup({ sharedConnection: true });
  await withTimeout(s.contactSource.current());
  await withTimeout(s.contactSource.update("a1", DPO, s.ctx("a1")));
  await withTimeout(s.contactSource.history("a1", s.ctx("a1")));
  assert.equal((await withTimeout(s.contactSource.current())).email, DPO.email);
  await assert.rejects(s.adapter.latest(undefined), /outside its open transaction/);                       // the reference adapter refuses
});

test("T12 an invalid change is refused with the fields named and the published contact is unchanged", async () => {
  const s = setup();
  await s.contactSource.update("a1", DPO, s.ctx("a1"));
  const cases = [
    [{ ...DPO, address: undefined }, "address is required (D3)"],
    [{ ...DPO, email: "not-an-email" }, "email is not a valid address"],
    [{ ...DPO, role: "DPO\u0007" }, "role has control characters"],
    [{ ...DPO, name: "Line one\nLine two" }, "name has control characters"],
    [{ ...DPO, name: "€".repeat(41) }, "name is longer than 120 bytes"],                                 // 41 characters, 123 bytes
    [{ ...DPO, phone: "call me" }, "phone is not a phone number"],
    [{ ...DPO, isDpo: "yes" }, "isDpo must be true or false"],
  ];
  for (const [input, problem] of cases) {
    await assert.rejects(s.contactSource.update("a1", input, s.ctx("a1")), (e) => {
      assert.equal(e.status, 400);
      assert.ok(toHttp(e).body.problems.includes(problem), `${problem}: ${toHttp(e).body.problems}`);
      return true;
    });
  }
  assert.deepEqual(await s.contactSource.current(), strip(DPO));
  assert.equal(s.records("config.change").length, 1);
  assert.deepEqual(validateContact({ ...DPO, name: "€".repeat(40) }).problems, []);                       // 120 bytes is fine
  const phoneless = setup({ options: { fields: ["role", "name", "email", "address", "phone"], fallback: { ...FALLBACK, phone: "+91 80 4000 0002" } } });
  await rejectsWith(phoneless.contactSource.update("a1", { ...DPO, phone: undefined }, phoneless.ctx("a1")), 400, "invalid_contact");
});

// ---- T13 Languages -------------------------------------------------------------------------------------------------------

test("T13 the contact is published in every D5 language with the same email and phone; other languages get the default", async () => {
  const hiFallback = { ...FALLBACK, translations: { hi: { role: "गोपनीयता टीम" } } };
  const s = setup({ options: { languages: ["en", "hi"], fallback: hiFallback } });
  await rejectsWith(s.contactSource.update("a1", DPO, s.ctx("a1")), 400, "invalid_contact");               // no Hindi role
  await rejectsWith(s.contactSource.update("a1", { ...DPO, translations: { hi: { role: "x" }, ta: { role: "y" } } }, s.ctx("a1")), 400);
  await s.contactSource.update("a1", { ...DPO, translations: { hi: { role: "डेटा संरक्षण अधिकारी", address: "1 एमजी रोड, बेंगलुरु" } } }, s.ctx("a1"));
  const hi = await s.contactSource.current("hi");
  assert.deepEqual([hi.role, hi.address, hi.email, hi.phone, hi.name], ["डेटा संरक्षण अधिकारी", "1 एमजी रोड, बेंगलुरु", DPO.email, DPO.phone, DPO.name]);
  assert.deepEqual(await s.contactSource.current("ta"), strip(DPO));
  assert.deepEqual(await s.contactSource.current(), strip(DPO));
  assert.ok(shapeOnly(hi));
  const { noticeRegistry } = neighbours(s);                                                                 // 01 asks once per language variant
  await noticeRegistry.publish("ed1", { en: NOTICE_TEXT, hi: NOTICE_TEXT }, s.ctx("ed1"));
  assert.deepEqual((await noticeRegistry.current("hi")).document.contact, hi);
  assert.deepEqual((await noticeRegistry.current("en")).document.contact, strip(DPO));
  assert.throws(() => setup({ options: { languages: ["en", "hi"] } }), /fallback/);                       // the fallback needs Hindi too
});

// ---- T14 Provisional -----------------------------------------------------------------------------------------------------

test("T14 a fallback may keep a TBD address: it starts, is published without it and stays provisional; a decided contact may not", async () => {
  const s = setup({ options: { fallback: { ...FALLBACK, address: "TBD — company secretary" } } });
  const shown = await s.contactSource.current();
  assert.deepEqual(shown, { role: FALLBACK.role, name: FALLBACK.name, email: FALLBACK.email, isDpo: false });
  assert.equal("address" in shown, false);                                                               // never "Address: TBD"
  assert.equal(s.contactSource.provisional, true);
  assert.deepEqual(s.alerts.map((a) => [a.name, a.tbdFields]), [[ALERTS.provisional, ["address"]]]);
  await rejectsWith(s.contactSource.update("a1", { ...DPO, address: "TBD" }, s.ctx("a1")), 400, "invalid_contact");
  assert.deepEqual(validateContact({ ...DPO, address: "TBD" }).problems, ["address is TBD: a decided contact needs its real address (D3)"]);
  assert.throws(() => setup({ options: { fallback: { ...FALLBACK, email: "TBD" } } }), /fallback/);       // only the address may wait
  await s.contactSource.update("a1", DPO, s.ctx("a1"));
  assert.equal((await s.contactSource.current()).address, DPO.address);
  assert.equal(s.contactSource.provisional, false);
});

test("T04 current() takes no write transaction per read: one cached read (cleared by a save), or the adapter's readLatest", async () => {
  const adapter = createMemoryAdapter();
  let txs = 0;
  const counted = { ...adapter, transaction: (work) => { txs += 1; return adapter.transaction(work); } };
  const s = setup({ adapter: counted });
  await s.contactSource.status();
  const atStart = txs;
  for (let i = 0; i < 20; i += 1) await s.contactSource.current();
  assert.ok(txs - atStart <= 1, `${txs - atStart} transactions for 20 reads`);
  await s.contactSource.update("a1", DPO, s.ctx("a1"));
  assert.equal((await s.contactSource.current()).email, DPO.email);                                    // a save clears the cache at once
  const afterSave = txs;
  await s.contactSource.current();
  assert.equal(txs, afterSave);
  s.setNow("2026-12-29T10:00:31.000Z");
  await s.contactSource.current();
  assert.equal(txs, afterSave + 1);                                                                     // re-read after the cache life
  // An adapter with a plain read: current() never opens a transaction.
  const plain = createMemoryAdapter();
  let reads = 0, txs2 = 0;
  const withRead = { ...plain, transaction: (w) => { txs2 += 1; return plain.transaction(w); },
    readLatest: async () => { reads += 1; return plain.transaction((tx) => plain.latest(tx)); } };
  const t = setup({ adapter: withRead });
  await t.contactSource.current(); await t.contactSource.current();
  assert.deepEqual([txs2, reads >= 2], [0, true]);                                                      // only readLatest, no transaction
  assert.throws(() => setup({ options: { cacheSeconds: -1 } }), /cacheSeconds/);
});

test("T14 with no decided contact the source starts provisional on the fallback with one alert; a saved contact ends it", async () => {
  const s = setup();
  assert.deepEqual(await s.contactSource.status(), { provisional: true, version: null, changedAt: null });
  assert.equal(s.contactSource.provisional, true);
  assert.deepEqual(s.alerts.map((a) => a.name), [ALERTS.provisional]);
  assert.deepEqual(await s.contactSource.current(), strip(FALLBACK));
  await s.contactSource.update("a1", DPO, s.ctx("a1"));
  assert.deepEqual(await s.contactSource.status(), { provisional: false, version: 1, changedAt: "2026-12-29T10:00:00.000Z" });
  assert.equal(s.contactSource.provisional, false);
  const restarted = setup({ adapter: s.adapter });                                                       // a restart with a saved contact
  assert.deepEqual(await restarted.contactSource.status(), { provisional: false, version: 1, changedAt: "2026-12-29T10:00:00.000Z" });
  assert.equal(restarted.alerts.length, 0);
});

// ---- T15 The notice copy ---------------------------------------------------------------------------------------------------

test("T15 after a change the real 01 release check reports the notice's contact as stale until the notice is republished", async () => {
  const s = setup();
  const { noticeRegistry } = neighbours(s);
  await s.contactSource.update("a1", DPO, s.ctx("a1"));
  await noticeRegistry.publish("ed1", { en: NOTICE_TEXT }, s.ctx("ed1"));
  assert.equal((await noticeRegistry.checkCoverage()).ok, true);
  const changed = await s.contactSource.update("a1", { ...DPO, email: "grievance@example.in" }, s.ctx("a1"));
  assert.deepEqual(changed.republish, ["notice"]);
  const stale = await noticeRegistry.checkCoverage();
  assert.equal(stale.ok, false);
  assert.ok(stale.problems.some((p) => p.includes("stale contact")));
  await noticeRegistry.publish("ed1", { en: NOTICE_TEXT }, s.ctx("ed1"));
  assert.equal((await noticeRegistry.checkCoverage()).ok, true);
  assert.equal((await noticeRegistry.current("en")).document.contact.email, "grievance@example.in");
});

// ---- T16 The shape -------------------------------------------------------------------------------------------------------

test("T16 current() is exactly the conventions shape, and the real 01 notice, 19 export and 31 desk on default options carry it unchanged", async () => {
  const s = setup();
  const { noticeRegistry, exporter, requestRegister } = neighbours(s);
  await s.contactSource.update("a1", DPO, s.ctx("a1"));
  const c = await s.contactSource.current();
  assert.deepEqual(Object.keys(c), CONTACT_FIELDS);                                                       // all six here, in order
  assert.deepEqual(c, strip(DPO));
  assert.ok(Object.isFrozen(c));
  await noticeRegistry.publish("ed1", { en: NOTICE_TEXT }, s.ctx("ed1"));
  assert.deepEqual((await noticeRegistry.current("en")).document.contact, c);                             // 01
  const res = await exporter.exportMine({ actorId: "u1", actorType: "user", recentStepUp: true, requestId: "req-u1", sourceAddress: "203.0.113.9" });
  assert.deepEqual(JSON.parse(Buffer.from(res.body).toString("utf8")).contact, c);                        // 19
  const id = await requestRegister.open({ type: "grievance", subjectId: "u1", channel: "in-app" }, s.ctx("u1", "user"));
  assert.deepEqual((await requestRegister.acknowledgement(id)).contact, c);                                // 31
  const minimal = setup({ options: { fields: ["role", "name", "email"] } });                             // D3 "role + email": no empty keys
  await minimal.contactSource.update("a1", { role: "Grievance Officer", name: "Grievance Officer", email: "grievance@example.in", isDpo: false }, minimal.ctx("a1"));
  assert.deepEqual(Object.keys(await minimal.contactSource.current()), ["role", "name", "email", "isDpo"]);
});
