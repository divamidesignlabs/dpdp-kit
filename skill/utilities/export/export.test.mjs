// Control 19 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/export/export.test.mjs
// Every test wires the REAL auditRecorder (13), authorizationGuard (07) and registers (27) with their default options.
// Host-tested: the path, query and body parts of T01 (the route takes no id), T09 opened in Excel (the xlsx writer),
// T11's download screen, T12's private storage and encryption at rest of the file, the T14 back-fill job itself,
// T15's web-framework and access logs, and D2 (what each store reader returns).

import assert from "node:assert/strict";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import { createMemoryAdapter as createRequestAdapter, createRequestRegister } from "../requests/requests.mjs";
import { createFieldCipher } from "../minimise/minimise.mjs";
import {
  ExportError, WITHHELD, buildAccessSummary, createAccessExport, createMemoryFileStore, createMemoryLinkStore, exportableFields,
  isSealedValue, multiTableReader, neutraliseCell, toCsv, toHttp, toSheets,
} from "./export.mjs";

const SECURITY = "security-monitoring";
const RIGHTS = "rights-requests";
const store = (name) => ({ name, country: "IN", region: "ap-south-1", encrypted: true });
const row = (cls, storeName, fields, purposeIds, retentionClass = "account") => ({
  class: cls, principal: "learner", child: false, collectedAt: "signup form", services: ["api"], store: store(storeName),
  fields, purposeIds, retentionClass, deletion: "hard delete by 17", codeRef: "src/db/schema.ts",
});
const purpose = (id, ground, kind, dataClasses, extra = {}) => ({
  id, description: `${id} description`, ground, kind, dataClasses, recipients: [], exemption: null, owner: "product owner", ...extra,
});
const recipient = (id, role) => ({
  id, name: `${id} Pvt Ltd`, role, dataClasses: ["contact.email"], purposeIds: ["course-offers"], ground: "consent", country: "IN",
  region: "ap-south-1", contract: { ref: `DPA-${id}`, date: "2026-10-01", securityClauses: true, eraseOnInstruction: true }, codeRef: "src/share.ts",
});
const REGISTERS = {
  dataInventory: { version: "7", inventory: [
    row("identity.name", "postgres-main", ["fullName"], ["account"]),
    row("contact.email", "postgres-main", ["email"], ["account", "course-offers", RIGHTS]),
    row("credentials.password", "postgres-main", ["passwordHash", "mfaSecret"], ["account"], "credentials"),
    row("identity.dob", "postgres-main", ["dateOfBirth"], ["account"]),
    row("learning.notes", "notes-db", ["noteText"], ["learner-support"], "learning"),
    row("employment.record", "hr-db", ["employeeCode"], ["payroll"], "employment"),
    row("network.ip", "edge-logs", ["ipAddress"], [SECURITY], "security-logs"),
  ] },
  purposeRegister: [
    purpose("account", "s.7(a)", "service", ["identity.name", "contact.email", "credentials.password", "identity.dob"]),
    purpose("course-offers", "consent", "marketing", ["contact.email"], { channels: ["email"], recipients: ["mailer", "analytics-co", "crm-co"] }),
    purpose("learner-support", "s.7(a)", "service", ["learning.notes"]),
    purpose("payroll", "s.7(i)", "legal", ["employment.record"], { groundBasis: "employment contract and labour law" }),
    purpose(RIGHTS, "s.7(d)", "legal", ["contact.email"], { groundBasis: "DPDP Act s.11 to s.14" }),
    purpose(SECURITY, "s.7(a)", "service", ["network.ip"]),
  ],
  recipientRegister: [recipient("mailer", "processor"), recipient("analytics-co", "processor"), recipient("crm-co", "processor")],
};
const CATALOGUE = {
  version: "1",
  permissions: { "personal-data:export": { self: true, purposeId: RIGHTS } },
  roles: { "rights-desk": { permissions: ["personal-data:export"] } },
};
const PEOPLE = {
  u1: { fullName: "Asha Rao", email: "asha@example.in", passwordHash: "$2b$12$abcdefghijklmnopqrstuv", mfaSecret: "JBSWY3DPEHPK3PXP",
    dateOfBirth: "2000-01-01", internalFlag: "vip-tier", id: "u1" },
  u2: { fullName: "Ravi Kumar", email: "ravi@example.in", dateOfBirth: "1990-05-05" },
  s1: { fullName: "Staff One", email: "staff1@example.in" },
};
const VALUES = ["Asha Rao", "asha@example.in", "my private note", "2000-01-01", "E-17"];

const CONTACT = { role: "Grievance Officer", name: "Grievance Officer", email: "dpo@example.in", phone: "+91-80-0000-0000", isDpo: false };

function setup({ readers = {}, disclosures, options = {}, limit = 5, registerDown = false, contact, auditOptions = {}, realRegister = false } = {}) {
  const alerts = [];
  let now = new Date("2026-12-28T10:00:00.000Z");
  const clockSource = { now: () => now };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const registers = loadRegisters(REGISTERS);
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink, ...auditOptions });   // defaults unless a test says
  const roleStore = createMemoryRoleStore({ actors: { u1: "user", u2: "user", s1: "staff", s2: "staff" }, assignments: [["s2", "rights-desk"]] });
  const authorizationGuard = createAuthorizationGuard({ catalogue: loadCatalogue(CATALOGUE), roleStore, auditRecorder, alertSink, clockSource,
    securityPurposeId: SECURITY, purposeRegister: registers.purposeRegister });
  const register = { rows: [], calls: [] };
  const verifierCalls = [];
  // The shared contract: verify({ subjectId, strength, proof?, session? }) -> { verified, subjectId?, ref? }.
  const identityVerifier = { verify: async (input) => {
    verifierCalls.push(input);
    if (input.session) return { verified: input.strength === "step-up" && input.session.recentStepUp === true, subjectId: input.subjectId, ref: "su-1" };
    return { verified: input.proof === "desk-otp-ok", subjectId: input.subjectId, ref: "desk-1" };     // 31's own check on a desk row
  } };
  const stubRegister = {
    open: async (r, _ctx, opts) => { register.calls.push(["open", r, opts]); if (registerDown) throw new Error("db down"); const id = `rq-${register.rows.length + 1}`; register.rows.push({ id, ...r, status: "received" }); return id; },
    update: async (id, change) => { register.calls.push(["update", id, change]); if (registerDown) throw new Error("db down"); const r = register.rows.find((x) => x.id === id); if (r) Object.assign(r, change); },
    close: async (id, outcome) => { register.calls.push(["close", id, outcome]); const r = register.rows.find((x) => x.id === id); if (r) Object.assign(r, { status: "closed", outcome }); },
  };
  const contactSource = { current: async () => (contact === undefined ? CONTACT : contact) };
  const requestRegister = realRegister
    ? createRequestRegister({ adapter: createRequestAdapter(), clockSource, auditRecorder, alertSink, identityVerifier, contactSource,
      purposeRegister: registers.purposeRegister, purposeId: RIGHTS, serviceActorId: "rights-desk", deadlines: { grievance: 30 } })
    : stubRegister;
  const counts = new Map();
  const rateCalls = [];
  const rateLimiter = { consume: async (policy, key) => { rateCalls.push([policy, key]); counts.set(key, (counts.get(key) ?? 0) + 1); return { allowed: counts.get(key) <= limit }; } };
  const readCalls = [];
  const storeReaders = {
    "postgres-main": async (subjectId, fields) => { readCalls.push([subjectId, fields]); return PEOPLE[subjectId] ? [{ data: { ...PEOPLE[subjectId] } }] : []; },
    "notes-db": async (subjectId) => { readCalls.push([subjectId]); return subjectId === "u1" ? [{ data: { noteText: "my private note" } }, { status: "soft_deleted", data: { noteText: "old note" } }] : []; },
    "hr-db": async (subjectId) => (subjectId === "u1" ? [{ data: { employeeCode: "E-17" } }] : []),
    "edge-logs": async () => [],
    ...readers,
  };
  const disclosureLog = { forSubject: async () => disclosures ?? [
    { subjectId: "u1", recipientId: "mailer", purposeId: "course-offers", dataClasses: ["contact.email"], at: "2026-11-01T00:00:00.000Z" },
    { subjectId: "u1", recipientId: "mailer", purposeId: "course-offers", dataClasses: ["contact.email"], at: "2026-12-01T00:00:00.000Z" },
    { subjectId: "u1", recipientId: "analytics-co", purposeId: "course-offers", dataClasses: ["contact.email"], at: "2026-11-02T00:00:00.000Z", suppressed: true },
    { subjectId: "u1", recipientId: "lawful-requester", purposeId: "course-offers", dataClasses: ["contact.email"], at: "2026-11-03T00:00:00.000Z", lawfulRequest: true },
    { subjectId: "u2", recipientId: "crm-co", purposeId: "course-offers", dataClasses: ["contact.email"], at: "2026-11-04T00:00:00.000Z" },
  ] };
  const linkStore = createMemoryLinkStore();
  const fileStore = createMemoryFileStore();
  const deps = { identityVerifier, authorizationGuard, rateLimiter, requestRegister, auditRecorder, clockSource, alertSink,
    ...registers, disclosureLog, contactSource, storeReaders, linkStore, fileStore };
  const exporter = createAccessExport(deps, { purposeId: RIGHTS, ...options });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { exporter, deps, alerts, register, rateCalls, readCalls, records, auditAdapter, linkStore, fileStore, verifierCalls, requestRegister,
    setNow: (d) => { now = new Date(d); } };
}

const me = (over = {}) => ({ actorId: "u1", actorType: "user", recentStepUp: true, requestId: "req-1", sourceAddress: "203.0.113.9", ...over });
const json = (res) => JSON.parse(res.body.toString("utf8"));
const rejectsWith = (p, status, code) => assert.rejects(p, (e) => e.status === status && (!code || e.code === code));

test("T01 a session carrying another user's id still exports only the caller's data", async () => {
  const s = setup();
  const res = await s.exporter.exportMine(me({ subjectId: "u2", userId: "u2" }));
  const doc = json(res);
  assert.equal(doc.manifest.subjectId, "u1");
  assert.deepEqual([...new Set(s.readCalls.map((c) => c[0]))], ["u1"]);
  assert.ok(!res.body.toString().includes("Ravi"));
  assert.equal(s.exporter.exportMine.length, 1);                       // the only input is the session
});

test("T02 staff download their own data; another person needs the desk route and a role", async () => {
  const s = setup();
  const own = json(await s.exporter.exportMine(me({ actorId: "s1", actorType: "staff" })));
  assert.equal(own.manifest.subjectId, "s1");
  await rejectsWith(s.exporter.exportFor(me({ actorId: "s1", actorType: "staff" }), "u1", "rq-desk-1"), 404);    // no role
  await rejectsWith(s.exporter.exportFor(me({ actorId: "s2", actorType: "staff" }), "u1"), 400, "routed_request_needed");
  const desk = await s.exporter.exportFor(me({ actorId: "s2", actorType: "staff" }), "u1", "rq-desk-1");
  assert.equal(json(desk).manifest.subjectId, "u1");
  const ev = s.records("data.export").at(-1);
  assert.deepEqual([ev.actorId, ev.actorType, ev.subjectId, ev.resourceId], ["s2", "staff", "u1", "rq-desk-1"]);
});

test("T03 a request without a fresh step-up gets 401, no file and no register row", async () => {
  const t = setup();
  await rejectsWith(t.exporter.exportMine(me({ recentStepUp: false })), 401, "step_up_required");
  assert.equal(t.register.rows.length, 0);
  assert.equal(t.readCalls.length, 0);
  assert.deepEqual([t.verifierCalls[0].subjectId, t.verifierCalls[0].strength, t.verifierCalls[0].session.actorId], ["u1", "step-up", "u1"]);
  const other = setup();                                                   // a check that confirms someone else does not count
  other.deps.identityVerifier.verify = async () => ({ verified: true, subjectId: "u2" });
  await rejectsWith(createAccessExport(other.deps, { purposeId: RIGHTS }).exportMine(me()), 401, "step_up_required");
});

test("T04 more requests than the rights-request limit give 429 and open no register row", async () => {
  const s = setup({ limit: 2 });
  await s.exporter.exportMine(me());
  await s.exporter.exportMine(me());
  await rejectsWith(s.exporter.exportMine(me()), 429, "rate_limited");
  assert.equal(s.register.rows.length, 2);
  assert.deepEqual(s.rateCalls[0], ["rights-request", "u1"]);
  assert.equal(toHttp(await s.exporter.exportMine(me()).catch((e) => e)).status, 429);
  const thrown = setup();                                                  // a limiter that throws 429 also refuses
  thrown.deps.rateLimiter.consume = async () => { throw Object.assign(new Error("slow down"), { status: 429, code: "rate_limited" }); };
  await rejectsWith(createAccessExport(thrown.deps, { purposeId: RIGHTS }).exportMine(me()), 429);
  assert.equal(thrown.register.rows.length, 0);
});

test("T05 the file has three parts and Part 2 shows purpose, ground and retention for every class in the inventory", async () => {
  const s = setup();
  const doc = json(await s.exporter.exportMine(me()));
  for (const part of ["personalData", "processing", "sharedWith", "contact", "manifest"]) assert.ok(part in doc, part);
  const registers = loadRegisters(REGISTERS);
  for (const r of registers.dataInventory.list())
    for (const purposeId of r.purposeIds) {
      const p = registers.purposeRegister.get(purposeId);
      const hit = doc.processing.find((x) => x.dataClass === r.class && x.purposeId === purposeId);
      assert.ok(hit, `${r.class}/${purposeId}`);
      assert.deepEqual([hit.ground, hit.retention, hit.purpose], [p.ground, r.retentionClass, p.description]);
    }
  assert.deepEqual(doc.processing.find((x) => x.purposeId === "course-offers").operations, ["collect", "store", "share"]);
  assert.deepEqual(Object.keys(toSheets(await summary(s))), ["Your data", "How it is used", "Shared with", "Contact"]);
  const gap = setup({ readers: { "notes-db": undefined } });
  delete gap.deps.storeReaders["notes-db"];
  await rejectsWith(gap.exporter.exportMine(me()), 500, "reader_missing");      // a store is never silently left out
});

async function summary(s, subjectId = "u1", options = {}) {
  return buildAccessSummary(s.deps, subjectId, options);
}

test("T05 D1 scope consent-and-s7a leaves out data held only on other s.7 grounds", async () => {
  const s = setup({ options: { scope: "consent-and-s7a" } });
  const doc = json(await s.exporter.exportMine(me()));
  assert.ok(!doc.personalData.some((p) => p.store === "hr-db"));
  assert.ok(!doc.processing.some((x) => ["payroll", RIGHTS].includes(x.purposeId)));
  assert.ok(doc.processing.some((x) => x.purposeId === "account"));
});

test("T06 no password, hash, OTP, token, secret or internal field leaves, and ciphertext refuses the file", async () => {
  const s = setup();
  const res = await s.exporter.exportMine(me());
  const part1 = JSON.stringify(json(res).personalData).toLowerCase();       // Part 2 may name a credentials class, never a value
  for (const word of ["password", "hash", "otp", "token", "secret", "internalflag"]) assert.ok(!part1.includes(word), word);
  const text = res.body.toString("utf8").toLowerCase();
  for (const value of ["jbswy3dp", "$2b$", "vip-tier"]) assert.ok(!text.includes(value), value);
  assert.deepEqual(json(res).manifest.personalData.find((p) => p.store === "postgres-main").fields, ["fullName", "email", "dateOfBirth"]);

  const c = setup({ readers: { "notes-db": async () => [{ data: { noteText: "q8Xb2Lw9Zr4Tn7Kp1Vm5Hc3Jd6Fg0Sy+Ae/QuWiOx==" } }] } });
  await rejectsWith(c.exporter.exportMine(me()), 500, "ciphertext_in_export");
  const b = setup({ readers: { "notes-db": async () => [{ data: { noteText: Buffer.from("binary") } }] } });
  await rejectsWith(b.exporter.exportMine(me()), 500, "ciphertext_in_export");
  assert.equal(c.register.rows[0].status, "on_hold");
});

test("T07 Part 3 lists only this person's recipients and omits lawfulRequest and suppressed rows without trace", async () => {
  const s = setup();
  const res = await s.exporter.exportMine(me());
  const doc = json(res);
  assert.deepEqual(doc.sharedWith.map((x) => x.recipientId), ["mailer"]);
  assert.deepEqual([doc.sharedWith[0].name, doc.sharedWith[0].role, doc.sharedWith[0].dataClasses], ["mailer Pvt Ltd", "processor", ["contact.email"]]);
  assert.deepEqual([doc.sharedWith[0].firstAt, doc.sharedWith[0].lastAt], ["2026-11-01T00:00:00.000Z", "2026-12-01T00:00:00.000Z"]);
  for (const word of ["analytics-co", "lawful", "suppress", "crm-co"]) assert.ok(!res.body.toString().includes(word), word);
  const u = setup({ disclosures: [{ subjectId: "u1", recipientId: "unknown-co", purposeId: "course-offers", dataClasses: [], at: "2026-11-01T00:00:00.000Z" }] });
  await rejectsWith(u.exporter.exportMine(me()), 500, "recipient_unregistered");
});

test("T08 a restricted (soft-deleted) record appears with its status label", async () => {
  const s = setup();
  const notes = json(await s.exporter.exportMine(me())).personalData.find((p) => p.store === "notes-db");
  assert.deepEqual(notes.records.map((r) => [r.status, r.values.noteText]), [["active", "my private note"], ["soft_deleted", "old note"]]);
  const bad = setup({ readers: { "notes-db": async () => [{ status: "hidden", data: { noteText: "x" } }] } });
  await rejectsWith(bad.exporter.exportMine(me()), 500, "bad_status");
});

test("T09 a name stored as =1+1 is written as text in every sheet and CSV cell", async () => {
  const s = setup({ readers: { "postgres-main": async () => [{ data: { fullName: "=1+1", email: "@SUM(A1)" } }] } });
  const sheets = toSheets(await summary(s));
  const cells = sheets["Your data"].flat();
  assert.ok(cells.includes("'=1+1") && cells.includes("'@SUM(A1)") && !cells.includes("=1+1"));
  for (const start of ["=", "+", "-", "@", "\t", "\r"]) assert.equal(neutraliseCell(`${start}x`), `'${start}x`);
  assert.equal(neutraliseCell("'=x"), "'=x");                           // idempotent
  assert.equal(toCsv([["=HYPERLINK(\"http://x\")", "a,b"]]), "\uFEFF\"'=HYPERLINK(\"\"http://x\"\")\",\"a,b\"\r\n");
});

test("T10 a date-only field exports unchanged in any server time zone; the rule is off for stacks without one", async () => {
  const tz = process.env.TZ;
  try {
    for (const zone of ["UTC", "Asia/Kolkata", "America/Los_Angeles"]) {
      process.env.TZ = zone;
      const s = setup({ options: { dateOnlyFields: { "postgres-main": ["dateOfBirth"] } } });
      const pm = json(await s.exporter.exportMine(me())).personalData.find((p) => p.store === "postgres-main");
      assert.equal(pm.records[0].values.dateOfBirth, "2000-01-01", zone);
    }
    const d = setup({ options: { dateOnlyFields: { "postgres-main": ["dateOfBirth"] } },
      readers: { "postgres-main": async () => [{ data: { dateOfBirth: new Date(2000, 0, 1) } }] } });
    await rejectsWith(d.exporter.exportMine(me()), 500, "date_only_as_date");
    const none = setup({ options: { dateOnlyFields: { "postgres-main": ["birthDate"] } } });    // a field the stack lacks
    assert.equal((await none.exporter.exportMine(me())).status, 200);
  } finally {
    process.env.TZ = tz;
  }
});

test("T11 the contact from contactSource is in the file; with no contact the file is refused", async () => {
  const s = setup();
  const res = await s.exporter.exportMine(me());
  assert.equal(json(res).contact.email, "dpo@example.in");
  assert.ok(toSheets(await summary(s)).Contact.flat().includes("dpo@example.in"));
  await rejectsWith(setup({ contact: null }).exporter.exportMine(me()), 500, "contact_missing");
});

test("T12 responses are no-store; a link works once, only for its owner, and an expired link is 404 with the file gone", async () => {
  const s = setup();
  const sync = await s.exporter.exportMine(me());
  assert.equal(sync.headers["Cache-Control"], "no-store");
  assert.match(sync.headers["Content-Disposition"], /^attachment; filename="personal-data-[0-9a-f-]+\.json"$/);

  const l = setup({ options: { delivery: "link", linkTtlMinutes: 60 } });
  const inserted = [];
  const insert = l.linkStore.insert;
  l.linkStore.insert = async (link) => { inserted.push(link); return insert(link); };
  const issued = await l.exporter.exportMine(me());
  assert.deepEqual(Object.keys(inserted[0]).sort(), ["expiresAt", "exportId", "subjectId", "tokenHash"]);
  assert.notEqual(inserted[0].tokenHash, issued.body.token);            // only the hash is stored
  assert.deepEqual([issued.status, issued.headers["Cache-Control"]], [202, "no-store"]);
  assert.equal(Buffer.byteLength(issued.body.token), 43);
  assert.ok(!issued.body.token.includes("u1"));
  const got = await l.exporter.redeem(me(), issued.body.token);
  assert.equal(json(got).manifest.subjectId, "u1");
  await rejectsWith(l.exporter.redeem(me(), issued.body.token), 404, "not_found");                 // single use
  assert.equal(l.fileStore.has(issued.manifest.exportId), false);

  const other = await l.exporter.exportMine(me());
  await rejectsWith(l.exporter.redeem(me({ actorId: "u2" }), other.body.token), 404);              // someone else
  assert.equal(l.fileStore.has(other.manifest.exportId), false);

  const late = await l.exporter.exportMine(me());
  l.setNow("2026-12-28T11:00:00.000Z");
  await rejectsWith(l.exporter.redeem(me(), late.body.token), 404);
  assert.equal(l.fileStore.has(late.manifest.exportId), false);

  const purge = await l.exporter.exportMine(me());
  l.setNow("2026-12-28T12:30:00.000Z");
  assert.deepEqual(await l.exporter.purgeExpired(), { purged: 1 });
  assert.equal(l.fileStore.has(purge.manifest.exportId), false);
  await rejectsWith(l.exporter.redeem(me(), "x".repeat(44)), 404);
  assert.throws(() => setup({ options: { delivery: "link", linkTtlMinutes: 24 * 60 + 1 } }), /linkTtlMinutes/);
});

test("T13 one register row per attempt, closed fulfilled; a failed build or audit write leaves it on_hold", async () => {
  const s = setup();
  await s.exporter.exportMine(me());
  assert.deepEqual(s.register.calls, [["open", { type: "access", subjectId: "u1", channel: "self-service" }, { verified: { method: "step-up", ref: "su-1" } }],
    ["close", "rq-1", "fulfilled"]]);

  const f = setup({ readers: { "notes-db": async () => { throw new Error("read failed"); } } });
  await assert.rejects(f.exporter.exportMine(me()));
  assert.deepEqual(f.register.rows.map((r) => [r.status, r.outcome]), [["on_hold", undefined]]);
  assert.deepEqual([f.records("data.export")[0].outcome, f.records("data.export")[0].failureCategory], ["failure", "export_failed"]);

  const a = setup({ options: { delivery: "link" } });
  a.auditAdapter._setDown(true);
  const err = await a.exporter.exportMine(me()).catch((e) => e);
  assert.equal(toHttp(err).status, 503);
  assert.equal(a.register.rows[0].status, "on_hold");
  assert.deepEqual([a.linkStore.size(), a.fileStore.size()], [0, 0]);   // nothing left to download

  const r = setup();
  await r.exporter.exportFor(me({ actorId: "s2", actorType: "staff" }), "u1", "rq-desk-9");
  assert.deepEqual(r.register.calls, [["update", "rq-desk-9", { status: "in_progress" }], ["close", "rq-desk-9", "fulfilled"]]);
  assert.equal(r.rateCalls.length, 0);                                  // the desk route has its own intake limits (31)
});

test("T14 with the register down the default refuses with the desk route; back-fill builds, alerts and flags the gap", async () => {
  const s = setup({ registerDown: true });
  await rejectsWith(s.exporter.exportMine(me()), 503, "register_unavailable");
  assert.equal(s.readCalls.length, 0);
  assert.equal(toHttp(await s.exporter.exportMine(me()).catch((e) => e)).body.error, "register_unavailable");

  const b = setup({ registerDown: true, options: { registerDown: "backfill" } });
  const res = await b.exporter.exportMine(me());
  assert.deepEqual([res.status, res.backfill], [200, true]);
  assert.deepEqual(b.alerts.map((x) => [x.name, x.exportId]), [["request-register-gap", res.manifest.exportId]]);
  assert.equal(b.records("data.export")[0].resourceId, null);
});

test("T15 audit records, alerts and errors carry ids and counts only; data.export has purposeId and the manifest id", async () => {
  const s = setup();
  const res = await s.exporter.exportMine(me());
  const [ev] = s.records("data.export");
  assert.deepEqual([ev.outcome, ev.actorId, ev.subjectId, ev.purposeId, ev.resourceType, ev.resourceId, ev.requestId, ev.sourceAddress],
    ["success", "u1", "u1", RIGHTS, "access-request", "rq-1", "req-1", "203.0.113.9"]);
  assert.deepEqual([ev.exportManifestId, ev.rowCount, ev.subjectIds, ev.rightsRequestId], [res.manifest.exportId, 4, ["u1"], "rq-1"]);
  const f = setup({ readers: { "notes-db": async () => [{ data: { noteText: "q8Xb2Lw9Zr4Tn7Kp1Vm5Hc3Jd6Fg0Sy+Ae/QuWiOx==" } }] } });
  const err = await f.exporter.exportMine(me()).catch((e) => e);
  const told = JSON.stringify([s.auditAdapter.records(), s.alerts, f.auditAdapter.records(), f.alerts, err.message, toHttp(err)]);
  for (const v of [...VALUES, "q8Xb2Lw9"]) assert.ok(!told.includes(v), v);
  assert.ok(err instanceof ExportError);

  const open = setup({ auditOptions: { failurePolicy: "open" } });      // a team's D2 "open" never lets an export go unrecorded
  open.auditAdapter._setDown(true);
  assert.equal(toHttp(await open.exporter.exportMine(me()).catch((e) => e)).status, 503);
});

test("T13 through the real requestRegister (31): self-service and desk-routed exports each close their one row fulfilled", async () => {
  const s = setup({ realRegister: true });
  const res = await s.exporter.exportMine(me());
  const [ev] = s.records("data.export");
  const row = await s.requestRegister.get(ev.rightsRequestId);
  assert.deepEqual([row.type, row.channel, row.status, row.outcome, row.verificationMethod, row.verificationRef],
    ["access", "self-service", "closed", "fulfilled", "step-up", "su-1"]);                    // the step-up counts as 31's D4 check
  assert.equal(res.status, 200);
  // The desk route: the person files, 31 verifies her, then staff export for her with the requestId.
  const id = await s.requestRegister.open({ type: "access", subjectId: "u1", channel: "in-app" }, { actorId: "u1", actorType: "user", requestId: "req-7" });
  await s.requestRegister.verify(id, "desk-otp-ok", { actorId: "u1", actorType: "user", requestId: "req-8" });
  await s.exporter.exportFor(me({ actorId: "s2", actorType: "staff", requestId: "req-9" }), "u1", id);
  assert.deepEqual([(await s.requestRegister.get(id)).status, (await s.requestRegister.get(id)).outcome], ["closed", "fulfilled"]);
  const req = s.records().filter((r) => r.eventType.startsWith("request.") && r.resourceId === id);
  assert.deepEqual(req.map((r) => [r.eventType, r.actorId, r.requestId]),
    [["request.open", "u1", "req-7"], ["request.update", "u1", "req-8"], ["request.update", "s2", "req-9"], ["request.close", "s2", "req-9"]]);
  assert.deepEqual(s.records("data.export").map((r) => [r.rightsRequestId, r.requestId]), [[row.requestId, "req-1"], [id, "req-9"]]);
  assert.deepEqual(s.alerts, []);
});

test("T02 through the real requestRegister (31): staff downloading their own data is self-service, verified by the step-up", async () => {
  const s = setup({ realRegister: true });
  const res = await s.exporter.exportMine(me({ actorId: "s1", actorType: "staff" }));
  assert.equal(res.status, 200);
  const row = await s.requestRegister.get(s.records("data.export")[0].rightsRequestId);
  assert.deepEqual([row.subjectId, row.channel, row.status, row.outcome, row.verificationMethod], ["s1", "self-service", "closed", "fulfilled", "step-up"]);
  assert.deepEqual(s.alerts, []);
});

test("T03 the step-up proof the route collected reaches identityVerifier, for self-service and desk routes; it is never stored", async () => {
  const s = setup();
  s.deps.identityVerifier.verify = async (input) => { s.verifierCalls.push(input); return { verified: input.proof === "pw-ok", subjectId: input.subjectId }; };
  const exporter = createAccessExport(s.deps, { purposeId: RIGHTS });
  await rejectsWith(exporter.exportMine(me({ recentStepUp: false })), 401, "step_up_required");
  assert.equal((await exporter.exportMine(me({ recentStepUp: false }), { proof: "pw-ok" })).status, 200);
  assert.equal((await exporter.exportFor(me({ actorId: "s2", actorType: "staff" }), "u1", "rq-desk-1", { proof: "pw-ok" })).status, 200);
  assert.deepEqual(s.verifierCalls.map((c) => [c.subjectId, c.strength, c.proof]), [["u1", "step-up", undefined], ["u1", "step-up", "pw-ok"], ["s2", "step-up", "pw-ok"]]);
  assert.ok(!JSON.stringify(s.records()).includes("pw-ok"));
});

test("T14 a refusal from 31 (closed row, unknown channel) is passed through as it is; only a register failure is 503", async () => {
  const s = setup({ realRegister: true });
  const id = await s.requestRegister.open({ type: "access", subjectId: "u1", channel: "in-app" }, { actorId: "u1", actorType: "user" });
  await s.requestRegister.close(id, "refused", { reasonCode: "ground_not_covered", basis: "s.11(1)" }, { actorId: "s2", actorType: "staff" });
  const closed = await s.exporter.exportFor(me({ actorId: "s2", actorType: "staff" }), "u1", id).catch((e) => e);
  assert.ok(closed.status >= 400 && closed.status < 500 && closed.code !== "register_unavailable", closed.code);
  const odd = createAccessExport(s.deps, { purposeId: RIGHTS, channel: "carrier-pigeon" });
  await rejectsWith(odd.exportMine(me()), 400, "unknown_channel");
  assert.equal(toHttp(await odd.exportMine(me()).catch((e) => e)).body.error, "unknown_channel");
  assert.deepEqual(s.alerts.filter((a) => a.name === "request-register-gap"), []);           // never the D6 path
});

test("T06 a value in the kit's sealed v1: format (18's history) is withheld and listed, never exported or decrypted", async () => {
  const sealed = "v1:Q0lQSEVSVEVYVF9GUk9NXzE4X3NlYWxfZnVuY3Rpb24";
  assert.ok(isSealedValue(sealed));
  const s = setup({ readers: { "notes-db": async () => [{ data: { noteText: sealed } }] } });
  const doc = json(await s.exporter.exportMine(me()));
  assert.deepEqual(doc.personalData.find((p) => p.store === "notes-db").records[0].values, { noteText: { ...WITHHELD } });
  assert.deepEqual(doc.manifest.withheld, ["notes-db.noteText"]);
  assert.ok(!JSON.stringify(doc).includes(sealed));
});

test("T06 05's sealed high-risk fields are opened by the reader under the rights purpose (audited) and exported in clear; 18's sealed history stays withheld", async () => {
  const history = "v1:Q0lQSEVSVEVYVF9GUk9NXzE4X3NlYWxfZnVuY3Rpb24";               // 18's correction history: reviewer-only
  let fieldCipher;
  let stored;
  const readerContexts = [];
  const s = setup({ realRegister: true, readers: {
    "notes-db": async () => [{ data: { noteText: history } }],
    "hr-db": async (subjectId, fields, ctx) => {
      readerContexts.push(ctx);
      if (subjectId !== "u1" || !ctx?.rightsRequestId) return [{ data: stored }];   // no 31 row: left sealed, so withheld
      return [{ data: await fieldCipher.open(ctx, { store: "hr-db", subjectId, purposeId: ctx.purposeId,
        rightsRequestId: ctx.rightsRequestId, resourceType: "access-request" }, stored, ["employeeCode"]) }];
    },
  } });
  fieldCipher = createFieldCipher({ dataInventory: s.deps.dataInventory, secretStore: { read: async () => "ab".repeat(32) },
    auditRecorder: s.deps.auditRecorder, alertSink: s.deps.alertSink },
    { highRiskClasses: { "employment.record": "field-key-hr" }, rightsPurposeIds: [RIGHTS] });
  stored = await fieldCipher.seal({ store: "hr-db", subjectId: "u1" }, { employeeCode: "E-17" });
  assert.ok(isSealedValue(stored.employeeCode));
  const doc = json(await s.exporter.exportMine(me()));
  assert.deepEqual(doc.personalData.find((p) => p.store === "hr-db").records[0].values, { employeeCode: "E-17" });
  assert.deepEqual(doc.personalData.find((p) => p.store === "notes-db").records[0].values, { noteText: { ...WITHHELD } });
  assert.deepEqual(doc.manifest.withheld, ["notes-db.noteText"]);
  const [ctx] = readerContexts;
  const rowId = s.records("data.export").at(-1).rightsRequestId;
  assert.ok(rowId);
  assert.deepEqual([ctx.actorId, ctx.actorType, ctx.purposeId, ctx.rightsRequestId, ctx.requestId], ["u1", "user", RIGHTS, rowId, "req-1"]);
  const read = s.records("data.read").at(-1);
  assert.deepEqual([read.actorId, read.subjectId, read.purposeId, read.rightsRequestId, read.dataClasses],
    ["u1", "u1", RIGHTS, rowId, ["employment.record"]]);
});

test("T06 sealed values inside a JSON column (18's pending changes) are withheld too", async () => {
  const sealed = "v1:Q0lQSEVSVEVYVF9GUk9NXzE4X3NlYWxfZnVuY3Rpb24";
  const changes = JSON.stringify([{ field: "email", value: sealed, keyId: "k1" }]);
  const s = setup({ readers: { "notes-db": async () => [{ data: { noteText: changes } }] } });
  const doc = json(await s.exporter.exportMine(me()));
  assert.ok(!JSON.stringify(doc).includes(sealed));
  assert.deepEqual(JSON.parse(doc.personalData.find((p) => p.store === "notes-db").records[0].values.noteText),
    [{ field: "email", value: { ...WITHHELD }, keyId: "k1" }]);
  assert.deepEqual(doc.manifest.withheld, ["notes-db.noteText"]);
});

test("T06 secret names are matched on whole words of the column, also inside JSON values; ordinary fields pass", async () => {
  assert.deepEqual(exportableFields(["sessions.created_at", "sessions.language", "passport_number", "hashtag", "sessions.token", "session_id",
    "users.password_hash", "apiKey", "refreshToken", "otp_code", "users.mfa_secret", "authCookie"]),
  ["sessions.created_at", "sessions.language", "passport_number", "hashtag"]);
  const blob = { name: "Asha", password_hash: "$2b$12$x", nested: [{ apiKey: "k-1", city: "Pune" }] };
  const s = setup({ readers: { "notes-db": async () => [{ data: { noteText: blob } }, { data: { noteText: JSON.stringify(blob) } }, { data: { noteText: "{ not json" } }] } });
  const notes = json(await s.exporter.exportMine(me())).personalData.find((p) => p.store === "notes-db").records.map((r) => r.values.noteText);
  const clean = JSON.stringify({ name: "Asha", nested: [{ city: "Pune" }] });
  assert.deepEqual(notes, [clean, clean, "{ not json"]);
});

test("T05 multiTableReader reads a many-table store by table.column, skips tables not keyed by person, and refuses an unmapped table", async () => {
  const calls = [];
  const read = multiTableReader({
    tables: { users: "id", orders: "user_id", notice_versions: null },
    select: async (table, columns, subjectColumn, subjectId) => { calls.push([table, columns, subjectColumn, subjectId]);
      return table === "users" ? [{ name: "Asha", email: "a@x.in", extra: "not asked" }] : [{ total: 499 }, { total: 120 }]; },
    status: (table) => (table === "orders" ? "retained" : "active"),
  });
  assert.deepEqual(await read("u1", ["users.name", "users.email", "orders.total", "notice_versions.text"]), [
    { status: "active", data: { "users.name": "Asha", "users.email": "a@x.in" } },
    { status: "retained", data: { "orders.total": 499 } }, { status: "retained", data: { "orders.total": 120 } }]);
  assert.deepEqual(calls, [["users", ["name", "email"], "id", "u1"], ["orders", ["total"], "user_id", "u1"]]);
  await assert.rejects(read("u1", ["payments.amount"]), (e) => e.code === "table_unmapped");
  assert.throws(() => multiTableReader({ tables: { "users; drop": "id" }, select: async () => [] }), /plain table/);
});
