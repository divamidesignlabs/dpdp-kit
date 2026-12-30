// Control 28 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/masking/masking.test.mjs
// Wired with the REAL registers (27), audit recorder (13, default options) and guard (07).
// Host-tested: T01 (refresh scripts restore no raw production snapshot into a non-prod account), T02's run location
// (the masking job runs in the production account), T06's join tests and form validators on the host's schema,
// T08's five opened files, T09's comparison of the real key ids, T10's password-reset mail landing in the sink,
// T12's weekly schedule (latest piiScanner run within a week).

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { createAuthorizationGuard, createMemoryRoleStore, loadCatalogue } from "../access/access.mjs";
import { loadRegisters } from "../registers/registers.mjs";
import {
  APPROVE_PERMISSION, DEFAULT_SYNTHETIC, MASK_RULES, MaskingError, RECORD_PERMISSION, checkMaskingPlan, createMasker,
  createMemoryAdapter, createNonProdGuard, createRefreshLog, keyFingerprint, PRESERVED_IDS, runRefresh, sampleRows, scanRows, scanText,
  toHttp, verhoeffValid,
} from "./masking.mjs";

const SEC = "security-monitoring";
const STORE = "postgres-main";
const row = (cls, fields, purposeIds = ["account"]) => ({
  class: cls, principal: "customer", child: false, collectedAt: "signup form", services: ["api"],
  store: { name: STORE, country: "IN", region: "ap-south-1", encrypted: true }, fields,
  purposeIds, retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/db/schema.ts",
});
const CLASSES = {
  "identity.name": ["users.full_name"],
  "contact.email": ["users.email", "orders.contact_email"],
  "contact.phone": ["users.phone"],
  "identity.dob": ["users.dob"],
  "contact.address": ["users.pincode"],
  "identity.govid": ["users.gov_id"],
  "account.id": ["users.customer_ref", "orders.customer_ref"],
  "support.text": ["tickets.body"],
  "documents.file": ["documents.storage_key"],
};
const registerFiles = () => ({
  dataInventory: Object.entries(CLASSES).map(([cls, fields]) => row(cls, fields, cls === "account.id" ? ["account", SEC] : ["account"])),
  purposeRegister: [
    { id: "account", description: "Run the account", ground: "s.7(a)", kind: "service", dataClasses: Object.keys(CLASSES),
      recipients: [], exemption: null, owner: "product owner" },
    { id: SEC, description: "Security monitoring", ground: "s.7(a)", kind: "legal", dataClasses: ["account.id"],
      recipients: [], exemption: null, owner: "security lead" },
  ],
  recipientRegister: [],
});
const PLAN = () => ({
  version: "mask-3",
  stores: {
    [STORE]: {
      "users.id": "keep", "users.full_name": "name", "users.email": "email", "users.phone": "phone", "users.dob": "birthDate",
      "users.pincode": "pincode", "users.gov_id": "null", "users.customer_ref": "token", "users.plan": "keep",
      "orders.id": "keep", "orders.contact_email": "email", "orders.customer_ref": "token", "orders.total": "keep",
      "tickets.id": "keep", "tickets.body": "text", "documents.id": "keep", "documents.storage_key": "file",
    },
  },
});

// A 12-digit number that passes Verhoeff, as every issued Aadhaar number does (generated, not a real one).
const aadhaarLike = (base = "23456789012") => { for (let d = 0; d < 10; d++) if (verhoeffValid(base + d)) return base + d; throw new Error("none"); };
const realUsers = () => [
  { id: 1, full_name: "Asha Rao", email: "Asha.Rao@gmail.com", phone: "+91 98765 43210", dob: "1990-05-17", pincode: "560034",
    gov_id: aadhaarLike(), customer_ref: "C-1001", plan: "gold" },
  { id: 2, full_name: "Ravi Kumar", email: "ravi@yahoo.co.in", phone: "9123456780", dob: new Date("1985-11-02T00:00:00Z"),
    pincode: "110 001", gov_id: "ABCPK1234F", customer_ref: "C-1002", plan: "basic" },
];
const rejectsWith = (p, status, code) => assert.rejects(p, (e) => e.status === status && (!code || e.code === code));
const throwsWith = (fn, status, code) => assert.throws(fn, (e) => e instanceof MaskingError && e.status === status && e.code === code);

function setup({ sharedConnection = false } = {}) {
  const alerts = [];
  const clockSource = { now: () => new Date("2026-12-29T10:00:00.000Z") };
  const alertSink = { raise: async (name, details) => { alerts.push({ name, ...details }); } };
  const registers = loadRegisters(registerFiles());
  const auditAdapter = createAuditAdapter();
  const auditRecorder = createAuditRecorder({ adapter: auditAdapter, clockSource, alertSink });          // defaults
  const adapter = createMemoryAdapter();
  const base = createMemoryRoleStore({ actors: { ops1: "staff", owner1: "staff", dev1: "staff", job1: "service" },
    assignments: [["ops1", "refresh-operator"], ["job1", "refresh-operator"], ["owner1", "data-owner"]] });
  // sharedConnection: the role store reads through the app's one database connection (the refresh adapter's queue)
  const roleStore = sharedConnection ? { ...base, rolesFor: async (id, tx) => { await adapter.list(); return base.rolesFor(id, tx); } } : base;
  const authorizationGuard = createAuthorizationGuard({
    catalogue: loadCatalogue({ version: "1", permissions: { [RECORD_PERMISSION]: { event: null }, [APPROVE_PERMISSION]: { event: null } },
      roles: { "refresh-operator": { permissions: [RECORD_PERMISSION] }, "data-owner": { permissions: [APPROVE_PERMISSION] } } }),
    roleStore, auditRecorder, alertSink, clockSource, securityPurposeId: SEC, purposeRegister: registers.purposeRegister,
  });
  const refreshLog = createRefreshLog({ adapter, auditRecorder, authorizationGuard, alertSink, clockSource }, { purposeId: SEC });
  const records = (type) => auditAdapter.records().filter((r) => !type || r.eventType === type);
  return { alerts, registers, auditAdapter, adapter, refreshLog, records, clockSource, alertSink };
}
const entry = (over = {}) => ({
  environment: "preprod", sourceSnapshot: "snap-2026-12-28", maskingVersion: "mask-3", approverId: "owner1",
  maskedAt: "2026-12-29T08:00:00.000Z", unmaskedDeletedAt: "2026-12-29T08:05:00.000Z",
  tables: { users: { rows: 1200, sampled: 20, sampleHits: 0 }, tickets: { rows: 7, sampled: 7, sampleHits: 0 } },
  scan: { at: "2026-12-29T09:00:00.000Z", hits: 0, tickets: [] }, ...over,
});
const guardOptions = {
  productionMarkers: ["db.prod.example.in", "api.razorpay.com", "prod-uploads", ".prod.internal"],
  productionKeyIds: ["kms-prod-1"],
};

// ---- Masking ----------------------------------------------------------------------------------------------------

test("T03 a masked table sampled per D4 has no real-looking values; the raw table does", () => {
  const { registers } = setup();
  const masker = createMasker(registers, { plan: PLAN() });
  const raw = Array.from({ length: 30 }, (_, i) => ({ ...realUsers()[i % 2], id: i + 1, customer_ref: `C-${i}` }));
  const many = Array.from({ length: 2000 }, (_, i) => masker.maskRow(STORE, { id: i, full_name: `P${i}`, email: `p${i}@gmail.com`,
    customer_ref: `C-${i}` }, { table: "users" }));
  assert.deepEqual(scanRows(many), [], "masked values never hold digit runs the scanner flags");
  const masked = raw.map((r) => masker.maskRow(STORE, r, { table: "users" }));
  const sample = sampleRows(masked);
  assert.equal(sample.length, 20);
  assert.equal(new Set(sample.map((r) => r.id)).size, 20, "without replacement");
  assert.deepEqual(scanRows(sample), []);
  assert.deepEqual([...new Set(scanRows(sampleRows(raw)).map((h) => h.kind))].sort(), ["aadhaar", "email", "mobile", "pan"]);
  assert.equal(sampleRows(raw.slice(0, 5)).length, 5, "a small table is sampled whole");
  assert.deepEqual(masker.counts(), { [`${STORE}.users`]: 2030 });
  masker.close();
});

test("T04 every dataInventory field needs a masking rule; keep is refused for personal fields; unplanned columns are refused", () => {
  const { registers } = setup();
  assert.deepEqual(checkMaskingPlan(PLAN(), registers.dataInventory), { ok: true, problems: [] });
  const plan = PLAN();
  delete plan.stores[STORE]["orders.contact_email"];
  plan.stores[STORE]["users.gov_id"] = "keep";
  plan.stores[STORE]["users.phone"] = "md5";
  const { ok, problems } = checkMaskingPlan(plan, registers.dataInventory);
  assert.equal(ok, false);
  assert.deepEqual(problems, [
    `${STORE}.users.phone: unknown rule "md5"`,
    `${STORE}.orders.contact_email: personal field (contact.email) has no masking rule`,
    `${STORE}.users.gov_id: personal field (identity.govid) cannot be kept without nonPersonal and a reason`,
  ]);
  assert.ok(checkMaskingPlan({ stores: PLAN().stores }, registers.dataInventory).problems.some((p) => p.startsWith("plan.version")));
  throwsWith(() => createMasker(registers, { plan }), 500, "masking_plan_incomplete");
  const masker = createMasker(registers, { plan: PLAN() });
  const err = (() => { try { masker.maskRow(STORE, { ...realUsers()[0], nickname: "Ash" }, { table: "users" }); } catch (e) { return e; } })();
  assert.deepEqual([err.status, err.code, err.problems], [422, "unplanned_column", [`${STORE}.users.nickname`]]);
  assert.ok(!JSON.stringify(toHttp(err)).includes("Asha"), "no value in the error");
  throwsWith(() => masker.maskRow("mongo-logs", { a: 1 }), 422, "unplanned_store");
  assert.deepEqual(masker.counts(), {}, "nothing counted for refused rows");
});

// A host whose inventory lists every column, ids, statuses and timestamps included (27 T01), as the demo app's does.
const FULL = "app-db";
const fullRegisters = () => {
  const r = (cls, fields) => ({ ...row(cls, fields), store: { name: FULL, country: "IN", region: "ap-south-1", encrypted: true } });
  const classes = { "account.id": ["users.id", "orders.user_id"], "contact.email": ["users.email"], "account.state": ["users.status"],
    "account.times": ["users.created_at", "orders.placed_at"], "order.ref": ["orders.id"] };
  return loadRegisters({ dataInventory: Object.entries(classes).map(([c, f]) => r(c, f)), recipientRegister: [], purposeRegister: [{ id: "account",
    description: "Run the account", ground: "s.7(a)", kind: "service", dataClasses: Object.keys(classes), recipients: [], exemption: null, owner: "po" }] });
};
const FULL_PLAN = () => ({ version: "mask-4", stores: { [FULL]: {
  "users.id": "id", "users.email": "email", "users.status": { rule: "keep", nonPersonal: "account state enum: active or closed" },
  "users.created_at": "shift", "orders.id": "id", "orders.user_id": "id", "orders.placed_at": "shift", "orders.total": "keep" } } });
const SCHEMA = `
  CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE CHECK (email LIKE '%@%'),
    status TEXT NOT NULL CHECK (status IN ('active', 'closed')), created_at TEXT NOT NULL CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T*Z'));
  CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), placed_at TEXT NOT NULL CHECK (placed_at GLOB '[0-9]*-[0-9]*-[0-9]*'),
    total INTEGER NOT NULL CHECK (total >= 0));`;
const sqlite = await import("node:sqlite").catch(() => null);

test("T04 keep on an inventory field needs the plan's nonPersonal reason, and a kept value that looks personal stops the run", () => {
  const registers = fullRegisters();
  assert.deepEqual(checkMaskingPlan(FULL_PLAN(), registers.dataInventory), { ok: true, problems: [] });
  const bare = FULL_PLAN();
  bare.stores[FULL]["users.status"] = "keep";
  bare.stores[FULL]["orders.placed_at"] = { rule: "shift", nonPersonal: "x" };
  assert.deepEqual(checkMaskingPlan(bare, registers.dataInventory).problems, [
    `${FULL}.orders.placed_at: unknown rule (an object is { rule: "keep", nonPersonal }, { rule: "id", preserve }, { rule: "constant", value } or { rule: "json", keys }, with valid values)`,
    `${FULL}.users.status: personal field (account.state) cannot be kept without nonPersonal and a reason`,
  ]);
  assert.equal(checkMaskingPlan({ version: "v", stores: { [FULL]: { ...FULL_PLAN().stores[FULL], "users.status": { rule: "keep", nonPersonal: " " } } } },
    registers.dataInventory).ok, false);
  const m = createMasker(registers, { plan: FULL_PLAN() });
  assert.equal(m.maskRow(FULL, { status: "active" }, { table: "users" }).status, "active");
  const err = (() => { try { m.maskRow(FULL, { status: "asha@gmail.com" }, { table: "users" }); } catch (e) { return e; } })();
  assert.deepEqual([err.status, err.code, err.problems], [422, "kept_value_looks_personal", [`${FULL}.users.status`]]);
  assert.ok(!JSON.stringify(toHttp(err)).includes("asha"));
});

test("T06 id keeps integer keys integers and joins across tables; shift moves every timestamp by the same run offset", () => {
  const m = createMasker(fullRegisters(), { plan: FULL_PLAN() });
  const u = m.maskRow(FULL, { id: 7, email: "a@b.in", status: "active", created_at: "2026-03-01T09:30:00.123Z" }, { table: "users" });
  const o = m.maskRow(FULL, { id: 70, user_id: 7, placed_at: "2026-03-03 18:00:00", total: 499 }, { table: "orders" });
  assert.ok(Number.isSafeInteger(u.id) && u.id !== 7 && u.id > 0);
  assert.equal(o.user_id, u.id, "the foreign key still matches");
  assert.notEqual(o.id, u.id);
  assert.match(u.created_at, /^\d{4}-\d{2}-\d{2}T09:30:00\.123Z$/);
  assert.match(o.placed_at, /^\d{4}-\d{2}-\d{2} 18:00:00$/);
  const days = (Date.parse("2026-03-01T09:30:00.123Z") - Date.parse(u.created_at)) / 86_400_000;
  assert.ok(Number.isInteger(days) && days >= 30 && days <= 395, String(days));
  assert.equal(Date.parse(`${o.placed_at.replace(" ", "T")}Z`) - Date.parse(u.created_at),
    Date.parse("2026-03-03T18:00:00Z") - Date.parse("2026-03-01T09:30:00.123Z"), "intervals between rows kept");
  assert.equal(m.maskRow(FULL, { user_id: "7" }, { table: "orders" }).user_id, String(u.id), "a digit string stays digits and joins");
  assert.equal(m.maskRow(FULL, { placed_at: "1 March" }, { table: "orders" }).placed_at, null, "unreadable: dropped, never kept");
  const other = createMasker(fullRegisters(), { plan: FULL_PLAN() }).maskRow(FULL, { id: 7 }, { table: "users" });
  assert.notEqual(other.id, u.id, "keyed per run");
});

test("T06 masked rows load back into the original SQLite schema with its constraints, and joins still match", { skip: !sqlite && "node:sqlite not available" }, () => {
  const src = new sqlite.DatabaseSync(":memory:");
  src.exec(`PRAGMA foreign_keys = ON; ${SCHEMA}`);
  const users = [[1, "asha@gmail.com", "active", "2026-01-10T10:00:00Z"], [2, "ravi@yahoo.co.in", "closed", "2026-02-11T11:00:00Z"]];
  const orders = [[10, 1, "2026-01-12", 100], [11, 1, "2026-01-15", 250], [12, 2, "2026-02-20", 75]];
  for (const u of users) src.prepare("INSERT INTO users VALUES (?, ?, ?, ?)").run(...u);
  for (const o of orders) src.prepare("INSERT INTO orders VALUES (?, ?, ?, ?)").run(...o);
  const m = createMasker(fullRegisters(), { plan: FULL_PLAN() });
  const dst = new sqlite.DatabaseSync(":memory:");
  dst.exec(`PRAGMA foreign_keys = ON; ${SCHEMA}`);
  for (const table of ["users", "orders"]) {
    for (const r of src.prepare(`SELECT * FROM ${table}`).all()) {
      const masked = m.maskRow(FULL, { ...r }, { table });
      const cols = Object.keys(masked);
      dst.prepare(`INSERT INTO ${table} (${cols.join(", ")}) VALUES (${cols.map(() => "?").join(", ")})`).run(...cols.map((c) => masked[c]));
    }
  }
  m.close();
  const join = (db) => db.prepare("SELECT u.status, count(*) AS n, sum(o.total) AS total FROM orders o JOIN users u ON u.id = o.user_id GROUP BY u.status ORDER BY u.status").all()
    .map((r) => ({ ...r }));
  assert.deepEqual(join(dst), join(src));
  assert.equal(dst.prepare("SELECT count(*) AS n FROM users WHERE email LIKE '%@example.test'").get().n, 2);
  assert.equal(scanRows(dst.prepare("SELECT * FROM users").all().map((r) => ({ ...r }))).length, 0);
});

// Columns whose valid values are fixed by the schema: 13's audit actor CHECKs, a sensitive NOT NULL status with a CHECK
// list, and a JSON column under json_valid.
const BOUND_PLAN = (over = {}) => ({ version: "mask-5", stores: { [FULL]: { ...FULL_PLAN().stores[FULL],
  "audit_records.event_id": "keep", "audit_records.actor_id": { rule: "id", preserve: ["rights-desk"] }, "audit_records.actor_type": "keep",
  "users.health": { rule: "constant", value: "none" }, "users.prefs": { rule: "json", keys: ["age"] }, ...over } } });
const AUDIT_SCHEMA = `CREATE TABLE audit_records (event_id TEXT PRIMARY KEY, actor_id TEXT NOT NULL,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('user', 'staff', 'service', 'system')),
  CHECK ((actor_type = 'system') = (actor_id = 'unattributed')), CHECK (actor_id <> 'anonymous' OR actor_type = 'user'));`;
const insertAll = (db, table, rows) => { for (const r of rows) { const cols = Object.keys(r);
  db.prepare(`INSERT INTO ${table} (${cols.join(", ")}) VALUES (${cols.map(() => "?").join(", ")})`).run(...cols.map((c) => r[c])); } };

test("T06 id keeps 13's fixed actor ids (and the plan's preserve list), so a masked audit row still satisfies 13's CHECKs", () => {
  const registers = fullRegisters();
  assert.deepEqual([...PRESERVED_IDS], ["unattributed", "anonymous"]);
  assert.deepEqual(checkMaskingPlan(BOUND_PLAN(), registers.dataInventory), { ok: true, problems: [] });
  for (const preserve of [["42"], ["id_abc"], ["asha@gmail.com"], [""], "unattributed"])   // a masked id could equal it, or it is personal
    assert.equal(checkMaskingPlan(BOUND_PLAN({ "audit_records.actor_id": { rule: "id", preserve } }), registers.dataInventory).ok, false, String(preserve));
  const m = createMasker(registers, { plan: BOUND_PLAN() });
  const rows = [["e1", "unattributed", "system"], ["e2", "anonymous", "user"], ["e3", "rights-desk", "service"], ["e4", "s1", "staff"]]
    .map(([event_id, actor_id, actor_type]) => m.maskRow(FULL, { event_id, actor_id, actor_type }, { table: "audit_records" }));
  assert.deepEqual(rows.slice(0, 3).map((r) => r.actor_id), ["unattributed", "anonymous", "rights-desk"], "fixed ids kept as they are");
  assert.match(rows[3].actor_id, /^id_[a-p]{24}$/, "a person's id is still masked");
  const plain = createMasker(registers, { plan: { ...BOUND_PLAN(), stores: { [FULL]: { ...BOUND_PLAN().stores[FULL], "audit_records.actor_id": "id" } } } });
  assert.equal(plain.maskRow(FULL, { actor_id: "unattributed" }, { table: "audit_records" }).actor_id, "unattributed", "kept by the plain id rule too");
  if (sqlite) {
    const db = new sqlite.DatabaseSync(":memory:");
    db.exec(AUDIT_SCHEMA);
    insertAll(db, "audit_records", rows);                                               // throws on a CHECK violation
    assert.equal(db.prepare("SELECT count(*) AS n FROM audit_records").get().n, 4);
  }
});

test("T06 constant writes one fixed valid value to a sensitive status column, so NOT NULL and its CHECK list hold", () => {
  const registers = fullRegisters();
  for (const e of ["constant", { rule: "constant" }, { rule: "constant", value: null }, { rule: "constant", value: "asha@gmail.com" }, { rule: "constant", value: "none", nonPersonal: "x" }])
    assert.equal(checkMaskingPlan(BOUND_PLAN({ "users.health": e }), registers.dataInventory).ok, false, JSON.stringify(e));
  const m = createMasker(registers, { plan: BOUND_PLAN() });
  const out = ["diabetes", "asthma", "none", null].map((health, i) => m.maskRow(FULL, { id: i + 1, email: `p${i}@gmail.com`, status: "active",
    created_at: "2026-01-10T10:00:00Z", health }, { table: "users" }));
  assert.deepEqual(out.map((r) => r.health), ["none", "none", "none", "none"], "one value for every row: the status says nothing");
  if (sqlite) {
    const db = new sqlite.DatabaseSync(":memory:");
    db.exec(SCHEMA.replace("created_at TEXT NOT NULL", "health TEXT NOT NULL CHECK (health IN ('none', 'diabetes', 'asthma')), created_at TEXT NOT NULL"));
    insertAll(db, "users", out);
    assert.deepEqual(db.prepare("SELECT DISTINCT health FROM users").all().map((r) => r.health), ["none"]);
  }
});

test("T08 json keeps a JSON column valid with its structure, every string replaced; it loads under CHECK (json_valid(...))", { skip: !sqlite && "node:sqlite not available" }, () => {
  const registers = fullRegisters();
  assert.equal(checkMaskingPlan(BOUND_PLAN({ "users.prefs": { rule: "json", keys: [1] } }), registers.dataInventory).ok, false);
  const m = createMasker(registers, { plan: BOUND_PLAN() });
  const prefs = { lang: "hi", alerts: { email: "asha@gmail.com", sms: true }, tags: ["night owl", 3], age: 34, score: null };
  const mask = (value) => m.maskRow(FULL, { prefs: value }, { table: "users" }).prefs;
  const text = mask(JSON.stringify(prefs));
  const P = DEFAULT_SYNTHETIC.textPlaceholder;
  assert.deepEqual(JSON.parse(text), { lang: P, alerts: { email: P, sms: true }, tags: [P, 3], age: P, score: null }, "structure kept, strings and named keys replaced");
  assert.deepEqual(mask(prefs), JSON.parse(text), "a driver's parsed object comes back as an object");
  assert.equal(mask("{not json"), null, "unreadable: dropped, never kept");
  for (const bad of [{ "asha@gmail.com": 1 }, { phone: 9876543210 }]) {
    const err = (() => { try { mask(JSON.stringify(bad)); } catch (e) { return e; } })();
    assert.deepEqual([err?.status, err?.code, err?.problems], [422, "json_value_looks_personal", [`${FULL}.users.prefs`]]);
    assert.ok(!JSON.stringify(toHttp(err)).includes("asha") && !JSON.stringify(toHttp(err)).includes("98765"));
  }
  const db = new sqlite.DatabaseSync(":memory:");
  db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, prefs TEXT NOT NULL CHECK (json_valid(prefs)))");
  insertAll(db, "users", [{ id: 1, prefs: text }, { id: 2, prefs: mask("[]") }]);
  const back = db.prepare("SELECT json_extract(prefs, '$.alerts.sms') AS sms, json_extract(prefs, '$.alerts.email') AS email FROM users WHERE id = 1").get();
  assert.deepEqual({ ...back }, { sms: 1, email: P });
  assert.deepEqual(scanRows(db.prepare("SELECT * FROM users").all().map((r) => ({ ...r }))), []);
});

test("T05 masking is a keyed HMAC with a per-run key: stable within a run, different across runs, no plain hash or base64, key destroyed", () => {
  const { registers } = setup();
  const a = createMasker(registers, { plan: PLAN() });
  const b = createMasker(registers, { plan: PLAN() });
  const u = realUsers()[0];
  const a1 = a.maskRow(STORE, u, { table: "users" });
  assert.deepEqual(a.maskRow(STORE, u, { table: "users" }), a1, "same input, same output within a run");
  const b1 = b.maskRow(STORE, u, { table: "users" });
  for (const f of ["full_name", "email", "phone", "customer_ref"]) assert.notEqual(a1[f], b1[f], `${f} differs across runs`);
  const plain = createHash("sha256").update(u.email.toLowerCase()).digest("hex");
  const plainRule = createHash("sha256").update(`email\0${u.email.toLowerCase()}`).digest("hex");
  const asLetters = (h) => h.replace(/[0-9]/g, (d) => "ghijklmnop"[Number(d)]);
  for (const h of [plain, plainRule]) assert.ok(!a1.email.includes(asLetters(h).slice(0, 16)), "not an unkeyed hash");
  assert.ok(!a1.email.includes(Buffer.from(u.email).toString("base64").slice(0, 8)), "not base64");
  assert.ok(!JSON.stringify(a1).includes("Asha") && !JSON.stringify(a1).includes("43210"));
  assert.deepEqual(Object.keys(a).sort(), ["close", "closed", "counts", "maskRow", "version"], "the key is not exposed");
  a.close();
  assert.equal(a.closed, true);
  throwsWith(() => a.maskRow(STORE, u, { table: "users" }), 500, "masker_closed");
  b.close();
});

test("T06 masked values keep formats and joins: one email or customer ref gives one value in every table", () => {
  const { registers } = setup();
  const m = createMasker(registers, { plan: PLAN() });
  const [u1, u2] = realUsers().map((u) => m.maskRow(STORE, u, { table: "users" }));
  const order = m.maskRow(STORE, { id: 9, contact_email: "  ASHA.RAO@GMAIL.COM ", customer_ref: "C-1001", total: 499 }, { table: "orders" });
  assert.equal(order.contact_email, u1.email, "email normalised and joined across tables");
  assert.equal(order.customer_ref, u1.customer_ref, "the key column still joins");
  assert.deepEqual([order.id, order.total, u1.id, u1.plan], [9, 499, 1, "gold"], "non-personal columns kept");
  for (const u of [u1, u2]) {
    assert.match(u.email, /^u[a-p]{16}@example\.test$/);
    assert.match(u.phone, /^99999\d{5}$/);
    assert.match(u.phone, /^[6-9]\d{9}$/, "a valid Indian mobile format");
    assert.match(u.full_name, /^User [a-p]{8}$/);
    assert.equal(u.gov_id, null);
  }
  assert.equal(m.maskRow(STORE, { id: 3, phone: "09876543210" }, { table: "users" }).phone, u1.phone, "+91, 0 and spaces give one value");
  assert.deepEqual(m.maskRow(STORE, { id: 4, email: null, phone: undefined }, { table: "users" }), { id: 4, email: null, phone: null });
  const custom = createMasker(registers, { plan: PLAN(), emailDomain: "qa.example.com", phonePrefix: "9000" });
  assert.match(custom.maskRow(STORE, { email: "a@b.in", phone: "9876543210" }, { table: "users" }).phone, /^9000\d{6}$/);
  assert.throws(() => createMasker(registers, { plan: PLAN(), phonePrefix: "12" }), /phonePrefix/);
});

test("T07 birth dates become the year and pin codes the district; unreadable values are dropped, never kept", () => {
  const { registers } = setup();
  const m = createMasker(registers, { plan: PLAN() });
  const [u1, u2] = realUsers().map((u) => m.maskRow(STORE, u, { table: "users" }));
  assert.deepEqual([u1.dob, u1.pincode], ["1990-01-01", "560000"]);
  assert.deepEqual([u2.dob, u2.pincode], ["1985-01-01", "110000"]);
  const odd = m.maskRow(STORE, { dob: "17/05/1990", pincode: "5600" }, { table: "users" });
  assert.deepEqual(odd, { dob: null, pincode: null });
});

test("T08 free text and uploaded files are replaced by placeholders, whatever they held", () => {
  const { registers } = setup();
  const m = createMasker(registers, { plan: PLAN() });
  const t = m.maskRow(STORE, { id: 1, body: "Call me on 9876543210, Asha" }, { table: "tickets" });
  const d = m.maskRow(STORE, { id: 1, storage_key: "uploads/u1/aadhaar-front.jpg" }, { table: "documents" });
  assert.deepEqual([t.body, d.storage_key], [DEFAULT_SYNTHETIC.textPlaceholder, DEFAULT_SYNTHETIC.filePlaceholder]);
  const c = createMasker(registers, { plan: PLAN(), textPlaceholder: "[redacted]", filePlaceholder: "placeholders/blank.png" });
  assert.deepEqual(c.maskRow(STORE, { body: "x" }, { table: "tickets" }), { body: "[redacted]" });
  assert.deepEqual(c.maskRow(STORE, { storage_key: "y" }, { table: "documents" }), { storage_key: "placeholders/blank.png" });
});

// ---- Start-up guard ---------------------------------------------------------------------------------------------

test("T09 a production key loaded under a non-prod name is caught by its fingerprint; a same-named non-prod key passes", async () => {
  const { clockSource, alertSink } = setup();
  const prodMaterial = "ab".repeat(32);
  const g = createNonProdGuard({ clockSource, alertSink }, { ...guardOptions, productionKeyFingerprints: [keyFingerprint(prodMaterial)] });
  const err = await g.check({ environment: "qa", outbound: "sink", keyIds: { fieldEncryption: "field-key" },
    keyFingerprints: { fieldEncryption: keyFingerprint(Buffer.from(prodMaterial, "hex")) } }).catch((e) => e);
  assert.deepEqual([err.code, err.problems], ["nonprod_unsafe", ["keyFingerprints.fieldEncryption: production key material"]]);
  const ok = await g.check({ environment: "qa", outbound: "sink", keyIds: { fieldEncryption: "field-key" },
    keyFingerprints: { fieldEncryption: keyFingerprint("cd".repeat(32)) } });
  assert.equal(ok.treatAsProduction, false);
  assert.match(keyFingerprint(prodMaterial), /^kfp1:[A-Za-z0-9_-]{22}$/);
  assert.ok(!keyFingerprint(prodMaterial).includes(prodMaterial.slice(0, 8)));
  assert.throws(() => createNonProdGuard({ clockSource, alertSink }, { ...guardOptions, productionKeyFingerprints: [prodMaterial] }), /never key material/);
});

test("T09 a non-production deployment holding a production key id refuses to start", async () => {
  const { clockSource, alertSink, alerts } = setup();
  const g = createNonProdGuard({ clockSource, alertSink }, guardOptions);
  const err = await g.check({ environment: "qa", outbound: "sink", keyIds: { fieldEncryption: "kms-prod-1" } }).catch((e) => e);
  assert.deepEqual([err.status, err.code, err.problems], [500, "nonprod_unsafe", ["keyIds.fieldEncryption: production key"]]);
  assert.equal(alerts.at(-1).name, "nonprod-unsafe-start");
  assert.deepEqual(await g.check({ environment: "qa", outbound: "sink", keyIds: { fieldEncryption: "kms-qa-1" } }),
    { environment: "qa", treatAsProduction: false, exception: null });
});

test("T10 live vendor endpoints and live outbound mail refuse a non-prod start; mail goes only to the allow-list", async () => {
  const { clockSource, alertSink } = setup();
  const g = createNonProdGuard({ clockSource, alertSink }, { ...guardOptions, allowedRecipients: { addresses: ["qa-lead@company.in"] } });
  const err = await g.check({ environment: "dev", outbound: "live", endpoints: { payments: "https://api.razorpay.com/v1" } }).catch((e) => e);
  assert.deepEqual(err.problems, ["endpoints.payments: names production", "outbound: must be sink or allowList"]);
  await g.check({ environment: "dev", outbound: "allowList", endpoints: { payments: "https://sandbox.api.razorpay.com.test/v1" } });
  await rejectsWith(g.check({ environment: "dev", endpoints: {} }), 500, "nonprod_unsafe");
  assert.equal(g.allowsRecipient("Tester+1@Example.Test"), true);
  assert.equal(g.allowsRecipient("qa-lead@company.in"), true);
  assert.equal(g.allowsRecipient("asha.rao@gmail.com"), false);
  assert.equal(g.allowsRecipient("x@example.test.attacker.com"), false);
  assert.equal(g.allowsRecipient("not-an-address"), false);
});

test("T14 an environment under a live D3 exception is treated as production; an expired one refuses to start", async () => {
  const { clockSource, alertSink, alerts } = setup();
  const exceptions = [{ environment: "uat", owner: "head of delivery", endsOn: "2027-01-31", reason: "client acceptance on live data" },
    { environment: "demo", owner: "sales lead", endsOn: "2026-12-01", reason: "pilot" }];
  const g = createNonProdGuard({ clockSource, alertSink }, { ...guardOptions, exceptions });
  const uat = await g.check({ environment: "uat", endpoints: { db: "postgres://db.prod.example.in/app" } });
  assert.deepEqual([uat.treatAsProduction, uat.exception?.owner], [true, "head of delivery"]);
  assert.deepEqual(alerts.at(-1), { name: "nonprod-real-data-exception", environment: "uat", owner: "head of delivery", endsOn: "2027-01-31" });
  const err = await g.check({ environment: "demo", outbound: "sink", endpoints: {} }).catch((e) => e);
  assert.deepEqual([err.code, err.problems], ["nonprod_unsafe", ["exception for demo ended on 2026-12-01"]]);
  assert.throws(() => createNonProdGuard({ clockSource, alertSink }, { ...guardOptions, exceptions: [{ environment: "uat", owner: "x" }] }), /endsOn/);
});

test("T15 a non-prod deployment connected to a production database refuses to start, naming the setting, never its value", async () => {
  const { clockSource, alertSink, alerts } = setup();
  const g = createNonProdGuard({ clockSource, alertSink }, guardOptions);
  const runtime = { environment: "qa", outbound: "sink", endpoints: {
    db: "postgres://app:S3cretPass@DB.PROD.EXAMPLE.IN:5432/app", cache: "redis://cache.prod.internal:6379", uploads: "s3://prod-uploads/x",
    near1: "postgres://db.prod.example.in.qa.local/app", near2: "postgres://mydb.prod.example.in/app", ok: "postgres://db.qa.example.in/app" } };
  const err = await g.check(runtime).catch((e) => e);
  assert.deepEqual(err.problems, ["endpoints.db: names production", "endpoints.cache: names production", "endpoints.uploads: names production"]);
  const shown = JSON.stringify([toHttp(err), alerts]);
  assert.ok(!shown.includes("S3cretPass") && !shown.includes("postgres://"), "no connection string in errors or alerts");
  assert.deepEqual(await g.check({ environment: "production", endpoints: runtime.endpoints }), { environment: "production", treatAsProduction: true, exception: null });
  await rejectsWith(g.check({}), 500, "nonprod_unsafe");
  assert.throws(() => createNonProdGuard({ clockSource, alertSink }, {}), /productionMarkers/);
});

// ---- Scanner ------------------------------------------------------------------------------------------------------

test("T11 the fixture scan finds real email domains, mobiles, Aadhaar-like and PAN numbers, and passes synthetic ones", () => {
  const id = aadhaarLike("87654321098");
  const fixture = [
    'export const users = [{ email: "asha.rao@gmail.com", phone: "98765 43210" },',
    `  { phone: "+91-9123456780", aadhaar: "${id.slice(0, 4)} ${id.slice(4, 8)} ${id.slice(8)}", pan: "ABCPK1234F" }];`,
    '// synthetic: u0a1b2c3d4e5f6a7b@example.test qa@staging.example.com x@host.invalid 9999912345 order 234567890123',
  ].join("\n");
  const hits = scanText(fixture);
  assert.deepEqual(hits.map((h) => [h.kind, h.line]), [["email", 1], ["mobile", 1], ["mobile", 2], ["aadhaar", 2], ["pan", 2]]);
  assert.ok(!JSON.stringify(hits).includes("98765") && !JSON.stringify(hits).includes("gmail"), "hits carry no values");
  assert.equal(verhoeffValid("234567890123"), false, "the order number is not Aadhaar-shaped");
  assert.deepEqual(scanText("staff@company.in", { allowedEmailDomains: ["company.in"] }), []);
  assert.deepEqual(scanRows([{ note: "mail asha@gmail.com", n: 5, o: { email: "x@gmail.com" } }]), [{ kind: "email", row: 0, column: "note" }]);
});

// ---- Refresh record ---------------------------------------------------------------------------------------------

test("T02 a refresh record without the unmasked-copy deletion time, or with it before masking finished, is refused", async () => {
  const a = setup();
  for (const bad of [entry({ unmaskedDeletedAt: undefined }), entry({ unmaskedDeletedAt: "2026-12-29T07:59:59.000Z" })]) {
    const err = await a.refreshLog.record("ops1", bad).catch((e) => e);
    assert.equal(err.code, "refresh_record_incomplete");
    assert.ok(err.problems.some((p) => p.startsWith("unmaskedDeletedAt")));
  }
  assert.deepEqual(await a.refreshLog.list(), []);
});

test("T12 scan hits need a ticket each; a refresh with no scan result is refused", async () => {
  const a = setup();
  await rejectsWith(a.refreshLog.record("ops1", entry({ scan: { at: "2026-12-29T09:00:00.000Z", hits: 2, tickets: ["SEC-1"] } })), 400);
  await rejectsWith(a.refreshLog.record("ops1", entry({ scan: undefined })), 400);
  const r = await a.refreshLog.record("ops1", entry({ scan: { at: "2026-12-29T09:00:00.000Z", hits: 2, tickets: ["SEC-1", "SEC-2"] } }));
  assert.deepEqual(r.scan.tickets, ["SEC-1", "SEC-2"]);
});

/** A refresh job's storage: masked rows land in staging; only publish moves them to the target. */
function refreshJob(a, rawTables) {
  const staging = new Map();
  const target = new Map();
  const calls = [];
  const masker = createMasker(a.registers, { plan: PLAN() });
  const steps = {
    alertSink: a.alertSink, clockSource: a.clockSource,
    mask: async () => {
      calls.push("mask");
      try {
        for (const [table, rows] of Object.entries(rawTables)) staging.set(table, rows.map((r) => masker.maskRow(STORE, r, { table })));
      } finally { masker.close(); }
      return { location: "staging/run-1", tables: Object.fromEntries([...staging].map(([t, rows]) => [t, rows.length])) };
    },
    sample: async (staged, table, size) => { calls.push(`sample:${table}`); assert.equal(staged.location, "staging/run-1"); return sampleRows(staging.get(table), size); },
    publish: async () => { calls.push("publish"); for (const [t, rows] of staging) target.set(t, rows); staging.clear(); },
    discard: async () => { calls.push("discard"); staging.clear(); },
  };
  return { steps, staging, target, calls };
}

test("T12 a refresh publishes only after a clean scan of the staged output; a planted real value publishes nothing and removes staging", async () => {
  const a = setup();
  const users = Array.from({ length: 30 }, (_, i) => ({ id: i + 1, full_name: `P${i}`, email: `p${i}@gmail.com`, customer_ref: `C-${i}` }));
  const clean = refreshJob(a, { users });
  const ok = await runRefresh(clean.steps);
  assert.equal(ok.published, true);
  assert.deepEqual(clean.calls, ["mask", "sample:users", "publish"]);
  assert.deepEqual(ok.tables, { users: { rows: 30, sampled: 20, sampleHits: 0 } });
  assert.equal(clean.target.get("users").length, 30);
  const rec = await a.refreshLog.record("ops1", entry({ tables: ok.tables, scan: { ...ok.scan, tickets: [] } }));   // feeds the record
  assert.deepEqual(rec.tables, ok.tables);

  // A plan that keeps a column it should mask (or a masker bug): the staged rows hold a real-looking value.
  const leaky = refreshJob(a, { users: users.slice(0, 5) });
  const realMobile = "98" + "76543210";
  leaky.steps.mask = async () => {
    leaky.calls.push("mask");
    leaky.staging.set("users", users.slice(0, 5).map((r, i) => ({ id: i, email: i === 3 ? `asha.${realMobile}@gmail.com` : "u@example.test" })));
    return { location: "staging/run-1", tables: { users: 5 } };
  };
  const failed = await runRefresh(leaky.steps);
  assert.equal(failed.published, false);
  assert.deepEqual(leaky.calls, ["mask", "sample:users", "discard"]);
  assert.equal(leaky.target.size, 0, "nothing published");
  assert.equal(leaky.staging.size, 0, "staging removed");
  assert.deepEqual(failed.problems, ["users: real_looking_values"]);
  const alert = a.alerts.find((x) => x.name === "nonprod-refresh-scan-failed");
  assert.deepEqual([alert.reason, alert.tables, alert.kinds], ["scan_hits", ["users"], ["email", "mobile"]]);
  assert.doesNotMatch(JSON.stringify(a.alerts), /asha|76543210/, "no value in the alert");
  await rejectsWith(a.refreshLog.record("ops1", entry({ tables: failed.tables })), 400);            // and no record either

  // An undersampled table and a scan that throws stop it the same way.
  const short = refreshJob(a, { users });
  short.steps.sample = async (_s, table, size) => { short.calls.push(`sample:${table}`); return short.staging.get(table).slice(0, size - 5); };
  assert.equal((await runRefresh(short.steps)).published, false);
  assert.deepEqual([short.calls.at(-1), short.staging.size, short.target.size], ["discard", 0, 0]);
  const broken = refreshJob(a, { users });
  await assert.rejects(runRefresh({ ...broken.steps, scan: () => { throw new Error("scanner down"); } }), /scanner down/);
  assert.deepEqual([broken.calls.at(-1), broken.staging.size, broken.target.size], ["discard", 0, 0]);
});

test("T12 postLoad (13's and 16's triggers) runs once after publish, never on a discarded refresh; its failure is alerted", async () => {
  const a = setup();
  const users = Array.from({ length: 5 }, (_, i) => ({ id: i + 1, full_name: `P${i}`, email: `p${i}@gmail.com`, customer_ref: `C-${i}` }));
  const job = refreshJob(a, { users });
  const outbox = [];
  let triggers = false;
  job.steps.publish = async () => { job.calls.push("publish"); for (const [t, rows] of job.staging) { job.target.set(t, rows); if (triggers) outbox.push(...rows); } };
  const ok = await runRefresh({ ...job.steps, postLoad: async (staged) => { job.calls.push(`postLoad:${staged.location}`); triggers = true; } });
  assert.equal(ok.published, true);
  assert.deepEqual(job.calls, ["mask", "sample:users", "publish", "postLoad:staging/run-1"]);
  assert.equal(outbox.length, 0);                                            // the load ran before the outbox trigger existed
  const leaky = refreshJob(a, { users });
  leaky.steps.mask = async () => { leaky.staging.set("users", [{ id: 1, email: "asha.9876543210@gmail.com" }]); return { location: "staging/run-1", tables: { users: 1 } }; };
  let ran = false;
  assert.equal((await runRefresh({ ...leaky.steps, postLoad: () => { ran = true; } })).published, false);
  assert.equal(ran, false);
  const broken = refreshJob(a, { users });
  await assert.rejects(runRefresh({ ...broken.steps, postLoad: () => { throw new Error("trigger DDL failed"); } }), /trigger DDL failed/);
  assert.deepEqual(a.alerts.filter((x) => x.name === "nonprod-refresh-postload-failed").map((x) => x.tables), [["users"]]);
  await assert.rejects(runRefresh({ ...broken.steps, postLoad: "x" }), /postLoad must be a function/);
});

test("T13 a complete refresh record is stored with its data.create audit record; approver, sample and permission are enforced", async () => {
  const a = setup();
  const r = await a.refreshLog.record({ id: "ops1", type: "staff" }, { ...entry(), id: "client-id", doneBy: "owner1", at: "1999-01-01T00:00:00.000Z" },
    { requestId: "req-1", sourceAddress: "203.0.113.9" });
  assert.notEqual(r.id, "client-id");
  assert.deepEqual([r.doneBy, r.at, r.approverId, r.maskingVersion], ["ops1", "2026-12-29T10:00:00.000Z", "owner1", "mask-3"]);
  const [ev] = a.records("data.create");
  assert.deepEqual([ev.actorId, ev.actorType, ev.resourceType, ev.resourceId, ev.purposeId, ev.requestId, ev.outcome],
    ["ops1", "staff", "nonprod-refresh", r.id, SEC, "req-1", "success"]);
  const problems = async (actor, e) => (await a.refreshLog.record(actor, e).catch((x) => x)).problems;
  assert.deepEqual(await problems("ops1", entry({ approverId: "ops1" })), ["approverId: the person who ran the refresh cannot approve it"]);
  assert.deepEqual(await problems("ops1", entry({ approverId: "dev1" })), ["approverId: not a data owner who may approve (D2)"]);
  assert.deepEqual(await problems("ops1", entry({ tables: { users: { rows: 500, sampled: 5, sampleHits: 1 } } })),
    ["tables.users: sampled fewer than 20 rows (D4)", "tables.users: the sample has real-looking values"]);
  assert.ok((await problems("ops1", entry({ approverId: "", sourceSnapshot: undefined, tables: {} }))).length === 3);
  await rejectsWith(a.refreshLog.record("dev1", entry()), 403);
  assert.equal(a.records("authz.denied").at(-1).actorId, "dev1");
  a.auditAdapter._setDown(true);
  await rejectsWith(a.refreshLog.record("job1", entry()), 503, "audit_unavailable");                  // no audit record, no refresh record
  a.auditAdapter._setDown(false);
  assert.deepEqual((await a.refreshLog.list()).map((x) => x.id), [r.id]);
  assert.deepEqual(await a.refreshLog.list("2027-01-01T00:00:00.000Z"), []);
  await assert.rejects(a.adapter.insert({}, r), /outside the open transaction/);
});

test("T13 the guard and approver check run before the transaction (one shared connection: no deadlock)", async () => {
  const within = (p) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("no answer within 2 s: deadlock?")), 2000).unref())]);
  const a = setup({ sharedConnection: true });
  const r = await within(a.refreshLog.record("ops1", entry()));
  assert.equal((await within(a.refreshLog.list())).length, 1);
  assert.equal(r.doneBy, "ops1");
});

test("toHttp maps masking errors and hides unknown ones", () => {
  assert.deepEqual(toHttp(new MaskingError(422, "unplanned_column", "m", ["s.t.c"])), { status: 422, body: { error: "unplanned_column", message: "m", problems: ["s.t.c"] } });
  assert.equal(toHttp(new Error("db password in here")).body.message.includes("password"), false);
  assert.ok(MASK_RULES.includes("keep"));
});
