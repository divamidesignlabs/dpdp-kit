// Control 27 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/registers/registers.test.mjs
// host-tested: T01 (schema walk against dataInventory.field), T04 (indirect copies have rows), T12 (outbound clients
// and third-party scripts are recipients), T14 (19's "shared with" for a test user), T15 (the PR rule and the CI job
// that runs checkRegisters), T16 ("last verified" date within D4). The interview part of T10 (r.15 orders met) and the
// examine part of T02 (no runtime write path to the files) are also done in the host project.

import assert from "node:assert/strict";
import { test } from "node:test";
import {
  CHILD_RESTRICTED_KINDS, DEFAULT_RESTRICTED_COUNTRIES, RegisterError, checkRegisters, loadRegisters, storeForTable, toHttp,
} from "./registers.mjs";

const CHECK = { date: "2026-12-01", s16_1: "clear", s16_2: "none", r15: "none", by: "privacy owner" };

/** A small valid register set: an Indian database, a US CAPTCHA processor, an Indian delivery partner. */
function fixture() {
  const row = (cls, store, purposeIds, extra = {}) => ({
    class: cls, principal: "customer", child: false, collectedAt: "signup form", services: ["profile-service"],
    store: { name: store, country: "IN", region: "ap-south-1", encrypted: true }, fields: [cls.split(".")[1]],
    purposeIds, retentionClass: "account", deletion: "hard delete by 17", codeRef: "src/profile/entity.ts", ...extra,
  });
  return {
    dataInventory: {
      version: "3",
      inventory: [
        row("contact.email", "postgres-main", ["account-service", "course-offers"]),
        row("network.ip", "postgres-main", ["abuse-prevention"]),
        row("order.address", "postgres-main", ["delivery"]),
        row("contact.email", "app-logs", ["account-service"]),
      ],
    },
    purposeRegister: [
      { id: "account-service", description: "Run the account", ground: "s.7(a)", kind: "service", dataClasses: ["contact.email"], recipients: [], exemption: null, owner: "product owner" },
      { id: "course-offers", description: "Course offers by email", ground: "consent", kind: "marketing", channels: ["email"], dataClasses: ["contact.email"], recipients: [], exemption: null, owner: "marketing lead" },
      { id: "abuse-prevention", description: "Stop bots", ground: "s.7(a)", kind: "service", dataClasses: ["network.ip"], recipients: ["captcha-provider"], exemption: null, owner: "security lead" },
      { id: "delivery", description: "Deliver orders", ground: "s.7(a)", kind: "service", dataClasses: ["order.address"], recipients: ["delivery-partner"], exemption: null, owner: "ops lead" },
    ],
    recipientRegister: {
      recipients: [
        { id: "captcha-provider", name: "Example CAPTCHA Inc.", role: "processor", dataClasses: ["network.ip"], purposeIds: ["abuse-prevention"],
          ground: "s.7(a)", country: "US", region: "us-east", contract: { ref: "DPA-12", date: "2026-10-01", securityClauses: true, eraseOnInstruction: true },
          transferCheck: { ...CHECK }, codeRef: "src/auth/captcha.ts" },
        { id: "delivery-partner", name: "Example Logistics Pvt Ltd", role: "fiduciary", dataClasses: ["order.address"], purposeIds: ["delivery"],
          ground: "s.7(a)", country: "IN", region: "Karnataka", contract: { ref: "MSA-4", date: "TBD — ops lead", securityClauses: "TBD — ops lead", eraseOnInstruction: false },
          codeRef: "src/orders/ship.ts" },
      ],
    },
  };
}
const inv = (f) => f.dataInventory.inventory;
const rec = (f) => f.recipientRegister.recipients;
const codes = (f, options) => checkRegisters(f, options).problems.map((p) => p.code);
const fails = (f, code, options) => {
  const result = checkRegisters(f, options);
  assert.ok(result.problems.some((p) => p.code === code), `expected ${code}, got ${JSON.stringify(result.problems)}`);
  assert.throws(() => loadRegisters(f, options), (e) => e instanceof RegisterError && e.status === 500 && e.problems.some((p) => p.code === code));
};

test("fixture is valid", () => {
  assert.deepEqual(codes(fixture()), []);
});

test("T02 loaded registers are read-only: entries, lists and lookups are frozen; no write method", () => {
  const input = fixture();
  const regs = loadRegisters(input);
  const p = regs.purposeRegister.get("delivery");
  assert.throws(() => { p.ground = "consent"; }, TypeError);
  assert.throws(() => { p.recipients.push("someone"); }, TypeError);
  assert.throws(() => { regs.dataInventory.byClass("contact.email")[0].store.country = "US"; }, TypeError);
  assert.throws(() => { regs.recipientRegister.list().push({}); }, TypeError);
  assert.throws(() => { regs.purposeRegister.set = () => {}; }, TypeError);
  for (const reg of [regs.dataInventory, regs.purposeRegister, regs.recipientRegister])
    assert.deepEqual(Object.keys(reg).filter((k) => /add|set|put|write|update|delete|remove|append/i.test(k)), []);
  input.purposeRegister[3].ground = "consent";                          // the caller's objects are copied, not shared
  input.purposeRegister[3].recipients.push("ad-network");
  assert.equal(regs.purposeRegister.get("delivery").ground, "s.7(a)");
  assert.deepEqual([...regs.purposeRegister.get("delivery").recipients], ["delivery-partner"]);
  assert.equal(regs.dataInventory.version, "3");
});

test("T02 the same registers load from YAML-parsed and JSON-parsed input, with YAML dates normalised", () => {
  const f = fixture();
  rec(f)[0].contract.date = new Date("2026-10-01T00:00:00Z");           // js-yaml turns unquoted dates into Date
  const fromJson = loadRegisters(JSON.parse(JSON.stringify(fixture())));
  const fromYaml = loadRegisters(f);
  assert.equal(fromYaml.recipientRegister.get("captcha-provider").contract.date, "2026-10-01");
  assert.deepEqual(fromYaml.recipientRegister.get("captcha-provider"), fromJson.recipientRegister.get("captcha-provider"));
});

test("T03 every inventory column is required; a missing or blank one is refused, `TBD — owner` is accepted and reported", () => {
  for (const key of ["class", "principal", "child", "collectedAt", "services", "store", "fields", "purposeIds", "retentionClass", "deletion", "codeRef"]) {
    const f = fixture();
    delete inv(f)[0][key];
    fails(f, "missing");
  }
  for (const key of ["name", "country", "region", "encrypted"]) {
    const f = fixture();
    delete inv(f)[0].store[key];
    fails(f, "missing");
  }
  const blank = fixture();
  inv(blank)[0].deletion = "  ";
  fails(blank, "bad_value");
  const f = fixture();
  inv(f)[1].retentionClass = "TBD — privacy owner";
  inv(f)[1].child = "TBD — product owner";
  const { report } = loadRegisters(f);
  assert.deepEqual(report.tbd.filter((x) => x.startsWith("dataInventory")).sort(), ["dataInventory[1].child", "dataInventory[1].retentionClass"]);
  assert.ok(report.tbd.includes("recipientRegister[1].contract.securityClauses"));
});

test("T05 every recipient column is required, including identity, role, country, region and contract", () => {
  for (const key of ["id", "name", "role", "dataClasses", "purposeIds", "ground", "country", "region", "contract", "codeRef"]) {
    const f = fixture();
    delete rec(f)[1][key];
    fails(f, "missing");
  }
  for (const key of ["ref", "date", "securityClauses", "eraseOnInstruction"]) {
    const f = fixture();
    delete rec(f)[1].contract[key];
    fails(f, "missing");
  }
  const badRole = fixture();
  rec(badRole)[1].role = "partner";
  fails(badRole, "bad_value");
  const badGround = fixture();
  rec(badGround)[1].ground = "legitimate interest";                     // no such ground in DPDP
  fails(badGround, "bad_value");
});

test("T06 a processor without a dated contract with security clauses is refused", () => {
  for (const change of [{ securityClauses: false }, { securityClauses: "TBD — legal" }, { date: "TBD — legal" }]) {
    const f = fixture();
    Object.assign(rec(f)[0].contract, change);
    fails(f, "processor_contract");
  }
  const fiduciary = fixture();                                          // a fiduciary may still be TBD (D3)
  assert.equal(checkRegisters(fiduciary).ok, true);
});

test("T07 a store or recipient outside India needs a transfer check with a date and a result", () => {
  const f = fixture();
  delete rec(f)[0].transferCheck;
  fails(f, "transfer_unchecked");
  const store = fixture();
  inv(store)[3].store.country = "SG";
  fails(store, "transfer_unchecked");
  for (const key of ["date", "s16_1", "s16_2", "r15"]) {
    const g = fixture();
    delete rec(g)[0].transferCheck[key];
    fails(g, "missing");
  }
  const tbdDate = fixture();
  rec(tbdDate)[0].transferCheck.date = "TBD — privacy owner";
  fails(tbdDate, "bad_value");
  const { report } = loadRegisters(fixture());
  assert.deepEqual(report.transfers.map((t) => [t.id, t.country, t.checkedOn, t.status]), [["recipient captcha-provider", "US", "2026-12-01", "checked"]]);
});

test("T08 a flow to a country on the s.16(1) list, or checked as restricted, is blocked", () => {
  assert.deepEqual(DEFAULT_RESTRICTED_COUNTRIES, []);
  fails(fixture(), "transfer_blocked", { restrictedCountries: ["US"] });
  const store = fixture();
  inv(store)[3].store.country = "SG";
  inv(store)[3].store.transferCheck = { ...CHECK };
  fails(store, "transfer_blocked", { restrictedCountries: ["SG"] });
  const checked = fixture();
  rec(checked)[0].transferCheck.s16_1 = "restricted";
  fails(checked, "transfer_blocked");
  assert.throws(() => checkRegisters(fixture(), { restrictedCountries: ["usa"] }), TypeError);
});

test("T09 a data class under a stricter law marked India-only cannot be stored or sent outside India", () => {
  const f = fixture();
  inv(f)[1].localisation = { basis: "RBI payment data storage direction", indiaOnly: true };
  fails(f, "localisation");                                             // network.ip goes to the US CAPTCHA provider
  const store = fixture();
  inv(store)[2].localisation = { basis: "RBI payment data storage direction", indiaOnly: true };
  inv(store)[2].store.country = "TBD — ops lead";
  fails(store, "localisation");
  const recorded = fixture();                                           // recorded but not India-only: allowed
  inv(recorded)[1].localisation = { basis: "sector rule: conditions recorded in sectorRuleRegister", indiaOnly: false };
  assert.equal(checkRegisters(recorded).ok, true);
  const noBasis = fixture();
  inv(noBasis)[2].localisation = { basis: "TBD — legal", indiaOnly: true };
  fails(noBasis, "bad_value");
});

test("T10 every transfer check records the r.15 order status", () => {
  const f = fixture();
  delete rec(f)[0].transferCheck.r15;
  fails(f, "missing");
  const g = fixture();
  rec(g)[0].transferCheck.r15 = "Order 2027/3, data available on request to the named authority";
  assert.equal(loadRegisters(g).report.transfers[0].r15, rec(g)[0].transferCheck.r15);
});

test("T11 an SDF's r.13(4) data class stays in India: a foreign store or recipient is refused", () => {
  const f = fixture();
  inv(f)[0].localisation = { basis: "r.13(4)", indiaOnly: true };
  inv(f)[3].store.country = "SG";
  inv(f)[3].store.transferCheck = { ...CHECK };
  fails(f, "localisation");
});

test("T13 the recipient register gives 19 each recipient's identity, role, country and data classes", () => {
  const regs = loadRegisters(fixture());
  const r = regs.recipientRegister.get("captcha-provider");
  assert.deepEqual([r.name, r.role, r.country, [...r.dataClasses]], ["Example CAPTCHA Inc.", "processor", "US", ["network.ip"]]);
  assert.deepEqual(regs.recipientRegister.list({ dataClasses: "order.address" }).map((x) => x.id), ["delivery-partner"]);
  assert.deepEqual(regs.recipientRegister.list({ role: "processor", purposeIds: "abuse-prevention" }).map((x) => x.id), ["captcha-provider"]);
  assert.equal(regs.recipientRegister.get("nobody"), undefined);
  assert.equal(regs.recipientRegister.allowed("captcha-provider", "abuse-prevention"), true);
  assert.equal(regs.recipientRegister.allowed("captcha-provider", "delivery"), false);
  assert.deepEqual(regs.purposeRegister.list({ ground: "consent" }).map((p) => [p.id, [...p.channels]]), [["course-offers", ["email"]]]);
  assert.deepEqual(regs.dataInventory.byStore("app-logs").map((x) => x.class), ["contact.email"]);
  assert.deepEqual(regs.dataInventory.byClass("contact.email").map((x) => x.store.name), ["postgres-main", "app-logs"]);
  assert.deepEqual([...regs.dataInventory.classes()], ["contact.email", "network.ip", "order.address"]);
  assert.equal(regs.dataInventory.field("postgres-main", "address").class, "order.address");
  assert.equal(regs.dataInventory.field("postgres-main", "password"), undefined);
  assert.throws(() => regs.recipientRegister.list({ contry: "US" }), TypeError);   // a typo never matches nothing silently
});

test("T17 broken cross-references stop the load", () => {
  const cases = [
    ["unknown_class", (f) => { f.purposeRegister[0].dataClasses.push("contact.phone"); }],
    ["unknown_class", (f) => { rec(f)[0].dataClasses.push("device.signals"); }],
    ["unknown_recipient", (f) => { f.purposeRegister[3].recipients.push("ad-network"); }],
    ["unknown_purpose", (f) => { inv(f)[0].purposeIds.push("profiling"); }],
    ["unknown_purpose", (f) => { rec(f)[0].purposeIds.push("profiling"); }],
    ["recipient_purpose_mismatch", (f) => { f.purposeRegister[2].recipients = []; }],
    ["recipient_purpose_mismatch", (f) => { f.purposeRegister[3].recipients.push("captcha-provider"); }],
    ["class_outside_purpose", (f) => { rec(f)[0].dataClasses.push("contact.email"); }],
    ["class_purpose_mismatch", (f) => { inv(f)[2].purposeIds.push("account-service"); }],
    ["missing", (f) => { f.purposeRegister[3].ground = "s.7(b)"; }],             // s.7(b)–(i) must name the law (see 04)
  ];
  for (const [code, change] of cases) {
    const f = fixture();
    change(f);
    fails(f, code);
  }
  const tbd = fixture();                                                         // an unknown purpose is not a broken link
  inv(tbd)[1].purposeIds = ["TBD — security lead"];
  const result = checkRegisters(tbd);
  assert.deepEqual([result.ok, result.report.tbd.filter((x) => x.startsWith("dataInventory"))], [true, ["dataInventory[1].purposeIds[0]"]]);
});

test("T17 every problem is listed, not only the first", () => {
  const f = fixture();
  f.purposeRegister[0].dataClasses.push("contact.phone");
  delete rec(f)[0].transferCheck;
  rec(f)[1].contract.securityClauses = "yes";
  const { problems } = checkRegisters(f);
  assert.deepEqual(problems.map((p) => p.code).sort(), ["bad_value", "transfer_unchecked", "unknown_class"]);
  assert.ok(problems.every((p) => p.path && p.message));
});

test("T18 unknown keys, duplicate ids and a wrong file shape are refused", () => {
  const typo = fixture();
  inv(typo)[0].retension = "account";
  fails(typo, "unknown_key");
  const nested = fixture();
  rec(nested)[0].contract.signedBy = "someone";
  fails(nested, "unknown_key");
  const top = fixture();
  top.recipientRegister.owner = "legal";
  fails(top, "unknown_key");
  const dupPurpose = fixture();
  dupPurpose.purposeRegister.push({ ...dupPurpose.purposeRegister[0] });
  fails(dupPurpose, "duplicate");
  const dupRow = fixture();                                                      // D2: one row per class per store
  inv(dupRow).push(structuredClone(inv(dupRow)[0]));
  fails(dupRow, "duplicate");
  const shape = fixture();
  shape.dataInventory = { version: "3", rows: [] };
  fails(shape, "bad_register_shape");
  const missing = fixture();
  delete missing.recipientRegister;
  fails(missing, "bad_register_shape");
  const norway = fixture();                                                      // YAML 1.1 reads NO as false
  rec(norway)[1].country = false;
  fails(norway, "bad_value");
  const extra = fixture();                                                       // a project may allow its own keys
  extra.purposeRegister[0].status = "active";
  const regs = loadRegisters(extra, { extraKeys: { purposeRegister: ["status"] } });
  assert.deepEqual(regs.purposeRegister.list({ status: "active" }).map((p) => p.id), ["account-service"]);
  assert.throws(() => loadRegisters(fixture(), { extraKeys: { purposeRegister: ["ground"] } }), TypeError);
});

test("T19 s.9(3) kinds without an exemption are flagged with the child-data rows that feed them", () => {
  assert.deepEqual([...CHILD_RESTRICTED_KINDS], ["tracking", "profiling", "advertising"]);
  const f = fixture();
  f.purposeRegister[1].kind = "advertising";
  inv(f)[0].child = true;
  f.purposeRegister.push({ id: "fraud-score", description: "Fraud scoring", ground: "s.7(a)", kind: "profiling",
    dataClasses: ["network.ip"], recipients: [], exemption: "Fourth Schedule item recorded by counsel", owner: "risk lead" });
  inv(f)[1].purposeIds.push("fraud-score");
  const { report } = loadRegisters(f);
  assert.deepEqual(report.childRestricted.map((c) => [c.purposeId, c.kind, [...c.childRows]]),
    [["course-offers", "advertising", ["contact.email in postgres-main"]]]);
});

test("T20 classesOnlyFor returns only classes no other purpose with a current ground uses", async () => {
  const f = fixture();
  f.purposeRegister[1].dataClasses.push("network.ip");                          // course-offers also uses network.ip
  inv(f)[1].purposeIds.push("course-offers");
  const grounds = { "subj-1": new Set(["account-service"]), "subj-2": new Set([]) };
  const asked = [];
  const regs = loadRegisters(f, { groundFor: async (s, p) => { asked.push(p); return grounds[s].has(p); } });
  assert.deepEqual([...await regs.purposeRegister.classesOnlyFor("subj-1", "course-offers")], ["network.ip"]);
  assert.ok(!asked.includes("delivery"));                                        // purposes sharing no class are not asked
  assert.deepEqual([...await regs.purposeRegister.classesOnlyFor("subj-2", "course-offers")].sort(), ["contact.email", "network.ip"]);
  await assert.rejects(regs.purposeRegister.classesOnlyFor("subj-1", "nope"), (e) => e.status === 404 && toHttp(e).status === 404);
});

test("T20 classesOnlyFor fails rather than guess: no groundFor, a failing lookup, a non-boolean, an unknown use", async () => {
  await assert.rejects(loadRegisters(fixture()).purposeRegister.classesOnlyFor("subj-1", "course-offers"), { code: "ground_lookup_missing" });
  const down = loadRegisters(fixture(), { groundFor: async () => { throw new Error("consent store down"); } });
  await assert.rejects(down.purposeRegister.classesOnlyFor("subj-1", "course-offers"), /consent store down/);
  const vague = loadRegisters(fixture(), { groundFor: async () => "yes" });
  await assert.rejects(vague.purposeRegister.classesOnlyFor("subj-1", "course-offers"), { code: "ground_lookup_failed" });
  const f = fixture();
  f.purposeRegister[0].dataClasses = ["TBD — product owner"];
  inv(f)[0].purposeIds = ["course-offers"];
  inv(f)[3].purposeIds = ["TBD — product owner"];
  const unknown = loadRegisters(f, { groundFor: async () => true });
  assert.deepEqual([...await unknown.purposeRegister.classesOnlyFor("subj-1", "course-offers")], []);
});

test("toHttp hides register details behind a 500 and passes 4xx through", () => {
  let error;
  try { loadRegisters({}); } catch (e) { error = e; }
  assert.equal(error.code, "registers_invalid");
  assert.deepEqual(toHttp(error), { status: 500, body: { error: "internal_error", message: "The request could not be completed." } });
  assert.equal(toHttp(new RegisterError(404, "unknown_purpose", "x")).status, 404);
});

test("storeForTable maps a table to the one store whose fields (table.column) name it, and refuses a table in two stores", () => {
  const f = fixture();
  inv(f)[0].fields.push("users.email", "public_ids.public_id");               // two tables of one database: one store
  inv(f)[1].fields.push("users.last_ip");
  inv(f)[3].fields.push("log_lines.email");
  const { dataInventory } = loadRegisters(f);
  assert.equal(storeForTable(dataInventory, "public_ids"), "postgres-main");
  assert.equal(storeForTable(dataInventory, "users"), "postgres-main");
  assert.equal(storeForTable(dataInventory, "log_lines"), "app-logs");
  assert.equal(storeForTable(dataInventory, "orders"), undefined);
  assert.equal(storeForTable(dataInventory, "email"), undefined);                // a bare field names no table
  const g = fixture();
  inv(g)[0].fields.push("users.email");
  inv(g)[3].fields.push("users.email_copy");
  assert.throws(() => storeForTable(loadRegisters(g).dataInventory, "users"), (e) => e instanceof RegisterError && e.code === "table_in_two_stores");
});
