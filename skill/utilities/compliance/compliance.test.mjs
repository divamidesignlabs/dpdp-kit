// Tests for control 37 (Compliance Tests in CI), named by the control's T-IDs.
// Every test runs the gate on real control files from ../../controls or on a small control written here; T07 writes
// through the real audit recorder (13) with its DEFAULT options and T08 scans with 28's real scanText. The gate stores
// nothing and opens no transaction, so there is no adapter and no deadlock case.
// host-tested: T01 (examine the CI run history and branch protection), and the flow halves of T02–T06 (break consent,
// withdrawal, erasure, holds and access on a branch and watch the host's own flow test go red). The unit tests below
// prove the job half: a failing or missing flow test fails the job, naming the control, T-ID and R-ID.

import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CANONICAL_FIELDS, ComplianceError, DEFAULT_GATE, DEFAULT_SUITE_ARGS, SCHEMA, auditEventProblems, checkFixtures, evaluate, idsInName,
  kitSuites, loadControls, main, parseControl, parseJUnit, parseStatuses, parseTap, renderMarkdown, runSuites, toHttp,
  writeEvidence,
} from "./compliance.mjs";
import { CANONICAL_FIELDS as AUDIT_FIELDS, createAuditRecorder, createMemoryAdapter as createAuditAdapter } from "../audit/audit.mjs";
import { scanText } from "../masking/masking.mjs";

const SKILL = fileURLToPath(new URL("../../", import.meta.url));
const CONTROLS = join(SKILL, "controls");
const UTILITIES = join(SKILL, "utilities");
const clockSource = { now: () => new Date("2027-06-01T10:00:00.000Z") };
const piiScanner = { scanText };
const realControls = loadControls(CONTROLS);

/** A small v2 control: R01 MUST (T01, T02), R02 SHOULD (T03), R03 MUST verified only by T04 (examine). */
function fakeControl(id = "02") {
  return parseControl([
    `# Control ${id}: Fake (a control for tests)`, "", "## 0. Control card", "", "| Field | Value |", "|---|---|",
    `| Control ID | ${id} |`, "| Format | v2 (see `_TEMPLATE-v2.md`) |", "| Reference utility | `../utilities/fake/` |", "",
    "## 5. Requirements", "", "| ID | Requirement | Level | Basis | Verified by |", "|---|---|---|---|---|",
    "| R01 | Must thing | MUST | L1 | T01, T02 |", "| R02 | Should thing | SHOULD | P1 | T03 |", "| R03 | Examined | MUST | P1 | T04 |", "",
    "## 9. Verification procedures", "", "| ID | Covers | Procedure | Expected result | Method |", "|---|---|---|---|---|",
    "| T01 | R01 | a | b | T, unit |", "| T02 | R01 | a | b | T end to end |", "| T03 | R02 | a | b | T, unit |", "| T04 | R03 | a | b | E |", "",
    "## 10. Audit evidence", ""].join("\n"), `${id}-fake.md`);
}
const pass = (name, control = null, extra = {}) => ({ name, status: "pass", control, ...extra });
const fail = (name, control = null) => ({ name, status: "fail", control });
const codes = (report, severity = "error") => report.problems.filter((p) => p.severity === severity).map((p) => p.code);
/** Every automated T-case of a real control, passing; `broken` (a T-ID) fails instead. */
function flowResults(control, broken = null) {
  return control.tests.filter((t) => t.automated).map((t) => (t.id === broken ? fail : pass)(`${t.id} flow test`, control.id));
}
async function flowCase(controlId, broken) {
  const controls = await realControls;
  const c = controls.find((x) => x.id === controlId);
  assert.ok(c.tests.some((t) => t.id === broken && t.automated), `${controlId}/${broken} exists and is automated`);
  const good = evaluate({ controls, results: flowResults(c) }, { clockSource, gate: [controlId] });
  assert.equal(good.ok, true, JSON.stringify(good.problems));
  const bad = evaluate({ controls, results: flowResults(c, broken) }, { clockSource, gate: [controlId] });
  assert.equal(bad.ok, false);
  assert.ok(bad.problems.some((p) => p.code === "failing-test" && p.test === `${broken} flow test`));
  const rIds = c.tests.find((t) => t.id === broken).covers.filter((r) => c.requirements.find((x) => x.id === r)?.level === "MUST");
  for (const r of rIds) assert.ok(bad.problems.some((p) => p.code === "must-not-met" && p.control === controlId && p.id === r), `${controlId}/${r} named`);
  const rep = bad.controls.find((x) => x.id === controlId);
  assert.equal(rep.status, "not met");
  assert.equal(rep.tests.find((t) => t.id === broken).status, "fail");
}

// ---- Flow halves (T02–T06): the job fails when the host's flow test fails -----------------------------------------

test("T02 a failing consent test (02/T10) fails the job, naming 02's T-ID and its MUST R-IDs", () => flowCase("02", "T10"));
test("T03 a failing withdrawal test (03/T13: the job still processes after withdrawal) fails the job", () => flowCase("03", "T13"));
test("T04 a failing erasure test (17/T05: erased before the end of the minimum) fails the job", () => flowCase("17", "T05"));
test("T05 a failing hold test (17/T07: a hold on one class) fails the job", () => flowCase("17", "T07"));
test("T06 a failing access test (19/T01: another user's data in the file) fails the job", () => flowCase("19", "T01"));

// ---- T07 audit record checks ---------------------------------------------------------------------------------------

test("T07 a flow's event written by the real audit recorder has every canonical field and no personal value", async () => {
  assert.deepEqual([...CANONICAL_FIELDS], [...AUDIT_FIELDS]);
  const adapter = createAuditAdapter();
  const alerts = [];
  const auditRecorder = createAuditRecorder({ adapter, clockSource, alertSink: { raise: async (a) => alerts.push(a) } });   // defaults
  const user = { subjectId: "sub_7f3a", email: "asha.test@example.com", name: "Asha Test" };
  await auditRecorder.write({ eventType: "consent.withdraw", outcome: "success", actorId: user.subjectId, actorType: "user",
    subjectId: user.subjectId, resourceType: "consent", resourceId: "cons_91", purposeId: "newsletter", requestId: "req_1", sourceAddress: "203.0.113.9" });
  const [ev] = adapter.records();
  assert.deepEqual(auditEventProblems(ev, { eventType: "consent.withdraw", personalValues: [user.email, user.name], piiScanner }), []);

  const { purposeId: _drop, ...missing } = ev;
  assert.deepEqual(auditEventProblems(missing, { eventType: "consent.withdraw" }), ["missing field purposeId"]);
  assert.deepEqual(auditEventProblems(ev, { eventType: "consent.grant" }), ["eventType is not consent.grant"]);
  const copied = "asha.k@gmail.com";                                       // a real-looking value that slipped in
  const leaked = auditEventProblems({ ...ev, resourceId: copied }, { personalValues: [copied], piiScanner });
  assert.deepEqual(leaked, ["personal value in resourceId", "email-shaped value in resourceId"]);
  assert.ok(!JSON.stringify(leaked).includes("asha"), "problems name the field, never the value");
  assert.deepEqual(auditEventProblems({ ...ev, actorId: "ASHA TEST" }, { personalValues: [user.name] }), ["personal value in actorId"]);
  assert.deepEqual(auditEventProblems(null), ["no audit record"]);
  assert.deepEqual(alerts, []);
});

// ---- T08 synthetic fixtures ----------------------------------------------------------------------------------------

test("T08 fixtures are scanned with 28's piiScanner: synthetic data passes, a real-looking email and mobile are found by file, kind and line", () => {
  const clean = [{ path: "test/fixtures/users.json", text: '{ "email": "learner1@example.test", "phone": "9999912345" }' }];
  assert.deepEqual(checkFixtures(clean, { piiScanner }), []);
  const dirty = [...clean, { path: "test/fixtures/copied.json", text: '{\n "email": "priya.sharma@gmail.com",\n "phone": "+91 98765 43210" }' }];
  const hits = checkFixtures(dirty, { piiScanner });
  assert.deepEqual(hits.map((h) => [h.path, h.kind, h.line]), [["test/fixtures/copied.json", "email", 2], ["test/fixtures/copied.json", "mobile", 3]]);
  assert.ok(!JSON.stringify(hits).includes("gmail") && !JSON.stringify(hits).includes("98765"), "hits never carry the value");
  assert.throws(() => checkFixtures(clean, {}), (e) => e instanceof ComplianceError && e.status === 400);
});

// ---- T09 skips -----------------------------------------------------------------------------------------------------

test("T09 a skip passes only for a control recorded N/A with a reason; any other skip, a todo, or N/A with no reason fails", () => {
  const controls = [fakeControl("02"), fakeControl("03")];
  const all = (id) => ["T01", "T02", "T03"].map((t) => pass(`${t} ok`, id));
  const bindings = "## 02 Capture Consent\n\nStatus: N/A — the product processes only under s.7(b); no consent is asked\n\n## 03 Withdrawal\n\nStatus: Implemented\n";
  const statuses = parseStatuses(bindings);
  assert.deepEqual(statuses["02"], { status: "N/A", reason: "the product processes only under s.7(b); no consent is asked" });

  const naSkip = parseTap("TAP version 13\nok 1 - T01 consent capture # SKIP 02 is N/A: s.7(b) only\n", { control: "02" });
  assert.deepEqual(naSkip.map((r) => [r.status, r.reason]), [["skip", "02 is N/A: s.7(b) only"]]);
  const ok = evaluate({ controls, results: [...naSkip, ...all("03")], statuses }, { clockSource, gate: ["02", "03"] });
  assert.equal(ok.ok, true, JSON.stringify(ok.problems));
  assert.equal(ok.controls[0].status, "n/a");
  assert.deepEqual(ok.gate, ["03"]);

  const noReason = parseTap("ok 1 - T01 consent capture # SKIP\n", { control: "02" });
  assert.deepEqual(codes(evaluate({ controls, results: [...noReason, ...all("03")], statuses }, { clockSource, gate: [] })), ["unexplained-skip"]);
  const notNa = parseTap("ok 1 - T01 withdraw # SKIP flaky on CI\n", { control: "03" });
  assert.deepEqual(codes(evaluate({ controls, results: [...notNa, ...all("03")], statuses }, { clockSource, gate: [] })), ["unexplained-skip"]);
  const todo = parseTap("not ok 1 - T02 withdraw # TODO later\n", { control: "03" });
  assert.equal(todo[0].status, "todo");
  assert.deepEqual(codes(evaluate({ controls, results: [...todo, ...all("03")], statuses }, { clockSource, gate: [] })), ["unexplained-skip"]);
  const bare = parseStatuses("## 02 Capture Consent\nStatus: N/A\n");
  assert.deepEqual(codes(evaluate({ controls, results: all("03"), statuses: bare }, { clockSource, gate: [] })), ["na-without-reason"]);
  assert.deepEqual(parseStatuses("## 02 X\nStatus: <Implemented | Partial | Missing | Not verifiable | N/A — reason>\n"), {});
});

// ---- T10 mapping and the gate --------------------------------------------------------------------------------------

test("T10 every automated T-case passing passes; a missing automated case or a failing MUST test of a gated control fails, naming it", () => {
  const controls = [fakeControl("02")];
  const good = evaluate({ controls, results: [pass("T01 a", "02"), pass("T02 b", "02"), pass("T03 c", "02")] }, { clockSource, gate: ["02"] });
  assert.equal(good.ok, true, JSON.stringify(good.problems));
  assert.deepEqual(good.controls[0].requirements.map((r) => [r.id, r.status]), [["R01", "met"], ["R02", "met"], ["R03", "manual"]]);
  assert.equal(good.controls[0].tests.find((t) => t.id === "T04").status, "manual");

  const missing = evaluate({ controls, results: [pass("T01 a", "02"), pass("T03 c", "02")] }, { clockSource, gate: ["02"] });
  assert.equal(missing.ok, false);
  assert.ok(missing.problems.some((p) => p.code === "missing-test" && p.control === "02" && p.id === "T02" && p.severity === "error"));
  assert.ok(missing.problems.some((p) => p.code === "must-not-met" && p.id === "R01"));

  const failing = evaluate({ controls, results: [pass("T01 a", "02"), fail("T02 b", "02"), pass("T03 c", "02")] }, { clockSource, gate: ["02"] });
  assert.deepEqual(codes(failing).sort(), ["failing-test", "must-not-met"]);
  assert.equal(failing.controls[0].requirements[0].status, "failing");

  const should = evaluate({ controls, results: [pass("T01 a", "02"), pass("T02 b", "02")] }, { clockSource, gate: ["02"] });
  assert.equal(should.ok, true, "a SHOULD with no test is a warning");
  assert.deepEqual(codes(should, "warning").sort(), ["missing-test", "should-not-met"]);

  const ungated = evaluate({ controls, results: [pass("T01 a", "02")] }, { clockSource, gate: [] });
  assert.equal(ungated.ok, true, "outside the gate a missing case is reported, not required");
  assert.equal(ungated.controls[0].tests.find((t) => t.id === "T02").status, "missing");
});

test("T10 a name pointing at no T-case, no results, a gated control with no file, and an Implemented control with a missing case fail", () => {
  const controls = [fakeControl("02"), fakeControl("03")];
  const all = ["T01", "T02", "T03"].map((t) => pass(`${t} ok`, "02"));
  assert.deepEqual(codes(evaluate({ controls, results: [...all, pass("T09 stale name", "02")] }, { clockSource, gate: [] })), ["unknown-id"]);
  assert.deepEqual(codes(evaluate({ controls, results: [...all, pass("44/T01 another control")] }, { clockSource, gate: [] })), ["unknown-id"]);
  assert.deepEqual(codes(evaluate({ controls, results: [...all, pass("T01 no control known")] }, { clockSource, gate: [] })), ["unknown-id"]);
  assert.deepEqual(codes(evaluate({ controls, results: [] }, { clockSource, gate: [] })), ["no-results"]);
  assert.deepEqual(codes(evaluate({ controls, results: all }, { clockSource, gate: ["02", "88"] })), ["unknown-control"]);
  const implemented = evaluate({ controls, results: all, statuses: parseStatuses("## 03 W\nStatus: Implemented\n") }, { clockSource, gate: [] });
  assert.deepEqual(implemented.gate, ["03"]);
  assert.ok(implemented.problems.some((p) => p.code === "must-not-met" && p.control === "03" && p.id === "R01"));
  const v1 = parseControl("# Control 24: Security UAT (old)\n\n**DPDP:** x\n", "24-x.md");
  assert.equal(v1.format, "v1");
  const withV1 = evaluate({ controls: [...controls, v1], results: all }, { clockSource, gate: ["02", "24"] });
  assert.equal(withV1.ok, true);
  assert.deepEqual(codes(withV1, "warning"), ["v1-control"]);
  assert.equal(withV1.controls[2].status, "v1");
  assert.deepEqual(DEFAULT_GATE, ["02", "03", "13", "17", "19"]);
  assert.throws(() => evaluate({ controls, results: all }, {}), (e) => e instanceof ComplianceError && e.status === 400);
});

test("T10 names map by leading run only; describe blocks and vitest paths give the control; TAP and JUnit are read", () => {
  assert.deepEqual(idsInName("T06 T09 no deadlock", [], "09"), [{ control: "09", test: "T06" }, { control: "09", test: "T09" }]);
  assert.deepEqual(idsInName("02/T05, T06 and 03/T01 x"), [{ control: "02", test: "T05" }, { control: "02", test: "T06" }, { control: "03", test: "T01" }]);
  assert.deepEqual(idsInName("checks T05 later in the name", [], "02"), []);
  assert.deepEqual(idsInName("T01 x", ["02 consent"], "13"), [{ control: "02", test: "T01" }]);
  assert.deepEqual(idsInName("flows > Control 17 > T04 restricted"), [{ control: "17", test: "T04" }]);
  assert.deepEqual(idsInName("T10 10 000-character value", [], "13"), [{ control: "13", test: "T10" }]);

  const tap = [
    "TAP version 13", "# Subtest: 17 erasure", "    # Subtest: T04 restricted now", "    ok 1 - T04 restricted now",
    "      ---", "      duration_ms: 1", "      ...", "    # Subtest: T05 erased after \\# the minimum",
    "    not ok 2 - T05 erased after \\# the minimum", "      ---", "      error: 'x'", "      ...", "    1..2",
    "not ok 1 - 17 erasure", "  ---", "  type: 'suite'", "  ...", "# Subtest: 02 consent", "    # Subtest: T01 ok",
    "    ok 1 - T01 ok", "    1..1", "ok 2 - 02 consent", "  ---", "  type: 'suite'", "  ...", "1..2", "# tests 3", "# pass 2"].join("\n");
  const r = parseTap(tap, { file: "flows.test.mjs" });
  assert.deepEqual(r.map((x) => [x.name, x.status, x.ancestors.join("/")]),
    [["T04 restricted now", "pass", "17 erasure"], ["T05 erased after # the minimum", "fail", "17 erasure"],
      ["17 erasure", "fail", ""], ["T01 ok", "pass", "02 consent"]]);
  assert.equal(r[0].file, "flows.test.mjs");

  const xml = `<?xml version="1.0"?><testsuites><testsuite name="test/flows.test.ts"><testsuite name="19 access">
    <testcase name="T01 only the caller&apos;s data" classname="x"/>
    <testcase name="T07 recipients"><failure message="expected &lt;2&gt;">boom</failure></testcase>
    <testcase name="T08 restricted"><skipped message="19 is N/A"/></testcase></testsuite></testsuite></testsuites>`;
  assert.deepEqual(parseJUnit(xml).map((x) => [x.name, x.status, x.reason, x.ancestors.join("/")]),
    [["T01 only the caller's data", "pass", null, "19 access"], ["T07 recipients", "fail", null, "19 access"], ["T08 restricted", "skip", "19 is N/A", "19 access"]]);
});

test("T10 both name forms prove a case: the kit's T-ID form and \"NN Tnn ...\" (a control number, then its T-IDs)", () => {
  assert.deepEqual(idsInName("17 T04 T05 restricted then erased"), [{ control: "17", test: "T04" }, { control: "17", test: "T05" }]);
  assert.deepEqual(idsInName("17: T04, T05 x", [], "02"), [{ control: "17", test: "T04" }, { control: "17", test: "T05" }]);
  assert.deepEqual(idsInName("Control 19 T01 only mine"), [{ control: "19", test: "T01" }]);
  assert.deepEqual(idsInName("web > 19 T01 only mine"), [{ control: "19", test: "T01" }]);              // vitest path
  assert.deepEqual(idsInName("T02 y", ["17 T04 block"]), [{ control: "17", test: "T02" }]);            // a block's prefix gives the control
  assert.deepEqual(idsInName("17 erasure job runs"), []);                                                 // a control number alone proves nothing
  assert.deepEqual(idsInName("T01 x", ["02 consent"], "13"), [{ control: "02", test: "T01" }]);
  const results = ["02 T01 a", "02 T02 b", "02 T03 c"].map((n) => pass(n));
  const report = evaluate({ controls: [fakeControl("02")], results }, { clockSource, gate: ["02"] });
  assert.equal(report.ok, true, JSON.stringify(report.problems));
  assert.deepEqual(report.controls[0].requirements.map((r) => r.status), ["met", "met", "manual"]);
});

test("T10 a suite runs with its own command and arguments (node --import ... --test), or is read from a TAP or JUnit file", async () => {
  const dir = await mkdtemp(join(tmpdir(), "compliance-"));
  await mkdir(join(dir, "server"));
  await writeFile(join(dir, "server", "setup.mjs"), "globalThis.LOADED_BY_IMPORT = true;\n");
  await writeFile(join(dir, "server", "flows.test.mjs"), "import { test } from 'node:test';\nimport assert from 'node:assert';\n"
    + "test('02 T01 loaded with --import', () => { assert.equal(globalThis.LOADED_BY_IMPORT, true); });\n");
  await writeFile(join(dir, "web.xml"), '<testsuites><testsuite name="19 access"><testcase name="T01 mine"/></testsuite></testsuites>');
  await writeFile(join(dir, "server.tap"), "TAP version 13\nok 1 - 02 T02 from a TAP file\n1..1\n");
  const results = await runSuites([
    { file: "flows.test.mjs", cwd: "server", args: ["--import", "./setup.mjs", "--test"] },
    { file: "flows.test.mjs", cwd: "server" },                                         // without the import: the test fails
    { junitFile: "web.xml" }, { tapFile: "server.tap", control: "02" }, { tapFile: "missing.tap" },
  ], { cwd: dir });
  assert.deepEqual(results.map((r) => [r.name, r.status]), [["02 T01 loaded with --import", "pass"], ["02 T01 loaded with --import", "fail"],
    ["T01 mine", "pass"], ["02 T02 from a TAP file", "pass"], ["result file not found: missing.tap", "fail"]]);
  assert.deepEqual(DEFAULT_SUITE_ARGS, ["--test", "--test-reporter=tap"]);
  await assert.rejects(runSuites([{ tapFile: "a", junitFile: "b" }]), (e) => e.code === "bad_suite");
  await assert.rejects(runSuites([{ file: "x", args: "--test" }]), (e) => e.code === "bad_suite");
  const lines = [];
  assert.equal(await main(["--controls", CONTROLS, "--suite", "02=server/flows.test.mjs", "--import", "./server/setup.mjs", "--gate", "none",
    "--out", join(dir, "out")], { clockSource, log: (l) => lines.push(l), cwd: dir }), 0, lines.join("\n"));
});

test("T09 a T-case marked N/A with a reason counts as met and is listed; no reason, an unknown case, or a failing test is refused", async () => {
  const controls = [fakeControl("02")];
  const notApplicable = [{ control: "02", test: "T02", reason: "no browser: the end-to-end half runs in the host's own suite" }];
  const results = [pass("T01 a", "02"), pass("T03 c", "02"), { name: "T02 b", status: "skip", reason: "N/A, see gate", control: "02" }];
  const report = evaluate({ controls, results }, { clockSource, gate: ["02"], notApplicable });
  assert.equal(report.ok, true, JSON.stringify(report.problems));
  const t2 = report.controls[0].tests.find((t) => t.id === "T02");
  assert.deepEqual([t2.status, t2.naReason, report.controls[0].requirements[0].status], ["n/a", notApplicable[0].reason, "met"]);
  assert.deepEqual(report.notApplicable, notApplicable);
  assert.match(renderMarkdown(report), /\| 02\/T02 \| no browser/);
  const without = evaluate({ controls, results: results.slice(0, 2) }, { clockSource, gate: ["02"] });
  assert.ok(codes(without).includes("missing-test"));                       // the same run without the N/A entry fails
  const failing = evaluate({ controls, results: [...results.slice(0, 2), fail("T02 b", "02")] }, { clockSource, gate: ["02"], notApplicable });
  assert.ok(codes(failing).includes("na-case-failing"));
  assert.ok(codes(evaluate({ controls, results }, { clockSource, gate: [], notApplicable: [{ control: "02", test: "T99", reason: "x" }] })).includes("unknown-id"));
  for (const bad of [{ control: "02", test: "T02", reason: " " }, { control: "02", test: "T02" }, { control: "2", test: "T02", reason: "x" }])
    assert.throws(() => evaluate({ controls, results }, { clockSource, notApplicable: [bad] }), (e) => e.code === "bad_option");
});

test("T10 a test file that fails to load, or runs no tests, fails the job", async () => {
  const dir = await mkdtemp(join(tmpdir(), "compliance-"));
  await writeFile(join(dir, "broken.test.mjs"), "import { nothing } from './missing.mjs';\n");
  await writeFile(join(dir, "empty.test.mjs"), "// no tests\n");
  await writeFile(join(dir, "good.test.mjs"), "import { test } from 'node:test';\ntest('T01 fine', () => {});\n");
  const results = await runSuites([{ file: "broken.test.mjs", control: "02" }, { file: "empty.test.mjs", control: "02" }, { file: "good.test.mjs", control: "02" }], { cwd: dir });
  assert.deepEqual(results.filter((x) => x.status === "fail").map((x) => x.file), ["broken.test.mjs", "empty.test.mjs"]);
  assert.ok(results.some((x) => x.name === "T01 fine" && x.status === "pass" && x.control === "02"));
  const report = evaluate({ controls: [fakeControl("02")], results }, { clockSource, gate: [] });
  assert.equal(report.ok, false);
  assert.equal(codes(report).filter((c) => c === "failing-test").length, 2);
});

test("T10 the kit's own utility tests all pass and every T-ID they carry maps to a T-case of their control", async () => {
  const controls = await realControls;
  const suites = kitSuites(controls, UTILITIES).filter((s) => s.control !== "37");   // not this file: it would run itself
  assert.ok(suites.length >= 20, `found ${suites.length} utility test files`);
  const results = await runSuites(suites, { cwd: join(SKILL, "..") });
  const report = evaluate({ controls, results }, { clockSource, gate: [] });
  assert.deepEqual(report.problems.filter((p) => p.severity === "error"), []);
  assert.equal(report.ok, true);
  for (const s of suites) {
    const c = report.controls.find((x) => x.id === s.control);
    assert.ok(c.tests.some((t) => t.status === "pass"), `${s.control}'s utility tests prove at least one T-case`);
  }
  assert.ok(results.length - report.totals.unmapped > 300, "most kit tests carry a T-ID");
});

// ---- T11 evidence --------------------------------------------------------------------------------------------------

test("T11 the evidence JSON and Markdown carry the commit, clock time, gate and every R-ID and T-ID status, with E3 on passes", async () => {
  const dir = await mkdtemp(join(tmpdir(), "compliance-ev-"));
  const report = evaluate({ controls: [fakeControl("02")], results: [pass("T01 a", "02"), fail("T02 b", "02")], commit: "abc123" }, { clockSource, gate: ["02"] });
  const paths = await writeEvidence(report, dir);
  const json = JSON.parse(await readFile(paths.json, "utf8"));
  assert.equal(json.schema, SCHEMA);
  assert.equal(json.ok, false);
  assert.equal(json.commit, "abc123");
  assert.equal(json.generatedAt, "2027-06-01T10:00:00.000Z");
  assert.deepEqual(json.gate, ["02"]);
  assert.deepEqual(json.controls[0].requirements.map((r) => [r.id, r.status]), [["R01", "failing"], ["R02", "missing"], ["R03", "manual"]]);
  assert.deepEqual(json.controls[0].tests.map((t) => [t.id, t.status, t.evidence]), [["T01", "pass", "E3"], ["T02", "fail", null], ["T03", "missing", null], ["T04", "manual", null]]);
  const md = await readFile(paths.md, "utf8");
  assert.equal(md, renderMarkdown(report));
  assert.match(md, /^# DPDP compliance tests \(control 37\): FAIL/);
  assert.match(md, /Commit: abc123/);
  assert.match(md, /\| R01 \| MUST \| failing \| T01 pass, T02 fail \|/);
  assert.match(md, /failing-test: failing test: T02 b/);
});

test("T11 the command line reads TAP and JUnit, writes the evidence, and exits 0 on pass, 1 on fail, 2 on bad usage or a missing input", async () => {
  const dir = await mkdtemp(join(tmpdir(), "compliance-cli-"));
  const controlsDir = join(dir, "controls");
  await mkdir(controlsDir);
  const text = (await readFile(join(CONTROLS, "02-capture-consent.md"), "utf8"));
  await writeFile(join(controlsDir, "02-capture-consent.md"), text);
  const c = parseControl(text);
  const tap = "TAP version 13\n" + c.tests.filter((t) => t.automated).map((t, i) => `ok ${i + 1} - 02/${t.id} flow`).join("\n") + "\n";
  await writeFile(join(dir, "host.tap"), tap);
  await writeFile(join(dir, "host.xml"), `<testsuites><testcase name="T10 server fields"><failure/></testcase></testsuites>`);
  const lines = [];
  const log = (l) => lines.push(l);
  assert.equal(await main(["--controls", "controls", "--tap", "host.tap", "--gate", "02", "--out", "ev", "--commit", "c1"], { clockSource, log, cwd: dir }), 0);
  const ev = JSON.parse(await readFile(join(dir, "ev", "compliance-evidence.json"), "utf8"));
  assert.equal(ev.ok, true);
  assert.equal(ev.commit, "c1");
  assert.equal(await main(["--controls", "controls", "--tap", "host.tap", "--junit", "02=host.xml", "--gate", "02", "--out", "ev"], { clockSource, log, cwd: dir }), 1);
  assert.ok(lines.some((l) => l.startsWith("FAIL failing-test")));
  await mkdir(join(dir, "utilities", "consent"), { recursive: true });                 // --kit: the card's utility folder
  await writeFile(join(dir, "utilities", "consent", "consent.test.mjs"), "import { test } from 'node:test';\ntest('T09 kit half', () => {});\n");
  assert.equal(await main(["--controls", "controls", "--kit", "--gate", "none", "--out", "kit"], { clockSource, log, cwd: dir }), 0);
  const kitEv = JSON.parse(await readFile(join(dir, "kit", "compliance-evidence.json"), "utf8"));
  assert.deepEqual(kitEv.controls[0].tests.find((t) => t.id === "T09").results.map((r) => r.name), ["T09 kit half"]);
  assert.equal(await main(["--controls", "controls", "--junit", "never-written.xml", "--out", "ev"], { clockSource, log, cwd: dir }), 2);
  assert.ok(lines.some((l) => l.startsWith("cannot run: no such file") && l.endsWith("never-written.xml")));
  assert.equal(await main(["--tap", "host.tap"], { clockSource, log, cwd: dir }), 2);
  assert.equal(await main(["--nope"], { clockSource, log, cwd: dir }), 2);
});

test("toHttp maps ComplianceError to its status and hides unknown errors", () => {
  assert.deepEqual(toHttp(new ComplianceError(400, "bad_option", "clockSource with now() is required")),
    { status: 400, body: { error: "bad_option", message: "clockSource with now() is required" } });
  assert.deepEqual(toHttp(new Error("/secret/path")), { status: 500, body: { error: "internal_error", message: "The compliance gate failed to run." } });
});
