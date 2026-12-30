// Reference utility for control 37 (Compliance Tests in CI): the gate that maps test results to control R-IDs and
// T-IDs and writes the evidence file. Plain JavaScript, Node 18+, no dependencies, no network.
//
// 1. Read the v2 control files (section 5 requirements, section 9 verification cases, the card's Reference utility).
// 2. Run the kit's utility tests and the host's node:test files (one child `node --test` per file, TAP output), or
//    read TAP / JUnit XML that another runner (vitest, jest) wrote.
// 3. Map every result to `NN/Tnn` from its name (a bare `Tnn` takes the control of its file or describe block).
// 4. Fail on: no results, any failing test, a skip that is not for an N/A control with a reason (R09), a name that
//    points at a T-ID no control has, an automated T-case of a gated control with no result, and a gated MUST
//    requirement whose automated T-cases do not all pass (R10).
// 5. Write the evidence: JSON for 33 and assess mode (E3 per passing T-case), Markdown for people (R11).
// The only binding is `clockSource` (time of the report); `piiScanner` (28) is optional for the fixture and audit checks.

import { spawn } from "node:child_process";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

export const SCHEMA = "dpdp-kit/compliance-evidence@1";
/** D5 default: the flows this control names (consent, withdrawal, audit, erasure and holds, access). */
export const DEFAULT_GATE = Object.freeze(["02", "03", "13", "17", "19"]);
/** Must equal 13's CANONICAL_FIELDS (audit.mjs); compliance.test.mjs checks that they match. */
export const CANONICAL_FIELDS = Object.freeze(["eventId", "eventType", "outcome", "actorId", "actorType", "subjectId",
  "resourceType", "resourceId", "purposeId", "requestId", "sourceAddress", "at"]);
export const PROBLEM_CODES = Object.freeze(["no-results", "failing-test", "unexplained-skip", "unknown-id", "missing-test",
  "must-not-met", "na-without-reason", "unknown-control", "v1-control", "unmapped-test", "should-not-met", "na-case-failing"]);

// ---- 1. Errors ------------------------------------------------------------------------------------------------------

export class ComplianceError extends Error {
  /** @param {number} status @param {string} code @param {string} message no personal data */
  constructor(status, code, message) {
    super(message);
    this.name = "ComplianceError";
    this.status = status;
    this.code = code;
  }
}

/** Map an error to `{ status, body }`. Unknown errors become a 500 with a fixed body. */
export function toHttp(error) {
  if (error instanceof ComplianceError && error.status < 500) return { status: error.status, body: { error: error.code, message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "The compliance gate failed to run." } };
}

const bad = (code, message) => new ComplianceError(400, code, message);

// ---- 2. Control files -----------------------------------------------------------------------------------------------

function section(text, n) {
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex((l) => l.startsWith(`## ${n}. `));
  if (start < 0) return [];
  const end = lines.findIndex((l, i) => i > start && /^## \d+\. /.test(l));
  return lines.slice(start + 1, end < 0 ? lines.length : end);
}
const rows = (lines, idPattern) => lines.filter((l) => new RegExp(`^\\| ${idPattern} \\|`).test(l))
  .map((l) => l.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim()));
const card = (text, field) => rows(section(text, 0), field.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))[0]?.[1] ?? null;

/** Parse one control file. A v1 file gives `format: "v1"` and no requirements or tests (it has no IDs to map). */
export function parseControl(text, file = null) {
  if (typeof text !== "string") throw bad("bad_control", "control text must be a string");
  const head = /^# Control (\d\d): (.+)$/m.exec(text);
  if (!head) throw bad("bad_control", `${file ?? "control"}: no '# Control NN: Name' title`);
  const v2 = /^\| Format \| v2\b/m.test(text);
  const base = { id: head[1], title: head[2].trim(), file, format: v2 ? "v2" : "v1", appliesWhen: null, utility: null,
    requirements: [], tests: [] };
  if (!v2) return base;
  base.appliesWhen = card(text, "Applies when");
  base.utility = /`\.\.\/utilities\/([a-z0-9-]+)\/?`/.exec(card(text, "Reference utility") ?? "")?.[1] ?? null;
  base.requirements = rows(section(text, 5), "R\\d\\d").map((c) => ({ id: c[0], text: c[1] ?? "", level: c[2] ?? "",
    verifiedBy: [...new Set((c[4] ?? "").match(/T\d\d/g) ?? [])] }));
  base.tests = rows(section(text, 9), "T\\d\\d").map((c) => ({ id: c[0], covers: (c[1] ?? "").match(/R\d\d/g) ?? [],
    method: c[4] ?? "", automated: /\bT\b/.test(c[4] ?? "") }));   // "T unit", "E, T (CI)": automated; "E", "I": manual
  return base;
}

/** Read every `NN-*.md` in a controls folder. */
export async function loadControls(dir) {
  const names = (await readdir(dir)).filter((n) => /^\d\d-.+\.md$/.test(n)).sort();
  return Promise.all(names.map(async (n) => parseControl(await readFile(join(dir, n), "utf8"), n)));
}

/** Status lines of `.dpdp-kit/project-bindings.md`: `{ "17": { status: "N/A", reason: "..." } }`. Placeholders skipped. */
export function parseStatuses(markdown) {
  const out = {};
  let current = null;
  for (const line of String(markdown).split(/\r?\n/)) {
    const h = /^## (\d\d)\b/.exec(line);
    if (h) { current = h[1]; continue; }
    const s = /^Status:\s*(.*)$/.exec(line);
    if (!current || !s || s[1].trim() === "" || s[1].trim().startsWith("<")) continue;
    const m = /^(Implemented|Partial|Missing|Not verifiable|N\/A)\b\s*(?:[—–:-]+\s*)?(.*)$/i.exec(s[1].trim());
    if (m) out[current] = { status: m[1].toUpperCase() === "N/A" ? "N/A" : m[1], reason: m[2].trim() || null };
  }
  return out;
}

// ---- 3. Test names --------------------------------------------------------------------------------------------------

const RUN = /^\s*((?:\d\d\/)?T\d\d(?:\s*(?:,|\/|\+|&|and)?\s*(?:\d\d\/)?T\d\d)*)(?![\w/])/;
const CONTROL_PREFIX = /^\s*(?:Control\s+)?(\d\d)(?=\s|:|$)/i;

/**
 * The `{ control, test }` pairs a test proves. Only a leading run counts, in either form: `T06 T09 ...`,
 * `02/T05, 02/T06 ...` (the kit's), or `17 T04 T05 ...` (a control number, then its T-IDs: each proves 17/Tnn).
 * `ancestors` are describe-block names (outermost first); a block named `02 consent` or `Control 02` gives its bare
 * T-IDs control 02, otherwise they take `control` (the file's). A vitest-style `a > b > T01 x` name is split the same way.
 */
export function idsInName(name, ancestors = [], control = null) {
  const parts = [...ancestors, ...String(name).split(" > ")];
  let ctx = control;
  const ids = [];
  parts.forEach((part, i) => {
    let run = RUN.exec(part);
    let own = null;                              // "17 T04 ...": the part names its control, then its T-IDs
    if (!run) {
      const c = CONTROL_PREFIX.exec(part);
      if (!c) return;
      run = RUN.exec(part.slice(c[0].length).replace(/^\s*:?/, ""));
      if (!run) { ctx = c[1]; return; }
      own = c[1];
    }
    if (i < parts.length - 1) { if (own) ctx = own; return; }   // a describe block's own T-IDs are not a result
    let last = own ?? ctx;
    for (const tok of run[1].match(/(?:\d\d\/)?T\d\d/g)) {
      const [c, t] = tok.includes("/") ? tok.split("/") : [last, tok];
      last = c;
      ids.push({ control: c, test: t });
    }
  });
  return ids;
}

// ---- 4. Result readers ----------------------------------------------------------------------------------------------

const unescapeTap = (s) => s.replace(/\\#/g, "#").replace(/\\\\/g, "\\");

/** Parse TAP 13/14 (node:test's `tap` reporter). Suites that pass are dropped; their names become ancestors. */
export function parseTap(text, { file = null, control = null } = {}) {
  const out = [];
  const stack = [];
  let last = null;
  for (const line of String(text).split(/\r?\n/)) {
    const sub = /^(\s*)# Subtest: (.*)$/.exec(line);
    if (sub) { const d = sub[1].length >> 2; stack.length = d; stack[d] = unescapeTap(sub[2]); continue; }
    if (/^\s*Bail out!/.test(line)) { out.push({ name: line.trim(), ancestors: [], status: "fail", reason: null, file, control }); continue; }
    const res = /^(\s*)(not ok|ok)\s+\d+(?:\s+-)?\s*(.*)$/.exec(line);
    if (res) {
      const d = res[1].length >> 2;
      const dir = /(?<!\\)#\s*(SKIP|TODO)\b\s*(.*)$/i.exec(res[3]);
      const name = unescapeTap((dir ? res[3].slice(0, dir.index) : res[3]).trim());
      const status = dir ? (dir[1].toUpperCase() === "SKIP" ? "skip" : "todo") : res[2] === "ok" ? "pass" : "fail";
      last = { name, ancestors: stack.slice(0, d), status, reason: dir?.[2].trim() || null, file, control };
      out.push(last);
      stack.length = d;
      continue;
    }
    if (last && /^\s*type: '?suite'?\s*$/.test(line)) { if (last.status === "pass") out.splice(out.indexOf(last), 1); last = null; }
  }
  return out;
}

const xmlDecode = (s) => s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (_, e) => e[0] === "#"
  ? String.fromCodePoint(e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : Number(e.slice(1)))
  : { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" }[e.toLowerCase()]);
const attrs = (s) => Object.fromEntries([...s.matchAll(/([\w:-]+)\s*=\s*"([^"]*)"/g)].map((m) => [m[1], xmlDecode(m[2])]));

/** Parse JUnit XML (node:test `junit`, vitest, jest-junit). Nested `<testsuite>` names become ancestors. */
export function parseJUnit(xml, { file = null, control = null } = {}) {
  const out = [];
  const suites = [];
  let cur = null;
  for (const m of String(xml).matchAll(/<(\/?)(testsuite|testcase|failure|error|skipped)\b([^>]*?)(\/?)>/g)) {
    const [, close, tag, rest, self] = m;
    const a = attrs(rest);
    if (tag === "testsuite") { if (close) suites.pop(); else if (!self) suites.push(a.name ?? ""); continue; }
    if (tag === "testcase") {
      if (close) { if (cur) out.push(cur); cur = null; continue; }
      cur = { name: a.name ?? "", ancestors: suites.filter((s) => !/[\\/]/.test(s)), status: "pass", reason: null, file: file ?? a.file ?? null, control };
      if (self) { out.push(cur); cur = null; }
      continue;
    }
    if (!cur || close) continue;
    if (tag === "skipped") { cur.status = "skip"; cur.reason = a.message?.trim() || null; } else cur.status = "fail";
  }
  return out;
}

// ---- 5. Running suites ----------------------------------------------------------------------------------------------

/** Each control's reference utility test file, as suites for runSuites. */
export function kitSuites(controls, utilitiesDir) {
  return controls.filter((c) => c.utility).map((c) => ({ file: join(utilitiesDir, c.utility, `${c.utility}.test.mjs`), control: c.id }));
}

/** Default node flags of a suite; `args` replaces them (`["--import", "tsx", "--test"]`). TAP is always asked for. */
export const DEFAULT_SUITE_ARGS = Object.freeze(["--test", "--test-reporter=tap"]);

function runOne({ file, control = null, command, args, cwd: suiteCwd }, { cwd: baseCwd, nodePath, timeoutMs }) {
  const cwd = suiteCwd ? resolve(baseCwd, suiteCwd) : baseCwd;
  let argv = args ? [...args] : [...DEFAULT_SUITE_ARGS];
  if ((command === undefined || command === nodePath) && !argv.some((a) => a.startsWith("--test-reporter"))) argv.push("--test-reporter=tap");
  return new Promise((done) => {
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;                 // a child of a node:test run would otherwise not print TAP
    const child = spawn(command ?? nodePath, [...argv, file], { cwd, env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    child.stdout.on("data", (b) => { stdout += b; });
    child.stderr.resume();
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.on("error", () => done([{ name: `suite could not start (${command ?? nodePath})`, ancestors: [], status: "fail", reason: null, file, control }]));
    child.on("close", (code) => {
      clearTimeout(timer);
      // A file with no tests is reported as one passing test named after the file: that is not a result.
      const results = parseTap(stdout, { file, control }).filter((r) => !(r.status === "pass" && resolve(cwd, r.name) === resolve(cwd, file)));
      if (code !== 0 && !results.some((r) => r.status === "fail")) results.push({ name: `suite exited with code ${code ?? "killed"}`, ancestors: [], status: "fail", reason: null, file, control });
      if (results.length === 0) results.push({ name: "suite ran no tests", ancestors: [], status: "fail", reason: null, file, control });
      done(results);
    });
  });
}

/** A suite another runner already ran: read its TAP or JUnit file. A missing or empty file is a failing result. */
async function readOne({ tapFile, junitFile, control = null, file }, { cwd }) {
  const path = resolve(cwd, tapFile ?? junitFile);
  const name = file ?? (tapFile ?? junitFile);
  let text;
  try { text = await readFile(path, "utf8"); } catch { return [{ name: `result file not found: ${name}`, ancestors: [], status: "fail", reason: null, file: name, control }]; }
  const results = tapFile ? parseTap(text, { file: name, control }) : parseJUnit(text, { file: name, control });
  return results.length ? results : [{ name: "result file holds no tests", ancestors: [], status: "fail", reason: null, file: name, control }];
}

/**
 * Run test suites, at most `concurrency` at once. A suite is `{ file, control? }` (a child `node --test`, TAP),
 * `{ file, command?, args?, cwd?, control? }` (your own command: `{ args: ["--import", "tsx", "--test"] }` for
 * TypeScript tests; it must print TAP on stdout), or `{ tapFile | junitFile, control? }` (results another runner wrote).
 */
export async function runSuites(suites, { cwd = process.cwd(), nodePath = process.execPath, concurrency = 4, timeoutMs = 600000 } = {}) {
  for (const s of suites) {
    if (s.tapFile !== undefined || s.junitFile !== undefined) {
      if ((s.tapFile !== undefined) === (s.junitFile !== undefined) || s.command !== undefined || s.args !== undefined) throw bad("bad_suite", "a suite reads one tapFile or junitFile, and runs nothing");
    } else if (typeof s.file !== "string" || !s.file) throw bad("bad_suite", "a suite needs file (or tapFile / junitFile)");
    if (s.args !== undefined && !(Array.isArray(s.args) && s.args.every((a) => typeof a === "string"))) throw bad("bad_suite", "args must be a list of strings");
    if (s.command !== undefined && (typeof s.command !== "string" || !s.command)) throw bad("bad_suite", "command must be a program name or path");
  }
  const out = new Array(suites.length);
  let next = 0;
  const one = (s) => (s.tapFile !== undefined || s.junitFile !== undefined ? readOne(s, { cwd }) : runOne(s, { cwd, nodePath, timeoutMs }));
  const worker = async () => { while (next < suites.length) { const i = next++; out[i] = await one(suites[i]); } };
  await Promise.all(Array.from({ length: Math.min(concurrency, suites.length) }, worker));
  return out.flat();
}

// ---- 6. The gate ----------------------------------------------------------------------------------------------------

/**
 * Map results to controls and decide. `gate`: control IDs whose automated T-cases and MUST requirements are required
 * (D5); controls recorded `Implemented` in `statuses` are added; N/A controls (with a reason) are taken out.
 */
export function evaluate({ controls, results, statuses = {}, commit = null }, { clockSource, gate = DEFAULT_GATE, notApplicable = [] } = {}) {
  if (!clockSource || typeof clockSource.now !== "function") throw bad("bad_option", "clockSource with now() is required");
  if (!Array.isArray(controls) || !Array.isArray(results)) throw bad("bad_input", "controls and results must be arrays");
  if (!Array.isArray(notApplicable)) throw bad("bad_option", "notApplicable must be a list of { control, test, reason }");
  for (const n of notApplicable)
    if (!/^\d\d$/.test(n?.control ?? "") || !/^T\d\d$/.test(n?.test ?? "") || typeof n.reason !== "string" || !n.reason.trim())
      throw bad("bad_option", "each notApplicable entry needs control (NN), test (Tnn) and a non-empty reason");
  const problems = [];
  const add = (severity, code, message, extra = {}) => problems.push({ severity, code, message, ...extra });
  const byId = new Map(controls.map((c) => [c.id, c]));
  const na = (id) => statuses[id]?.status === "N/A";
  const naCases = new Map(notApplicable.map((n) => [`${n.control}/${n.test}`, n.reason.trim()]));
  for (const [id, s] of Object.entries(statuses)) if (s.status === "N/A" && !s.reason) add("error", "na-without-reason", `control ${id} is N/A with no reason written down`, { control: id });

  const gated = new Set([...gate, ...Object.keys(statuses).filter((id) => statuses[id].status === "Implemented")]);
  for (const id of [...gated]) {
    const c = byId.get(id);
    if (na(id)) gated.delete(id);
    else if (!c) { add("error", "unknown-control", `gated control ${id} has no control file`, { control: id }); gated.delete(id); }
    else if (c.format !== "v2") { add("warning", "v1-control", `control ${id} is v1: no T-IDs to gate on`, { control: id }); gated.delete(id); }
  }

  const hits = new Map();                         // "NN/Tnn" -> results
  const unmapped = [];
  if (results.length === 0) add("error", "no-results", "no test results were read");
  for (const r of results) {
    const where = { test: r.name, file: r.file ?? null };
    const ids = idsInName(r.name, r.ancestors ?? [], r.control ?? null);
    if (r.status === "fail") add("error", "failing-test", `failing test: ${r.name}`, where);
    if (r.status === "skip" || r.status === "todo") {
      const naOk = ids.length > 0 && ids.every((x) => (na(x.control) && statuses[x.control].reason) || naCases.has(`${x.control}/${x.test}`));
      if (!naOk || !r.reason) add("error", "unexplained-skip", `skipped without an N/A control and a reason: ${r.name}`, where);
    }
    if (ids.length === 0) { unmapped.push({ name: r.name, file: r.file ?? null, status: r.status }); continue; }
    for (const { control, test } of ids) {
      const c = byId.get(control);
      if (!control || !c || c.format !== "v2" || !c.tests.some((t) => t.id === test)) {
        add("error", "unknown-id", `${control ?? "??"}/${test} is not a T-case of a v2 control: ${r.name}`, where);
        continue;
      }
      const key = `${control}/${test}`;
      hits.set(key, [...(hits.get(key) ?? []), r]);
    }
  }
  for (const [key] of naCases) {
    const [control, test] = key.split("/");
    const c = byId.get(control);
    if (!c || c.format !== "v2" || !c.tests.some((t) => t.id === test)) add("error", "unknown-id", `${key} is marked N/A but is not a T-case of a v2 control`, { control, id: test });
    else if ((hits.get(key) ?? []).some((r) => r.status === "fail")) add("error", "na-case-failing", `${key} is marked N/A but has a failing test`, { control, id: test });
  }
  if (unmapped.some((u) => u.status === "pass")) add("warning", "unmapped-test", `${unmapped.filter((u) => u.status === "pass").length} passing tests carry no T-ID and prove no requirement`);

  const report = controls.map((c) => {
    const inGate = gated.has(c.id);
    const tests = c.tests.map((t) => {
      const rs = hits.get(`${c.id}/${t.id}`) ?? [];
      const naReason = naCases.get(`${c.id}/${t.id}`) ?? null;
      const status = rs.some((r) => r.status === "fail") ? "fail" : naReason ? "n/a" : rs.some((r) => r.status === "pass") ? "pass"
        : rs.length ? "skipped" : t.automated ? "missing" : "manual";
      return { id: t.id, covers: t.covers, method: t.method, automated: t.automated, status, evidence: status === "pass" ? "E3" : null,
        naReason, results: rs.map((r) => ({ name: r.name, file: r.file ?? null, status: r.status })) };
    });
    const tById = new Map(tests.map((t) => [t.id, t]));
    const requirements = c.requirements.map((rq) => {
      const ts = rq.verifiedBy.map((id) => tById.get(id)).filter(Boolean).filter((t) => t.automated || t.results.length || t.status === "n/a");
      const status = ts.length === 0 ? "manual" : ts.every((t) => t.status === "pass" || t.status === "n/a") ? "met"
        : ts.some((t) => t.status === "fail") ? "failing" : "missing";
      return { id: rq.id, level: rq.level, status, tests: rq.verifiedBy };
    });
    if (inGate) {
      for (const t of tests) if (t.status === "missing" || t.status === "skipped") {
        const must = t.covers.some((id) => c.requirements.find((r) => r.id === id)?.level === "MUST");
        add(must ? "error" : "warning", "missing-test", `${c.id}/${t.id} has no passing test`, { control: c.id, id: t.id });
      }
      for (const r of requirements) if (r.status === "failing" || r.status === "missing")
        add(r.level === "MUST" ? "error" : "warning", r.level === "MUST" ? "must-not-met" : "should-not-met", `${c.id}/${r.id} (${r.level}) is not met by passing tests`, { control: c.id, id: r.id });
    }
    const status = na(c.id) ? "n/a" : c.format !== "v2" ? "v1" : tests.every((t) => t.results.length === 0 && t.status !== "n/a") ? (inGate ? "not met" : "no results")
      : requirements.every((r) => r.status === "met" || r.status === "manual" || (!inGate && r.status === "missing")) && !tests.some((t) => t.status === "fail") ? "met" : "not met";
    return { id: c.id, title: c.title, format: c.format, inGate, status, naReason: na(c.id) ? statuses[c.id].reason : null, requirements, tests };
  });

  const count = (s) => results.filter((r) => r.status === s).length;
  return { schema: SCHEMA, ok: !problems.some((p) => p.severity === "error"), generatedAt: clockSource.now().toISOString(), commit,
    gate: [...gated].sort(), notApplicable: [...naCases].map(([key, reason]) => ({ control: key.slice(0, 2), test: key.slice(3), reason })), totals: { results: results.length, passed: count("pass"), failed: count("fail"),
      skipped: count("skip") + count("todo"), unmapped: unmapped.length }, problems, controls: report, unmapped };
}

// ---- 7. Flow-test helpers (R07, R08) --------------------------------------------------------------------------------

/**
 * Problems with one audit record from a flow test (R07): a missing canonical field, the wrong eventType, a known test
 * value (`personalValues`, e.g. the test account's email) in any field, or a `piiScanner` hit. Names the field only.
 */
export function auditEventProblems(event, { eventType, personalValues = [], piiScanner = null, canonicalFields = CANONICAL_FIELDS } = {}) {
  if (!event || typeof event !== "object") return ["no audit record"];
  const out = canonicalFields.filter((f) => !Object.hasOwn(event, f)).map((f) => `missing field ${f}`);
  if (eventType && event.eventType !== eventType) out.push(`eventType is not ${eventType}`);
  const values = personalValues.filter((v) => typeof v === "string" && v.length >= 3).map((v) => v.toLowerCase());
  for (const [k, v] of Object.entries(event)) {
    const s = typeof v === "string" ? v : JSON.stringify(v ?? null);
    if (values.some((p) => s.toLowerCase().includes(p))) out.push(`personal value in ${k}`);
    if (piiScanner) for (const h of piiScanner.scanText(s)) out.push(`${h.kind}-shaped value in ${k}`);
  }
  return out;
}

/** Real-looking personal data in test fixtures (R08), through 28's `piiScanner`. Hits name file, kind and line only. */
export function checkFixtures(files, { piiScanner }) {
  if (!piiScanner || typeof piiScanner.scanText !== "function") throw bad("bad_option", "piiScanner with scanText() is required");
  return files.flatMap(({ path, text }) => piiScanner.scanText(String(text)).map((h) => ({ path, kind: h.kind, line: h.line, column: h.column })));
}

// ---- 8. Evidence ----------------------------------------------------------------------------------------------------

const cell = (s) => String(s).replace(/\|/g, "\\|").replace(/\r?\n/g, " ");

/** The Markdown evidence: verdict, problems, one row per control, then each gated or tested control's R-IDs. */
export function renderMarkdown(report) {
  const L = [`# DPDP compliance tests (control 37): ${report.ok ? "PASS" : "FAIL"}`, "",
    `Commit: ${report.commit ?? "not given"} · Generated: ${report.generatedAt} · Gate: ${report.gate.join(", ") || "none"}`, "",
    `Results: ${report.totals.results} (${report.totals.passed} passed, ${report.totals.failed} failed, ${report.totals.skipped} skipped, ${report.totals.unmapped} without a T-ID)`, ""];
  const errs = report.problems.filter((p) => p.severity === "error");
  const warns = report.problems.filter((p) => p.severity === "warning");
  if (errs.length) L.push("## Problems that fail the job", "", ...errs.map((p) => `- ${p.code}: ${cell(p.message)}`), "");
  if (warns.length) L.push("## Warnings", "", ...warns.map((p) => `- ${p.code}: ${cell(p.message)}`), "");
  L.push("## Controls", "", "| Control | Gate | Status | MUST met | T pass / fail / missing / manual |", "|---|---|---|---|---|");
  for (const c of report.controls) {
    const must = c.requirements.filter((r) => r.level === "MUST");
    const n = (s) => c.tests.filter((t) => t.status === s).length;
    L.push(`| ${c.id} ${cell(c.title)} | ${c.inGate ? "yes" : "no"} | ${c.status}${c.naReason ? ` (${cell(c.naReason)})` : ""} | ${must.filter((r) => r.status === "met").length}/${must.length} | ${n("pass")}${n("n/a") ? ` (+${n("n/a")} n/a)` : ""} / ${n("fail")} / ${n("missing") + n("skipped")} / ${n("manual")} |`);
  }
  for (const c of report.controls.filter((x) => x.inGate || x.tests.some((t) => t.results.length))) {
    L.push("", `### ${c.id} ${cell(c.title)}`, "", "| Requirement | Level | Status | Verified by |", "|---|---|---|---|");
    for (const r of c.requirements) L.push(`| ${r.id} | ${r.level} | ${r.status} | ${r.tests.map((t) => `${t} ${c.tests.find((x) => x.id === t)?.status ?? "?"}`).join(", ")} |`);
  }
  if (report.notApplicable?.length)
    L.push("", "## T-cases marked N/A", "", "| T-case | Reason |", "|---|---|", ...report.notApplicable.map((n) => `| ${n.control}/${n.test} | ${cell(n.reason)} |`));
  return L.join("\n") + "\n";
}

/** Write `<dir>/<basename>.json` and `.md`. Returns both paths. */
export async function writeEvidence(report, dir, { basename = "compliance-evidence" } = {}) {
  await mkdir(dir, { recursive: true });
  const json = join(dir, `${basename}.json`);
  const md = join(dir, `${basename}.md`);
  await writeFile(json, JSON.stringify(report, null, 2) + "\n");
  await writeFile(md, renderMarkdown(report));
  return { json, md };
}

// ---- 9. Command line ------------------------------------------------------------------------------------------------

const split = (v) => { const m = /^(\d\d)=(.+)$/.exec(v); return m ? { control: m[1], file: m[2] } : { control: null, file: v }; };

/**
 * `node compliance.mjs --controls <dir> [--bindings <md>] [--kit] [--suite [NN=]file]... [--tap [NN=]file]...
 *  [--junit [NN=]file]... [--import module]... [--na NN/Tnn=reason]... [--gate 02,03|none] [--out dir] [--commit sha]`.
 *  `--import tsx` runs every `--suite` as `node --import tsx --test` (TypeScript tests). Returns the exit code: 0 pass, 1 fail, 2 usage.
 */
export async function main(argv, { clockSource = { now: () => new Date() }, log = console.log, cwd = process.cwd() } = {}) {
  let v;
  try {
    ({ values: v } = parseArgs({ args: argv, options: { controls: { type: "string" }, bindings: { type: "string" }, kit: { type: "boolean" },
      suite: { type: "string", multiple: true }, tap: { type: "string", multiple: true }, junit: { type: "string", multiple: true },
      gate: { type: "string" }, out: { type: "string" }, commit: { type: "string" }, import: { type: "string", multiple: true },
      na: { type: "string", multiple: true } } }));
  } catch (e) { log(`usage: ${e.message}`); return 2; }
  if (!v.controls) { log("usage: --controls <dir> is required"); return 2; }
  try { return await gateRun(v, { clockSource, log, cwd }); }
  catch (e) { log(`cannot run: ${e instanceof ComplianceError ? e.message : e.code === "ENOENT" ? `no such file ${e.path}` : "unexpected error"}`); return 2; }
}

async function gateRun(v, { clockSource, log, cwd }) {
  const at = (p) => resolve(cwd, p);
  const controls = await loadControls(at(v.controls));
  const statuses = v.bindings ? parseStatuses(await readFile(at(v.bindings), "utf8")) : {};
  const suites = [...(v.kit ? kitSuites(controls, resolve(at(v.controls), "..", "utilities")) : []),
    ...(v.suite ?? []).map(split).map((s) => ({ ...s, file: at(s.file),
      ...(v.import?.length ? { args: [...v.import.flatMap((m) => ["--import", m]), ...DEFAULT_SUITE_ARGS] } : {}) }))];
  const notApplicable = (v.na ?? []).map((x) => {
    const m = /^(\d\d)\/(T\d\d)=(.+)$/.exec(x);
    if (!m) throw bad("bad_option", "--na takes NN/Tnn=reason");
    return { control: m[1], test: m[2], reason: m[3] };
  });
  const results = await runSuites(suites, { cwd });
  for (const s of (v.tap ?? []).map(split)) results.push(...parseTap(await readFile(at(s.file), "utf8"), s));
  for (const s of (v.junit ?? []).map(split)) results.push(...parseJUnit(await readFile(at(s.file), "utf8"), s));
  const gate = v.gate === undefined ? DEFAULT_GATE : v.gate === "none" ? [] : v.gate.split(",").map((x) => x.trim()).filter(Boolean);
  const report = evaluate({ controls, results, statuses, commit: v.commit ?? null }, { clockSource, gate, notApplicable });
  const paths = await writeEvidence(report, at(v.out ?? "dpdp-kit-scans"));
  for (const p of report.problems) log(`${p.severity === "error" ? "FAIL" : "warn"} ${p.code}: ${p.message}`);
  log(`${report.ok ? "PASS" : "FAIL"}: ${report.totals.results} results; evidence ${paths.json}, ${paths.md}`);
  return report.ok ? 0 : 1;
}

const self = (() => { try { return process.argv[1] && pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url; } catch { return false; } })();
if (self) main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (e) => { console.error(toHttp(e).body.message, e.message); process.exitCode = 2; });
