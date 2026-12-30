// Types for compliance.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with compliance.mjs. Run the command in README.md, section "TypeScript", after changing either file.

import type { PiiScanHit, PiiScanner } from "../shared-bindings.mjs";
export type { PiiScanHit, PiiScanner };

export declare const SCHEMA: "dpdp-kit/compliance-evidence@1";
/** D5 default gate: 02, 03, 13, 17, 19. */
export declare const DEFAULT_GATE: readonly string[];
/** 13's canonical audit fields (equal to audit.mjs CANONICAL_FIELDS). */
export declare const CANONICAL_FIELDS: readonly string[];
export type ProblemCode = "no-results" | "failing-test" | "unexplained-skip" | "unknown-id" | "missing-test" | "must-not-met"
  | "na-without-reason" | "unknown-control" | "v1-control" | "unmapped-test" | "should-not-met" | "na-case-failing";
export declare const PROBLEM_CODES: readonly ProblemCode[];

// ---- Errors ---------------------------------------------------------------------------------------------------------

export declare class ComplianceError extends Error {
  constructor(status: number, code: string, message: string);
  readonly status: number;
  readonly code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };

// ---- Bindings -------------------------------------------------------------------------------------------------------

export interface ClockSource { now(): Date }
// PiiScanner (28's `scanText` from utilities/masking): the one shape, in ../shared-bindings.d.mts.

// ---- Controls -------------------------------------------------------------------------------------------------------

export interface ControlRequirement { id: string; text: string; level: string; verifiedBy: string[] }
export interface ControlTestCase {
  id: string;
  covers: string[];
  method: string;
  /** The Method cell names T (test); E- or I-only cases are manual. */
  automated: boolean;
}
export interface ParsedControl {
  id: string;
  title: string;
  file: string | null;
  format: "v1" | "v2";
  appliesWhen: string | null;
  /** The card's Reference utility subject, e.g. "consent". */
  utility: string | null;
  requirements: ControlRequirement[];
  tests: ControlTestCase[];
}
export declare function parseControl(text: string, file?: string | null): ParsedControl;
export declare function loadControls(dir: string): Promise<ParsedControl[]>;

export type ControlStatus = "Implemented" | "Partial" | "Missing" | "Not verifiable" | "N/A";
export type Statuses = Record<string, { status: ControlStatus; reason: string | null }>;
export declare function parseStatuses(markdown: string): Statuses;

// ---- Results --------------------------------------------------------------------------------------------------------

export type ResultStatus = "pass" | "fail" | "skip" | "todo";
export interface TestResult {
  name: string;
  /** Describe-block names, outermost first. */
  ancestors?: string[];
  status: ResultStatus;
  /** The skip or todo reason. */
  reason?: string | null;
  file?: string | null;
  /** The control a bare Tnn in this result belongs to (from its file). */
  control?: string | null;
}
export interface ReaderOptions { file?: string | null; control?: string | null }
export declare function idsInName(name: string, ancestors?: readonly string[], control?: string | null): Array<{ control: string | null; test: string }>;
export declare function parseTap(text: string, options?: ReaderOptions): TestResult[];
export declare function parseJUnit(xml: string, options?: ReaderOptions): TestResult[];

/** A node:test file run as `node --test --test-reporter=tap <file>`, or with your own `command` / `args` (it must print TAP). */
export interface RunSuite {
  file: string;
  control?: string | null;
  /** Default: the current node. */
  command?: string;
  /** Replaces DEFAULT_SUITE_ARGS before the file, e.g. `["--import", "tsx", "--test"]`; TAP is added for node. */
  args?: readonly string[];
  /** Relative to runSuites' cwd. */
  cwd?: string;
  tapFile?: undefined;
  junitFile?: undefined;
}
/** Results another runner wrote: exactly one of `tapFile` or `junitFile`. */
export type ReadSuite = { control?: string | null; file?: string; command?: undefined; args?: undefined; cwd?: undefined }
  & ({ tapFile: string; junitFile?: undefined } | { junitFile: string; tapFile?: undefined });
export type Suite = RunSuite | ReadSuite;
export declare const DEFAULT_SUITE_ARGS: readonly string[];
export declare function kitSuites(controls: readonly ParsedControl[], utilitiesDir: string): RunSuite[];
export declare function runSuites(suites: readonly Suite[], options?: { cwd?: string; nodePath?: string; concurrency?: number; timeoutMs?: number }): Promise<TestResult[]>;

// ---- Report ---------------------------------------------------------------------------------------------------------

export interface Problem {
  severity: "error" | "warning";
  code: ProblemCode;
  message: string;
  control?: string;
  id?: string;
  test?: string;
  file?: string | null;
}
export interface ReportTestCase {
  id: string;
  covers: string[];
  method: string;
  automated: boolean;
  /** "n/a": listed in `notApplicable` (counts as met), with its reason in `naReason`. */
  status: "pass" | "fail" | "skipped" | "missing" | "manual" | "n/a";
  /** "E3" (seen passing) for assess mode, or null. */
  evidence: "E3" | null;
  naReason: string | null;
  results: Array<{ name: string; file: string | null; status: ResultStatus }>;
}
export interface ReportRequirement { id: string; level: string; status: "met" | "failing" | "missing" | "manual"; tests: string[] }
export interface ReportControl {
  id: string;
  title: string;
  format: "v1" | "v2";
  inGate: boolean;
  status: "met" | "not met" | "n/a" | "v1" | "no results";
  naReason: string | null;
  requirements: ReportRequirement[];
  tests: ReportTestCase[];
}
export interface ComplianceReport {
  schema: typeof SCHEMA;
  ok: boolean;
  generatedAt: string;
  commit: string | null;
  gate: string[];
  notApplicable: NotApplicableCase[];
  totals: { results: number; passed: number; failed: number; skipped: number; unmapped: number };
  problems: Problem[];
  controls: ReportControl[];
  unmapped: Array<{ name: string; file: string | null; status: ResultStatus }>;
}
export declare function evaluate(
  input: { controls: readonly ParsedControl[]; results: readonly TestResult[]; statuses?: Statuses; commit?: string | null },
  options: { clockSource: ClockSource; gate?: readonly string[]; notApplicable?: readonly NotApplicableCase[] },
): ComplianceReport;
/** One T-case that does not apply to this host (the control does): counts as met, listed in the evidence. */
export interface NotApplicableCase { control: string; test: string; reason: string }

// ---- Helpers and evidence -------------------------------------------------------------------------------------------

export declare function auditEventProblems(event: object | null | undefined, options?: {
  eventType?: string;
  personalValues?: readonly string[];
  piiScanner?: PiiScanner | null;
  canonicalFields?: readonly string[];
}): string[];
export declare function checkFixtures(files: ReadonlyArray<{ path: string; text: string }>, bindings: { piiScanner: PiiScanner }):
  Array<{ path: string; kind: string; line: number; column: number }>;
export declare function renderMarkdown(report: ComplianceReport): string;
export declare function writeEvidence(report: ComplianceReport, dir: string, options?: { basename?: string }): Promise<{ json: string; md: string }>;
export declare function main(argv: readonly string[], options?: { clockSource?: ClockSource; log?: (line: string) => void; cwd?: string }): Promise<number>;
