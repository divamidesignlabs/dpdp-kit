// Types for masking.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with masking.mjs. masking.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

import type { PiiScanHit, PiiScanner } from "../shared-bindings.mjs";
/** The `piiScanner` binding (37 and others take it): `{ scanText }` from this module fits as it is. */
export type { PiiScanHit, PiiScanner };

export type MaskRule = "keep" | "id" | "shift" | "name" | "email" | "phone" | "birthDate" | "pincode" | "token" | "null" | "text" | "file" | "constant" | "json";
/** `keep` for a dataInventory field: the reviewed reason it holds no personal data. Every kept value is scanned. */
export interface KeepNonPersonal { rule: "keep"; nonPersonal: string }
/** `id` that also keeps these fixed system ids as they are (added to `PRESERVED_IDS`). Not digits, not `id_...`, nothing personal. */
export interface IdPreserve { rule: "id"; preserve: readonly string[] }
/** One fixed valid value for every row (nulls too): a sensitive status column that is NOT NULL or has a CHECK list. */
export interface MaskConstant { rule: "constant"; value: string | number | boolean }
/** JSON kept valid with its structure: every string leaf, and every value under `keys`, becomes the text placeholder. */
export interface MaskJson { rule: "json"; keys?: readonly string[] }
export type MaskEntry = Exclude<MaskRule, "constant"> | KeepNonPersonal | IdPreserve | MaskConstant | MaskJson;
export type ScanKind = "email" | "mobile" | "aadhaar" | "pan";
/** As 07 types it: `system` only for an unattributed write (13). */
export type ActorType = "user" | "staff" | "service" | "system";

export declare const MASK_RULES: readonly MaskRule[];
/** Fixed system actor ids `id` always keeps: 13's `unattributed` and `anonymous`. */
export declare const PRESERVED_IDS: readonly string[];
/** `shift` moves timestamps back by one whole number of days in this range, picked per run. */
export declare const SHIFT_DAYS: Readonly<{ min: number; max: number }>;
export declare const SCAN_KINDS: readonly ScanKind[];
export declare const PRODUCTION: "production";
export declare const RECORD_PERMISSION: "nonprod-refresh:record";
export declare const APPROVE_PERMISSION: "nonprod-refresh:approve";
export declare const DEFAULT_SYNTHETIC: Readonly<{
  emailDomain: string;
  allowedEmailDomains: readonly string[];
  reservedTlds: readonly string[];
  phonePrefix: string;
  textPlaceholder: string;
  filePlaceholder: string;
}>;

export declare class MaskingError extends Error {
  constructor(status: number, code: string, message: string, problems?: string[]);
  status: number;
  code: string;
  /** Names and paths only, never values. */
  problems: string[];
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string; problems?: string[] } };

// ---- Masking plan and masker -----------------------------------------------------------------------------------

/** `{ version, stores: { <store name>: { <field as written in dataInventory>: <rule> } } }`. */
export interface MaskingPlan {
  version: string;
  stores: Readonly<Record<string, Readonly<Record<string, MaskEntry>>>>;
}
/** The fields read from dataInventory. `loadRegisters(...).dataInventory` (27) fits as it is. */
export interface InventorySource {
  list(): readonly { readonly class: string; readonly store: { readonly name: string }; readonly fields: readonly string[] }[];
}
/** `plan` is checked here at run time (a `MaskingPlan`): pass `JSON.parse(text)` as it is. */
export declare function checkMaskingPlan(plan: unknown, dataInventory: InventorySource): { ok: boolean; problems: string[] };

export interface MaskerOptions {
  /** A `MaskingPlan`, checked by `checkMaskingPlan` before any row is masked (500 `masking_plan_incomplete`). */
  plan: unknown;
  /** D5. Default "example.test". */
  emailDomain?: string;
  /** D5. 1-6 digits starting 6-9. Default "99999". */
  phonePrefix?: string;
  textPlaceholder?: string;
  filePlaceholder?: string;
}
export type Row = Readonly<Record<string, unknown>>;
export interface Masker {
  readonly version: string;
  /** Throws MaskingError 422 `unplanned_column` / `unplanned_store` / `kept_value_looks_personal`, 500 `masker_closed` / `id_collision`. */
  maskRow(storeName: string, row: Row, options?: { table?: string }): Record<string, unknown>;
  counts(): Record<string, number>;
  /** Zero and drop the per-run key. */
  close(): void;
  readonly closed: boolean;
}
export declare function createMasker(deps: { dataInventory: InventorySource }, options: MaskerOptions): Masker;

// ---- Scanner -------------------------------------------------------------------------------------------------------

export interface ScanOptions {
  allowedEmailDomains?: readonly string[];
  reservedTlds?: readonly string[];
  phonePrefix?: string;
}
export interface TextHit { kind: ScanKind; line: number; column: number }
export interface RowHit { kind: ScanKind; row: number; column: string }
export declare function verhoeffValid(digits: string): boolean;
export declare function scanText(text: string, options?: ScanOptions): TextHit[];
export declare function scanRows(rows: readonly Row[], options?: ScanOptions): RowHit[];
export declare function sampleRows<T>(rows: readonly T[], size?: number): T[];

// ---- Start-up guard ------------------------------------------------------------------------------------------------

export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }

/** D3: an environment allowed to hold real data, treated as production until `endsOn`. */
export interface RealDataException { environment: string; owner: string; endsOn: string; reason: string }
export interface NonProdGuardOptions {
  /** Hostnames, database, bucket and account names of production, matched as whole tokens; ".x" matches subdomains. */
  productionMarkers: readonly string[];
  productionKeyIds?: readonly string[];
  /** `keyFingerprint(material)` of each production key (`kfp1:...`): never the key itself. */
  productionKeyFingerprints?: readonly string[];
  exceptions?: readonly RealDataException[];
  /** Default domains: DEFAULT_SYNTHETIC.allowedEmailDomains. */
  allowedRecipients?: { addresses?: readonly string[]; domains?: readonly string[] };
}
export interface RuntimeSettings {
  environment: string;
  /** Connection strings and base URLs by setting name. Values are never echoed. */
  endpoints?: Readonly<Record<string, string>>;
  keyIds?: Readonly<Record<string, string>>;
  /** `keyFingerprint(material)` of each key this deployment loaded, by setting name. */
  keyFingerprints?: Readonly<Record<string, string>>;
  outbound?: "sink" | "allowList" | "live";
}
export interface GuardResult { environment: string; treatAsProduction: boolean; exception: RealDataException | null }
export interface NonProdGuard {
  /** Throws MaskingError 500 `nonprod_unsafe` with the setting names. */
  check(runtime: RuntimeSettings): Promise<GuardResult>;
  allowsRecipient(address: string): boolean;
}
/** A keyed fingerprint of key material (`kfp1:` + 22 base64url characters): safe to store in config, never the key. */
export declare function keyFingerprint(material: string | Uint8Array): string;
export declare function createNonProdGuard(deps: { clockSource: ClockSource; alertSink: AlertSink }, options: NonProdGuardOptions): NonProdGuard;

// ---- Refresh record ------------------------------------------------------------------------------------------------

export interface TableCheck { rows: number; sampled: number; sampleHits: number }

// ---- Refresh run ---------------------------------------------------------------------------------------------------

/** What `mask()` returns: the staged tables with their row counts, plus any handle the other steps need. */
export interface StagedOutput { tables: Readonly<Record<string, number>> }
export interface RefreshSteps<S extends StagedOutput = StagedOutput> {
  /** Writes masked rows to a staging location only, never the target. */
  mask(): Promise<S>;
  /** Up to `size` random rows of `table`, read from the staged output (D4). */
  sample(staged: S, table: string, size: number): Promise<readonly Row[]> | readonly Row[];
  /** Moves the staged output to the target. Called only after every table's sample is full and clean. */
  publish(staged: S): Promise<unknown> | unknown;
  /** Deletes the staged output. `staged` is undefined when `mask()` itself threw. */
  discard(staged: S | undefined): Promise<unknown> | unknown;
  /** Default `scanRows`. */
  scan?(rows: readonly Row[]): readonly { kind: string }[] | Promise<readonly { kind: string }[]>;
  /**
   * After `publish` only: create the target's triggers here (13's append-only triggers, 16's audit-to-outbox trigger),
   * so the load neither ships masked rows to the SIEM nor trips them. A throw raises `nonprod-refresh-postload-failed`.
   */
  postLoad?(staged: S): Promise<unknown> | unknown;
  alertSink: AlertSink;
  clockSource: ClockSource;
}
export interface RefreshRunResult {
  published: boolean;
  /** Fits `RefreshEntry.tables`. */
  tables: Record<string, TableCheck>;
  scan: { at: string; hits: number };
  /** `<table>: real_looking_values` or `<table>: undersampled`; empty when published. */
  problems: string[];
}
/** Mask to staging, scan the staged D4 sample, publish only when clean; otherwise discard and alert (R12). */
export declare function runRefresh<S extends StagedOutput>(steps: RefreshSteps<S>, options?: { sampleSize?: number }): Promise<RefreshRunResult>;

export interface RefreshEntry {
  environment: string;
  sourceSnapshot: string;
  maskingVersion: string;
  /** The data owner (D2): holds APPROVE_PERMISSION and is not the actor. */
  approverId: string;
  /** ISO-8601 UTC. */
  maskedAt: string;
  unmaskedDeletedAt: string;
  tables: Readonly<Record<string, TableCheck>>;
  scan: { at: string; hits: number; tickets?: readonly string[] };
}
export interface RefreshRecord {
  readonly id: string;
  readonly environment: string;
  readonly sourceSnapshot: string;
  readonly maskingVersion: string;
  readonly approverId: string;
  readonly maskedAt: string;
  readonly unmaskedDeletedAt: string;
  readonly tables: Readonly<Record<string, TableCheck>>;
  readonly scan: { readonly at: string; readonly hits: number; readonly tickets: readonly string[] };
  readonly doneBy: string;
  readonly at: string;
}
export interface RefreshAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  insert(tx: Tx, row: RefreshRecord): Promise<void>;
  list(since: string | null): Promise<RefreshRecord[]>;
}
export interface MemoryRefreshAdapter extends RefreshAdapter<object> {
  _setDown(value: boolean): void;
}
export declare function createMemoryAdapter(): MemoryRefreshAdapter;

/** The data.create event this utility writes. Every field is one auditRecorder (13) accepts. */
export interface RefreshAuditEvent {
  eventType: "data.create";
  outcome: "success";
  actorId: string;
  actorType: ActorType;
  resourceType: "nonprod-refresh";
  resourceId: string;
  purposeId: string;
  requestId?: string;
  sourceAddress?: string;
}
/** The `auditRecorder` binding, as `createAuditRecorder` (13) returns it. */
export interface AuditWriter<Tx = unknown, E = RefreshAuditEvent> {
  write(event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
  write(tx: Tx, event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
}
export type ActorRef = string | { id: string; type?: ActorType };
export interface RequestContext { requestId?: string; sourceAddress?: string | null }
/** The two guard calls used. `createAuthorizationGuard(...)` (07) fits as it is. */
export interface RefreshGuard {
  require(actor: ActorRef, permission: string, subjectId?: string | null, ctx?: RequestContext): Promise<{ actorId: string; actorType: ActorType }>;
  allows(actor: ActorRef, permission: string): Promise<boolean>;
}
export interface RefreshLogDeps<Tx = unknown> {
  adapter: RefreshAdapter<Tx>;
  auditRecorder: AuditWriter<Tx>;
  authorizationGuard: RefreshGuard;
  alertSink: AlertSink;
  clockSource: ClockSource;
}
export interface RefreshLog {
  readonly sampleSize: number;
  /** Throws 403 (guard), 400 `refresh_record_incomplete`, 503 `audit_unavailable`. */
  record(actor: ActorRef, entry: RefreshEntry, ctx?: RequestContext): Promise<RefreshRecord>;
  list(since?: string): Promise<RefreshRecord[]>;
}
export declare function createRefreshLog<Tx = unknown>(
  deps: RefreshLogDeps<Tx>,
  options: { purposeId: string; sampleSize?: number },
): RefreshLog;
