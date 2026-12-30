// Types for logretention.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with logretention.mjs. logretention.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

export type Tbd = `TBD — ${string}`;
export type StoreKind = "live" | "archive" | "backup" | "siem" | "file" | "processor";
export type LogKind = "audit" | "security" | "access" | "app" | "processor";
export type DisposalMethod = "partition-drop" | "lifecycle" | "row-delete" | "key-destroy";
export type IntegrityMethod = "signed-digest" | "object-lock" | "both";
export type DisposalStatus = "erased" | "kept-provisional" | "blocked" | "failed" | "leftover";
export type ActorType = "user" | "staff" | "service" | "system";

export declare const MINIMUM_DAYS: 365;
export declare const CERT_IN_DAYS: 180;
export declare const INDIA: "IN";
export declare const DAY_MS: 86400000;
export declare const TBD_PATTERN: RegExp;
export declare const STORE_KINDS: readonly StoreKind[];
export declare const LOG_KINDS: readonly LogKind[];
export declare const DISPOSAL_METHODS: readonly DisposalMethod[];
export declare const INTEGRITY_METHODS: readonly IntegrityMethod[];
export declare const READ_PERMISSION: "logs:read";
export declare const CONFIGURE_PERMISSION: "logs:configure";
export declare const HOLD_PERMISSION: "legal-hold:manage";
export declare const REFUSED_PURPOSE_KINDS: readonly ("analytics" | "profiling" | "marketing" | "tracking" | "advertising")[];
export declare const CAPACITY_THRESHOLD: 0.8;
export declare const PROVISIONAL_DRIFT_MS: 1000;
export declare const BATCH_FORMAT: "dpdp-log-batch/1";
export declare const RESOURCES: Readonly<{ store: "log-store"; record: "log-record"; retention: "log-retention"; hold: "legal-hold" }>;
export declare const DISPOSAL_STATUSES: readonly DisposalStatus[];

export interface Problem { path: string; code: string; message: string }
export declare class LogRetentionError extends Error {
  constructor(status: number, code: string, message: string, problems?: Problem[]);
  status: number;
  code: string;
  problems: Problem[];
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };
export declare function isUtcMillis(at: unknown): boolean;
export declare function canonicalJson(value: unknown): string;

// ---- Registers ----------------------------------------------------------------------------------------------------

/** One row of `logInventory`: every store that holds logs (R01). */
export interface LogStoreRow {
  store: string;
  content: string;
  owner: string;
  location: { country: string; region?: string };
  kind: StoreKind;
  /** How long this store keeps entries; must equal the applied setting (R08). */
  periodDays: number;
  /** D6. `key-destroy` needs `keyCopies: "none"`. */
  disposal: DisposalMethod;
  keyCopies?: "none" | string;
  /** D4: a searchable window shorter than the minimum, with a full-period copy elsewhere. */
  tier?: "search";
  /** kind "processor": the recipientRegister id, and the signed retention-and-erasure clause (R04). */
  processorId?: string;
  contractClause?: boolean;
  /** When the store was added; after `reviewedAt` it makes the review due (R10). */
  addedAt?: string;
}
export interface LogInventoryInput { reviewedAt?: string; stores: readonly LogStoreRow[] }

/** A log-type row of `retentionSchedule` (rows with `classId` are 17's and are ignored here). */
export interface LogScheduleRow {
  logType: string;
  kind: LogKind;
  stores: readonly string[];
  /** Default and floor: 365 (r.8(3)). */
  minimumDays?: number;
  /** null: the D1 default (minimum + job interval). A number past that needs `ceilingBasis`. `"TBD — owner"`: kept, provisional. */
  ceilingDays?: number | null | Tbd;
  ceilingBasis?: string;
  basis: string;
  owner: string;
  /** Role ids (07) that may read this log type (R13). */
  readers: readonly string[];
  integrity: IntegrityMethod;
  /** Data classes whose legal holds (17) keep these records about the held person. May be empty. */
  holdClasses: readonly string[];
  searchableDays?: number;
  /** false: not an ICT system log under CERT-In (no India-copy check). Default true. */
  ictSystem?: boolean;
  /** The store logReader searches. Default: the first in `stores`. */
  readStore?: string;
}
/** Any retentionSchedule row: 15 reads those with `logType`. */
export type RetentionRow = LogScheduleRow | { readonly classId: string; readonly [k: string]: unknown };

export interface LogType {
  readonly logType: string;
  readonly kind: LogKind;
  readonly stores: readonly string[];
  readonly minimumDays: number;
  /** null while the ceiling is TBD. */
  readonly ceilingDays: number | null;
  readonly ceiling: number | Tbd;
  readonly ceilingBasis: string | null;
  readonly basis: string;
  readonly owner: string;
  readonly readers: readonly string[];
  readonly holdClasses: readonly string[];
  readonly integrity: IntegrityMethod;
  readonly searchableDays: number | null;
  readonly ictSystem: boolean;
  readonly readStore: string;
}
export interface LogPlan {
  readonly certIn: boolean;
  readonly jobIntervalDays: number;
  readonly reviewedAt: string | null;
  readonly provisional: readonly { readonly logType: string; readonly ceiling: number | Tbd }[];
  types(): LogType[];
  type(logType: string): LogType | undefined;
  stores(): Readonly<LogStoreRow>[];
  store(name: string): Readonly<LogStoreRow> | undefined;
  cutoff(logType: string, now: Date): Date | null;
  reviewDue(now: Date): { due: boolean; reasons: string[] };
}
/** `loadRegisters(...).recipientRegister` and `.dataInventory` (27) fit as they are. */
export interface RecipientLookup { get(recipientId: string): { readonly role: string } | undefined }
export interface DataInventoryLookup { byClass(classId: string): readonly unknown[] }
export declare function loadLogPlan(
  input: { logInventory: LogInventoryInput | readonly LogStoreRow[]; retentionSchedule: readonly RetentionRow[] },
  options?: { certIn?: boolean; jobIntervalDays?: number; recipientRegister?: RecipientLookup; dataInventory?: DataInventoryLookup },
): LogPlan;

export interface SettingFinding { store: string; code: "missing" | "mismatch" | "unlisted_store"; expected: number | null; applied: number | null }
export declare function checkAppliedSettings(logPlan: LogPlan, applied: Readonly<Record<string, number | null | undefined>>): { ok: boolean; findings: SettingFinding[] };
export declare function checkOldestEntries(logPlan: LogPlan, oldest: Readonly<Record<string, { oldestAt?: string | null; createdAt?: string | null }>>, now: Date):
  { ok: boolean; findings: { store: string; logType: string; code: "unknown" | "too_young" }[] };

// ---- Log entries and batches (shared with 16) -----------------------------------------------------------------------

/** What 15 reads from a log entry. 13's `AuditRecord` fits; app log entries need `at` and an id (`eventId` or `id`). */
export interface LogEntry {
  readonly at: string;
  readonly eventId?: string;
  readonly id?: string;
  readonly subjectId?: string | null;
  readonly actorId?: string;
  readonly dataClasses?: readonly string[];
}
/** One exported batch: JSON lines of records from one log type and store. */
export interface LogBatch<E extends LogEntry = LogEntry> {
  format: "dpdp-log-batch/1";
  batchId: string;
  logType: string;
  store: string;
  /** Earliest and latest `at` in the batch. */
  from: string;
  to: string;
  count: number;
  records: E[];
}
/** The sealed manifest of a batch: digest of its canonical JSON lines, chained per logType and store, signed. No personal data. */
export interface LogBatchManifest {
  format: "dpdp-log-batch/1";
  batchId: string;
  logType: string;
  store: string;
  from: string;
  to: string;
  count: number;
  /** SHA-256 hex of the records' canonical JSON joined by "\n". */
  digest: string;
  seq: number;
  prevManifestHash: string | null;
  keyId: string;
  sealedAt: string;
  manifestHash: string;
  /** HMAC-SHA256 (key from secretStore) of manifestHash. */
  signature: string;
}
export declare function buildBatch<E extends LogEntry>(input: { logType: string; store: string; records: readonly E[] }, options?: { idFactory?: () => string }): LogBatch<E>;

// ---- Bindings -------------------------------------------------------------------------------------------------------

export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
export interface SecretStore { read(name: string): Promise<unknown> }
/** 08's `createRedactionFilter(...)` fits. */
export interface RedactionFilter { clean<T>(obj: T): T }
/** The events this utility writes. Every field is one auditRecorder (13) accepts with its defaults. */
export interface LogAuditEvent {
  eventType: "data.erase" | "data.list" | "purpose.denied" | "config.change";
  outcome: "success" | "failure" | "denied";
  actorId: string;
  actorType: ActorType;
  requestId: string | null;
  sourceAddress: string | null;
  subjectId: string | null;
  resourceType: string;
  resourceId: string;
  purposeId: string;
  failureCategory?: string;
  changedFields?: string[];
  filter?: Record<string, string | number | boolean | null>;
  rowCount?: number;
  subjectIds?: string[];
}
/** The `auditRecorder` binding, as `createAuditRecorder` (13) returns it. */
export interface AuditWriter<Tx = unknown> {
  write(event: LogAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
  write(tx: Tx, event: LogAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
}
export interface GuardContext { requestId?: string; sourceAddress?: string | null; purposeId?: string }
/** 07's `createAuthorizationGuard(...)` fits as it is. */
export interface AuthorizationGuard {
  require(actor: { id: string; type?: ActorType }, permission: string, subjectId?: string | null, ctx?: GuardContext): Promise<{ readonly roles: readonly string[] }>;
  recordDenial(actor: { id: string; type?: ActorType }, permission: string, category: string, ctx?: GuardContext): Promise<void>;
}
/** `loadRegisters(...).purposeRegister` (27) fits. */
export interface PurposeLookup { get(purposeId: string): { readonly kind: string } | undefined }
/** 17's `createLegalHoldRegister(...)` fits as it is. */
export interface LegalHoldLookup { activeFor(subjectId: string, classId: string, at: Date): Promise<unknown> }
export interface LegalHoldRegister extends LegalHoldLookup {
  place(input: { subjectId: string; classId: string; reason: string; endsAt: string | Date; placedBy: string }): Promise<{ id: string }>;
  release(holdId: string, options: { by: string }): Promise<{ id: string; subjectId: string } | null>;
}
/** The actor of a call: `auditContext.fromRequest(req)` (13), from the server session. */
export interface ActorContext {
  readonly actorId: string;
  readonly actorType: ActorType;
  readonly requestId?: string;
  readonly sourceAddress?: string | null;
}
/** A log read also names the purpose it serves (R06). */
export interface LogReadContext extends ActorContext { readonly purposeId: string }

export interface ExpiryCandidate { id: string; at: string; subjectId?: string | null; dataClasses?: readonly string[] }
/** One per store in logInventory. `erase` and `countBefore` run under the store's owner role, used only by the job. */
export interface LogStoreAdapter {
  search?(filter: LogQuery): Promise<readonly LogEntry[]>;
  expired?(beforeIso: string): Promise<readonly ExpiryCandidate[]>;
  erase?(beforeIso: string, options: { keep: string[] }): Promise<{ count?: number } | void>;
  countBefore?(beforeIso: string, options: { exclude: string[] }): Promise<number>;
  applyRetention?(days: number): unknown;
}
export type LogStores = Readonly<Record<string, LogStoreAdapter>>;

export interface DisposalRecord {
  runId: string;
  logType: string;
  store: string;
  method: DisposalMethod;
  cutoff: string | null;
  from: string | null;
  to: string | null;
  count: number;
  held: number;
  status: DisposalStatus;
  at: string;
  date: string;
}
/** Disposal records and manifests: append only. SQL in README.md. */
export interface LogAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  insertDisposal(tx: Tx, record: Readonly<DisposalRecord>): Promise<unknown>;
  disposals(): Promise<readonly DisposalRecord[]>;
  insertManifest(tx: Tx, manifest: LogBatchManifest): Promise<unknown>;
  lastManifest(tx: Tx, logType: string, store: string): Promise<LogBatchManifest | null>;
  manifests(logType: string, store: string): Promise<readonly LogBatchManifest[]>;
}

// ---- Factories ------------------------------------------------------------------------------------------------------

export interface LogIntegrity {
  seal(batch: LogBatch): Promise<LogBatchManifest>;
  verifyBatch(batch: LogBatch, manifest: LogBatchManifest): Promise<{ ok: boolean; problems: string[] }>;
  verifyChain(chain: { logType: string; store: string }): Promise<{ ok: boolean; problems: { batchId: string; problem: string }[]; count: number }>;
  shipped(input: { logType: string; store: string; digest: string }): Promise<boolean>;
  digestOf(records: readonly LogEntry[]): string;
}
export declare function createLogIntegrity<Tx = unknown>(
  deps: { adapter: LogAdapter<Tx>; secretStore: SecretStore; alertSink: AlertSink; clockSource: ClockSource },
  options?: { keyName?: string; keyId?: string },
): LogIntegrity;

export interface ExpiryRunResult { runId: string; dryRun: boolean; results: DisposalRecord[] }
export interface LogExpiryJob { run(options?: { dryRun?: boolean }): Promise<ExpiryRunResult> }
export declare function createLogExpiryJob<Tx = unknown>(
  deps: {
    logPlan: LogPlan; logStores: LogStores; legalHoldRegister: LegalHoldLookup; adapter: LogAdapter<Tx>;
    auditRecorder: AuditWriter<Tx>; alertSink: AlertSink; clockSource: ClockSource;
    /** purposeRegister id of retention duties: the purposeId of every data.erase. */
    purposeId: string;
  },
  options?: { serviceId?: string; idFactory?: () => string },
): LogExpiryJob;

export interface LogQuery { from?: string; to?: string; subjectId?: string; actorId?: string; eventType?: string; limit?: number }
export interface LogReader {
  read(ctx: LogReadContext, query: LogQuery & { logType: string }): Promise<{ records: LogEntry[]; rowCount: number; ownActions: number }>;
}
export declare function createLogReader(
  deps: { logPlan: LogPlan; logStores: LogStores; authorizationGuard: AuthorizationGuard; purposeRegister: PurposeLookup;
    auditRecorder: AuditWriter<any>; redactionFilter: RedactionFilter },
  options: { allowedPurposeIds: readonly string[] },
): LogReader;
export declare function checkReviewRoster(roster: readonly { readerId: string; reviewerId: string }[], readerIds: readonly string[]):
  { ok: boolean; missing: string[]; selfReviewed: string[] };

export interface LogAdmin {
  applySetting(ctx: ActorContext, storeName: string): Promise<{ store: string; periodDays: number }>;
  placeHold(ctx: ActorContext, input: { subjectId: string; classId: string; reason: string; endsAt: string | Date }): Promise<{ id: string }>;
  releaseHold(ctx: ActorContext, holdId: string): Promise<{ id: string; subjectId: string }>;
}
export declare function createLogAdmin(
  deps: { logPlan: LogPlan; logStores: LogStores; authorizationGuard: AuthorizationGuard; legalHoldRegister: LegalHoldRegister;
    auditRecorder: AuditWriter<any>; alertSink: AlertSink },
  options: { purposeId: string },
): LogAdmin;

export interface LogMonitor {
  readonly provisional: { field: "maxDriftMs"; value: number }[];
  checkClocks(samples: readonly { host: string; now: Date | string }[]): Promise<{ ok: boolean; drifted: { host: string; driftMs: number }[]; maxDriftMs: number }>;
  checkCapacity(usage: readonly { store: string; usedBytes: number; capacityBytes: number }[]): Promise<{ ok: boolean; high: { store: string; ratio: number | null }[] }>;
  checkReview(logPlan: LogPlan): Promise<{ due: boolean; reasons: string[] }>;
}
export declare function createLogMonitor(deps: { alertSink: AlertSink; clockSource: ClockSource },
  options?: { maxDriftMs?: number | Tbd; capacityThreshold?: number }): LogMonitor;

export interface MemoryLogAdapter extends LogAdapter<object> {
  _editManifests(fn: (list: LogBatchManifest[]) => LogBatchManifest[]): void;
  _setDown(value: boolean): void;
}
export declare function createMemoryLogAdapter(): MemoryLogAdapter;
export interface MemoryLogStore extends Required<LogStoreAdapter> {
  append(record: LogEntry): Promise<void>;
  appliedRetention(): number | null;
  all(): LogEntry[];
}
export declare function createMemoryLogStore(): MemoryLogStore;
