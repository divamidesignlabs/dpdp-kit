// Types for erasure.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with erasure.mjs. erasure.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

import type { ProcessorNotifier as SharedProcessorNotifier } from "../shared-bindings.mjs";
/** The shared binding shapes (conventions.md), declared once in ../shared-bindings.d.mts. */
export type { ProcessorReceipt, RestrictNotice, EraseNotice, StopNotice, CorrectNotice, DisclosureRow, DisclosureLog } from "../shared-bindings.mjs";
export type { SharedProcessorNotifier };

export type Trigger = "withdrawal" | "purpose_end" | "objection" | "field_removed" | "request" | "inactivity";
export type JobStatus = "pending" | "restricted" | "blocked" | "erased" | "cancelled";
export type KeptReason = "minimum" | "hold" | "retention" | "purpose";
export type BlockReason = "unknown_class" | "no_eraser" | "processing_unknown" | "retention_tbd";
export type Stage = "database" | "after-database";
export type StepFailure = "store_failed" | "leftover" | "processor_unconfirmed" | "ledger_failed" | "step_failed";
export type Tbd = `TBD — ${string}`;

export declare const TRIGGERS: readonly Trigger[];
export declare const STATUSES: readonly JobStatus[];
export declare const OPEN_STATUSES: readonly ("pending" | "restricted" | "blocked")[];
export declare const KEPT_REASONS: readonly KeptReason[];
export declare const REQUEST_REASON_CODES: Readonly<{ hold: "kept_under_hold"; retention: "kept_for_law"; purpose: "kept_for_purpose" }>;
export declare const PARTIAL_REASONS: readonly ("hold" | "retention" | "purpose")[];
export declare const BLOCK_REASONS: readonly BlockReason[];
export declare const STAGES: readonly Stage[];
export declare const INACTIVITY_WARNING_HOURS: 48;
export declare const DEFAULT_SAFETY_LIMIT: 1000;
export declare const ERASURE_RESOURCE: "data-class";
export declare const TBD_PATTERN: RegExp;
/** Audit events that do not count as processing for the r.8(3) year: 17's own restrict and erase, and request.* events. */
export declare const NOT_PROCESSING_EVENTS: readonly ("data.restrict" | "data.erase" | "request.open" | "request.update" | "request.close")[];

export declare class ErasureError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };
export declare function addOneYear(date: Date): Date;

/** `erasureQueue.request(...)` input, exactly as conventions.md. Any other key is ignored. */
export interface ErasureJob {
  subjectId: string;
  classIds: readonly string[];
  trigger: Trigger;
  requestId?: string | null;
}
export declare function validateJob(job: unknown): { subjectId: string; classIds: string[]; trigger: Trigger; requestId: string | null };

export interface ProcessorConfirmation {
  recipientId: string;
  step: "restrict" | "erase";
  ref: string | null;
  at: string;
}

/** One row per subject, data class and trigger. Times are ISO-8601 UTC strings. */
export interface ErasureRow {
  id: string;
  subjectId: string;
  classId: string;
  trigger: Trigger;
  /** Rights requests (31) waiting on this row; closed when all their rows are settled. */
  requestIds: string[];
  status: JobStatus;
  /** Erasure due from here (restricted), or the end of the 48-hour warning (inactivity). */
  notBefore: string | null;
  keptReason: KeptReason | null;
  /** "r.8(3)", the hold id, or the retentionSchedule basis. */
  keptBasis: string | null;
  blockedReason: BlockReason | null;
  restrictedAt: string | null;
  warnedAt: string | null;
  erasedAt: string | null;
  attempts: number;
  lastError: StepFailure | null;
  confirmations: ProcessorConfirmation[];
  createdAt: string;
  updatedAt: string;
}
export type NewErasureRow = Omit<ErasureRow, "id">;

/** Queue storage. SQL for each method: README.md. */
export interface ErasureQueueAdapter {
  /** Insert unless an open row (pending, restricted, blocked) exists for the same subject, class and trigger. */
  insertIfAbsent(row: NewErasureRow): Promise<{ row: ErasureRow; created: boolean }>;
  update(id: string, patch: Partial<NewErasureRow>): Promise<ErasureRow>;
  /** Open rows with no `notBefore` or one at or before `nowIso`. */
  due(nowIso: string): Promise<ErasureRow[]>;
  forSubject(subjectId: string): Promise<ErasureRow[]>;
  forRequest(requestId: string): Promise<ErasureRow[]>;
  /** Reports only: `replay` never reads it (a restored copy predates the erasures); it reads `erasureLedger`. */
  erasedSince(sinceIso: string): Promise<ErasureRow[]>;
  countErasedSince(sinceIso: string): Promise<number>;
  isRequestClosed(requestId: string): Promise<boolean>;
  markRequestClosed(requestId: string, outcome: "fulfilled" | "partly_fulfilled"): Promise<void>;
}
export declare function createMemoryQueueAdapter(): ErasureQueueAdapter & { all(): ErasureRow[] };

/** One completed erasure of one class in one store. Ids only: no personal values. */
export interface ErasureLedgerEntry {
  jobId: string;
  subjectId: string;
  classId: string;
  store: string;
  /** ISO-8601 UTC. */
  erasedAt: string;
}
/**
 * `erasureLedger`: append-only record of completed erasures, kept OUTSIDE the backed-up database (a separate SQLite
 * file or database, or an object store). `replay` reads only this. `append` must ignore a repeat of (jobId, store).
 */
export interface ErasureLedger {
  append(entry: ErasureLedgerEntry): unknown | Promise<unknown>;
  /** Entries with `erasedAt >= sinceIso`. */
  since(sinceIso: string): readonly ErasureLedgerEntry[] | Promise<readonly ErasureLedgerEntry[]>;
}
export declare function createMemoryErasureLedger(): ErasureLedger & { all(): ErasureLedgerEntry[] };

// ---- Bindings ----------------------------------------------------------------------------------------------------

/** The fields read from an inventory row. `loadRegisters(...).dataInventory` (27) fits as it is. */
export interface InventoryStoreRow { readonly store: { readonly name: string } }
export interface DataInventoryLookup { byClass(classId: string): readonly InventoryStoreRow[] }
export interface RecipientLookup {
  list(filter: { role: "processor"; dataClasses: string }): readonly { readonly id: string }[];
}

export interface LegalHold {
  id: string;
  subjectId: string;
  classId: string;
  reason: string;
  endsAt: string;
  placedBy: string;
  placedAt: string;
  releasedAt: string | null;
  releasedBy?: string;
}
export interface LegalHoldLookup {
  activeFor(subjectId: string, classId: string, at: Date): Promise<{ id: string; endsAt: string } | null>;
}
export interface LegalHoldAdapter {
  insert(hold: Omit<LegalHold, "id">): Promise<LegalHold>;
  list(subjectId: string, classId: string): Promise<LegalHold[]>;
  update(id: string, patch: Partial<LegalHold>): Promise<LegalHold | null>;
}
export interface LegalHoldRegister extends LegalHoldLookup {
  place(input: { subjectId: string; classId: string; reason: string; endsAt: string | Date; placedBy: string }): Promise<LegalHold>;
  activeFor(subjectId: string, classId: string, at?: Date): Promise<LegalHold | null>;
  release(holdId: string, options: { by: string }): Promise<LegalHold | null>;
}
export declare function createLegalHoldRegister(deps: {
  adapter: LegalHoldAdapter;
  dataInventory: DataInventoryLookup;
  clockSource: ClockSource;
}): LegalHoldRegister;
export declare function createMemoryHoldAdapter(): LegalHoldAdapter;

export interface RetentionEntry {
  classId: string;
  /** Days after the last processing that another law (or 02 D3 for consent records) needs the class; null: none. */
  retainDays: number | null | Tbd;
  basis?: string | null;
  owner: string;
}
/** `until: null`: unknown, so the class is kept and the job blocked (R07). */
export interface RetentionNeed {
  until: Date | null;
  reason: "retention" | "purpose";
  basis: string | null;
}
export interface RetentionLookup {
  needFor(subjectId: string, classId: string, ctx: { trigger: Trigger; lastProcessedAt: Date; now: Date }): Promise<RetentionNeed | null>;
}
export type PurposeNeed = (subjectId: string, classId: string, ctx: { trigger: Trigger }) =>
  Date | string | null | undefined | Promise<Date | string | null | undefined>;
export interface RetentionSchedule extends RetentionLookup {
  get(classId: string): Readonly<RetentionEntry> | undefined;
  list(): Readonly<RetentionEntry>[];
}
export declare function createRetentionSchedule(entries: readonly RetentionEntry[], options?: { purposeNeed?: PurposeNeed }): RetentionSchedule;

export interface ProcessingLog {
  /** Last processing of this class for this person other than the r.8(3) retention itself (D8). null: unknown. */
  lastProcessedAt(subjectId: string, classId: string): Date | string | null | undefined | Promise<Date | string | null | undefined>;
}
/** The fields processingLogFromAudit reads from a 13 audit record. `createAuditRecorder` records fit. */
export interface ProcessingAuditRecord {
  readonly eventType: string;
  readonly outcome: string;
  readonly at: string;
  readonly subjectId?: string | null;
  readonly dataClasses?: readonly string[];
}
type MaybePromise<T> = T | Promise<T>;
/** A reference processingLog over the audit records that carry `dataClasses` (13). */
export declare function processingLogFromAudit(deps: {
  recordsFor(subjectId: string): MaybePromise<readonly ProcessingAuditRecord[] | null | undefined>;
  fallback?: (subjectId: string, classId: string) => MaybePromise<Date | string | null | undefined>;
}): { lastProcessedAt(subjectId: string, classId: string): Promise<Date | null> };

/** One per store name in dataInventory. Each method must be idempotent: jobs are retried and replayed. */
export interface StoreEraser<Row extends InventoryStoreRow = InventoryStoreRow> {
  /** "after-database" for files, caches, indexes: run only after every database store succeeded. Default "database". */
  stage?: Stage;
  /** D2: move to the restricted state, or flag it so no ordinary query returns it. */
  restrict(subjectId: string, classId: string, row: Row): unknown;
  /** D1: hard delete, irreversible anonymisation or key destruction, in every copy and version. */
  erase(subjectId: string, classId: string, row: Row): unknown;
  /** Search the store again: true if any of the person's data of this class is left. */
  holds(subjectId: string, classId: string, row: Row): boolean | Promise<boolean>;
}

/**
 * The shared processorNotifier (conventions), the two methods 17 calls. `noticeId` is `<jobId>:restrict` or
 * `<jobId>:erase`, so the processor can de-duplicate a retried instruction. `eraseAfter` is null while the erase date
 * is unknown (a TBD retention, an unknown last processing): restrict now, erase only on the second instruction.
 */
export type ProcessorNotifier = Pick<SharedProcessorNotifier, "restrict" | "erase">;
export type RequestOutcome = "fulfilled" | "partly_fulfilled" | "refused" | "withdrawn_by_requester";
export type RequestStatus = "received" | "verifying" | "in_progress" | "on_hold" | "closed";
/** The actor passed as 31's `ctx`: the erasure service. */
export interface ServiceActor { actorId: string; actorType: "service" }
/** 31's requestRegister fits as it is. A partial close carries a reasonCode and basis "s.12(3)". */
export interface RequestRegister {
  update(requestId: string, changes: { status: "in_progress" | "on_hold" }, ctx?: ServiceActor): unknown;
  close(requestId: string, outcome: "fulfilled" | "partly_fulfilled", details?: { reasonCode?: string; basis?: string }, ctx?: ServiceActor): unknown;
}
export interface Notifier {
  send(subjectId: string, templateId: string, data: Record<string, unknown>, options?: { channels?: string[] }): unknown;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }

/** The events this utility writes. Every field is one auditRecorder (13) accepts with its defaults. */
export interface ErasureAuditEvent {
  eventType: "data.restrict" | "data.erase";
  outcome: "success" | "failure";
  actorId: string;
  actorType: "service";
  subjectId: string;
  purposeId: string;
  resourceType: "data-class";
  resourceId: string;
  /** The first 31 requestRegister id the job serves; absent when no request started it. */
  rightsRequestId?: string;
  failureCategory?: string;
}
/** The `auditRecorder` binding, as `createAuditRecorder` (13) returns it. */
export interface AuditWriter<E = ErasureAuditEvent> {
  write(event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
}

export interface ErasureDeps {
  adapter: ErasureQueueAdapter;
  dataInventory: DataInventoryLookup;
  recipientRegister: RecipientLookup;
  legalHoldRegister: LegalHoldLookup;
  retentionSchedule: RetentionLookup;
  processingLog: ProcessingLog;
  storeErasers: Readonly<Record<string, StoreEraser<any>>>;
  processorNotifier: ProcessorNotifier;
  requestRegister: RequestRegister;
  notifier: Notifier;
  auditRecorder: AuditWriter;
  alertSink: AlertSink;
  clockSource: ClockSource;
  /** purposeRegister id for retention and erasure duties: the purposeId of every record. */
  erasurePurposeId: string;
  /** Required: the replay list, outside the backed-up database (README, "Replay after a restore"). */
  erasureLedger: ErasureLedger;
  /** Optional `loadRegisters(...).purposeRegister`: refuse to start if erasurePurposeId is missing. */
  purposeRegister?: { get(purposeId: string): unknown };
}
export interface ErasureOptions {
  /** Audit actor (actorType service). Default "svc-erasure". */
  serviceId?: string;
  /** D6. Default: the higher of 1000 and twice the trailing 30-day daily average of erased rows. */
  safetyLimit?: number | ((ctx: { erasedLast30Days: number }) => number | Promise<number>);
}

export interface ClassSummary {
  jobId: string;
  classId: string;
  trigger: Trigger;
  status: JobStatus;
  notBefore: string | null;
  /** When use stopped. Set for a blocked row too: a doubt blocks the erase step, never the restriction (R06). */
  restrictedAt: string | null;
  keptReason: KeptReason | null;
  keptBasis: string | null;
  blockedReason: BlockReason | null;
  lastError: StepFailure | null;
}
export interface RunDueResult {
  stopped: boolean;
  dryRun: boolean;
  count: number;
  limit: number;
  results: ClassSummary[];
}

export interface ErasureQueue {
  request(job: ErasureJob): Promise<{ jobIds: string[]; created: number }>;
  runErasure(job: ErasureJob): Promise<{ subjectId: string; classes: ClassSummary[] }>;
  runDue(options?: { dryRun?: boolean }): Promise<RunDueResult>;
  statusFor(subjectId: string): Promise<ClassSummary[]>;
  cancelInactivity(subjectId: string): Promise<number>;
  replay(options: { since: string | Date }): Promise<{ replayed: number; failed: string[] }>;
}
export declare function createErasureQueue(deps: ErasureDeps, options?: ErasureOptions): ErasureQueue;
