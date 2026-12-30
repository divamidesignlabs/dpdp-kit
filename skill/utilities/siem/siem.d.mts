// Types for siem.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with siem.mjs. siem.test.mjs does not check this file: run the command in README.md, section
// "TypeScript", after changing either file.

import type { EventType, LogBatch, LogBatchSignature } from "../shared-bindings.mjs";
export type { EventType, LogBatch, LogBatchSignature };

export type Kind = "audit" | "alert";
export type Outcome = "success" | "failure" | "denied";
export type ActorType = "user" | "staff" | "service" | "system";

export declare const SCHEMA: "dpdp-kit.siem/1";
/** The exported log batch format 15 seals and archives. */
export declare const BATCH_FORMAT: "dpdp-log-batch/1";
export declare const EVENT_TYPES: readonly EventType[];
export declare const CANONICAL_FIELDS: readonly string[];
export declare const OPTIONAL_FIELDS: readonly string[];
export declare const REQUEST_ID_PATTERN: RegExp;
export declare const LOGGING_RESOURCES: readonly ("logging" | "audit-config")[];
export declare const LIMITS: Readonly<{ valueBytes: number; alertValueBytes: number; alertKeys: number; listItems: number; lineBytes: number }>;
export declare const DEFAULT_GAP_SECONDS: 300;
export declare const PROVISIONAL_DRIFT_MS: 1000;
export declare const ALERTS: Readonly<{
  bufferHigh: "siem-buffer-high"; bufferFull: "siem-buffer-full"; deliveryFailed: "siem-delivery-failed";
  dropped: "siem-record-dropped"; deadLettered: "siem-record-dead-lettered"; disabled: "siem-forwarding-disabled";
  senderRefused: "siem-sender-refused"; forged: "siem-batch-forged"; redactionHit: "siem-redaction-hit";
  drift: "siem-clock-drift"; driftProvisional: "siem-drift-limit-provisional"; silent: "siem-source-silent";
  detection: "siem-detection"; ownerMissing: "siem-rule-owner-missing";
}>;

export declare class SiemError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };
export declare function cutBytes(value: unknown, max: number): string;

// ---- Records and batches ------------------------------------------------------------------------------------------

type FilterValue = string | number | boolean | null;
/** One forwarded audit record: every canonical field (null when empty), the optional ones given, nothing else. */
export interface SiemAuditRecord {
  schema: "dpdp-kit.siem/1";
  kind: "audit";
  source: string;
  /** Dedupe key with eventId: delivery is at least once. */
  outboxId: string;
  eventId: string;
  eventType: EventType;
  outcome: Outcome;
  actorId: string;
  actorType: ActorType;
  subjectId: string | null;
  resourceType: string;
  resourceId: string | null;
  purposeId: string | null;
  requestId: string | null;
  sourceAddress: string | null;
  at: string;
  /** Set when the stored requestId failed REQUEST_ID_PATTERN and was replaced (R05). */
  requestIdReplaced?: true;
  changedFields?: string[];
  failureCategory?: string;
  priorFailures?: number;
  userAgent?: string;
  identifierHash?: string;
  exportManifestId?: string;
  oldRoles?: string[];
  newRoles?: string[];
  requestedBy?: string;
  rightsRequestId?: string;
  dataClasses?: string[];
  endReason?: string;
  filter?: Record<string, FilterValue>;
  rowCount?: number;
  subjectIds?: string[];
}
export interface SiemAlertRecord {
  schema: "dpdp-kit.siem/1";
  kind: "alert";
  source: string;
  outboxId: string;
  alertId: string;
  name: string;
  at: string;
  /** Scalar values and lists of scalars only, cut to LIMITS.alertValueBytes, redacted. */
  details: Record<string, FilterValue | FilterValue[]>;
}
export type SiemRecord = SiemAuditRecord | SiemAlertRecord;

/**
 * The exported log batch 16 sends: the shared `LogBatch` (15's shape, ../shared-bindings.d.mts) with the transport
 * fields always set: `source`, `createdAt`, `digest` (15's digest of the same records) and `signature`.
 */
export type SiemBatch = LogBatch<SiemRecord> & Required<Pick<LogBatch<SiemRecord>, "source" | "createdAt" | "digest" | "signature">>;

export declare function toLine(record: object): string;
export declare function redactRecord<T extends object>(record: T, redactionFilter: RedactionFilter): { record: T; hit: boolean };
export declare function canonicalJson(value: unknown): string;
export declare function batchDigest(records: readonly object[]): string;

/** An outbox entry, as `claim` returns it. */
export interface OutboxEntry {
  id: string | number;
  kind: Kind;
  payload: unknown;
  attempts: number;
  enqueuedAt?: string | null;
  nextAttemptAt?: string | null;
  leasedUntil?: string | null;
  deadReason?: string | null;
}
export declare function toSiemRecord(
  entry: Pick<OutboxEntry, "id" | "kind" | "payload">,
  options: { source: string; redactionFilter: RedactionFilter; requestIdPattern?: RegExp; idFactory?: () => string;
    /** Put before the entry's id in `outboxId` (the shipper uses `<index>:` when it reads several outboxes). */
    outboxPrefix?: string },
): { record: SiemRecord; line: string; redactionHit: boolean };
export declare function buildBatch(
  batch: { logType: Kind; store: string; source: string; batchId: string; createdAt: string; records: readonly SiemRecord[] },
  key: string | Uint8Array,
  keyName: string,
): SiemBatch;
export type VerifyReason = "bad_shape" | "count_mismatch" | "digest_mismatch" | "bad_signature";
export declare function verifyBatch(batch: unknown, key: string | Uint8Array): { ok: true } | { ok: false; reason: VerifyReason };

// ---- Bindings -----------------------------------------------------------------------------------------------------

export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
/** 08's `createRedactionFilter(...)` fits as it is. */
export interface RedactionFilter { text(s: string): string; clean<T>(obj: T): T }
/** 26's `createSecretStore(...)` fits as it is. The signing key is read before any transaction. */
export interface SecretReader { read(name: string): Promise<string | Uint8Array> }
/** Every event this utility writes; each field is one 13's recorder accepts. */
export interface SiemAuditEvent {
  eventType: "log.pipeline.gap" | "config.change";
  outcome: "success" | "failure";
  failureCategory?: "delivery_failed";
  actorId: string;
  actorType: ActorType;
  subjectId: null;
  resourceType: "log-pipeline" | "logging";
  resourceId: string;
  purposeId: string;
  requestId: string | null;
  sourceAddress: string | null;
  changedFields?: string[];
}
/** 13's `createAuditRecorder(...)` fits as it is. Only `write(event, options?)` is used, never inside a transaction. */
export interface AuditWriter { write(event: SiemAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown> }
/** The transport to the SIEM collector: `createHttpsSender(...)`, a vendor SDK, or a syslog-over-TLS client. */
export interface SiemStore { send(batch: SiemBatch): Promise<{ acknowledged: boolean; ref?: string }> }
/** What stop and start take: 13's `auditContext.fromRequest(req)` fits as it is. Only these four fields are read. */
export interface SiemContext {
  readonly actorId: string;
  readonly actorType: ActorType;
  readonly requestId?: string | null;
  readonly sourceAddress?: string | null;
}

/** The durable outbox. Every method but `transaction` runs inside it and takes its `tx`. SQL: README.md, "Adapter". */
export interface Outbox<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  /** Returns how many entries were accepted (a bounded queue may accept fewer). */
  enqueue(tx: Tx, entries: readonly { kind: Kind; payload: unknown; enqueuedAt?: string | null }[]): Promise<number>;
  claim(tx: Tx, options: { limit: number; now: string; leaseUntil: string }): Promise<OutboxEntry[]>;
  ack(tx: Tx, ids: readonly (string | number)[]): Promise<void>;
  retry(tx: Tx, items: readonly { id: string | number; nextAttemptAt: string }[]): Promise<void>;
  deadLetter(tx: Tx, ids: readonly (string | number)[], reason: string): Promise<void>;
  stats(tx: Tx): Promise<{ pending: number; dead: number }>;
}
export declare function createMemoryOutbox(options?: { capacity?: number }): Outbox<object> & {
  /** Test-only. */
  _rows(): Required<OutboxEntry>[];
  _setDown(value: boolean): void;
};

// ---- Shipper ------------------------------------------------------------------------------------------------------

export interface ShipperHealth {
  source: string;
  pending: number;
  dead: number;
  capacity: number;
  /** At or over highWaterFraction (default 80%) of capacity. */
  high: boolean;
  full: boolean;
  consecutiveFailures: number;
  failingSince: string | null;
  /** Failing for at least gapSeconds (the D8 time). */
  outage: boolean;
  lastDeliveryAt: string | null;
  deadLetters: number;
  stopped: boolean;
}
export interface ShipResult {
  sent: number;
  batchIds?: string[];
  deadLettered?: number;
  failed?: number;
  reason?: string;
  stopped?: true;
}
export interface SiemShipper {
  ship(): Promise<ShipResult>;
  drain(options?: { maxBatches?: number }): Promise<{ sent: number; reason?: string }>;
  check(): Promise<ShipperHealth>;
  health(): ShipperHealth;
  /** D6: throws SiemError 503 `logging_unavailable` for a listed action while logs cannot leave. Call before your transaction. */
  guard(action: string): Promise<void>;
  /** Writes config.change on `logging` (refused with 503 if the audit store is down) and alerts. */
  stop(ctx: SiemContext): Promise<void>;
  start(ctx: SiemContext): Promise<void>;
}
export declare function createSiemShipper<Tx>(
  deps: (
    /** One outbox. */
    | { outbox: Outbox<Tx>; outboxes?: undefined }
    /** Several (13's audit outbox and the alert outbox, each on its own connection): each shipped in its own order. */
    | { outboxes: readonly Outbox<any>[]; outbox?: undefined }
  ) & {
    siemStore: SiemStore;
    secretStore: SecretReader;
    redactionFilter: RedactionFilter;
    alertSink: AlertSink;
    clockSource: ClockSource;
    auditRecorder: AuditWriter;
    idFactory?: () => string;
  },
  options: {
    source: string;
    keyName: string;
    /** D6: one day of peak volume, in records. */
    capacity: number;
    securityPurposeId: string;
    store?: string;
    batchSize?: number;
    serviceActorId?: string;
    /** D8. Default 300. */
    gapSeconds?: number;
    failAlertAfter?: number;
    leaseSeconds?: number;
    maxBackoffSeconds?: number;
    highWaterFraction?: number;
    /** D6: the admin actions refused while logs cannot leave. */
    failClosedActions?: readonly string[];
    requestIdPattern?: RegExp;
  },
): SiemShipper;

// ---- Alert forwarder ----------------------------------------------------------------------------------------------

export interface AlertForwarder<R = unknown> {
  /** Calls the host sink and returns its result; the outbox write is queued, never awaited. */
  raise(name: string, details?: Record<string, unknown>): R;
  flush(): Promise<void>;
  drops(): number;
}
export declare function createAlertForwarder<R = unknown, Tx = unknown>(
  deps: { alertSink: { raise(name: string, details?: Record<string, unknown>): R }; outbox: Outbox<Tx>; clockSource: ClockSource; idFactory?: () => string },
  options: { source: string },
): AlertForwarder<R>;

// ---- HTTPS sender -------------------------------------------------------------------------------------------------

export interface FetchInit {
  method: "POST";
  redirect: "error";
  body: string;
  headers: Record<string, string>;
  signal: AbortSignal;
}
/** The global `fetch` (Node 18+) fits, as does undici's fetch with a mutual-TLS dispatcher bound in. */
export type FetchLike = (url: string, init: FetchInit) => Promise<{ ok: boolean; status: number }>;
export declare function createHttpsSender(
  deps: { fetch: FetchLike },
  options: { url: string; headers?: Readonly<Record<string, string>>; timeoutMs?: number },
): SiemStore;

// ---- Collector ----------------------------------------------------------------------------------------------------

export interface SenderEntry {
  /** Name of the sender's signing key in secretStore. */
  keyName: string;
  /** The source's normal maximum gap; silent after twice this (D8). Omit for always-busy sources (300 s). */
  maxGapSeconds?: number;
}
export interface Collector {
  /** True while maxDriftMs is "TBD — owner" (15). */
  readonly provisional: boolean;
  /** 403 `sender_not_listed`, 400 `batch_forged`. */
  accept(senderId: string, batch: unknown): Promise<{ accepted: number; records: SiemRecord[]; lines: string[] }>;
  checkSilence(): Promise<string[]>;
}
export declare function createCollector(
  deps: { secretStore: SecretReader; redactionFilter: RedactionFilter; alertSink: AlertSink; clockSource: ClockSource },
  options: { senders: Readonly<Record<string, SenderEntry>>; maxDriftMs?: number | `TBD${string}`; defaultSilentSeconds?: number },
): Collector;

// ---- Detection ----------------------------------------------------------------------------------------------------

export interface DetectionRule {
  id: string;
  when: Readonly<Record<string, string | readonly string[]>>;
  groupBy: readonly string[];
  count?: number;
  windowMinutes: number;
  distinct?: string;
  overBaseline?: number;
  staffSubject?: boolean;
}
export interface LoadedRule extends DetectionRule {
  owner: string | null;
  response: string | null;
}
export interface Firing { ruleId: string; owner: string | null; group: string | null; count: number }
export declare const DEFAULT_RULES: readonly DetectionRule[];
export interface Detector {
  readonly rules: readonly LoadedRule[];
  /** True while any rule has no owner or response (D7). */
  readonly provisional: boolean;
  evaluate(records: readonly object[], context: {
    now: Date;
    /** Per actorId: rows exported or listed per day, averaged over 30 days. */
    baselines?: Readonly<Record<string, number>>;
    isStaffAccount?: (subjectId: string) => boolean;
  }): Promise<Firing[]>;
}
export declare function createDetector(
  deps: { alertSink: AlertSink },
  options?: {
    owners?: Readonly<Record<string, { owner: string; response: string }>>;
    overrides?: Readonly<Record<string, { count?: number; windowMinutes?: number; overBaseline?: number }>>;
    rules?: readonly DetectionRule[];
  },
): Detector;
