// Types for withdrawal.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with withdrawal.mjs. withdrawal.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

import type { GuardianFields, GuardianVerification, ProcessorNotifier as SharedProcessorNotifier, ProcessorReceipt, StopNotice } from "../shared-bindings.mjs";
export type { GuardianFields, GuardianVerification };
export type { ProcessorReceipt, StopNotice };

export type ActorType = "user" | "staff" | "service";
export type TaskKind = "processor" | "erasure" | "confirmation";

export declare const ANY_CHANNEL: "any";
export declare const WITHDRAW_PERMISSION: "consent:write";
export declare const HISTORY_PERMISSION: "consent:read";
export declare const BODY_FIELDS: readonly ("purposeId" | "channel")[];
export declare const HISTORY_FIELDS: readonly (keyof HistoryEntry)[];
export declare const TASK_KINDS: readonly TaskKind[];
export declare const TASK_UPDATE_FIELDS: readonly (keyof TaskUpdate)[];
export declare const CONFIRMATION_TEMPLATE: "consent-withdrawn-confirmation";
export declare const LINK_KEY_NAME: "withdraw-link-hmac-key";
/** Copied from `ctx.guardian` onto the withdrawal record (R07), as 02 does on a grant. */
export declare const GUARDIAN_FIELDS: readonly (keyof GuardianFields)[];
export declare const ALERTS: Readonly<{ processor: "processor-stop-unconfirmed"; handover: "withdrawal-handover-failed" }>;
/** Erasure task refs that mean nothing was handed to 17; any other ref is 17's job ids, and 17 closes the 31 row. */
export declare const ERASURE_SKIPPED: readonly ["still-granted", "no-classes"];

export declare class WithdrawalError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };
export declare function parseRequest(body: unknown): { purposeId: string; channel?: string };
export declare function keyBytes(key: unknown): number;

// ---- Bindings: the shapes this utility calls. The real 02, 07, 13 and 27 utilities fit them as they are. ------

/** A consent row as consentStore (02) returns it. Only these fields are read. */
export interface ConsentRowView {
  readonly id: number | string;
  readonly subjectId: string;
  readonly purposeId: string;
  readonly channel: string;
  readonly state: "granted" | "denied" | "withdrawn" | "expired";
  readonly noticeVersion: string;
  readonly noticeHash: string;
  readonly language: string;
  readonly source: "direct" | "consentManager";
  readonly proxy: boolean;
  readonly actorId: string;
  readonly actorType: ActorType;
  readonly guardianSubjectId?: string | null;
  readonly at: string;
}

/** The withdrawn record this utility appends: every field set by the server. */
export interface WithdrawnRecord {
  subjectId: string;
  purposeId: string;
  channel: string;
  state: "withdrawn";
  noticeVersion: string;
  noticeHash: string;
  language: string;
  source: "direct";
  consentManagerId: null;
  proxy: boolean;
  actorId: string;
  actorType: ActorType;
  /** The four guardian fields of `ctx.guardian` when a verified guardian withdraws (R07); otherwise null. */
  guardianSubjectId: string | null;
  verificationMethod: string | null;
  verificationRef: string | null;
  verifiedBy: string | null;
  at: string;
}

/** `createConsentStore(...)` (02) fits as it is. */
export interface WithdrawalConsentStore<Tx = unknown> {
  appendAll(records: WithdrawnRecord[], options?: { onAppended?: (tx: Tx, saved: ConsentRowView[]) => unknown }): Promise<unknown>;
  latest(subjectId: string, purposeId: string, channel?: string): Promise<ConsentRowView | null>;
  hasConsent(subjectId: string, purposeId: string, channel?: string): Promise<boolean>;
  history(subjectId: string): Promise<ConsentRowView[]>;
}

export interface WithdrawalAuditEvent {
  eventType: "consent.withdraw";
  outcome: "success" | "failure";
  failureCategory?: "processor_unconfirmed" | "processor_send_failed";
  actorId: string;
  actorType: ActorType | "system";
  subjectId: string;
  purposeId: string;
  resourceType: "consent" | "processor";
  resourceId: string;
  /** The HTTP/trace request ID from auditContext. */
  requestId?: string;
  sourceAddress?: string | null;
  /** The 31 requestRegister id when the withdrawal came through the rights desk. */
  rightsRequestId?: string;
}

/** `createAuditRecorder(...)` (13) with its defaults fits as it is. */
export interface AuditWriter<Tx = unknown> {
  write(event: WithdrawalAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
  write(tx: Tx, event: WithdrawalAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
}

/** `createAuthorizationGuard(...)` (07) fits as it is. Throws, with a status, when refused. */
export interface WithdrawalGuard {
  require(actorId: string, permission: string, subjectId: string, ctx?: { requestId?: string; sourceAddress?: string | null }): unknown;
}

/** The purposeRegister fields read. `loadRegisters(...).purposeRegister` (27) fits as it is. */
export interface PurposeView {
  readonly id: string;
  readonly ground: string;
  readonly description?: string;
  readonly label?: string;
  readonly channels?: readonly string[];
  readonly dataClasses?: readonly string[];
  readonly groundBasis?: string;
}
export interface WithdrawalPurposeRegister {
  get(purposeId: string): PurposeView | undefined;
  list(): readonly PurposeView[];
  classesOnlyFor(subjectId: string, purposeId: string): Promise<readonly string[]>;
}
/** `loadRegisters(...).recipientRegister` (27) fits as it is. */
export interface WithdrawalRecipientRegister {
  list(filter: { role: "processor"; purposeIds: string }): readonly { readonly id: string }[];
}

/**
 * The shared processorNotifier (../shared-bindings.d.mts); 03 calls only `stop`, which returns `{ confirmed, ref? }`
 * and never throws for "not confirmed", only for a transport error. `noticeId` lets it ignore repeats.
 */
export type ProcessorNotifier = Pick<SharedProcessorNotifier, "stop">;
/**
 * Hand-over to 17, which applies holds and the r.8(3) minimum. `createErasureQueue(...)` fits as it is; the returned
 * `jobIds` are stored on the task. With a `requestId`, 17 closes that 31 row.
 */
export interface ErasureQueue {
  request(job: { subjectId: string; classIds: string[]; trigger: "withdrawal"; requestId?: string }): Promise<{ jobIds: readonly string[]; created: number }>;
}
export interface Notifier {
  send(subjectId: string, templateId: string, data: { items: WithdrawnItem[]; continues: ContinuingProcessing[] }): Promise<unknown>;
}
/**
 * The rights desk's register (31; `createRequestRegister` fits as it is); only used when a withdrawal came through it
 * with a rightsRequestId. 03 closes the row only when no erasure job carries it (17 closes it otherwise).
 */
export interface RequestRegister {
  /** Checks a rightsRequestId: it must be this person's open `withdrawal` row. */
  get(requestId: string): Promise<{ subjectId: string | null; type: string; status: string } | null>;
  update(requestId: string, change: { status: "in_progress" }, ctx: RequestActor): Promise<unknown>;
  close(requestId: string, outcome: "fulfilled", details: Record<string, never>, ctx: RequestActor): Promise<unknown>;
}
/** The actor passed to 31 as `ctx`: the withdrawing person or staff, or the job actor on a retry. */
export interface RequestActor {
  actorId: string;
  actorType: ActorType | "system";
  requestId?: string;
  sourceAddress?: string | null;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
export interface SecretStore { read(name: string): unknown }

// ---- Tasks and their storage -----------------------------------------------------------------------------------

export interface WithdrawnItem { purposeId: string; channel: string }

export interface TaskUpdate {
  status: "open" | "done";
  attempts: number;
  lastAttemptAt: string | null;
  lastError: "unconfirmed" | "send_failed" | null;
  doneAt: string | null;
  ref: string | null;
}
export interface WithdrawalTask extends TaskUpdate {
  id: number | string;
  batchId: string;
  kind: TaskKind;
  subjectId: string;
  purposeId: string | null;
  channel: string | null;
  recipientId: string | null;
  rightsRequestId: string | null;
  createdAt: string;
  dueBy: string | null;
  items: WithdrawnItem[] | null;
}
export type NewTask = Omit<WithdrawalTask, "id">;

/** Storage adapter. Same database as consentStore: `insertAll` gets the consent transaction's `tx`. */
export interface TaskAdapter<Tx = unknown> {
  insertAll(tx: Tx, tasks: NewTask[]): Promise<WithdrawalTask[]>;
  get(id: number | string): Promise<WithdrawalTask | null>;
  open(): Promise<WithdrawalTask[]>;
  forBatch(batchId: string): Promise<WithdrawalTask[]>;
  update(id: number | string, changes: Partial<TaskUpdate>): Promise<void>;
}
export interface MemoryTaskAdapter extends TaskAdapter<any> {
  all(): WithdrawalTask[];
}
export declare function createMemoryAdapter(options?: { failInsert?: boolean }): MemoryTaskAdapter;

// ---- Consequences, links, withdrawal ---------------------------------------------------------------------------

export interface ContinuingProcessing {
  readonly purposeId: string;
  readonly label: string;
  readonly ground: string;
  readonly groundBasis: string | null;
}
export interface Consequences {
  readonly purposeId: string;
  readonly label: string;
  readonly channels: readonly string[];
  readonly processors: readonly string[];
  readonly continues: readonly ContinuingProcessing[];
  readonly retainedUnder: "r.8(3)";
}
export declare function describeConsequences(
  registers: { purposeRegister: Pick<WithdrawalPurposeRegister, "get" | "list">; recipientRegister: WithdrawalRecipientRegister },
  purposeId: string,
  channel?: string,
): Consequences;

export interface WithdrawLinks {
  sign(claims: { subjectId: string; purposeId: string; channel?: string }): Promise<string>;
  verify(token: unknown): Promise<{ readonly subjectId: string; readonly purposeId: string; readonly channel?: string }>;
}
export declare function createWithdrawLinks(deps: {
  secretStore: SecretStore;
  clockSource: ClockSource;
  keyName?: string;
  ttlHours?: number;
}): WithdrawLinks;

export interface WithdrawalSession {
  subjectId: string;
  actorId: string;
  actorType: ActorType;
  /** From `auditContext.fromRequest(req)` (13). */
  requestId?: string;
  sourceAddress?: string | null;
}
/** Server-side context, never client input. */
export interface WithdrawalContext {
  /** The identityVerifier result for an assisted (staff) withdrawal (D6). */
  verifiedIdentity?: { verified: boolean; subjectId?: string };
  /**
   * R07: 32's `guardianVerifier.verify(...)` result when a guardian withdraws for the person (`session.actorId` is the
   * guardian). It must name the session's actor as `guardianSubjectId` and the session's person as `subjectId`
   * (403 `guardian_mismatch`), as 02 requires; the record then carries proxy and the four guardian fields.
   */
  guardian?: GuardianVerification;
  /**
   * The requestRegister row when the withdrawal came through the rights desk (31). It must be this person's open
   * `withdrawal` row, or the call is refused (409 bad_rights_request); needs `requestRegister`.
   */
  rightsRequestId?: string;
}
/** The audit actor of a job or webhook: `auditContext.forJob(serviceId)` (13) fits. */
export interface JobActor {
  actorId: string;
  actorType: ActorType | "system";
  requestId?: string;
  sourceAddress?: string | null;
}
export interface HistoryEntry {
  purposeId: string;
  channel: string;
  state: "granted" | "denied" | "withdrawn" | "expired";
  source: "direct" | "consentManager";
  proxy: boolean;
  actorType: ActorType;
  at: string;
}
export interface WithdrawResult {
  status: 201;
  body: {
    withdrawn: number;
    items: WithdrawnItem[];
    processors: { told: number; confirmed: number; open: number };
    continues: ContinuingProcessing[];
  };
}

export interface WithdrawalDeps<Tx = unknown> {
  consentStore: WithdrawalConsentStore<Tx>;
  auditRecorder: AuditWriter<Tx>;
  authorizationGuard: WithdrawalGuard;
  clockSource: ClockSource;
  recipientRegister: WithdrawalRecipientRegister;
  purposeRegister: WithdrawalPurposeRegister;
  processorNotifier: ProcessorNotifier;
  /** 17. Leave out until 17 is built: hand-overs stay open (`erasure_not_wired`) and alert until it is wired. */
  erasureQueue?: ErasureQueue;
  alertSink: AlertSink;
  adapter: TaskAdapter<Tx>;
  requestRegister?: RequestRegister;
  /** D4 "on screen plus a message". Leave out for on screen only. */
  notifier?: Notifier;
}
export interface WithdrawalOptions {
  /** D1: hours a processor has to confirm a stop. Required once any consent purpose has a processor: s.6(6) sets no number. */
  confirmWithinHours?: number;
  /** D6: staff may withdraw for a person after an identity check (default true). */
  allowAssisted?: boolean;
  confirmationTemplate?: string;
  idFactory?: () => string;
}

export interface Withdrawal {
  withdraw(session: WithdrawalSession, body: unknown, ctx?: WithdrawalContext): Promise<WithdrawResult>;
  withdrawAll(session: WithdrawalSession, ctx?: WithdrawalContext): Promise<WithdrawResult>;
  consequences(purposeId: string, channel?: string): Consequences;
  history(session: WithdrawalSession): Promise<HistoryEntry[]>;
  retryOpen(actor: JobActor): Promise<{ attempted: number; done: number; open: number }>;
  confirmStop(
    noticeId: string,
    confirmation: { ref?: string },
    actor: JobActor,
  ): Promise<{ status: 200; body: { confirmed: true } | { alreadyConfirmed: true } }>;
}
export declare function createWithdrawal<Tx = unknown>(deps: WithdrawalDeps<Tx>, options?: WithdrawalOptions): Withdrawal;
