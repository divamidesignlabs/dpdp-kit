// Types for corrections.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with corrections.mjs. corrections.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

import type { DisclosureLog, DisclosureRow, ProcessorNotifier as SharedProcessorNotifier, ProcessorReceipt, CorrectNotice, RateLimiter } from "../shared-bindings.mjs";
export type { DisclosureLog, DisclosureRow, ProcessorReceipt, CorrectNotice, RateLimiter };
/** The shared processorNotifier (conventions): 18 calls only `correct`, which goes to every recipient of the class. */
export type ProcessorNotifier = Pick<SharedProcessorNotifier, "correct">;

export type Route = "direct" | "review";
export type Kind = "correct" | "complete" | "update";
export type DeclineReason = "data_accurate" | "data_complete" | "data_current";
export type PendingState = "pending" | "applied" | "partly_applied" | "declined";
export type ActorType = "user" | "staff" | "service" | "system";
export type Outcome = "fulfilled" | "partly_fulfilled" | "refused";
/** A field value as the API accepts it. Objects and arrays are refused. */
export type CorrectionValue = string | number | boolean;

export declare const ROUTES: readonly Route[];
export declare const KINDS: readonly Kind[];
export declare const DECLINE_REASONS: readonly DeclineReason[];
export declare const PENDING_STATES: readonly PendingState[];
export declare const PERMISSIONS: Readonly<{ request: "correction:request"; review: "correction:review"; history: "correction:history" }>;
export declare const VERIFY_METHODS: Readonly<{ contactChange: "contact-change"; assisted: "assisted" }>;
export declare const ASSISTED_CHANNEL: "assisted";
export declare const EVIDENCE_TRIGGER: "purpose_end";
export declare const TEMPLATES: Readonly<{
  received: "correction.received"; done: "correction.done"; partly: "correction.partly"; declined: "correction.declined";
}>;
export declare const ALERTS: Readonly<{ undecryptable: "correction-history-undecryptable"; propagation: "correction-propagation-failed" }>;
export declare const LIMITS: Readonly<{ changes: number; valueBytes: number; textBytes: number; evidenceRefs: number }>;
export declare const UNREADABLE: Readonly<{ unreadable: true }>;

export declare class CorrectionError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };
export declare function keyBytes(key: unknown): number;

// ---- Field rules ------------------------------------------------------------------------------------------------

/** One entry of `correctionFieldRules`, keyed by the field name `dataInventory` lists. */
export interface FieldRuleInput {
  /** The field's data class in `dataInventory`. */
  classId: string;
  /** D1. */
  route: Route;
  /** Returns the clean value; throw, or return null/undefined/"", to refuse it. */
  validate(value: CorrectionValue): CorrectionValue | null | undefined;
  /** secretStore name of the key that encrypts this field's values (D6, see 26). At least 32 bytes. */
  keyId: string;
  /** D4. Default 1. */
  reviewersNeeded?: 1 | 2;
  /** D2. false: held by a source system, derived or verified; always reviewed. Default true. */
  editable?: boolean;
  /** D3: a sign-in or recovery detail, confirmed through the current and the new contact. */
  signIn?: boolean;
  /** D5: a supporting document is required. */
  evidence?: boolean;
  /** D2: who corrects it at the source. */
  sourceOwner?: string;
  /** UTF-8 bytes. Default and maximum 1024. */
  maxBytes?: number;
}
export interface FieldRule {
  readonly field: string;
  readonly classId: string;
  readonly route: Route;
  readonly validate: (value: CorrectionValue) => CorrectionValue | null | undefined;
  readonly keyId: string;
  readonly reviewersNeeded: 1 | 2;
  readonly editable: boolean;
  readonly signIn: boolean;
  readonly evidence: boolean;
  readonly sourceOwner: string | null;
  readonly maxBytes: number;
  /** Every `dataInventory` store that holds the field (D8 internal copies). */
  readonly stores: readonly string[];
  /** true for a rule `loadFieldRules` made for a class that is not correctable (review, not editable here). */
  readonly automatic?: true;
}
export interface FieldRules {
  get(field: string): FieldRule | null;
  fields(): string[];
}
/** The parts of `loadRegisters(...).dataInventory` (27) the rules check reads. */
export interface InventoryLookup {
  classes(): readonly string[];
  byClass(classId: string): readonly { readonly class: string; readonly fields: readonly string[]; readonly store: { readonly name: string } }[];
  list(): readonly { readonly class: string; readonly fields: readonly string[] }[];
}
export interface FieldRuleOptions {
  /** Classes whose every inventory field needs a written rule. Default: the classes the rules name. */
  correctableClasses?: readonly string[];
  /** secretStore key for the automatic rules. Default: the rules' key, when they all use one. */
  defaultKeyId?: string;
  /** Who corrects each non-correctable class at its source, for the automatic rules. */
  sourceOwners?: Record<string, string>;
}
/**
 * Every other inventory field gets an automatic rule (review, editable false). A field name that is not an identifier
 * is allowed in a class that is not correctable: it gets no rule.
 */
export declare function loadFieldRules(rules: Record<string, FieldRuleInput>, dataInventory: InventoryLookup, options?: FieldRuleOptions): FieldRules;

export declare function parseChanges(body: unknown, fieldRules: FieldRules): { field: string; value: CorrectionValue; kind: "correct" | "update" }[];
export interface Decision {
  approve: boolean;
  reasonCode: DeclineReason | null;
  note: string | null;
  declineFields: Record<string, DeclineReason>;
}
export declare function parseDecision(body: unknown): Decision;

// ---- correctionStore adapter ------------------------------------------------------------------------------------

export interface Review {
  reviewerId: string;
  approve: boolean;
  declineFields: Record<string, DeclineReason>;
  note: string | null;
  at: string;
}
export interface PendingChange {
  field: string;
  kind: "correct" | "update";
  keyId: string;
  /** Encrypted with the field's key. */
  value: string;
}
export interface PendingCorrection {
  requestId: string;
  subjectId: string;
  requesterId: string;
  requesterType: ActorType;
  reason: string | null;
  evidenceRefs: string[];
  status: PendingState;
  reviews: Review[];
  reviewersNeeded: 1 | 2;
  changes: PendingChange[];
  at: string;
  decidedAt?: string;
}
export interface HistoryEntryInput {
  /** The rights request; null for a direct edit made outside one. */
  requestId: string | null;
  subjectId: string;
  field: string;
  kind: Kind;
  /** Encrypted (D6), or null when the field was empty or D6 is "names only". */
  oldValue: string | null;
  newValue: string | null;
  keyId: string | null;
  reason: string | null;
  requesterId: string;
  requesterType: ActorType;
  reviewerIds: string[];
  at: string;
}
export interface HistoryEntry extends HistoryEntryInput { id: number | string }
export interface ReadableHistoryEntry extends Omit<HistoryEntry, "oldValue" | "newValue"> {
  oldValue: CorrectionValue | null | Readonly<{ unreadable: true }>;
  newValue: CorrectionValue | null | Readonly<{ unreadable: true }>;
}
export interface PropagationRecord {
  requestId: string | null;
  /** Pass back to `propagate` on a retry, so each recipient gets the same `noticeId`. */
  batchId: string;
  /** `${batchId}:${recipientId}`, sent to processorNotifier.correct: repeats are idempotent. */
  noticeId: string;
  subjectId: string;
  recipientId: string;
  fields: string[];
  status: "confirmed" | "failed";
  ref: string | null;
  at: string;
}

/** Storage adapter. `Tx` is whatever your driver uses for a transaction. SQL for each method: README.md. */
export interface CorrectionStore<Tx = unknown> {
  /** One transaction; rolls back if `work` throws. Serialises writers (BEGIN IMMEDIATE or a row lock). */
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  /** The current value in the system of record. */
  readValue(tx: Tx, subjectId: string, field: string): Promise<CorrectionValue | null>;
  /** Write one inventory copy (store) of the field, inside the transaction; an outbox row for a store outside it. */
  writeValue(tx: Tx, change: { store: string; subjectId: string; field: string; value: CorrectionValue }): Promise<unknown>;
  insertPending(tx: Tx, row: PendingCorrection): Promise<unknown>;
  /** With `tx`: read and lock inside the transaction. */
  getPending(requestId: string, tx?: Tx): Promise<PendingCorrection | null>;
  updatePending(tx: Tx, requestId: string, changes: Partial<Pick<PendingCorrection, "reviews" | "status" | "decidedAt">>): Promise<unknown>;
  /** INSERT only: history is append-only. */
  appendHistory(tx: Tx, entry: HistoryEntryInput): Promise<unknown>;
  history(subjectId: string): Promise<HistoryEntry[]>;
  /** Requests with status "pending", oldest first (the review queue). */
  listPending(): Promise<PendingCorrection[]>;
  recordPropagation(row: PropagationRecord): Promise<unknown>;
  /** For each noticeId, its latest record, where that record failed (the retry job). */
  failedPropagations(): Promise<PropagationRecord[]>;
}

export interface MemoryCorrectionStore extends CorrectionStore<object> {
  value(store: string, subjectId: string, field: string): CorrectionValue | null;
  propagations(): PropagationRecord[];
  _tamperHistory(id: number | string, changes: Partial<HistoryEntry>): void;
}
export declare function createMemoryCorrectionStore(options?: {
  primary?: string;
  values?: Record<string, Record<string, Record<string, CorrectionValue>>>;
  fail?: "appendHistory";
}): MemoryCorrectionStore;

// ---- Bindings ---------------------------------------------------------------------------------------------------

/** The one event this utility writes. request.open / update / close are written by 31's requestRegister. */
export interface CorrectionAuditEvent {
  eventType: "data.update";
  outcome: "success";
  actorId: string;
  actorType: ActorType;
  subjectId: string;
  /** options.resourceType, default "correction". */
  resourceType: string;
  resourceId?: string;
  purposeId: string;
  changedFields?: readonly string[];
  /** The HTTP/trace request ID from auditContext. */
  requestId?: string;
  sourceAddress?: string | null;
  /** The 31 requestRegister id the change serves. */
  rightsRequestId?: string;
}
/** The `auditRecorder` binding, as `createAuditRecorder` (13) returns it. */
export interface AuditWriter<Tx = unknown, E = CorrectionAuditEvent> {
  write(event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
  write(tx: Tx, event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
}
export interface RegisterActor { actorId: string; actorType: ActorType; requestId?: string; sourceAddress?: string | null }
export interface GuardContext { requestId?: string; sourceAddress?: string | null; purposeId?: string }
/** The access utility's guard (07) fits as it is. Throws (401, 403, 404) when refused. */
export interface GuardBinding {
  require(actor: { id: string; type?: ActorType }, permission: string, subjectId?: string, ctx?: GuardContext): Promise<unknown>;
}
export interface RecipientLookup {
  get(recipientId: string): { readonly dataClasses: readonly string[] } | undefined;
  list(filter: { dataClasses: string }): readonly { readonly id: string }[];
}

/** The contact block of 20 (conventions `contactSource.current()`). */
export interface Contact { role: string; name: string; email: string; phone?: string; address?: string; isDpo: boolean }
export interface ContactSource { current(): Contact | Promise<Contact> }
/** The shared identityVerifier contract (conventions). The proof is never stored. */
export interface IdentityVerifier {
  verify(input: { subjectId: string | null; strength: string; proof?: unknown; session?: unknown }): Promise<{
    verified: boolean; subjectId?: string; method?: string; ref?: string;
  }>;
}
export type ErasureTrigger = "withdrawal" | "purpose_end" | "objection" | "field_removed" | "request" | "inactivity";

export interface CorrectionDeps<Tx = unknown> {
  correctionFieldRules: FieldRules;
  correctionStore: CorrectionStore<Tx>;
  authorizationGuard: GuardBinding;
  auditRecorder: AuditWriter<Tx>;
  /**
   * 31 (`createRequestRegister` fits as it is). `ctx` is the actor (for its request.* events); a refusal or partial
   * answer carries `{ reasonCode, basis }`. `verify` is called for a staff-assisted request (D7): 31 runs
   * identityVerifier at the `assisted` strength on that row.
   */
  requestRegister: {
    open(row: { type: "correction"; subjectId: string; channel: string }, ctx?: RegisterActor): Promise<string>;
    verify(requestId: string, proof: unknown, ctx?: RegisterActor): Promise<unknown>;
    update(requestId: string, changes: { status: "in_progress" }, ctx?: RegisterActor): Promise<unknown>;
    close(requestId: string, outcome: Outcome, details?: { reasonCode?: string | null; basis?: string | null }, ctx?: RegisterActor): Promise<unknown>;
  };
  notifier: { send(subjectId: string, templateId: string, data: Record<string, unknown>, options?: { channels?: string[] }): Promise<unknown> };
  contactSource: ContactSource;
  clockSource: { now(): Date };
  secretStore: { read(name: string): unknown };
  alertSink: { raise(name: string, details?: Record<string, unknown>): unknown };
  /** `consume("rights-request", subjectId)`; `{ allowed: false }`, or a thrown 429, throttles (numbers owned by 12). */
  rateLimiter: Pick<RateLimiter, "consume">;
  /** `loadRegisters(...).recipientRegister` (27). Needed for D8 "all". */
  recipientRegister?: RecipientLookup;
  /** Narrows D8 to recipients this person's data actually went to (04): the shared DisclosureRow, `dataClasses` read. */
  disclosureLog?: DisclosureLog;
  /**
   * Needed for D8 "all": the shared processorNotifier, `correct` only. It goes to every recipient of the class, other
   * fiduciaries as well as processors (s.8(3)). `{ confirmed: false }` (or a thrown transport error) is recorded as
   * failed and alerts; the host sends the current values of `fields`. `noticeId` makes a repeat idempotent.
   */
  processorNotifier?: ProcessorNotifier;
  /** Needed for D3 (`strength: "contact-change"`). D7 goes through `requestRegister.verify` instead. */
  identityVerifier?: IdentityVerifier;
  /** Needed for D5 evidence: `trigger: "purpose_end"`, no requestId (the request is already closed). */
  erasureQueue?: { request(job: { subjectId: string; classIds: string[]; trigger: ErasureTrigger; requestId?: string }): Promise<unknown> | unknown };
  /**
   * 05's `createFieldCipher(...)`, when 05 is built: a new value for a field in a D3 high-risk class is sealed (05's
   * `v1:` format) before the correction transaction opens, and that sealed value is what `writeValue` stores.
   */
  fieldCipher?: {
    isHighRisk(store: string, field: string): boolean;
    seal<T extends Record<string, unknown>>(ref: { store: string; subjectId: string }, record: T): Promise<Record<keyof T, unknown>>;
  };
}

export interface CorrectionOptions {
  /** purposeRegister id that rights requests are handled under; on every audit record. */
  purposeId: string;
  /** D7. Default true. */
  allowAssisted?: boolean;
  /** D6. Default "encrypted". */
  historyValues?: "encrypted" | "none";
  /** D8. Default "all". */
  propagateTo?: "all" | "internal";
  /** D5: the data class of evidence uploads, handed to erasureQueue once decided. */
  evidenceClassId?: string;
  /** The 31 D3 intake channel a request opened here gets when `ctx.channel` is absent. Default "in-app". */
  channel?: string;
  /** The data.update record's resourceType. Default "correction". */
  resourceType?: string;
  /** purposeId of a direct edit made outside a rights request (no 31 row). Default `purposeId`. */
  directPurposeId?: string;
}

/** The server-side session; `requestId` and `sourceAddress` from `auditContext.fromRequest(req)` (13). */
export interface CorrectionSession {
  actorId: string;
  actorType: ActorType;
  /** The person whose data changes: the signed-in person, or the route's person for staff after the guard. */
  subjectId?: string;
  requestId?: string;
  sourceAddress?: string | null;
}
export interface SubmitBody {
  changes: { field: string; value: CorrectionValue; kind?: "correct" | "update" }[];
  reason?: string;
  evidenceRefs?: string[];
  /** D3: the codes sent to the current and the new contact, passed to identityVerifier as `proof.codes`; never stored. */
  proof?: unknown;
}
export interface ReviewBody {
  decision: "approve" | "decline";
  reasonCode?: DeclineReason;
  note?: string;
  declineFields?: Record<string, DeclineReason>;
}
export type PropagationResult = { recipientId: string; status: "confirmed" | "failed" }[];
export interface Declined { field: string; reasonCode: DeclineReason; note: string | null }

export interface Corrections {
  /** `ctx.proof`: for staff acting for the person (D7), the proof 31 checks at the `assisted` strength; never stored. */
  submit(session: CorrectionSession & { subjectId: string }, body: SubmitBody | unknown, ctx?: { rightsRequestId?: string; channel?: string; proof?: unknown }): Promise<{
    status: 200 | 202;
    body: { reference: string | null; applied: string[]; pending: string[]; propagation: PropagationResult };
  }>;
  review(session: CorrectionSession, requestId: string, body: ReviewBody | unknown): Promise<
    | { status: 202; body: { reference: string; state: "awaiting_second_review" } }
    | { status: 200; body: { reference: string; outcome: Outcome; applied: string[]; atSource: string[]; declined: Declined[]; propagation: PropagationResult } }
  >;
  history(session: CorrectionSession, subjectId: string): Promise<ReadableHistoryEntry[]>;
  /** A retry passes the recorded `requestId` and `batchId`; `recipientIds` limits it to those recipients. */
  propagate(subjectId: string, fields: string[], options?: { requestId?: string | null; batchId?: string; recipientIds?: string[] }): Promise<PropagationResult>;
  /** The review queue, for the reviewer role. Never the proposed values. */
  pendingReviews(session: CorrectionSession): Promise<PendingReview[]>;
  /** Resend every still-failed propagation to its recipient, same noticeId. */
  retryPropagations(): Promise<{ noticeId: string; recipientId: string; status: "confirmed" | "failed" }[]>;
}
export interface PendingReview {
  requestId: string;
  subjectId: string;
  requesterId: string;
  requesterType: ActorType;
  reason: string | null;
  evidenceRefs: string[];
  reviewersNeeded: 1 | 2;
  reviewerIds: string[];
  at: string;
  fields: { field: string; kind: "correct" | "update"; sourceOwner: string | null }[];
}
export declare function createCorrections<Tx = unknown>(deps: CorrectionDeps<Tx>, options: CorrectionOptions): Corrections;
