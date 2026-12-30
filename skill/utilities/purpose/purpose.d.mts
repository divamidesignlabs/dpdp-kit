// Types for purpose.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with purpose.mjs. purpose.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

import type { DisclosureLog as SharedDisclosureLog, DisclosureRow, ProcessorNotifier as SharedProcessorNotifier, ProcessorReceipt, StopNotice } from "../shared-bindings.mjs";
/** The shared shapes (../shared-bindings.d.mts): 04 writes the `DisclosureRow` 18 and 19 read. */
export type { DisclosureRow, ProcessorReceipt, StopNotice };

export type ActorType = "user" | "staff" | "service";
export type FlowKind = "use" | "disclose";
export type ChildRestrictedKind = "tracking" | "profiling" | "advertising";
export type DenialCategory =
  | "unclassified_flow" | "reason_missing" | "reason_not_permitted" | "class_outside_purpose" | "ground_undecided"
  | "ground_basis_missing" | "not_a_disclosure" | "recipient_not_allowed" | "recipient_contract_undecided" | "recipient_class"
  | "no_permission" | "no_consent" | "objected" | "child_restricted" | "check_error";

export declare const CHILD_RESTRICTED_KINDS: readonly ChildRestrictedKind[];
export declare const OBJECT_PERMISSION: "consent:write";
/** Staff listing a person's objection choices need this; the person may always list her own. */
export declare const CHOICES_PERMISSION: "consent:read";
/** A provisional-ground alert is raised at most once per purpose in this many milliseconds (one hour). */
export declare const PROVISIONAL_ALERT_MS: number;
export declare const ANY_CHANNEL: "any";
export declare const FLOW_KINDS: readonly FlowKind[];
export declare const DENIAL_CATEGORIES: readonly DenialCategory[];
export declare const ALERTS: Readonly<{
  undecided: "purpose-check-undecided"; unclassified: "purpose-flow-unclassified"; provisional: "purpose-ground-provisional";
  processor: "objection-processor-unconfirmed"; handover: "objection-handover-failed";
}>;
export declare const ERASURE_SKIPPED: readonly ["no-classes"];
export declare const TASK_UPDATE_FIELDS: readonly (keyof TaskUpdate)[];

export declare class PurposeError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };

// ---- Bindings: the shapes this utility calls. The real 02, 07, 13, 17 and 27 utilities fit them as they are. -----

/** The purposeRegister fields read. `loadRegisters(...).purposeRegister` (27) fits as it is. */
export interface PurposeView {
  readonly id: string;
  readonly description: string;
  readonly ground: string;
  readonly kind: string;
  readonly dataClasses: readonly string[];
  readonly recipients: readonly string[];
  readonly exemption: string | null;
  readonly groundBasis?: string;
  readonly label?: string;
  readonly channels?: readonly string[];
}
export interface PurposeRegister {
  get(purposeId: string): PurposeView | undefined;
  list(): readonly PurposeView[];
  classesOnlyFor(subjectId: string, purposeId: string): Promise<readonly string[]>;
}
/** `loadRegisters(...).recipientRegister` (27) fits as it is. */
export interface RecipientView {
  readonly id: string;
  readonly role: string;
  readonly dataClasses: readonly string[];
  readonly contract: { readonly ref: string };
}
export interface RecipientRegister {
  get(recipientId: string): RecipientView | undefined;
  allowed(recipientId: string, purposeId: string): boolean;
  list(filter: { role: "processor"; purposeIds: string }): readonly { readonly id: string }[];
}
/** `createConsentStore(...)` (02) fits as it is. */
export interface ConsentCheck { hasConsent(subjectId: string, purposeId: string, channel?: string): Promise<boolean> }
/** `createObjections(...)` fits as it is; so does any store with `has`. */
export interface ObjectionRegister { has(subjectId: string, purposeId: string): Promise<boolean> }
/** 32's child flag. Unknown (`null`, or no boolean `isChild`) refuses a child-restricted purpose (503, D3). */
export interface SubjectProfile {
  get(subjectId: string): Promise<{ isChild?: boolean | null } | null | undefined> | { isChild?: boolean | null } | null | undefined;
}
export interface GuardContext { requestId?: string; sourceAddress?: string | null; purposeId?: string }
/** `createAuthorizationGuard(...)` (07) fits as it is. Throws, with a status, when refused. */
export interface PurposeGuard {
  require(actor: { id: string; type: ActorType }, permission: string, subjectId: string, ctx?: GuardContext): Promise<unknown>;
  /** 07's catalogue. When present, every flow permission must have `event: null` (04 writes the one use record). */
  readonly catalogue?: { permission(id: string): { readonly event: string | null } | null | undefined };
}
export interface PurposeAuditEvent {
  eventType: "purpose.denied" | "data.read" | "data.disclose" | "objection.received";
  outcome: "success" | "denied";
  actorId: string;
  actorType: ActorType;
  subjectId: string;
  purposeId: string;
  resourceType: "flow" | "recipient" | "objection";
  resourceId?: string | null;
  failureCategory?: DenialCategory;
  dataClasses?: readonly string[];
  requestId?: string | null;
  sourceAddress?: string | null;
  rightsRequestId?: string;
}
/** `createAuditRecorder(...)` (13) with its defaults fits as it is. */
export interface AuditWriter<Tx = unknown> {
  write(event: PurposeAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
  write(tx: Tx, event: PurposeAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
/** 03's processorNotifier, shared (../shared-bindings.d.mts): 04 calls only `stop`. */
export type ProcessorNotifier = Pick<SharedProcessorNotifier, "stop">;
/** Hand-over to 17. `createErasureQueue(...)` fits as it is. */
export interface ErasureQueue {
  request(job: { subjectId: string; classIds: string[]; trigger: "purpose_end" | "objection"; requestId?: string }): Promise<{ jobIds: readonly string[]; created: number }>;
}
/** The actor of a check: `auditContext.fromRequest(req)` or `.forJob(serviceId)` (13). `system` is refused (401). */
export interface PurposeActor {
  readonly actorId: string;
  readonly actorType: ActorType | "system";
  readonly requestId?: string | null;
  readonly sourceAddress?: string | null;
}

// ---- flowPurposeMap -------------------------------------------------------------------------------------------

export interface FlowDefinition {
  /** One purpose; with `permission`. */
  purposeId?: string;
  /** The 07 permission ("resource:action") that runs the flow. */
  permission?: string;
  /** D6, staff reports and reveals: purpose id -> permission; the caller passes the chosen `reason`. */
  reasons?: Record<string, string>;
  /** The classes the flow reads or sends; default every class of the purpose. */
  dataClasses?: string[];
  /** Required for a consent purpose with channels: one of them. */
  channel?: string;
  kind?: FlowKind;
  description?: string;
}
export interface FlowMapDefinition { version?: string; flows: Record<string, FlowDefinition> }
export interface Flow {
  readonly flowId: string;
  readonly kind: FlowKind;
  readonly purposeId: string | null;
  readonly permission: string | null;
  readonly reasons: Readonly<Record<string, string>> | null;
  readonly dataClasses: readonly string[] | null;
  readonly channel: string | null;
}
export interface FlowPurposeMap {
  readonly version: string | null;
  get(flowId: string): Flow | undefined;
  list(): readonly Flow[];
}
/** `def` is checked at run time (a wrong map throws 500 `flow_map_invalid`): pass `JSON.parse(text)` as it is. */
export declare function loadFlowPurposeMap(def: unknown, deps: { purposeRegister: Pick<PurposeRegister, "get"> }): FlowPurposeMap;
export declare function checkFlowCoverage(
  flowMap: FlowPurposeMap,
  uses: readonly { name: string; flowId?: string | null }[],
): { unmapped: string[]; unused: string[] };

// ---- Storage --------------------------------------------------------------------------------------------------

export interface StoredDisclosure extends Required<DisclosureRow> { id: number | string }
export interface ObjectionRow {
  subjectId: string;
  purposeId: string;
  at: string;
  actorId: string;
  actorType: ActorType;
  rightsRequestId: string | null;
}
export interface StoredObjection extends ObjectionRow { id: number | string }
export interface TaskUpdate {
  status: "open" | "done";
  attempts: number;
  lastAttemptAt: string | null;
  lastError: "unconfirmed" | "send_failed" | "erasure_not_wired" | null;
  doneAt: string | null;
  /** The processor's confirmation ref, 17's job ids, or "no-classes". */
  ref: string | null;
}
export interface ObjectionTask extends TaskUpdate {
  id: number | string;
  objectionId: number | string;
  kind: "processor" | "erasure";
  subjectId: string;
  purposeId: string;
  recipientId: string | null;
  createdAt: string;
}
export type NewTask = Omit<ObjectionTask, "id">;
/** Storage adapter (SQL in README.md). Every method that takes `tx` runs inside `transaction`. */
export interface PurposeAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  insertDisclosure(tx: Tx, row: Required<DisclosureRow>): Promise<StoredDisclosure>;
  disclosuresFor(subjectId: string): Promise<StoredDisclosure[]>;
  insertObjection(tx: Tx, row: ObjectionRow): Promise<StoredObjection>;
  objectionFor(tx: Tx, subjectId: string, purposeId: string): Promise<StoredObjection | null>;
  hasObjection(subjectId: string, purposeId: string): Promise<boolean>;
  objectionsFor(subjectId: string): Promise<StoredObjection[]>;
  insertTasks(tx: Tx, tasks: NewTask[]): Promise<ObjectionTask[]>;
  getTask(id: number | string): Promise<ObjectionTask | null>;
  tasksFor(objectionId: number | string): Promise<ObjectionTask[]>;
  openTasks(): Promise<ObjectionTask[]>;
  updateTask(id: number | string, changes: Partial<TaskUpdate>): Promise<void>;
}
export interface MemoryAdapter extends PurposeAdapter<object> {
  /** Test-only: simulate the store being down. */
  _setDown(value: boolean): void;
}
export declare function createMemoryAdapter(): MemoryAdapter;

// ---- disclosureLog --------------------------------------------------------------------------------------------

export declare function disclosureRow(input: DisclosureRow): Required<DisclosureRow>;
/** The one `disclosureLog` (shared type): pass it to 18 and 19 as it is. */
export interface DisclosureLog<Tx = unknown> extends SharedDisclosureLog {
  record(row: DisclosureRow, options?: { onRecorded?: (tx: Tx, saved: Readonly<Required<DisclosureRow>>) => unknown }): Promise<Readonly<Required<DisclosureRow>>>;
  forSubject(subjectId: string): Promise<readonly Readonly<Required<DisclosureRow>>[]>;
}
export declare function createDisclosureLog<Tx = unknown>(deps: { adapter: PurposeAdapter<Tx> }): DisclosureLog<Tx>;

// ---- purposeCheck ---------------------------------------------------------------------------------------------

export interface PurposeCheckDeps<Tx = unknown> {
  flowPurposeMap: FlowPurposeMap;
  purposeRegister: PurposeRegister;
  recipientRegister: RecipientRegister;
  consentStore: ConsentCheck;
  objectionRegister: ObjectionRegister;
  subjectProfile: SubjectProfile;
  authorizationGuard: PurposeGuard;
  /** `data.disclose` is written inside the disclosure transaction: `write(tx, event)`. */
  auditRecorder: AuditWriter<Tx>;
  alertSink: AlertSink;
  clockSource: ClockSource;
  disclosureLog: DisclosureLog<Tx>;
}
export interface PurposeCheckOptions {
  /** The purpose of refusals with none of their own (07's securityPurposeId). Must be in purposeRegister. */
  securityPurposeId: string;
  /** D3. Default "mixed": closed for consent, disclosure and child-restricted uses; open with an alert for core service flows. */
  undecided?: "mixed" | "closed";
  /** D4. Default "block". An unclassified disclosure is always blocked. */
  unclassified?: "block" | "alert";
  /**
   * D2 while a purpose's ground is `TBD — owner`. Default "refuse". "provisional": an internal `use` runs with
   * `provisional: true` and `purpose-ground-provisional` (once per purpose per hour); disclosures, consent-shaped
   * (channels) and child-restricted purposes are still refused. Refuse to start production when `provisional` is not empty.
   */
  undecidedGround?: "refuse" | "provisional";
}
export interface UseInput {
  subjectId: string;
  /** The classes this call reads or sends; default the flow's, else the purpose's. */
  dataClasses?: readonly string[];
  /** D6: the purpose chosen from the register, for a `reasons` flow. */
  reason?: string;
}
export interface DiscloseInput extends UseInput {
  recipientId: string;
  /** s.11(2): a written request from a fiduciary authorised by law. Stored as false when left out. */
  lawfulRequest?: boolean;
  /** r.23(2): a government direction not to tell the person. Stored as false when left out. */
  suppressed?: boolean;
}
export interface Decision {
  allowed: true;
  flowId: string;
  /** null only for an unclassified flow let through with an alert (D4 "allow and alert"). */
  purposeId: string | null;
  dataClasses: string[];
  /** D3: allowed while a lookup failed, or (D2 "provisional") under a ground still TBD, with an alert. */
  degraded: boolean;
  unclassified: boolean;
  /** D2 "provisional": the purpose's ground is still TBD. */
  provisional: boolean;
}
export interface DisclosureDecision extends Decision {
  purposeId: string;
  disclosure: Readonly<Required<DisclosureRow>>;
}
export interface PurposeCheck {
  /** Purposes whose ground is TBD and that run provisionally (`undecidedGround: "provisional"`); empty by default. */
  readonly provisional: readonly string[];
  check(actor: PurposeActor, flowId: string, input: UseInput): Promise<Decision>;
  disclose(actor: PurposeActor, flowId: string, input: DiscloseInput): Promise<DisclosureDecision>;
}
export declare function createPurposeCheck<Tx = unknown>(deps: PurposeCheckDeps<Tx>, options: PurposeCheckOptions): PurposeCheck;

// ---- Objections and end of purpose ----------------------------------------------------------------------------

export declare function endPurpose(
  deps: { purposeRegister: Pick<PurposeRegister, "classesOnlyFor">; erasureQueue: ErasureQueue },
  subjectId: string,
  purposeId: string,
  options?: { trigger?: "purpose_end" | "objection"; requestId?: string },
): Promise<{ jobIds: string[]; classIds: string[]; skipped?: undefined } | { skipped: "no-classes"; jobIds?: undefined; classIds?: undefined }>;

/** The person's session: `auditContext.fromRequest(req)` plus the subject from the server session. */
export interface ObjectionSession {
  subjectId: string;
  actorId: string;
  actorType: ActorType | "system";
  requestId?: string | null;
  sourceAddress?: string | null;
}
export interface ObjectionDeps<Tx = unknown> {
  adapter: PurposeAdapter<Tx>;
  purposeRegister: PurposeRegister;
  recipientRegister: RecipientRegister;
  authorizationGuard: PurposeGuard;
  auditRecorder: AuditWriter<Tx>;
  processorNotifier: ProcessorNotifier;
  /** 17. Leave out until 17 is built: hand-overs stay open (`erasure_not_wired`) and alert until it is wired. */
  erasureQueue?: ErasureQueue;
  alertSink: AlertSink;
  clockSource: ClockSource;
}
export interface ObjectionChoice { purposeId: string; label: string; objected: boolean }
export type ObjectResult =
  | { status: 201; body: { objected: true; purposeId: string; processors: { told: number; confirmed: number; open: number }; alreadyObjected?: undefined } }
  | { status: 200; body: { alreadyObjected: true; purposeId: string; objected?: undefined; processors?: undefined } };
export interface Objections extends ObjectionRegister {
  choices(session: ObjectionSession): Promise<ObjectionChoice[]>;
  object(session: ObjectionSession, body: unknown, ctx?: { rightsRequestId?: string }): Promise<ObjectResult>;
  retryOpen(): Promise<{ attempted: number; done: number; open: number }>;
  confirmStop(noticeId: string, confirmation?: { ref?: string }): Promise<{ status: 200; body: { confirmed: true } | { alreadyConfirmed: true } }>;
  tasksFor(objectionId: number | string): Promise<ObjectionTask[]>;
}
export declare function createObjections<Tx = unknown>(deps: ObjectionDeps<Tx>): Objections;
