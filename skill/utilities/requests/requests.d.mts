// Types for requests.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with requests.mjs. requests.test.mjs does not check this file: run the command in README.md,
// section "TypeScript", after changing either file.

/** The one rateLimiter of 12 (../shared-bindings.d.mts): the intake calls `consume("rights-request", key)` (README). */
export type { RateLimiter } from "../shared-bindings.mjs";

export type RequestType =
  | "access" | "correction" | "erasure" | "withdrawal" | "objection" | "grievance" | "nomination" | "nominee_action";
export type RequestStatus = "received" | "verifying" | "in_progress" | "on_hold" | "closed";
export type OpenStatus = Exclude<RequestStatus, "closed">;
export type RequestOutcome = "fulfilled" | "partly_fulfilled" | "refused" | "withdrawn_by_requester";
export type ActorType = "user" | "staff" | "service" | "system";

export declare const TYPES: readonly RequestType[];
export declare const STATUSES: readonly RequestStatus[];
export declare const OUTCOMES: readonly RequestOutcome[];
export declare const TRANSITIONS: Readonly<Record<OpenStatus, readonly OpenStatus[]>>;
export declare const ACTING_OUTCOMES: readonly ("fulfilled" | "partly_fulfilled")[];
export declare const REASONED_OUTCOMES: readonly ("refused" | "partly_fulfilled")[];
export declare const GRIEVANCE_MAX_DAYS: 90;
export declare const DEFAULT_STRENGTHS: Readonly<Strengths>;
export declare const DEFAULT_ESCALATION: readonly EscalationPoint[];
export declare const LIMITS: Readonly<{ idempotencyKey: number; reasonCode: number; basis: number }>;
export declare const CONSENT_MANAGER_CHANNEL: "consent-manager";
/** Channel of a request staff file for a person (18 D7): staff only, checked at `strengths.assisted`. */
export declare const ASSISTED_CHANNEL: "assisted";
/** D3 default: every channel the kit's utilities open rows on. Extend with `[...INTAKE_CHANNELS, "kiosk"]`. */
export declare const INTAKE_CHANNELS: readonly ["in-app", "web-form", "mailbox", "email", "assisted", "self-service", "consent-manager", "nominee"];
export type IntakeChannel = (typeof INTAKE_CHANNELS)[number];
export declare const OPEN_FIELDS: readonly (keyof OpenInput)[];

/**
 * D4: identity check strength per type, plus `default`, `signedOut` and `assisted` (a request staff filed on the
 * ASSISTED_CHANNEL). Values are passed to identityVerifier as `strength`.
 */
export interface Strengths {
  default: string;
  signedOut: string;
  assisted: string;
  access?: string; correction?: string; erasure?: string; withdrawal?: string; objection?: string;
  grievance?: string; nomination?: string; nominee_action?: string;
}
/** D5: alert `alert` to `to` once `at` (a share of the period; 1 = the due date) has passed. */
export interface EscalationPoint { readonly at: number; readonly alert: string; readonly to: string }
/** "TBD — owner": the owner has not decided yet (D1, D2). */
export type Tbd = `TBD — ${string}`;
/**
 * D1 and D2, in days. `grievance` is required and at most 90; other types default to it. A TBD grievance period runs
 * provisionally at 90 days (r.14(3)); a type with its own TBD entry is refused until set.
 */
export type Deadlines = { grievance: number | Tbd } & Partial<Record<Exclude<RequestType, "grievance">, number | Tbd>>;
/** What resolveDeadlines returns. `days[type]` is null for a refused type. */
export interface ResolvedPeriods {
  readonly days: Readonly<Record<RequestType, number | null>>;
  /** Types running on the provisional r.14(3) ceiling because D1 is TBD. */
  readonly provisional: readonly RequestType[];
  /** Types with their own TBD entry: open() refuses them (503 period_not_set). */
  readonly refused: readonly RequestType[];
}

/** One register row. */
export interface RequestRow {
  /** The reference number given to the person. */
  requestId: string;
  type: RequestType;
  /** null only for a signed-out request until the identity check binds it. */
  subjectId: string | null;
  channel: string;
  consentManagerId: string | null;
  nomineeId: string | null;
  idempotencyKey: string | null;
  status: RequestStatus;
  outcome: RequestOutcome | null;
  reasonCode: string | null;
  basis: string | null;
  handlerId: string | null;
  /** true when the person filed it herself while signed in; decides the D4 strength. */
  signedIn: boolean;
  /** ISO-8601 UTC from clockSource. */
  receivedAt: string;
  dueAt: string;
  closedAt: string | null;
  updatedAt: string;
  verifiedAt: string | null;
  verificationMethod: string | null;
  verificationRef: string | null;
  /** Indexes of the escalation points already alerted. */
  escalations: number[];
  /** true when dueAt comes from a provisional period (D1 TBD, the r.14(3) ceiling). */
  provisional: boolean;
}

export interface OpenInput {
  type: RequestType;
  subjectId?: string | null;
  channel: string;
  /** One per submission (a form token, a mail Message-ID): the same key on the same channel never opens a second row. */
  idempotencyKey?: string | null;
  consentManagerId?: string | null;
  /** For `nominee_action`: the nominee, who must be the actor. */
  nomineeId?: string | null;
}
export interface UpdateInput { status?: OpenStatus; handlerId?: string | null }
export interface CloseDetails { reasonCode?: string | null; basis?: string | null }

/** `auditContext.fromRequest(req)` or `.forJob(...)` output (13) fits as it is. */
export interface ActorContext {
  readonly actorId?: string;
  readonly actorType?: ActorType;
  readonly requestId?: string | null;
  readonly sourceAddress?: string | null;
}

export declare class RequestError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };
export declare function resolveDeadlines(deadlines: Record<string, number | string>): ResolvedPeriods;
export declare function resolveEscalation(points: readonly EscalationPoint[]): readonly EscalationPoint[];
export declare function newReference(): string;

/** Storage adapter. `Tx` is whatever your driver uses for a transaction. */
export interface RequestAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  /** Inside a transaction when `tx` is given; otherwise a plain read. */
  get(requestId: string, tx?: Tx): Promise<RequestRow | null>;
  findByKey(tx: Tx, channel: string, idempotencyKey: string): Promise<RequestRow | null>;
  insert(tx: Tx, row: RequestRow): Promise<RequestRow>;
  update(tx: Tx, row: RequestRow): Promise<RequestRow>;
  listOpen(): Promise<RequestRow[]>;
  /** Every row of one person, newest first. */
  listForSubject(subjectId: string): Promise<RequestRow[]>;
}

/** The events this utility writes. Every field is one auditRecorder (13) accepts, so its recorder fits AuditWriter. */
export interface RequestAuditEvent {
  eventType: "request.open" | "request.update" | "request.close";
  outcome: "success" | "failure" | "denied";
  actorId: string;
  actorType: ActorType;
  subjectId: string | null;
  resourceType: "request";
  resourceId: string | null;
  purposeId: string;
  requestId?: string;
  sourceAddress?: string;
  changedFields?: readonly string[];
  failureCategory?: string;
}
/** The `auditRecorder` binding, as `createAuditRecorder` (13) returns it. */
export interface AuditWriter<Tx = unknown, E = RequestAuditEvent> {
  write(event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
  write(tx: Tx, event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }

/** The `strength` values the kit passes: 31's D4 levels plus 18's `contact-change`. */
export type Strength = "session" | "step-up" | "otp" | "assisted" | "contact-change";
/**
 * The shared identityVerifier contract (conventions): checks who is asking at the given strength. `proof` is whatever
 * the host collected, `session` the server session for a step-up; neither is ever stored.
 */
export interface IdentityVerifier {
  verify(input: { subjectId: string | null; strength: string; proof?: unknown; session?: unknown }): Promise<{
    verified: boolean;
    /** The person the proof belongs to; required when the request had no subjectId. */
    subjectId?: string;
    method?: string;
    /** Opaque reference to the check, kept on the row. */
    ref?: string;
  }>;
}
/** The contact block of 20 (conventions `contactSource.current()`). `email` is required. */
export interface Contact {
  role: string;
  name: string;
  email: string;
  phone?: string;
  address?: string;
  isDpo: boolean;
}
export interface ContactSource<C extends Contact = Contact> { current(): C | Promise<C> }
export interface NominationStore {
  isActiveNominee(subjectId: string, nomineeId: string): boolean | Promise<boolean>;
  /** true once the D6 review approved proof of death or incapacity for this nominee and person. */
  proofApproved(subjectId: string, nomineeId: string): boolean | Promise<boolean>;
}

export interface RequestRegisterDeps<Tx = unknown> {
  adapter: RequestAdapter<Tx>;
  clockSource: ClockSource;
  auditRecorder: AuditWriter<Tx>;
  alertSink: AlertSink;
  identityVerifier: IdentityVerifier;
  contactSource: ContactSource;
  /** purposeRegister id for handling rights requests and grievances; every audit record carries it. */
  purposeId: string;
  /** The desk's own service ID: the actor when no person is behind a call (a signed-out filing, a job without context). */
  serviceActorId: string;
  deadlines: Deadlines;
  nominationStore?: NominationStore;
  /** `loadRegisters(...).purposeRegister` (27): the register refuses to start if `purposeId` is missing from it. */
  purposeRegister?: { get(purposeId: string): unknown };
  strengths?: Partial<Strengths>;
  escalation?: readonly EscalationPoint[];
  /** D3 intake channels. Default INTAKE_CHANNELS. */
  channels?: readonly string[];
  idFactory?: () => string;
}

export interface Acknowledgement<C = Contact> {
  requestId: string; type: RequestType; receivedAt: string; dueAt: string;
  /** The due date comes from a provisional period: say so in the acknowledgement. */
  provisional: boolean;
  contact: C;
}
export interface Reply<C = Contact> {
  requestId: string;
  type: RequestType;
  outcome: RequestOutcome | null;
  reasonCode: string | null;
  basis: string | null;
  contact: C;
  /** true for a grievance: the reply says the person may approach the Board if not satisfied (s.13(3)). */
  boardRecourse: boolean;
}
export interface RaisedAlert { requestId: string; alert: string; to: string }

/**
 * Routing after verification (R12): called once, after commit, with the verified row. Route by `row.type` (README,
 * "Routing"). A throw raises `request-routing-failed`; the row stays verified and open.
 */
export type OnVerified = (row: RequestRow, ctx?: ActorContext) => unknown;

export interface RequestRegister {
  /**
   * `verified`: a check the caller has just run itself at the D4 level, for the signed-in person's own request only.
   * `onVerified`: runs when the row this call opened is already verified (a session-level request filed signed in).
   */
  open(input: OpenInput, ctx?: ActorContext, options?: { verified?: { method: string; ref?: string }; onVerified?: OnVerified }): Promise<string>;
  /** `session` goes to identityVerifier with the proof (step-up); neither is stored. */
  verify(requestId: string, proof: unknown, ctx?: ActorContext, options?: { session?: unknown; onVerified?: OnVerified }): Promise<RequestRow>;
  update(requestId: string, changes: UpdateInput, ctx?: ActorContext): Promise<RequestRow>;
  close(requestId: string, outcome: RequestOutcome, details?: CloseDetails, ctx?: ActorContext): Promise<RequestRow>;
  checkDeadlines(): Promise<RaisedAlert[]>;
  /** Types on a provisional period (D1 TBD). A host may refuse to start in production when this is not empty. */
  readonly provisional: readonly RequestType[];
  get(requestId: string): Promise<RequestRow | null>;
  listForSubject(subjectId: string): Promise<RequestRow[]>;
  listOpen(): Promise<RequestRow[]>;
  listOverdue(): Promise<RequestRow[]>;
  /** null for a type refused because its own period is TBD. */
  periods(): Readonly<Record<RequestType, number | null>>;
  acknowledgement(requestId: string): Promise<Acknowledgement>;
  reply(requestId: string): Promise<Reply>;
}
export declare function createRequestRegister<Tx = unknown>(deps: RequestRegisterDeps<Tx>): RequestRegister;

export interface MemoryAdapter extends RequestAdapter<object> {
  _rows(): RequestRow[];
}
export declare function createMemoryAdapter(): MemoryAdapter;
