// Types for guardian.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with guardian.mjs. guardian.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

import type { GuardianVerification } from "../shared-bindings.mjs";
export type { GuardianVerification };

export type Mode = "children" | "adults-only";
export type ParentMethod = "held_details" | "provided_details" | "virtual_token";
export type VerificationMethod = ParentMethod | "guardian_order";
export type AppointedBy = "court" | "designated_authority" | "local_level_committee";
export type OrderStatus = "pending" | "approved" | "rejected";
export type ActorType = "user" | "staff" | "service" | "system";

export declare const MODES: readonly Mode[];
export declare const PARENT_METHODS: readonly ParentMethod[];
export declare const GUARDIAN_METHOD: "guardian_order";
export declare const VERIFICATION_METHODS: readonly VerificationMethod[];
export declare const APPOINTED_BY: readonly AppointedBy[];
export declare const ORDER_STATUSES: readonly OrderStatus[];
export declare const ADULT_AGE: 18;
export declare const R10_COMMENCEMENT: string;
export declare const REVIEW_PERMISSION: "guardian:review";
/** Staff submitting an order on a guardian's behalf need this in 07's catalogue, with `event: null`. */
export declare const SUBMIT_PERMISSION: "guardian:submit";
/** What `guardianConsentGuard` grants a recorded guardian for her own ward. */
export declare const GUARDIAN_PERMISSIONS: readonly ["consent:write", "consent:read"];
export declare const LIMITS: Readonly<{ id: number; orderRef: number; issuer: number; documentRef: number }>;

export declare class GuardianError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };

/** The day a person born on `dateOfBirth` (YYYY-MM-DD) turns 18, as YYYY-MM-DD. */
export declare function adultOn(dateOfBirth: string): string;
/** True while under 18 on `at` (UTC); false from the 18th birthday (D6). */
export declare function isChildOn(dateOfBirth: string, at: Date): boolean;

// ---- Registers (27) ---------------------------------------------------------------------------------------------

/** The fields childDataRecipients reads. `loadRegisters(...)` (27) fits as it is. */
export interface ChildDataRegisters {
  dataInventory: { list(): readonly { readonly class: string; readonly child: boolean | string }[] };
  recipientRegister: { list(): readonly { readonly id: string; readonly dataClasses: readonly string[] }[] };
}
export declare function childDataRecipients(registers: ChildDataRegisters): { recipientId: string; classes: string[] }[];

// ---- Bindings ---------------------------------------------------------------------------------------------------

/** The `subjectProfile` fields this control owns (conventions.md). 02's capture reads the same object. */
export interface SubjectProfile {
  isChild?: boolean;
  guardedAdult?: boolean;
  guardianSubjectId?: string | null;
}
export interface SubjectProfileReader {
  get(subjectId: string): SubjectProfile | null | undefined | Promise<SubjectProfile | null | undefined>;
}

/** The host's r.10 adult check: held details, provided details or a virtual token (e.g. DigiLocker). Never stores the proof. */
export interface AgeCheck { adult: boolean; ref?: string; verifiedBy?: string }
export interface AgeVerifier {
  verify(input: { subjectId: string; method: ParentMethod; proof?: unknown }): AgeCheck | Promise<AgeCheck>;
}

/** The events this utility writes. Every field is one auditRecorder (13) accepts, so its recorder fits. */
export interface GuardianAuditEvent {
  eventType: "guardian.verify" | "data.create";
  outcome: "success" | "failure";
  actorId: string;
  actorType: ActorType;
  subjectId: string | null;
  resourceType: "guardian" | "guardian-order";
  resourceId: string;
  purposeId: string;
  requestId?: string;
  sourceAddress?: string | null;
  failureCategory?: "invalid_input" | "forbidden" | "identity_unverified";
}
/** The `auditRecorder` binding, as `createAuditRecorder` (13) returns it. */
export interface AuditWriter<Tx = unknown> {
  write(event: GuardianAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
  write(tx: Tx, event: GuardianAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
/** 07's guard fits as it is. Needs REVIEW_PERMISSION in the catalogue with `event: null`. */
export interface ReviewGuard {
  require(actor: { id: string; type?: ActorType }, permission: string, subjectId?: string,
    ctx?: { requestId?: string; sourceAddress?: string | null }): unknown;
}
/** The consent rows backfill reads. 02's consentStore fits as it is. */
export interface ConsentReader {
  latest(subjectId: string, purposeId: string, channel?: string): Promise<{
    state: string; guardianSubjectId?: string | null; verificationMethod?: string | null;
    verificationRef?: string | null; verifiedBy?: string | null;
  } | null>;
}

/** Who the person acting is: `auditContext.fromRequest(req)` (13), from the server session. */
export interface GuardianContext {
  actorId: string;
  actorType?: ActorType;
  requestId?: string;
  sourceAddress?: string | null;
}

// ---- Guardian orders (D3) ---------------------------------------------------------------------------------------

export interface GuardianOrder {
  id: string;
  guardianId: string;
  subjectId: string;
  appointedBy: AppointedBy;
  orderRef: string;
  issuer: string;
  /** Where the host keeps the uploaded order for the reviewer; never the document itself. */
  documentRef: string | null;
  status: OrderStatus;
  submittedAt: string;
  reviewedBy: string | null;
  reviewedAt: string | null;
  reasonCode: string | null;
}
export type NewGuardianOrder = Omit<GuardianOrder, "id">;

/** Any guard with 07's `require` (and optionally `allows`): 07's `createAuthorizationGuard(...)` fits as it is. */
export interface WrappableGuard {
  require(actor: any, permission: string, subjectId?: any, ctx?: any): any;
  allows?(actor: any, permission: string, subjectId?: any, ctx?: any): any;
}
/** A grant from `guardianConsentGuard`'s `require`: `guardian: true` when the guardian rule granted it, absent when 07 did. */
export type GuardianGrant<D> = D & { guardian?: true };
/** `guard` with `require` returning a `GuardianGrant` (read `grant.guardian` with no cast) and `allows` always present. */
export type GuardianConsentGuard<G extends WrappableGuard> = Omit<G, "require" | "allows"> & {
  require(...args: Parameters<G["require"]>): Promise<GuardianGrant<Awaited<ReturnType<G["require"]>>>>;
  allows(...args: Parameters<G["require"]>): Promise<boolean>;
};
/**
 * 07's guard, with `consent:write` and `consent:read` granted to a person's recorded guardian for her own ward only
 * (a child's `guardianSubjectId`; a guarded adult's with an approved order). Every other call goes to `guard`. Pass the
 * result to 02's `createConsentCapture` instead of giving parents a role. Its grant has `guardian: true`.
 */
export declare function guardianConsentGuard<G extends WrappableGuard>(guard: G, deps: {
  subjectProfile: SubjectProfileReader;
  adapter: Pick<GuardianOrderAdapter<any>, "findApproved">;
}): GuardianConsentGuard<G>;

/** Storage adapter. `insert`, `lockForReview` and `update` run only inside `transaction`, with its `tx`. */
export interface GuardianOrderAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  insert(tx: Tx, order: NewGuardianOrder): Promise<GuardianOrder>;
  lockForReview(tx: Tx, orderId: string): Promise<GuardianOrder | null>;
  update(tx: Tx, orderId: string, changes: Pick<GuardianOrder, "status" | "reviewedBy" | "reviewedAt" | "reasonCode">): Promise<void>;
  get(orderId: string): Promise<GuardianOrder | null>;
  /** The newest approved order naming this guardian for this person. */
  findApproved(guardianId: string, subjectId: string): Promise<GuardianOrder | null>;
}
export interface MemoryOrderAdapter extends GuardianOrderAdapter<object> {
  _rows(): GuardianOrder[];
}
export declare function createMemoryOrderAdapter(): MemoryOrderAdapter;

// ---- The control ------------------------------------------------------------------------------------------------

export interface GuardianDeps<Tx = unknown> {
  subjectProfile: SubjectProfileReader;
  /** Required in "children" mode. */
  ageVerifier?: AgeVerifier;
  adapter: GuardianOrderAdapter<Tx>;
  authorizationGuard: ReviewGuard;
  auditRecorder: AuditWriter<any>;
  clockSource: ClockSource;
  alertSink: AlertSink;
  /** `loadRegisters(...).purposeRegister`: refuse to start when `purposeId` is not in it. */
  purposeRegister?: { get(purposeId: string): unknown };
  /** Needed by backfill only. */
  consentStore?: ConsentReader;
}
export interface GuardianOptions {
  /** D8: required. */
  mode: Mode;
  /** purposeRegister id of guardian checks and the age step (Fourth Schedule Part B item 6). */
  purposeId: string;
  /** D2. Default all three. */
  parentMethods?: readonly ParentMethod[];
  /** r.10 commencement, YYYY-MM-DD. Default R10_COMMENCEMENT. */
  commencement?: string;
  /** `verifiedBy` when ageVerifier names none. Default "guardianVerifier". */
  verifierId?: string;
}

export interface AgeAnswer { dateOfBirth?: string; isAdult?: boolean }
export interface AgeResult {
  isChild: boolean;
  /** A child needs verified parent consent before anything else is processed. */
  parentRequired: boolean;
  /** For a child who gave a date of birth: the day she turns 18 (D6). Keep this, not the date of birth. */
  adultOn: string | null;
}

/** What `guardianVerifier.verify` returns: the four fields 02's capture stores, plus the person checked. */
export interface GuardianResult extends GuardianVerification {
  readonly verificationMethod: VerificationMethod;
  readonly subjectId: string;
}
export interface GuardianVerifier {
  /** Throws GuardianError when the check fails. `ctx.actorId` is the parent or guardian. */
  verify(ctx: GuardianContext, input: { subjectId: string; method: VerificationMethod; proof?: unknown }): Promise<GuardianResult>;
}

export interface BackfillEntry { subjectId: string; status: "verified" | "pending" | "stop"; missing: string[] }

export interface Guardian {
  readonly mode: Mode;
  readonly purposeId: string;
  /** Throws GuardianError 400 (no answer), 403 `adults_only`. */
  declareAge(answer: AgeAnswer | null | undefined): AgeResult;
  readonly guardianVerifier: GuardianVerifier;
  /** `body`: `{ subjectId, appointedBy, orderRef, issuer, documentRef?, guardianId? }`; a `guardianId` other than the actor needs `guardian:submit`. */
  submitOrder(ctx: GuardianContext, body: unknown): Promise<{ status: 201; body: { orderId: string; status: "pending" } }>;
  reviewOrder(ctx: GuardianContext, orderId: string, decision: { decision: "approved" | "rejected"; reasonCode?: string }): Promise<{
    orderId: string; status: "approved" | "rejected"; subjectId: string; guardianId: string;
  }>;
  allowsTrackers(subjectId: string | null | undefined): Promise<boolean>;
  backfill(subjectIds: readonly string[], items: readonly { purposeId: string; channel?: string }[]): Promise<BackfillEntry[]>;
}
export declare function createGuardian<Tx = unknown>(deps: GuardianDeps<Tx>, options: GuardianOptions): Guardian;
