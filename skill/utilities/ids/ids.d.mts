// Types for ids.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with ids.mjs. ids.test.mjs does not check this file: run the command in README.md, section
// "TypeScript", after changing either file.

import type { EventType, NotFoundBody } from "../shared-bindings.mjs";
export type { EventType, NotFoundBody };

export type ActorType = "user" | "staff" | "service";
export type ServiceKind = "service" | "job" | "integration";
export type IdentifierKind = "loginName" | "contact" | "businessCode";
export type ActorStatus = "active" | "disabled" | "deleted" | "restricted" | "erased";
/** D2 for login names, contact details and business codes. Actor IDs are never reused. */
export type Reuse = "never" | "after-erasure" | "immediately";
/** D6. */
export type RecipientIds = "per-recipient" | "same";
/** D7. */
export type Lookup = "role" | "owning-service";

export declare const ACTOR_TYPES: readonly ActorType[];
export declare const SERVICE_KINDS: readonly ServiceKind[];
export declare const IDENTIFIER_KINDS: readonly IdentifierKind[];
export declare const ACTOR_STATUSES: readonly ActorStatus[];
export declare const REUSE: readonly Reuse[];
export declare const RECIPIENT_IDS: readonly RecipientIds[];
export declare const LOOKUP: readonly Lookup[];
export declare const SPECIAL_ACTOR_IDS: readonly string[];
export declare const GENERIC_NAME_PARTS: readonly string[];
export declare const PERSONAL_FIELDS: readonly string[];
export declare const DEFAULT_INACTIVE_DAYS: 90;
/** What `displayIdFor` shows for a person 17 restricted. */
export declare const RESTRICTED_DISPLAY_ID: "restricted";
/** 07's out-of-scope body, the same literal (an unknown, malformed or restricted ID answers with it). */
export declare const NOT_FOUND_BODY: NotFoundBody;
export declare const LIMITS: Readonly<{ keyBytes: number; sample: number; knownValueMinLength: number }>;

export declare class IdError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };

// ---- Opaque IDs ---------------------------------------------------------------------------------------------------

/** A random UUIDv4 from node:crypto (122 random bits). */
export declare function newPublicId(): string;
export declare function isPublicId(value: unknown): value is string;
export declare function isSpecialActorId(id: unknown): boolean;
/** 401 `no_actor` when there is no verified actor, or it is a special value (0, -1, "system", "anonymous", ...). */
export declare function requireActor(session: { actorId?: unknown; actorType?: unknown } | null | undefined):
  Readonly<{ actorId: string; actorType: ActorType }>;
export type SampleProblemCode = "too-small" | "not-uuid-v4" | "duplicate" | "ordered" | "skewed";
export declare function checkIdSample(ids: Iterable<string>, options?: { minSample?: number }):
  { ok: boolean; problems: { code: SampleProblemCode; count: number }[] };

// ---- Checkers and redaction ---------------------------------------------------------------------------------------

/** A hit names the kind and where it was, never the value. `index`: which `knownValues` entry matched. */
export interface PersonalDataHit { kind: "email" | "phone" | "known-value" | "sequential-id" | string; where: string; index?: number }
export interface ScanOptions {
  /** The test run's email, phone and name. */
  knownValues?: readonly string[];
  /** 28's `scanText` (Aadhaar, PAN, ...) fits as it is. */
  scanText?: (text: string) => readonly { kind: string }[];
}
export declare function findPersonalData(value: unknown, options?: ScanOptions): PersonalDataHit[];
/** Adds `sequential-id` for all-digit path segments and digit values of query keys ending in "id". */
export declare function checkUrl(url: string | URL, options?: ScanOptions): PersonalDataHit[];

/** A named pattern for `createRedactionFilter`'s `extraPatterns`: matches become `[<name>]`. */
export interface RedactionPattern { readonly name: string; readonly pattern: RegExp }
/** Key formats masked before every other rule: `private-key` (PEM), `secret-key` (`sk_live_`, `sk_test_`, `rk_...`), `aws-key` (`AKIA...`). */
export declare const KEY_FORMATS: readonly RedactionPattern[];
/** `india` (default): Indian mobile numbers. `e164`: any E.164 number (`+` and 8 to 15 digits) as well. */
export type PhoneMode = "india" | "e164";
export declare const PHONE_MODES: readonly PhoneMode[];
export interface RedactionOptions {
  fields?: readonly string[];
  /** Applied after the built-in rules, in order; `name`: lowercase a-z, 0-9 and "-", not a built-in name. */
  extraPatterns?: readonly RedactionPattern[];
  phones?: PhoneMode;
}

/** The `redactionFilter` binding (conventions.md): fits 13's and 14's `redactionFilter` option. */
export interface RedactionFilter {
  text(s: string): string;
  clean<T>(obj: T): T;
}
/** 26's `createSecretStore(...)` fits: its `redact` removes the secrets it has loaded. */
export interface SecretRedactor { redact<T>(text: T): T }
/**
 * The kit's one `redactionFilter`: `text` masks 26's loaded secrets, KEY_FORMATS, emails, Aadhaar-shaped numbers
 * (`[aadhaar]`, 39), phone numbers (`phones`), then `extraPatterns`; `clean` also replaces PERSONAL_FIELDS and keys
 * starting "aadhaar", and Aadhaar-shaped number leaves.
 */
export declare function createRedactionFilter(deps?: { secretStore?: SecretRedactor }, options?: RedactionOptions): RedactionFilter;

// ---- Bindings -----------------------------------------------------------------------------------------------------

/** What every mutating call takes: `auditContext.fromRequest(req)` or `.forJob(serviceId)` (13) fits as it is. */
export interface IdContext {
  readonly actorId: string;
  readonly actorType: "user" | "staff" | "service" | "system";
  readonly requestId?: string | null;
  readonly sourceAddress?: string | null;
  /** whoIs only: the purpose of this lookup; default the map's purposeId. */
  readonly purposeId?: string;
}
/** 14's `createIdentifierHasher(...)` fits as it is: ONE hasher for 08, 12 and 14. */
export interface IdentifierHasher { hash(typedIdentifier: string): Promise<string> }
/** Every event this utility writes. Every field is one 13's recorder accepts. */
export interface IdAuditEvent {
  eventType: "data.create" | "data.update" | "data.delete" | "data.read";
  outcome: "success";
  actorId: string;
  actorType: "user" | "staff" | "service" | "system";
  subjectId: string | null;
  resourceType: "account" | "identity-mapping";
  resourceId: string;
  purposeId: string;
  requestId: string | null;
  sourceAddress: string | null;
  changedFields?: string[];
}
/** `createAuditRecorder(...)` (13) fits as it is. Only `write(tx, event)` is used: every record commits with its change. */
export interface AuditWriter<Tx = unknown> { write(tx: Tx, event: IdAuditEvent): Promise<unknown> }
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
/** 09's `sessionStore` fits as it is. Called after commit. */
export interface SessionEnder {
  terminateAllFor(actorId: string, options?: { reason?: "account-change"; ctx?: IdContext }): Promise<unknown>;
}
/** 07's `createAuthorizationGuard(...)` fits as it is. Asked before the transaction opens. */
export interface LookupGuard {
  require(actor: { id: string; type?: "user" | "staff" | "service" | "system" }, permission: string, subjectId?: string | null,
    ctx?: { requestId?: string; sourceAddress?: string | null; purposeId?: string }): Promise<unknown>;
}
/** 27's `loadRegisters(...).recipientRegister` fits as it is. */
export interface RecipientLookup { get(recipientId: string): unknown }
export interface PurposeLookup { get(purposeId: string): unknown }

// ---- Adapter ------------------------------------------------------------------------------------------------------

export interface ActorRow {
  actorId: string;
  actorType: ActorType;
  kind: ServiceKind | null;
  owner: string | null;
  status: ActorStatus;
  statusReason: string | null;
  breakGlass: boolean;
  heldBy: string | null;
  heldSince: string | null;
  /** ISO-8601 UTC. */
  createdAt: string;
  lastUsedAt: string | null;
}
/** An identifier claim: 14's keyed hash only, never the typed value. */
export interface ClaimRow { hash: string; kind: IdentifierKind; actorId: string; retiredAt: string | null }
export interface MappingRow { namespace: string; internalKey: string; publicId: string; subjectId: string | null; restricted: boolean }

/** Every method but `transaction` runs inside it and takes its `tx`. SQL per method: README.md, "Adapter". */
export interface IdsAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  insertActor(tx: Tx, row: ActorRow): Promise<void>;
  actor(tx: Tx, actorId: string): Promise<ActorRow | null>;
  updateActor(tx: Tx, actorId: string, changes: Partial<ActorRow>): Promise<boolean>;
  actors(tx: Tx, filter?: Partial<Pick<ActorRow, "actorType" | "status" | "kind">>): Promise<ActorRow[]>;
  claim(tx: Tx, hash: string): Promise<ClaimRow | null>;
  insertClaim(tx: Tx, row: ClaimRow): Promise<void>;
  retireClaim(tx: Tx, hash: string, at: string): Promise<void>;
  deleteClaim(tx: Tx, hash: string): Promise<void>;
  deleteClaimsOf(tx: Tx, actorId: string): Promise<void>;
  countClaims(tx: Tx, actorId: string): Promise<number>;
  byKey(tx: Tx, namespace: string, internalKey: string): Promise<MappingRow | null>;
  byPublicId(tx: Tx, namespace: string, publicId: string): Promise<MappingRow | null>;
  insertMapping(tx: Tx, row: MappingRow): Promise<void>;
  restrictMappings(tx: Tx, subjectId: string): Promise<void>;
  deleteMappings(tx: Tx, subjectId: string): Promise<void>;
  countMappings(tx: Tx, subjectId: string): Promise<number>;
}
export declare function createMemoryAdapter(): IdsAdapter<object> & {
  /** Test-only. */
  _state(): { actors: Map<string, ActorRow>; claims: Map<string, ClaimRow>; mappings: MappingRow[] };
  _setDown(value: boolean): void;
};

// ---- actorRegistry and identifierIssuer ---------------------------------------------------------------------------

export declare function isGenericName(loginName: string): boolean;

export interface RegisterInput {
  actorType: ActorType;
  /** Required for service actors (D3), absent otherwise. */
  kind?: ServiceKind;
  /** Required for service actors: the owning role. */
  owner?: string;
  /** Required for user and staff. Hashed, never stored. */
  loginName?: string;
  contacts?: readonly string[];
  businessCodes?: readonly string[];
  /** D4: staff only. */
  breakGlass?: boolean;
}
export type SignInCheck =
  | { allowed: true; actorId: string; actorType: "user" | "staff"; heldBy?: string }
  | { allowed: false; reason: "unknown" | "disabled" | "service-identity" | "not-checked-out" };

export interface ActorRegistry {
  /** 400 `caller_id_refused` for any id field; 409 `identifier_unavailable`. ctx `anonymous` user: self sign-up of a user. */
  register(ctx: IdContext, input: RegisterInput): Promise<{ actorId: string }>;
  isAvailable(typedIdentifier: string): Promise<boolean>;
  changeIdentifier(ctx: IdContext, actorId: string, change: { kind: IdentifierKind; from?: string | null; to?: string | null }):
    Promise<{ actorId: string }>;
  disable(ctx: IdContext, actorId: string, options: { reason: string }): Promise<{ changed: boolean }>;
  /** Soft delete: claims stay for the D2 period. */
  remove(ctx: IdContext, actorId: string, options?: { reason?: string }): Promise<{ changed: boolean }>;
  markUsed(actorId: string): Promise<void>;
  /** D8: staff and service accounts unused for inactiveDays. */
  disableInactive(ctx: IdContext): Promise<{ disabled: string[] }>;
  actorForSignIn(typedLoginName: string): Promise<SignInCheck>;
  checkOut(ctx: IdContext, accountId: string): Promise<{ accountId: string; heldBy: string; heldSince: string }>;
  checkIn(ctx: IdContext, accountId: string): Promise<{ accountId: string }>;
  get(actorId: string): Promise<ActorRow | null>;
  list(filter?: Partial<Pick<ActorRow, "actorType" | "status" | "kind">>): Promise<ActorRow[]>;
}
export declare function createActorRegistry<Tx>(
  deps: {
    adapter: IdsAdapter<Tx>;
    identifierHasher: IdentifierHasher;
    auditRecorder: AuditWriter<Tx> | AuditWriter<any>;
    clockSource: ClockSource;
    alertSink: AlertSink;
    sessionStore?: SessionEnder;
    purposeRegister?: PurposeLookup;
  },
  options: { purposeId: string; reuse?: Reuse; inactiveDays?: number },
): ActorRegistry;

// ---- identityMappingStore -----------------------------------------------------------------------------------------

export interface IdentityMap {
  /** Throws 409 `restricted` for a person 17 restricted: use it for decisions. */
  publicIdFor(namespace: string, internalKey: string | number, options?: { subjectId?: string | null; tx?: unknown }): Promise<string>;
  /** For output (CSV, lists): the public ID, or "restricted" for a restricted person; never the internal key. */
  displayIdFor(namespace: string, internalKey: string | number, options?: { subjectId?: string | null; tx?: unknown }): Promise<string>;
  /** Same 404 for malformed, unknown and restricted IDs. */
  internalKeyFor(namespace: string, publicId: string, options?: { tx?: unknown }): Promise<string>;
  recipientIdFor(recipientId: string, subjectId: string): Promise<string>;
  subjectForRecipientId(recipientId: string, id: string): Promise<string>;
  /** D7: guard first; the lookup and its data.read commit together. */
  whoIs(ctx: IdContext, namespace: string, publicId: string): Promise<{ subjectId: string | null; internalKey: string; restricted: boolean }>;
}
export declare function createIdentityMap<Tx>(
  deps: {
    adapter: IdsAdapter<Tx>;
    auditRecorder: AuditWriter<Tx> | AuditWriter<any>;
    clockSource: ClockSource;
    alertSink: AlertSink;
    authorizationGuard?: LookupGuard;
    recipientRegister?: RecipientLookup;
  },
  options: { purposeId: string; recipientIds?: RecipientIds; lookup?: Lookup; lookupPermission?: string },
): IdentityMap;

// ---- Store eraser for 17 ------------------------------------------------------------------------------------------

/** Fits 17's `StoreEraser` (erasure.d.mts) as a `storeErasers` entry. */
export interface IdentityEraser {
  readonly stage: "database";
  restrict(subjectId: string, classId: string): Promise<void> | undefined;
  erase(subjectId: string, classId: string): Promise<void> | undefined;
  holds(subjectId: string, classId: string): Promise<boolean>;
}
export declare function createIdentityEraser<Tx>(deps: { adapter: IdsAdapter<Tx> }, options: { classIds: readonly string[]; reuse?: Reuse }):
  IdentityEraser;
