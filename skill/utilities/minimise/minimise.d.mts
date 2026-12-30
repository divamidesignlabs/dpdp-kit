// Types for minimise.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with minimise.mjs. minimise.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

export type ListKind = "write" | "response" | "outbound" | "snapshot";
export type ActorType = "user" | "staff" | "service" | "system";
/** 17's triggers (conventions `erasureQueue.request`); this utility sends only `field_removed`. */
export type ErasureTrigger = "withdrawal" | "purpose_end" | "objection" | "field_removed" | "request" | "inactivity";

export declare const LIST_KINDS: readonly ListKind[];
export declare const ALERTS: Readonly<{
  noHighRisk: "field-cipher-no-high-risk";
  undecryptable: "field-cipher-undecryptable";
  plaintext: "field-cipher-plaintext";
}>;
export declare const FIELD_REMOVED_TRIGGER: "field_removed";
export declare const MIN_KEY_BYTES: 32;
export declare const MAX_ECHOED_FIELDS: number;

export declare class MinimiseError extends Error {
  constructor(status: number, code: string, message: string, fields?: string[]);
  status: number;
  code: string;
  /** Field names only, never values. */
  fields: string[];
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string; fields?: string[] } };

// ---- Bindings (the shapes the real utilities already have) -------------------------------------------------------

/** One dataInventory row as this utility reads it: `loadRegisters(...).dataInventory` (27) fits. */
export interface InventoryRowLike {
  readonly class: string;
  readonly fields: readonly string[];
  readonly purposeIds: readonly string[];
}
export interface DataInventoryBinding {
  field(storeName: string, fieldName: string): InventoryRowLike | undefined;
  byStore(storeName: string): readonly InventoryRowLike[];
  classes(): readonly string[];
}
export interface PurposeRegisterBinding {
  get(purposeId: string): { readonly id: string; readonly dataClasses: readonly string[] } | undefined;
}
export interface RecipientRegisterBinding {
  get(recipientId: string): { readonly id: string; readonly dataClasses: readonly string[] } | undefined;
  allowed(recipientId: string, purposeId: string): boolean;
}
/** 17's `createRetentionSchedule(...)` fits. */
export interface RetentionScheduleBinding {
  get(classId: string): unknown;
}
/** 26's `createSecretStore(...)` fits. A string is hex when it looks like hex, otherwise UTF-8. */
export interface SecretStoreBinding {
  read(name: string): Promise<string | Uint8Array | null | undefined> | string | Uint8Array | null | undefined;
}
/** The event this utility writes: one `data.read` per open() call. */
export interface FieldReadEvent {
  actorId: string;
  actorType: ActorType;
  eventType: "data.read";
  outcome: "success";
  subjectId: string;
  resourceType: string;
  resourceId: string | null;
  purposeId: string;
  dataClasses: readonly string[];
  requestId?: string;
  sourceAddress?: string | null;
  rightsRequestId?: string;
}
/** 13's `createAuditRecorder(...)` fits (default options). Called without a transaction only. */
export interface AuditWriter {
  write(event: FieldReadEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
/** 17's `createErasureQueue(...)` fits. */
export interface ErasureQueueBinding {
  request(job: { subjectId: string; classIds: string[]; trigger: ErasureTrigger; requestId?: string }): Promise<{ jobIds: string[]; created?: number }>;
}
/** auditContext.fromRequest(req) output (13): the actor from the server session. */
export interface ActorContext {
  readonly actorId: string;
  readonly actorType: ActorType;
  readonly requestId?: string | null;
  readonly sourceAddress?: string | null;
}

// ---- Field lists -------------------------------------------------------------------------------------------------

/** An inventory field with the API name a route uses for it (`{ field: "users.display_name", as: "displayName" }`). */
export interface FieldEntry { field: string; as?: string }
export interface FieldListSpec {
  kind: ListKind;
  store: string;
  purposeId: string;
  /** Personal fields: each in dataInventory for `store`, with `purposeId`. A bare name is its own API name. */
  fields: readonly (string | FieldEntry)[];
  /** write only: API names that must be present. Every other field is optional (R06). */
  required?: readonly string[];
  /** Fields that are not personal data (ids, timestamps); must not be in dataInventory. */
  nonPersonal?: readonly (string | FieldEntry)[];
  /** outbound only: the recipientRegister entry the payload is agreed with. */
  recipientId?: string;
  /** response and outbound only, keyed by API name: send only the last n characters of a field (R10). */
  partial?: Readonly<Record<string, { keepLast: number }>>;
}
export type FieldListSpecs = Readonly<Record<string, FieldListSpec>>;

export interface FieldList {
  readonly name: string;
  readonly kind: ListKind;
  readonly store: string;
  readonly purposeId: string;
  readonly recipientId: string | null;
  readonly fields: readonly string[];
  readonly nonPersonal: readonly string[];
  readonly required: readonly string[];
  readonly partial: Readonly<Record<string, { keepLast: number }>>;
  readonly classIds: readonly string[];
  /** Inventory name -> API name, for every field and non-personal field. */
  readonly apiNames: Readonly<Record<string, string>>;
}

/** The `fieldAllowList` binding. */
export interface FieldAllowList {
  get(name: string): FieldList;
  names(kind?: ListKind): string[];
  classesOf(name: string): readonly string[];
  /** The list's API names, in order: build 10's `validateInput` schema from them. */
  schemaKeys(name: string): string[];
  /** `missing`: listed API names the schema lacks (10 would refuse them); `extra`: schema keys the list lacks (05 refuses them). */
  checkSchema(name: string, schema: unknown): { ok: boolean; missing: string[]; extra: string[] };
  /** Reads API names, returns inventory names. 400 `unknown_fields`, `missing_fields` or `bad_body`; otherwise only the listed fields. */
  bind(name: string, body: unknown): Record<string, unknown>;
  /** Reads inventory names, returns API names: only the listed fields; `partial` fields cut to their last n characters; sealed values refused. */
  shape(name: string, record: Readonly<Record<string, unknown>>): Record<string, unknown>;
  /** The CI check (R19), on API names. */
  check(name: string, payload: unknown): { ok: boolean; extra: string[] };
}

/** `spec` is checked at run time (500 `bad_field_list`): pass `JSON.parse(text)` as it is, or a typed `FieldListSpecs`. */
export declare function loadFieldLists(spec: unknown, deps: {
  dataInventory: DataInventoryBinding;
  purposeRegister: PurposeRegisterBinding;
  /** Needed for outbound lists. */
  recipientRegister?: RecipientRegisterBinding;
  /** Needed for snapshot lists. */
  retentionSchedule?: RetentionScheduleBinding;
}): FieldAllowList;

export interface Column { store: string; field: string }
export declare function inventoryGaps(dataInventory: Pick<DataInventoryBinding, "field">, columns: readonly Column[], nonPersonal?: readonly Column[]): Column[];

// ---- Field encryption --------------------------------------------------------------------------------------------

export declare function isSealedValue(value: unknown): value is `v1:${string}`;
/** Bytes a secret holds: a Uint8Array's length, a hex string's decoded length, otherwise UTF-8 bytes. */
export declare function keyBytes(key: unknown): number;

export type HighRiskClasses = Readonly<Record<string, string | { keyId: string; previousKeyIds?: readonly string[] }>>;
export interface SealRef { store: string; subjectId: string }
export interface OpenRef extends SealRef {
  purposeId: string;
  /** Default "high-risk-field". */
  resourceType?: string;
  resourceId?: string | null;
  rightsRequestId?: string;
}

/** The `fieldCipher` binding. */
export interface FieldCipher {
  /** true while D3 lists no class: nothing is encrypted (an alert was raised at start-up). */
  readonly provisional: boolean;
  isHighRisk(store: string, field: string): boolean;
  highRiskFields(store: string): string[];
  seal<T extends Record<string, unknown>>(ref: SealRef, record: T): Promise<Record<keyof T, unknown>>;
  open<T extends Record<string, unknown>>(ctx: ActorContext, ref: OpenRef, record: T, fields: readonly (keyof T & string)[]): Promise<Record<keyof T, unknown>>;
  findPlaintext(store: string, rows: readonly Readonly<Record<string, unknown>>[]): { index: number; field: string }[];
  checkKeys(): Promise<{ checked: number }>;
}

export declare function createFieldCipher(deps: {
  dataInventory: DataInventoryBinding;
  secretStore: SecretStoreBinding;
  auditRecorder: AuditWriter;
  alertSink: AlertSink;
}, options: {
  highRiskClasses: HighRiskClasses;
  /** Purposes that may open any high-risk class with a `rightsRequestId` (the rights desk: 18, 19). Default none. */
  rightsPurposeIds?: readonly string[];
}): FieldCipher;

export declare function queueRemovedClass(
  deps: { fieldAllowList: Pick<FieldAllowList, "names" | "classesOf">; erasureQueue: ErasureQueueBinding },
  classId: string,
  subjectIds: readonly string[],
  options?: { requestId?: string },
): Promise<{ queued: number; jobIds: string[] }>;
