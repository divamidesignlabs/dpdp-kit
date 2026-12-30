// Types for aadhaar.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with aadhaar.mjs. aadhaar.test.mjs does not check this file: run the commands in README.md, section
// "TypeScript", after changing either file.

export type Need = "none" | "offline" | "number";
export type Storage = "none" | "vault";
export type Documents = "masked" | "none";
export type Reveal = "nobody" | "service-role";
export type OfflineMethod = "masked-xml" | "qr" | "digilocker";
/** `TBD — <owner>`: an open value; the call that needs it is refused until it is decided. */
export type Tbd = `TBD — ${string}`;
export type KeyProtection = "hsm-fips-140-2-level-3" | "software";
export type ActorType = "user" | "staff" | "service" | "system";

export declare const NEEDS: readonly Need[];
export declare const STORAGE: readonly Storage[];
export declare const DOCUMENTS: readonly Documents[];
export declare const REVEAL: readonly Reveal[];
export declare const OFFLINE_METHODS: readonly OfflineMethod[];
export declare const HSM_PROTECTION: "hsm-fips-140-2-level-3";
export declare const KEY_PROTECTIONS: readonly KeyProtection[];
export declare const DEFAULTS: Readonly<{
  aadhaarClass: "identity.aadhaar";
  vaultStore: "aadhaar-vault";
  vaultField: "aadhaarNumber";
  revealPermission: "aadhaar:reveal";
  resourceType: "aadhaar";
}>;
export declare const BIOMETRIC_FIELDS: readonly string[];
export declare const ALERTS: Readonly<{
  basisUndecided: "aadhaar-basis-undecided";
  keyUnconfirmed: "aadhaar-vault-key-unconfirmed";
  /** A vault row whose data.create could not be written and could not be deleted again: `{ resourceId }`. */
  unrecorded: "aadhaar-vault-row-unrecorded";
}>;
export declare const MASK: "XXXX XXXX ";
export declare const REDACTED: "[aadhaar]";

export declare class AadhaarError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };

// ---- Numbers ----------------------------------------------------------------------------------------------------

export declare function verhoeffValid(digits: string): boolean;
/** 12 digits (groups of 4 may be split by one space or hyphen), first digit 2-9, Verhoeff valid. */
export declare function isAadhaarNumber(value: unknown): boolean;
/** 400 `invalid_aadhaar` unless `value` is a valid number. */
export declare function last4(value: unknown): string;
/** `XXXX XXXX 1234`, from a valid number or its last 4 digits. */
export declare function maskAadhaar(value: unknown): string;

// ---- Finding and masking ----------------------------------------------------------------------------------------

/** A hit names the kind and a JSON path, never the value. */
export interface AadhaarHit { kind: "aadhaar" | "biometric"; where: string }
export declare function findAadhaar(value: unknown, options?: { checksum?: boolean }): AadhaarHit[];
/** 422 `biometric_refused` or `aadhaar_in_payload`. */
export declare function assertNoAadhaar(value: unknown, options?: { checksum?: boolean }): void;
export declare function redactAadhaar(text: unknown): string;

/** The `redactionFilter` binding (conventions.md); 08's `createRedactionFilter(...)` fits. */
export interface RedactionFilter {
  text(s: string): string;
  clean<T>(obj: T): T;
}
export declare function withAadhaarRedaction(redactionFilter: RedactionFilter): RedactionFilter;

export interface DocumentUpload { ocrText?: string }
/** 403 `aadhaar_document_not_kept` (D3 none), 400 `ocr_text_required`, 422 `document_not_masked`. */
export declare function checkDocument(upload: DocumentUpload, options?: { documents?: Documents }): { ok: true };

// ---- Bindings ---------------------------------------------------------------------------------------------------

/** `auditContext.fromRequest(req)` or `.forJob(serviceId)` (13) fits: the actor from the server session. */
export interface ActorContext {
  readonly actorId: string;
  readonly actorType: ActorType;
  readonly requestId?: string | null;
  readonly sourceAddress?: string | null;
}
/** 27's `loadRegisters(...).purposeRegister` fits. */
export interface PurposeRegisterBinding {
  get(purposeId: string): { readonly id: string; readonly dataClasses: readonly string[] } | undefined;
  list?(): readonly { readonly id: string; readonly dataClasses: readonly string[] }[];
}
export interface InventoryRowLike {
  readonly class: string;
  readonly store: { readonly name: string };
  readonly fields: readonly string[];
}
/** 27's `loadRegisters(...).dataInventory` fits. */
export interface DataInventoryBinding {
  byClass(classId: string): readonly InventoryRowLike[];
  byStore(storeName: string): readonly InventoryRowLike[];
}
/** 05's `createFieldCipher(...)` fits as it is. `seal` runs before the vault transaction, `open` after its read. */
export interface FieldCipherBinding {
  isHighRisk(store: string, field: string): boolean;
  seal<T extends Record<string, unknown>>(ref: { store: string; subjectId: string }, record: T): Promise<Record<keyof T, unknown>>;
  open<T extends Record<string, unknown>>(ctx: ActorContext, ref: {
    store: string; subjectId: string; purposeId: string; resourceType?: string; resourceId?: string | null;
  }, record: T, fields: readonly (keyof T & string)[]): Promise<Record<keyof T, unknown>>;
}
/** 07's `createAuthorizationGuard(...)` fits. Asked before the vault transaction opens. */
export interface RevealGuard {
  require(actor: { id: string; type?: ActorType }, permission: string, subjectId?: string | null,
    ctx?: { requestId?: string; sourceAddress?: string | null; purposeId?: string; resourceId?: string }): Promise<unknown>;
}
/** The one event this utility writes: `data.create` for a vault row, after its transaction commits. */
export interface VaultAuditEvent {
  eventType: "data.create";
  outcome: "success";
  actorId: string;
  actorType: ActorType;
  subjectId: string;
  resourceType: string;
  resourceId: string;
  purposeId: string;
  requestId: string | null;
  sourceAddress: string | null;
  dataClasses: string[];
}
/** 13's `createAuditRecorder(...)` fits (default options). Called outside any transaction, with `onFailure: "closed"`. */
export interface AuditWriter { write(event: VaultAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown> }
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }

// ---- Vault adapter ----------------------------------------------------------------------------------------------

export interface VaultRow {
  /** Random UUID: the only thing other tables hold, with the last 4 digits. */
  referenceKey: string;
  subjectId: string;
  purposeId: string;
  /** 05's sealed `v1:` value. Never the number. */
  sealed: string;
  /** ISO-8601 UTC. */
  createdAt: string;
  restricted: boolean;
}
/** The `aadhaarVault` store. Every method but `transaction` runs inside it and takes its `tx`. SQL: README.md. */
export interface VaultAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  insert(tx: Tx, row: VaultRow): Promise<void>;
  /** Undo an insert whose audit record could not be written. */
  deleteRef(tx: Tx, referenceKey: string): Promise<void>;
  get(tx: Tx, referenceKey: string): Promise<VaultRow | null>;
  restrictSubject(tx: Tx, subjectId: string): Promise<void>;
  deleteSubject(tx: Tx, subjectId: string): Promise<void>;
  countSubject(tx: Tx, subjectId: string): Promise<number>;
}
export declare function createMemoryVaultAdapter(): VaultAdapter<object> & {
  /** Test-only. */
  _rows(): VaultRow[];
  _setDown(value: boolean): void;
};

// ---- createAadhaarHandling --------------------------------------------------------------------------------------

export interface AadhaarOptions {
  /** D1. Default "none". */
  need?: Need;
  /** D2. Default "none". "vault" needs need "number". */
  storage?: Storage;
  /** D3. Default "masked". */
  documents?: Documents;
  /** D4. Default "nobody". "service-role" needs storage "vault". */
  reveal?: Reveal;
  /** D1: purposeId -> the law relied on, or `TBD — legal owner` (refused until decided). Every purpose listing the class needs one. */
  legalBasis?: Readonly<Record<string, string>>;
  /** R02: the documents the identity step accepts; "aadhaar" plus at least one other unless aadhaarMandatoryBy names a law. */
  identityDocuments?: readonly string[];
  aadhaarMandatoryBy?: string;
  /** R04, storage "vault": the host's statement of where the vault key is held. `TBD — counsel` refuses storing. */
  keyProtection?: KeyProtection | Tbd;
  aadhaarClass?: string;
  vaultStore?: string;
  vaultField?: string;
  revealPermission?: string;
  resourceType?: string;
}
export interface CollectInput { subjectId: string; purposeId: string; number: string }
export interface Collected { referenceKey: string | null; last4: string; masked: string }
export interface OfflineInput { subjectId: string; purposeId: string; method: OfflineMethod; verificationRef: string; last4?: string | null }
export interface OfflineResult {
  subjectId: string; purposeId: string; method: OfflineMethod; verificationRef: string; last4: string | null; verifiedAt: string;
}
/** Fits 17's `StoreEraser` as a `storeErasers` entry for the vault store. */
export interface VaultEraser {
  readonly stage: "database";
  restrict(subjectId: string, classId: string): Promise<void>;
  erase(subjectId: string, classId: string): Promise<void>;
  holds(subjectId: string, classId: string): Promise<boolean>;
}
export interface AadhaarHandling {
  /** true while a D1 legal basis or the vault key protection is TBD (an alert was raised at start-up). */
  readonly provisional: boolean;
  readonly provisionalReasons: readonly string[];
  readonly decisions: Readonly<{ need: Need; storage: Storage; documents: Documents; reveal: Reveal }>;
  identityDocuments(): readonly string[];
  /** `input` is checked at run time: only its three keys are read; any other key is 400, a biometric key 422. */
  collect(ctx: ActorContext, input: CollectInput | Readonly<Record<string, unknown>>): Promise<Collected>;
  acceptOffline(ctx: ActorContext, input: OfflineInput | Readonly<Record<string, unknown>>): OfflineResult;
  reveal(ctx: ActorContext, input: { referenceKey: string; purposeId: string }): Promise<{ number: string; subjectId: string }>;
  readonly storeEraser: VaultEraser;
  checkDocument(upload: DocumentUpload): { ok: true };
}
export declare function createAadhaarHandling<Tx>(deps: {
  purposeRegister: PurposeRegisterBinding;
  dataInventory: DataInventoryBinding;
  alertSink: AlertSink;
  clockSource: ClockSource;
  /** storage "vault". */
  adapter?: VaultAdapter<Tx>;
  fieldCipher?: FieldCipherBinding;
  auditRecorder?: AuditWriter;
  /** reveal "service-role". */
  authorizationGuard?: RevealGuard;
}, options?: AadhaarOptions): AadhaarHandling;
