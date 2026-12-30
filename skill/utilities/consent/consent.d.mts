// Types for consent.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with consent.mjs. consent.test.mjs does not check this file: run the command in README.md,
// section "TypeScript", after changing either file.

import type { GuardianFields, GuardianVerification } from "../shared-bindings.mjs";
export type { GuardianFields, GuardianVerification };

export type ConsentState = "granted" | "denied" | "withdrawn" | "expired";
export type CaptureState = "granted" | "denied";
export type ConsentSource = "direct" | "consentManager";
export type ActorType = "user" | "staff" | "service";

export declare const STATES: readonly ConsentState[];
export declare const CAPTURE_STATES: readonly CaptureState[];
export declare const SOURCES: readonly ConsentSource[];
export declare const ANY_CHANNEL: "any";
export declare const ACTOR_TYPES: readonly ActorType[];
export declare const REQUIRED_FIELDS: readonly (keyof ConsentRecord)[];
export declare const GUARDIAN_FIELDS: readonly (keyof GuardianFields)[];
export declare const HASHED_FIELDS: readonly (keyof ConsentRecord)[];
export declare const CLIENT_FIELDS: readonly ("purposeId" | "channel" | "state")[];
export declare const GENESIS: "genesis";


export interface ConsentRecord {
  subjectId: string;
  purposeId: string;
  channel: string;
  state: ConsentState;
  noticeVersion: string;
  noticeHash: string;
  language: string;
  source: ConsentSource;
  consentManagerId?: string | null;
  proxy: boolean;
  actorId: string;
  actorType: ActorType;
  guardianSubjectId?: string | null;
  verificationMethod?: string | null;
  verificationRef?: string | null;
  verifiedBy?: string | null;
  /** ISO-8601 UTC from clockSource, stored exactly as hashed. */
  at: string;
}

/** A row as the adapter stores it: the record with nulls for absent optional fields, plus id and chain hashes. */
export interface StoredConsent extends ConsentRecord {
  id: number | string;
  prevHash: string;
  rowHash: string;
}

/** The row consentStore hands to `insert`: every hashed field (null when absent) plus the chain hashes. */
export type ConsentRow = Omit<StoredConsent, "id">;

export interface ChainResult {
  ok: boolean;
  checked: number;
  head?: string;
  brokenAt?: number | string | null;
  reason?: "link" | "hash" | "anchor_missing";
}

export declare class ConsentError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}

export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };
export declare function keyBytes(key: unknown): number;
export declare function canonicalize(record: Partial<ConsentRecord>): string;
export declare function computeRowHash(key: string | Uint8Array, prevHash: string, record: Partial<ConsentRecord>): string;
export declare function verifyChain(
  key: string | Uint8Array,
  rows: readonly StoredConsent[],
  options?: { anchoredHead?: string },
): ChainResult;
export declare function validateRecord(record: ConsentRecord): void;
export declare function parseChoices(body: unknown): { purposeId: string; channel: string; state: CaptureState }[];
/** 403 `guardian_unverified` (a field missing) or `guardian_mismatch` (another guardian, or verified for another person). */
export declare function pickGuardian(verified: unknown, actorId: string, subjectId: string): GuardianFields;

/** Storage adapter. `Tx` is whatever your driver uses for a transaction (a client, a connection, or nothing). */
export interface ConsentAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  lastRow(tx: Tx): Promise<StoredConsent | null>;
  insert(tx: Tx, row: ConsentRow): Promise<StoredConsent>;
  latest(subjectId: string, purposeId: string, channel?: string): Promise<StoredConsent | null>;
  history(subjectId: string): Promise<StoredConsent[]>;
  allRows(): Promise<StoredConsent[]>;
}

export interface SecretStore { read(name: string): string | Uint8Array | null | undefined | Promise<string | Uint8Array | null | undefined> }
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }

export interface ConsentStore<Tx = unknown> {
  appendAll(
    records: ConsentRecord[],
    options?: { onAppended?: (tx: Tx, saved: StoredConsent[]) => unknown },
  ): Promise<StoredConsent[]>;
  append(record: ConsentRecord, options?: { onAppended?: (tx: Tx, saved: StoredConsent[]) => unknown }): Promise<StoredConsent>;
  latest(subjectId: string, purposeId: string, channel?: string): Promise<StoredConsent | null>;
  hasConsent(subjectId: string, purposeId: string, channel?: string): Promise<boolean>;
  history(subjectId: string): Promise<StoredConsent[]>;
  verifyChain(options?: { anchoredHead?: string }): Promise<ChainResult>;
}

export declare function createConsentStore<Tx = unknown>(deps: {
  adapter: ConsentAdapter<Tx>;
  secretStore: SecretStore;
  alertSink: AlertSink;
  clockSource: ClockSource;
  keyName?: string;
}): ConsentStore<Tx>;

/** Where chain heads are copied outside the database (D2): a write-once bucket or an external log in production. */
export interface AnchorStore {
  latest(): Promise<string | undefined | null>;
  append(head: string): Promise<void>;
}
/** Verify against the last anchored head; anchor the new head only if the check passed. */
export declare function verifyAndAnchor(consentStore: ConsentStore<any>, anchorStore: AnchorStore): Promise<ChainResult>;
export declare function createMemoryAnchorStore(): AnchorStore & { heads: string[] };

export interface MemoryAdapter extends ConsentAdapter<object> {
  _tamper(id: number | string, changes: Partial<StoredConsent>): void;
  _dropNewest(count?: number): void;
}
export declare function createMemoryAdapter(options?: { failInsertAt?: number }): MemoryAdapter;

export interface ConsentAuditEvent {
  eventType: "consent.grant" | "consent.deny";
  outcome: "success";
  actorId: string;
  actorType: ActorType;
  subjectId: string;
  purposeId: string;
  resourceType: "consent";
  resourceId: string;
  requestId?: string;
  sourceAddress?: string | null;
}

export interface CaptureSession {
  subjectId: string;
  actorId: string;
  actorType: ActorType;
  language: string;
  shownNoticeVersion?: string;
  shownNoticeHash?: string;
  /** From `auditContext.fromRequest(req)` (13): carried into the audit events and the guard's denial. */
  requestId?: string;
  sourceAddress?: string | null;
}

/**
 * The `auditRecorder` binding, as `createAuditRecorder` (13) returns it. Consent writes inside its transaction:
 * `write(tx, event)`. The same recorder fits the access utility's guard and roleAdmin.
 */
export interface AuditWriter<Tx = unknown, E = ConsentAuditEvent> {
  write(event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
  write(tx: Tx, event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
}

/** The fields capture reads from a purposeRegister entry. `loadRegisters(...).purposeRegister` (27) fits as it is. */
export interface ConsentPurpose { readonly id: string; readonly channels?: readonly string[] }

export interface CaptureDeps<Tx = unknown> {
  consentStore: ConsentStore<Tx>;
  noticeRegistry: { current(language: string): Promise<{ version: string; hash: string; language: string }> };
  purposeRegister: { list(filter: { ground: "consent" }): readonly ConsentPurpose[] | Promise<readonly ConsentPurpose[]> };
  authorizationGuard: {
    require(actorId: string, permission: string, subjectId: string, ctx?: { requestId?: string; sourceAddress?: string | null }): unknown;
  };
  auditRecorder: AuditWriter<Tx>;
  clockSource: ClockSource;
  subjectProfile?: { get(subjectId: string): Promise<{ isChild?: boolean; guardedAdult?: boolean } | null> };
}

export declare function createConsentCapture<Tx = unknown>(
  deps: CaptureDeps<Tx>,
  options?: { allowAssisted?: boolean },
): {
  capture(
    session: CaptureSession,
    body: unknown,
    ctx?: { guardian?: GuardianVerification },
  ): Promise<{ status: 201; body: { saved: number } }>;
};
