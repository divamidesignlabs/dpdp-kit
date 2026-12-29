// Types for export.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with export.mjs. export.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

import type { DisclosureLog, DisclosureRow, RateLimiter } from "../shared-bindings.mjs";
/** The shared disclosureLog shapes (../shared-bindings.d.mts): the same rows 18 reads; the one rateLimiter of 12. */
export type { DisclosureLog, DisclosureRow, RateLimiter };

export type Scope = "all" | "consent-and-s7a";
export type RecordStatus = "active" | "restricted" | "soft_deleted" | "retained" | "legal_hold";
export type ActorType = "user" | "staff" | "service" | "system";
export type Delivery = "sync" | "link";

export declare const SCOPES: readonly Scope[];
export declare const RECORD_STATUSES: readonly RecordStatus[];
export declare const SECRET_FIELD_PATTERN: RegExp;
export declare const FORMULA_START: RegExp;
export declare const DATE_ONLY: RegExp;
export declare const TOKEN_BYTES: 32;
export declare const MAX_LINK_TTL_MINUTES: 1440;
export declare const CONTACT_FIELDS: readonly (keyof Contact)[];
export declare const STEP_UP: "step-up";
export declare const SELF_SERVICE_CHANNEL: "self-service";
/** Stands in the file for a sealed, reviewer-only value (18 R11); `manifest.withheld` names the field. */
export declare const WITHHELD: Readonly<{ withheld: "reviewer-only" }>;

export declare class ExportError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };
export declare function neutraliseCell(value: unknown): string;
export declare function toCsv(rows: readonly (readonly unknown[])[]): string;
export declare function looksLikeCiphertext(value: unknown): boolean;
/** The kit's sealed format `v1:<base64url>` (18). */
export declare function isSealedValue(value: unknown): boolean;
/** SECRET_FIELD_PATTERN on the column part of the name, split into words. */
export declare function isSecretField(field: string): boolean;
export declare function exportableFields(fields: readonly string[], exclude?: readonly string[]): string[];
export declare function hashToken(token: string): string;

// ---- Bindings: the fields the utility reads. loadRegisters (27), the 07 guard and the 13 recorder fit as they are.

export interface InventoryRowLike {
  readonly class: string;
  readonly store: { readonly name: string };
  readonly fields: readonly string[];
  readonly purposeIds: readonly string[];
  readonly retentionClass: string;
}
export interface DataInventoryLike { readonly version?: string | null; list(): readonly InventoryRowLike[] }
export interface PurposeLike {
  readonly ground: string;
  readonly kind: string;
  readonly description: string;
  readonly label?: string;
  readonly recipients?: readonly string[];
}
export interface PurposeRegisterLike { readonly version?: string | null; get(purposeId: string): PurposeLike | undefined }
export interface RecipientLike { readonly id: string; readonly name: string; readonly role: string; readonly country: string }
export interface RecipientRegisterLike { readonly version?: string | null; get(recipientId: string): RecipientLike | undefined }


/** What a store reader returns per record: the row's values and, if restricted, its status (R10). */
export interface StoreRecord { data: Record<string, unknown>; status?: RecordStatus }
/**
 * What `createAccessExport` passes a reader as its third argument: the actor (session plus `auditContext` trace), the
 * rights purpose (`options.purposeId`) and the 31 row the export serves (null only in a D6 backfill). A reader opens
 * 05's sealed high-risk fields with it: `fieldCipher.open(context, { store, subjectId, purposeId: context.purposeId,
 * rightsRequestId: context.rightsRequestId }, row, fields)`. Absent when `buildAccessSummary` is called directly
 * without `readerContext`.
 */
export interface ReaderContext {
  readonly actorId: string;
  readonly actorType: ActorType;
  readonly requestId?: string;
  readonly sourceAddress?: string | null;
  readonly purposeId: string;
  readonly rightsRequestId: string | null;
}
/** One per store in dataInventory: reads only `fields` for this person, decrypted through the data layer (R11). */
export type StoreReader = (subjectId: string, fields: readonly string[], context?: ReaderContext) =>
  Promise<readonly StoreRecord[]> | readonly StoreRecord[];
/**
 * A StoreReader for a store with many tables; its inventory fields are `table.column`. `tables`: the person's id
 * column per table, `null` for a table not keyed by person. Names are checked identifiers; quote them in your SQL.
 */
export declare function multiTableReader(options: {
  tables: Record<string, string | null>;
  select(table: string, columns: readonly string[], subjectColumn: string, subjectId: string): Promise<readonly Record<string, unknown>[]> | readonly Record<string, unknown>[];
  status?: (table: string, row: Record<string, unknown>) => RecordStatus;
}): StoreReader;

/** The contact block of 20 (conventions `contactSource.current()`). `email` is required. */
export interface Contact { role: string; name: string; email: string; phone?: string; address?: string; isDpo: boolean }
export interface ContactSource { current(): Contact | Promise<Contact> }

export interface SummaryDeps {
  dataInventory: DataInventoryLike;
  purposeRegister: PurposeRegisterLike;
  recipientRegister: RecipientRegisterLike;
  disclosureLog: DisclosureLog;
  contactSource: ContactSource;
  storeReaders: Record<string, StoreReader>;
}

export interface SummaryOptions {
  /** D1. Default "all". */
  scope?: Scope;
  /** Date-only fields per store (R13). Off when empty; a field the stack lacks is ignored. */
  dateOnlyFields?: Record<string, readonly string[]>;
  /** Internal flags per store, on top of SECRET_FIELD_PATTERN (R05). */
  excludeFields?: Record<string, readonly string[]>;
  /** R11. Default `looksLikeCiphertext`; `false` turns the check off. */
  ciphertextCheck?: ((value: unknown) => boolean) | false;
  exportId?: string;
  generatedAt?: string;
  /** Passed to every store reader as its third argument (`createAccessExport` sets it). */
  readerContext?: ReaderContext;
}

export type ExportValue = string | number | boolean | null;
export interface PersonalDataPart {
  store: string;
  /** Field name to data class. */
  fieldClasses: Record<string, string>;
  records: { status: RecordStatus; values: Record<string, ExportValue | typeof WITHHELD> }[];
}
export interface ProcessingRow {
  dataClass: string;
  store: string;
  purposeId: string;
  purpose: string;
  ground: string;
  kind: string;
  operations: ("collect" | "store" | "share" | "profile")[];
  retention: string;
}
export interface SharedWithRow {
  recipientId: string;
  name: string;
  role: string;
  country: string;
  dataClasses: string[];
  purposeIds: string[];
  firstAt: string;
  lastAt: string;
}
export interface ExportManifest {
  exportId: string;
  subjectId: string;
  generatedAt: string;
  scope: Scope;
  registerVersions: { dataInventory: string | null; purposeRegister: string | null; recipientRegister: string | null };
  personalData: { store: string; fields: string[]; records: number }[];
  processingRows: number;
  recipients: number;
  /** `store.field` of each sealed value withheld (18 R11). Names only. */
  withheld: string[];
}
export interface AccessSummary {
  personalData: PersonalDataPart[];
  processing: ProcessingRow[];
  sharedWith: SharedWithRow[];
  contact: Contact;
  manifest: ExportManifest;
}
export declare function buildAccessSummary(deps: SummaryDeps, subjectId: string, options?: SummaryOptions): Promise<AccessSummary>;

export type SheetName = "Your data" | "How it is used" | "Shared with" | "Contact";
export declare function toSheets(summary: AccessSummary): Record<SheetName, string[][]>;

export interface RenderedFile { bytes: Uint8Array; contentType: string; extension: string }
export declare function renderJson(summary: AccessSummary): RenderedFile;

// ---- D4 link delivery ---------------------------------------------------------------------------------------

export interface DownloadLink { tokenHash: string; exportId: string; subjectId: string; expiresAt: string }
/** `take` removes and returns in one step (DELETE ... RETURNING), so a link works once. */
export interface LinkStore {
  insert(link: DownloadLink): Promise<unknown>;
  take(tokenHash: string): Promise<DownloadLink | null>;
  takeExpired(at: string): Promise<readonly DownloadLink[]>;
}
export interface StoredFile extends RenderedFile { filename: string }
/** Private storage, encrypted at rest (42), never public (44). */
export interface FileStore {
  put(exportId: string, file: StoredFile): Promise<unknown>;
  get(exportId: string): Promise<StoredFile | null>;
  delete(exportId: string): Promise<unknown>;
}
export declare function createMemoryLinkStore(): LinkStore & { size(): number };
export declare function createMemoryFileStore(): FileStore & { has(exportId: string): boolean; size(): number };

// ---- The download flow --------------------------------------------------------------------------------------

/** The server-side session; never the request body. requestId and sourceAddress from `auditContext.fromRequest(req)`. */
export interface ExportSession {
  actorId: string;
  actorType: ActorType;
  requestId?: string;
  sourceAddress?: string | null;
}

export interface ExportAuditEvent {
  eventType: "data.export";
  outcome: "success" | "failure";
  actorId: string;
  actorType: ActorType;
  subjectId: string;
  resourceType: "access-request";
  resourceId: string | null;
  /** The 31 requestRegister id the export serves (absent for a backfilled self-service export). */
  rightsRequestId?: string;
  purposeId: string;
  exportManifestId: string;
  /** The HTTP/trace request ID from auditContext. */
  requestId?: string;
  sourceAddress?: string | null;
  rowCount?: number;
  subjectIds?: readonly string[];
  failureCategory?: string;
}
/** The `auditRecorder` binding, as `createAuditRecorder` (13) returns it. */
export interface AuditWriter<Tx = unknown, E = ExportAuditEvent> {
  write(event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
  write(tx: Tx, event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
}

/** `{ actorId, actorType, requestId?, sourceAddress? }`: the session actor plus the `auditContext` trace. */
export interface RequestActorContext {
  actorId: string;
  actorType: ActorType;
  requestId?: string;
  sourceAddress?: string | null;
}

export interface AccessExportDeps extends SummaryDeps {
  /**
   * The shared identityVerifier contract. Called as `verify({ subjectId: session.actorId, strength: "step-up", session,
   * proof? })` (see 06), `proof` being what the route passed to exportMine / exportFor; the export goes ahead only on
   * `verified: true` for that actor. `ref` is kept on the 31 row.
   */
  identityVerifier: {
    verify(input: { subjectId: string | null; strength: string; proof?: unknown; session?: unknown }): Promise<{
      verified: boolean; subjectId?: string; method?: string; ref?: string;
    }>;
  };
  /** The 07 guard: throws 404 for another person without a role. */
  authorizationGuard: {
    require(actor: { id: string; type?: ActorType }, permission: string, subjectId?: string | null,
      ctx?: { requestId?: string; sourceAddress?: string | null }): unknown;
  };
  /** Resolves `{ allowed: false }`, or throws with status 429, when over the limit (see 12). */
  rateLimiter: Pick<RateLimiter, "consume">;
  /**
   * 31's register (`createRequestRegister` fits as it is). `ctx` is the actor context on every call, so the register's
   * own events name the real actor. `open` passes the step-up just made as `{ verified: { method: "step-up", ref } }`.
   */
  requestRegister: {
    open(request: { type: "access"; subjectId: string; channel: string }, ctx?: RequestActorContext,
      options?: { verified?: { method: string; ref?: string } }): Promise<string>;
    update(requestId: string, change: { status: "in_progress" | "on_hold" }, ctx?: RequestActorContext): Promise<unknown>;
    close(requestId: string, outcome: "fulfilled", details?: Record<string, never>, ctx?: RequestActorContext): Promise<unknown>;
  };
  auditRecorder: AuditWriter<any>;
  clockSource: { now(): Date };
  /** Required for registerDown "backfill". */
  alertSink?: { raise(name: string, details?: Record<string, unknown>): unknown };
  linkStore?: LinkStore;
  fileStore?: FileStore;
  idFactory?: () => string;
}

export interface AccessExportOptions {
  /** purposeRegister id of the rights-request purpose; the purposeId of data.export. */
  purposeId: string;
  /** Default "personal-data:export", `self: true` in the 07 catalogue. */
  permission?: string;
  /** Default "rights-request" (12). */
  ratePolicy?: string;
  scope?: Scope;
  /** D4. Default "sync". */
  delivery?: Delivery;
  /** D4. Default 60, at most 1440. */
  linkTtlMinutes?: number;
  /** D6. Default "refuse". */
  registerDown?: "refuse" | "backfill";
  /** D3. Default renderJson. */
  render?: (summary: AccessSummary) => RenderedFile | Promise<RenderedFile>;
  dateOnlyFields?: Record<string, readonly string[]>;
  excludeFields?: Record<string, readonly string[]>;
  ciphertextCheck?: ((value: unknown) => boolean) | false;
  /** The 31 D3 intake channel of a self-service row. Default "self-service" (in 31's default INTAKE_CHANNELS). */
  channel?: string;
}

export interface DownloadResponse {
  status: 200;
  headers: { "Cache-Control": "no-store"; "Content-Type": string; "Content-Disposition": string };
  body: Uint8Array;
}
export type ExportResult =
  | (DownloadResponse & { manifest: ExportManifest; backfill: boolean })
  | { status: 202; headers: { "Cache-Control": "no-store" }; body: { token: string; expiresAt: string }; manifest: ExportManifest; backfill: boolean };

export interface AccessExport {
  /** `proof`: the step-up the route collected (R03); passed to identityVerifier, never stored. */
  exportMine(session: ExportSession, options?: { proof?: unknown }): Promise<ExportResult>;
  exportFor(session: ExportSession, subjectId: string, requestId: string, options?: { proof?: unknown }): Promise<ExportResult>;
  redeem(session: ExportSession, token: string): Promise<DownloadResponse>;
  purgeExpired(): Promise<{ purged: number }>;
}
export declare function createAccessExport(deps: AccessExportDeps, options: AccessExportOptions): AccessExport;
