// Types for export.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with export.mjs. export.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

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

export declare class ExportError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };
export declare function neutraliseCell(value: unknown): string;
export declare function toCsv(rows: readonly (readonly unknown[])[]): string;
export declare function looksLikeCiphertext(value: unknown): boolean;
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

/** One `disclosureLog` row (04 writes it). */
export interface DisclosureRow {
  subjectId: string;
  recipientId: string;
  purposeId: string;
  dataClasses?: readonly string[];
  /** ISO-8601 UTC. */
  at: string;
  /** s.11(2): a written request from a fiduciary authorised by law. Never shown. */
  lawfulRequest?: boolean;
  /** r.23(2): a government direction not to tell the person. Never shown. */
  suppressed?: boolean;
}
export interface DisclosureLog { forSubject(subjectId: string): Promise<readonly DisclosureRow[]> | readonly DisclosureRow[] }

/** What a store reader returns per record: the row's values and, if restricted, its status (R10). */
export interface StoreRecord { data: Record<string, unknown>; status?: RecordStatus }
/** One per store in dataInventory: reads only `fields` for this person, decrypted through the data layer (R11). */
export type StoreReader = (subjectId: string, fields: readonly string[]) => Promise<readonly StoreRecord[]> | readonly StoreRecord[];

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
}

export type ExportValue = string | number | boolean | null;
export interface PersonalDataPart {
  store: string;
  /** Field name to data class. */
  fieldClasses: Record<string, string>;
  records: { status: RecordStatus; values: Record<string, ExportValue> }[];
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
   * The shared identityVerifier contract. Called as `verify({ subjectId: session.actorId, strength: "step-up", session })`
   * (see 06); the export goes ahead only on `verified: true` for that actor. `ref` is kept on the 31 row.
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
  rateLimiter: { consume(policyName: string, key: string): Promise<{ allowed: boolean; retryAfterSeconds?: number }> };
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
  exportMine(session: ExportSession): Promise<ExportResult>;
  exportFor(session: ExportSession, subjectId: string, requestId: string): Promise<ExportResult>;
  redeem(session: ExportSession, token: string): Promise<DownloadResponse>;
  purgeExpired(): Promise<{ purged: number }>;
}
export declare function createAccessExport(deps: AccessExportDeps, options: AccessExportOptions): AccessExport;
