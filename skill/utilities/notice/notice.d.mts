// Types for notice.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with notice.mjs. notice.test.mjs does not check this file: run the commands in README.md,
// section "TypeScript", after changing either file.

export type ActorType = "user" | "staff" | "service";
export type RouteName = "withdraw" | "rights" | "grievance" | "board";
export type SendReason = "pre-commencement" | "older-version" | "material-change" | "third-party";

export declare const ENGLISH: "en";
/** The 22 Eighth Schedule languages by ISO 639 code, e.g. `hi: "Hindi"`. */
export declare const EIGHTH_SCHEDULE_LANGUAGES: Readonly<Record<string, string>>;
export declare const ROUTES: readonly RouteName[];
export declare const SEND_REASONS: readonly SendReason[];
export declare const CONTACT_FIELDS: readonly (keyof NoticeContact)[];
export declare const CONTENT_FIELDS: readonly (keyof NoticeContent)[];
export declare const RETENTION_TEXT_KEYS: readonly (keyof RetentionFrames)[];
export declare const PUBLISH_PERMISSION: "notice:publish";

export declare function normaliseLanguage(tag: unknown): string | null;
export declare function isLegalLanguage(tag: unknown): boolean;
export declare function safeHref(href: unknown): boolean;

export declare class NoticeError extends Error {
  constructor(status: number, code: string, message: string, problems?: string[]);
  status: number;
  code: string;
  /** What is missing, by language and path (no personal data). */
  problems: string[];
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string; problems?: string[] } };

export declare function canonicalJson(value: unknown): string;
export declare function hashDocument(document: NoticeDocument): string;

/**
 * A class's retention fact, from `retentionSchedule.get(classId)` (17). `provisional`: the period is TBD and the notice
 * says who is deciding it (publish with allowProvisional).
 */
export interface RetentionFact {
  readonly retainDays: number | null;
  readonly basis: string | null;
  readonly provisional?: true;
  readonly decidedBy?: string;
}
/** The structural part of a notice: what D5 "facts" compares and the release check diffs against the registers. */
export interface NoticeFacts {
  readonly purposes?: readonly {
    readonly id: string;
    readonly ground: string;
    /** `retention` is null with D2 "omit". */
    readonly data: readonly { readonly classId: string; readonly retention: RetentionFact | null }[];
    readonly recipients: readonly { readonly id: string; readonly role: string; readonly country: string; readonly label?: string }[];
  }[];
  readonly routes?: Readonly<Record<RouteName, { readonly href: string }>>;
}
export declare function factKeys(doc: NoticeFacts, options?: { named?: boolean }): string[];

/** What an editor writes per language. Which purposes, classes and recipients need text comes from the registers. */
export interface NoticeContent {
  title: string;
  /** The short layer (D1). Required unless `shortLayer: false`. */
  summary?: string;
  /** Per purposeRegister id: the specified purpose and the goods, services or uses it enables (r.3(b)(ii)). */
  purposes: Readonly<Record<string, { purpose: string; uses: string }>>;
  /** Per data class id: the item as people know it (r.3(b)(i)). */
  dataClasses: Readonly<Record<string, string>>;
  /** D2 sentence frames; the periods come from retentionSchedule (17). Not used with retention "omit". */
  retention?: RetentionFrames;
  /** Per recipient id: the category (D3 "categories"). Not used with recipients "named". */
  recipients?: Readonly<Record<string, string>>;
  /** Link text and any other means (email, phone) for each route (r.3(c)). */
  routes: Readonly<Record<RouteName, string>>;
  /** "What changed": required on a material change (D5, R17). */
  changeSummary?: string;
}

/** Retention sentences per language. Only the frames the registers need are required. */
export interface RetentionFrames {
  /** For a number of days: must contain `{days}`, may contain `{basis}`. */
  days?: string;
  /** For `retainDays: null` (nothing needs it past the r.8(3) minimum). */
  none?: string;
  /** For a TBD period published with allowProvisional: must contain `{decidedBy}`. */
  provisional?: string;
}

/** The contact block of 20 (conventions `contactSource.current()`): `{ role, name, email, phone?, address?, isDpo }`. */
export interface NoticeContact {
  role: string;
  name: string;
  email: string;
  phone?: string;
  address?: string;
  isDpo: boolean;
}

/** One language variant of one version, exactly as hashed and stored. */
export interface NoticeDocument {
  readonly version: string;
  readonly language: string;
  /** ISO-8601 UTC, shown on the notice. */
  readonly publishedAt: string;
  readonly fullNoticeHref: string;
  readonly title: string;
  readonly summary: string | null;
  readonly purposes: readonly {
    readonly id: string;
    readonly ground: string;
    readonly purpose: string;
    readonly uses: string;
    readonly data: readonly {
      readonly classId: string;
      readonly label: string;
      /** null with D2 "omit". `text` is the language's frame filled with the period. */
      readonly retention: (RetentionFact & { readonly text: string }) | null;
    }[];
    readonly recipients: readonly { readonly id: string; readonly role: string; readonly country: string; readonly label: string }[];
  }[];
  readonly routes: Readonly<Record<RouteName, { readonly href: string; readonly text: string }>>;
  readonly changeSummary: string | null;
  readonly contact: Readonly<NoticeContact>;
}

/** A notice published before the kit, stored by importVersion. */
export interface LegacyDocument {
  readonly version: string;
  readonly language: string;
  readonly publishedAt: string;
  readonly legacy: true;
  /** The full text as it was shown. */
  readonly text: string;
}
export interface StoredNotice {
  readonly version: string;
  readonly seq: number;
  readonly publishedAt: string;
  readonly material: boolean;
  readonly publishedBy: string;
  /** Published with a TBD retention period (allowProvisional). */
  readonly provisional?: boolean;
  /** Imported by importVersion. */
  readonly legacy?: boolean;
  readonly variants: Readonly<Record<string, {
    readonly document: NoticeDocument | LegacyDocument;
    readonly hash: string;
    /** For an imported notice: the hash the old consent records cite. */
    readonly legacyHash?: string;
  }>>;
}

/** Storage adapter: insert only, no update or delete (R18). `Tx` is your driver's transaction type. */
export interface NoticeAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  latest(tx?: Tx): Promise<StoredNotice | null>;
  get(version: string): Promise<StoredNotice | null>;
  /** Oldest first. Inside `transaction` (importVersion) it is given the transaction: a single-connection adapter must read through it. */
  list(tx?: Tx): Promise<readonly StoredNotice[]>;
  insert(tx: Tx, stored: StoredNotice): Promise<unknown>;
}
export interface MemoryAdapter extends NoticeAdapter<object> {
  _tamper(version: string, language: string, change: (document: any) => void, options?: { rehash?: boolean }): void;
  _setDown(value: boolean): void;
}
export declare function createMemoryAdapter(): MemoryAdapter;

/** What current() and get() return. 02 reads `version`, `hash` and `language`. */
export interface LoadedNotice {
  version: string;
  hash: string;
  /** The language actually served. */
  language: string;
  publishedAt: string;
  /** The notice itself, contact block included (`document.contact`); a LegacyDocument only for an imported notice. */
  document: NoticeDocument | LegacyDocument;
  /** Every language this version has: for the client's language picker. */
  languages: string[];
  /** Published with a TBD retention period. */
  provisional: boolean;
  /** An imported pre-kit notice. */
  legacy?: true;
  /** The language asked for, when it was not available and the fallback was served (D4). */
  fallbackFrom?: string;
  /** true when fallbackFrom is English or an Eighth Schedule language: a translation is owed (R13). */
  translationOwed?: boolean;
}

export interface NoticeAuditEvent {
  eventType: "notice.published" | "notice.shown" | "notice.sent";
  outcome: "success" | "failure";
  actorId: string;
  actorType: ActorType | "system";
  resourceType: "notice";
  resourceId: string;
  purposeId: string;
  subjectId?: string;
  requestId?: string;
  sourceAddress?: string | null;
  failureCategory?: string;
}
/** The `auditRecorder` binding, as `createAuditRecorder` (13) returns it. */
export interface AuditWriter<Tx = unknown, E = NoticeAuditEvent> {
  write(event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
  write(tx: Tx, event: E, options?: { onFailure?: "closed" }): Promise<unknown>;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }

/** The fields read from a purposeRegister entry. `loadRegisters(...).purposeRegister` (27) fits as it is. */
export interface NoticePurpose { readonly id: string; readonly ground: string; readonly dataClasses: readonly string[] }
export interface NoticeRecipient { readonly id: string; readonly name: string; readonly role: string; readonly country: string }
type MaybePromise<T> = T | Promise<T>;
/** The data-class rows of retentionSchedule. 17's `createRetentionSchedule(...)` fits as it is. */
export interface RetentionScheduleLookup {
  get(classId: string): MaybePromise<{ readonly retainDays: number | null | string; readonly basis?: string | null } | undefined>;
}

export interface NoticeDeps<Tx = unknown> {
  adapter: NoticeAdapter<Tx>;
  purposeRegister: { get(purposeId: string): unknown; list(): MaybePromise<readonly NoticePurpose[]> };
  recipientRegister: { list(filter: { purposeIds: string }): MaybePromise<readonly NoticeRecipient[]> };
  /** Required with D2 "include": the periods, keyed by data class (the same schedule 17 erases by). */
  retentionSchedule?: RetentionScheduleLookup;
  /** Control 20. Only CONTACT_FIELDS are copied; a contact with no `email` cannot be published. */
  contactSource: { current(): MaybePromise<NoticeContact> };
  /** `require` throws when refused; its result's actorId and actorType (the 07 Decision) label the publish event. */
  authorizationGuard: {
    require(actor: string, permission: string, subjectId?: string | null, ctx?: { requestId?: string; sourceAddress?: string | null }): unknown;
  };
  auditRecorder: AuditWriter<Tx>;
  alertSink: AlertSink;
  clockSource: ClockSource;
  /**
   * Needed by sendNotice only. The registry has no subjectProfile: your notifier looks up the person's
   * `preferredLanguage` itself and sends that language's variant.
   */
  notifier?: { send(subjectId: string, templateId: string, data: { version: string; publishedAt: string; link: string; reason: SendReason },
    options?: { channels?: readonly string[] }): unknown };
}

export interface NoticeOptions {
  /** purposeRegister id the notice events are written under (e.g. "privacy-compliance"). Must be in the register. */
  noticePurposeId: string;
  /** Same-site paths or https URLs: the full notice and each route. */
  links: Readonly<Record<"notice" | RouteName, string>>;
  /** D4 pre-translated languages; every publish needs each. Default ["en"]. */
  languages?: readonly string[];
  /** Served when the asked language has no variant. Default "en". */
  fallbackLanguage?: string;
  /** D3. Default "categories". */
  recipients?: "categories" | "named";
  /** D2. Default "include". */
  retention?: "include" | "omit";
  /** D1: short layer plus full notice. Default true. */
  shortLayer?: boolean;
  /** D5: "facts" (data, purpose, recipient, route changed) or "any" edit. Default "facts". */
  materialChange?: "facts" | "any";
  /** D7 channels passed to notifier.send. */
  channels?: readonly string[];
  /** notifier template. Default "privacy-notice". */
  templateId?: string;
}

export interface ShownSession {
  subjectId: string;
  actorId: string;
  actorType: ActorType;
  language: string;
  requestId?: string;
  sourceAddress?: string | null;
}
/** Save these in the server session; 02's capture compares the first two with current(). */
export interface ShownFields { shownNoticeVersion: string; shownNoticeHash: string; shownNoticeLanguage: string }
/** The actor part from auditContext: `fromRequest(req)` or `forJob(serviceId)` (13). */
export interface SenderContext {
  actorId: string;
  actorType: ActorType | "system";
  requestId?: string | null;
  sourceAddress?: string | null;
}
export interface PublishResult { version: string; publishedAt: string; material: boolean; provisional: boolean; hashes: Record<string, string> }
export interface LegacyImport {
  /** The old notice's id, as old consent records cite it. */
  version: string;
  publishedAt: string | Date;
  /** Per language: the full text shown, and the hash old consent records cite. */
  documents: Readonly<Record<string, { text: string; hash?: string }>>;
}
export interface NoticeChange { version: string; publishedAt: string; language: string; changeSummary: string | null }

export interface NoticeRegistry {
  current(language?: string | null): Promise<LoadedNotice>;
  get(version: string, language?: string | null): Promise<LoadedNotice>;
  markShown(session: ShownSession, shown: { version: string; hash: string }): Promise<ShownFields>;
  /** `allowProvisional`: publish with TBD retention periods, each said to be decided by its owner (D2). */
  publish(actor: string, contents: Readonly<Record<string, NoticeContent>>,
    ctx?: { requestId?: string; sourceAddress?: string | null }, options?: { allowProvisional?: boolean }): Promise<PublishResult>;
  /** Store a pre-kit notice before the first publish, so its consent records keep their proof and its id is not reused. */
  importVersion(actor: string, legacy: LegacyImport, ctx?: { requestId?: string; sourceAddress?: string | null }): Promise<{
    version: string; seq: number; publishedAt: string; languages: string[];
  }>;
  sendNotice(ctx: SenderContext, subjectId: string, reason: SendReason): Promise<{ version: string; sent: true }>;
  changesSince(version: string | null, language?: string | null): Promise<NoticeChange[]>;
  proofFor(record: { noticeVersion: string; noticeHash: string; language: string }): Promise<LoadedNotice>;
  checkCoverage(): Promise<{ ok: boolean; version: string | null; problems: string[]; provisional: boolean }>;
  versions(): Promise<{ version: string; publishedAt: string; material: boolean; languages: string[]; provisional: boolean; legacy: boolean }[]>;
}

export declare function createNoticeRegistry<Tx = unknown>(deps: NoticeDeps<Tx>, options: NoticeOptions): NoticeRegistry;
