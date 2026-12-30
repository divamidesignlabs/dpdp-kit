// Shared binding shapes (../reference/conventions.md, "Standard calls"), declared once. Types only: no utility imports
// anything at run time. The utilities that use a shape re-export it from their own .d.mts, so a host writes one
// `processorNotifier`, one `disclosureLog`, one `rateLimiter`, one `contactSource` and one `piiScanner` and passes the
// same object to each. Copying a utility into a project?
// Copy this file beside its folder too (the .d.mts files import it as `../shared-bindings.mjs`).

/** What every processorNotifier call returns. "Not confirmed" is `confirmed: false`, never a throw; a throw is a transport error. */
export interface ProcessorReceipt { confirmed: boolean; ref?: string }

/** 03: stop processing for a withdrawn consent. `noticeId` makes a repeat idempotent. */
export interface StopNotice { subjectId: string; purposeId: string; channel: string; noticeId: string }
/**
 * 17: restrict a class now. `eraseAfter` is when erasure is due (ISO-8601 UTC), or null when it is not known yet (a
 * TBD retention, an unknown last processing): restrict now, wait for a second instruction before erasing.
 */
export interface RestrictNotice { subjectId: string; classId: string; eraseAfter: string | null; noticeId: string }
/** 17: erase a class, sent only once the store steps succeeded. */
export interface EraseNotice { subjectId: string; classId: string; noticeId: string }
/** 18: pass a correction on. The host sends the current values of `fields`. */
export interface CorrectNotice { subjectId: string; classIds: string[]; fields: string[]; requestId: string | null; noticeId: string }

/**
 * The one `processorNotifier` binding (03, 17, 18). Each utility needs only the methods it calls
 * (`Pick<ProcessorNotifier, "stop">` for 03), so a host wiring 03 before 17 need not write `restrict` yet.
 * 18's `correct` goes to every recipient of the class, other fiduciaries as well as processors.
 */
export interface ProcessorNotifier {
  stop(recipientId: string, notice: StopNotice): Promise<ProcessorReceipt>;
  restrict(recipientId: string, notice: RestrictNotice): Promise<ProcessorReceipt>;
  erase(recipientId: string, notice: EraseNotice): Promise<ProcessorReceipt>;
  correct(recipientId: string, notice: CorrectNotice): Promise<ProcessorReceipt>;
}

/**
 * One `disclosureLog` row: one actual disclosure of a person's data to a recipient (owner 04, which writes it at
 * sharing time). 18 reads `recipientId` and `dataClasses`; 19 reads every field.
 */
export interface DisclosureRow {
  subjectId: string;
  recipientId: string;
  purposeId: string;
  /** Data class ids from dataInventory. */
  dataClasses: readonly string[];
  /** ISO-8601 UTC. */
  at: string;
  /** s.11(2): a written request from a fiduciary authorised by law. Never shown to the person. */
  lawfulRequest?: boolean;
  /** r.23(2): a government direction not to tell the person. Never shown, never counted. */
  suppressed?: boolean;
}
/**
 * The one `disclosureLog` binding: 04's `createDisclosureLog(...)`, fed by `purposeCheck.disclose`. 18 and 19 call only
 * `forSubject`; `record` is 04's writer (optional here, so a reader-only stub fits 18 and 19).
 */
export interface DisclosureLog {
  forSubject(subjectId: string): Promise<readonly DisclosureRow[]> | readonly DisclosureRow[];
  record?(row: DisclosureRow, options?: { onRecorded?(tx: never, saved: Readonly<Required<DisclosureRow>>): unknown }):
    Promise<Readonly<Required<DisclosureRow>>>;
}

// ---- guardianVerifier (owner 32; 02 uses it) ------------------------------------------------------------------------

/** The four guardian fields 02 stores on a consent record (02 §6). */
export interface GuardianFields {
  guardianSubjectId: string;
  verificationMethod: string;
  verificationRef: string;
  verifiedBy: string;
}
/**
 * What `guardianVerifier.verify(ctx, { subjectId, method, proof? })` returns (32), and what 02's capture takes as
 * `ctx.guardian`. `subjectId` is the child or guarded adult the check was made for: 02 refuses it (403
 * `guardian_mismatch`) unless it is the session's `subjectId` and `guardianSubjectId` is the person acting.
 */
export interface GuardianVerification extends GuardianFields {
  subjectId: string;
}

// ---- rateLimiter (owner 12) ----------------------------------------------------------------------------------------

/** A number, or a `"TBD — owner"` string while the team has not decided (the limiter then runs provisional). */
export type PolicyNumber = number | `TBD${string}`;
export type RateLimitAlgorithm = "sliding-window" | "token-bucket";
/** One rate-limit policy as configured. Counts are per key within `windowSeconds`. */
export interface PolicyInput {
  algorithm?: RateLimitAlgorithm;
  limit?: PolicyNumber;
  windowSeconds?: number;
  /** signin: how long a lock lasts. */
  lockSeconds?: number;
  /** signin: failures for one identifier after which CAPTCHA is required. */
  captchaAfter?: number;
  /** signin and otp-send: the per-address (or IPv6 /64) limit. */
  addressLimit?: PolicyNumber;
  /** signin: distinct identifiers failing from one address that count as credential stuffing. */
  stuffingIdentifiers?: number;
  /** otp-verify: lifetime of one code. */
  codeLifetimeSeconds?: number;
  /** export: how many may run at once per key. */
  concurrent?: number;
  captcha?: "always" | "after" | "never";
  /** What the policy counts, for the route inventory. */
  key?: string;
  /** A non-standard policy is an exemption: it names who uses it and why, and keeps its own limit. */
  exemption?: { caller: string; reason: string };
}
/** A resolved policy: every TBD replaced by its provisional number. */
export interface Policy extends PolicyInput {
  readonly algorithm: RateLimitAlgorithm;
  readonly limit: number;
  readonly windowSeconds: number;
  readonly addressLimit?: number;
}
export type PolicyTable = Record<string, Policy>;
export interface ProvisionalEntry { policy: string; field: string; value: number; from: "api-anon" | "api-user" }
/** `consume`'s answer: refuse with 429 when `allowed === false`. */
export interface ConsumeResult { allowed: boolean; retryAfterSeconds?: number }
export interface PeekResult { count: number; distinct: number; retryAfterSeconds: number; lockedForSeconds: number }
export type LimitField = "limit" | "windowSeconds" | "lockSeconds" | "captchaAfter" | "addressLimit" | "stuffingIdentifiers"
  | "codeLifetimeSeconds" | "concurrent";

/** The closed eventType list (owner 13, conventions.md). 12's route table and 14's records both use it. */
export type EventType =
  | "auth.signin" | "auth.signout" | "auth.mfa" | "auth.stepup" | "auth.password.change" | "auth.recovery"
  | "auth.factor.change" | "auth.lock" | "auth.unlock" | "auth.link"
  | "session.expire" | "session.terminate" | "token.refresh" | "token.reuse" | "token.refused" | "token.revoke"
  | "authz.denied"
  | "data.create" | "data.read" | "data.list" | "data.update" | "data.delete" | "data.export" | "data.restrict"
  | "data.erase" | "data.disclose"
  | "consent.grant" | "consent.deny" | "consent.withdraw" | "notice.published" | "notice.shown" | "notice.sent"
  | "purpose.denied" | "objection.received"
  | "request.open" | "request.update" | "request.close"
  | "guardian.verify"
  | "breach.notice.sent"
  | "role.assign" | "role.revoke" | "config.change"
  | "log.pipeline.gap";

/**
 * The one `rateLimiter` binding (owner 12; `createRateLimiter(...)` returns it). `consume(policyName, key)` is the
 * call every other control uses (18, 19, 31): they take `Pick<RateLimiter, "consume">`, so a host may pass the full
 * object or a `{ consume }` of its own. The other methods are 12's sign-in, OTP and export flows.
 */
export interface RateLimiter {
  /** 400 for an empty or over-long key; 503 when the counter store fails on a guarded policy (12 D4). */
  consume(policyName: string, key: string, options?: { limit?: number; cost?: number }): Promise<ConsumeResult>;
  record(policyName: string, key: string, options?: { member?: string | null }): Promise<{ count: number; distinct: number }>;
  peek(policyName: string, key: string, options?: { limit?: number }): Promise<PeekResult>;
  reset(policyName: string, key: string): Promise<void>;
  lock(policyName: string, key: string, seconds?: number): Promise<{ lockedUntil: string } | undefined>;
  unlock(policyName: string, key: string): Promise<void>;
  acquire(policyName: string, key: string, options?: { leaseSeconds?: number }): Promise<{ acquired: boolean; release(): Promise<void> }>;
  /** Authorised staff only (`rate-limit:configure`); checked against BOUNDS; logged as config.change. */
  configure(actor: string | { id: string; type?: "user" | "staff" | "service" | "system" }, policyName: string,
    changes: Partial<Record<LimitField, number>>, ctx?: { requestId?: string; sourceAddress?: string | null }): Promise<Policy>;
  policy(name: string): Policy;
  policies(): PolicyTable;
  /** Policy values running on a provisional number because the control has no default (`"TBD — owner"`). */
  readonly provisional: ProvisionalEntry[];
  /** Settles once `policyStore.load()` has been applied (at once without a policyStore). Every call waits for it. */
  readonly ready: Promise<void>;
}

// ---- contactSource (owner 20; 01, 18, 19, 30 and 31 read it) -------------------------------------------------------

/**
 * What `contactSource.current(language?)` returns (conventions "Standard calls", owner 20): exactly these fields,
 * `email` always set, optional fields left off when absent. Every copy (notice, acknowledgement, reply, export,
 * breach notice) takes only these fields.
 */
/**
 * 07's one out-of-scope 404 body (access.mjs `NOT_FOUND_BODY`), which 08's unknown, malformed and restricted IDs
 * answer with too (`ids.mjs` `NOT_FOUND_BODY`). Utilities import nothing at run time: this literal type keeps the two
 * constants identical, and the tests compare the bodies byte for byte.
 */
export type NotFoundBody = Readonly<{ error: "not_found"; message: "Not found." }>;

export interface Contact {
  role: string;
  name: string;
  email: string;
  phone?: string;
  address?: string;
  isDpo: boolean;
}
/**
 * `ContactReader`: the read side of the one `contactSource` binding, what 01, 18, 19, 30 and 31 call. 20's
 * `createContactSource(...)` returns its `ContactSource` (this plus `update`, `history`, `status`, `provisional`),
 * so the same object goes to each. `language` picks
 * 20's D5 wording; a source that ignores it still fits.
 */
export interface ContactReader {
  current(language?: string | null): Contact | Readonly<Contact> | Promise<Contact | Readonly<Contact>>;
}

// ---- piiScanner (owner 28; 37 uses it) -----------------------------------------------------------------------------

/** One scanner hit: kind and position, never the value. */
export interface PiiScanHit { kind: string; line: number; column: number }
/** The one `piiScanner` binding: 28's `scanText` (`{ scanText }` from utilities/masking) fits as it is. */
export interface PiiScanner { scanText(text: string): readonly PiiScanHit[] }

// ---- Exported log batches (15 seals and archives them, 16 ships them) -----------------------------------------------

/** What 15 reads from a log entry. 13's `AuditRecord` fits; app log entries need `at` and an id (`eventId` or `id`). */
export interface LogEntry {
  readonly at: string;
  readonly eventId?: string;
  readonly id?: string;
  readonly subjectId?: string | null;
  readonly actorId?: string;
  readonly dataClasses?: readonly string[];
}
/** 16's transport signature: HMAC over the batch header with the sender's key from `secretStore`. */
export interface LogBatchSignature { alg: "HMAC-SHA256"; keyName: string; value: string }
/**
 * One exported log batch: JSON lines of records from one log type and store (15's `buildBatch`). 16's batches carry
 * the transport fields too (`source`, `createdAt`, `digest`, `signature`); 15 seals either as it is.
 */
export interface LogBatch<R = LogEntry> {
  format: "dpdp-log-batch/1";
  batchId: string;
  logType: string;
  store: string;
  /** Earliest and latest `at` in the batch. */
  from: string;
  to: string;
  count: number;
  records: R[];
  /** 16: the sending service. */
  source?: string;
  /** 16: when the batch was built (clockSource), ISO-8601 UTC. */
  createdAt?: string;
  /** SHA-256 hex of the records' canonical JSON joined by "\n": the same value as 15's manifest `digest`. */
  digest?: string;
  signature?: LogBatchSignature;
}
/** 15's sealed manifest of a batch: its digest, chained per logType and store, signed. No personal data. */
export interface LogBatchManifest {
  format: "dpdp-log-batch/1";
  batchId: string;
  logType: string;
  store: string;
  from: string;
  to: string;
  count: number;
  /** SHA-256 hex of the records' canonical JSON joined by "\n". */
  digest: string;
  seq: number;
  prevManifestHash: string | null;
  keyId: string;
  sealedAt: string;
  manifestHash: string;
  /** HMAC-SHA256 (key from secretStore) of manifestHash. */
  signature: string;
}
