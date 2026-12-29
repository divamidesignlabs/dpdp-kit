// Types for breach.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with breach.mjs. breach.test.mjs does not check this file: run the command in README.md,
// section "TypeScript", after changing either file.

import type { DisclosureLog, DisclosureRow } from "../shared-bindings.mjs";
export type { DisclosureLog, DisclosureRow } from "../shared-bindings.mjs";

export type ActorType = "user" | "staff" | "service" | "system";
export type NoticeField = "description" | "consequences" | "mitigation" | "safetySteps";
export type TemplateSlot = NoticeField | "contact";
export type ScopeRule = "cannot-rule-out" | "confirmed-only";
export type ChannelMode = "in-app" | "in-app-primary" | "in-app-all";
export type GuardianMode = "account-holder" | "also-guardian";
export type DeliveryStatus = "queued" | "sent" | "delivered" | "failed" | "held";
export type IncidentStatus = "draft" | "scoped" | "approved" | "sending" | "sent" | "closed";
/** "TBD — owner": the owner has not decided yet. */
export type Tbd = `TBD — ${string}`;

export declare const NOTICE_FIELDS: readonly NoticeField[];
export declare const TEMPLATE_SLOTS: readonly TemplateSlot[];
export declare const SCOPE_RULES: readonly ScopeRule[];
export declare const CHANNEL_MODES: readonly ChannelMode[];
export declare const GUARDIAN_MODES: readonly GuardianMode[];
export declare const DELIVERY_STATUSES: readonly DeliveryStatus[];
export declare const INBOX: "in-app";
export declare const PERMISSIONS: Readonly<{ manage: "breach:manage"; approve: "breach:approve"; report: "breach:report" }>;
export declare const BOARD_REPORT_HOURS: 72;
export declare const PROVISIONAL_NOTICE_HOURS: 72;
export declare const DEFAULTS: Readonly<{ scopeRule: ScopeRule; channels: ChannelMode; guardians: GuardianMode; approvals: 1 | 2; dryRunDays: number }>;
export declare const LIMITS: Readonly<{ field: number; basis: number; query: number }>;
export declare const DELIVERY_FAILED: "delivery_failed";

export declare class BreachError extends Error {
  constructor(status: number, code: string, message: string, problems?: string[]);
  status: number;
  code: string;
  /** Which language and field failed, e.g. `en.description:empty`, `export-leak.hi:not_approved`. */
  problems?: string[];
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string; problems?: string[] } };
export type NoticeTextProblem = "link" | "credential_prompt" | "email" | "long_number" | "pan";
export declare function checkNoticeText(text: string, options?: { allowedOrigins?: readonly string[] }): NoticeTextProblem[];
export declare function resolveNoticeHours(value?: number | string): { hours: number; provisional: boolean };
export declare function newIncidentId(): string;

/** The four facts in one language. (e), the contact, is never written here: it comes from contactSource. */
export type Facts = Record<NoticeField, string>;
export type FactsByLanguage = Record<string, Facts>;

export interface ScopeInput {
  /** dataInventory class ids. */
  classIds: readonly string[];
  /** Limit to these stores; default every store that holds the classes. */
  stores?: readonly string[];
  /** recipientRegister ids the breach happened at or through: a suppressed (r.23(2)) disclosure to one holds the notice. */
  recipientIds?: readonly string[];
  /** ISO-8601: the window in which data in scope may have been reached. */
  from: string;
  to: string;
}
export interface OpenInput {
  scope: ScopeInput;
  templateId: string;
  /** When the team became aware (ISO-8601); default now. Never in the future. */
  awareAt?: string;
  facts?: Record<string, Partial<Facts>>;
  /** D7: a dry run reaches only `testSubjectIds`. */
  dryRun?: boolean;
}

export interface StoreQuery { store: string; classIds: string[]; query: string }
export interface AffectedQuery {
  queries: StoreQuery[];
  params: { classIds: string[]; from: string; to: string };
  scopeRule: ScopeRule;
  /** Why anyone was left out (auditLogReader's basis), or why nobody was. */
  narrowing: { basis: string | null; ruledOut: number };
  dryRun: boolean;
  droppedNonTest: number;
  resolvedAt: string;
  resolvedBy: string;
}
export interface Approval { actorId: string; at: string; seq: number }

export interface Incident {
  incidentId: string;
  status: IncidentStatus;
  /** Notice number: 1, then one more per D6 follow-up. */
  seq: number;
  dryRun: boolean;
  awareAt: string;
  createdAt: string;
  createdBy: string;
  scope: { classIds: string[]; stores: { store: string; classIds: string[] }[]; recipientIds: string[]; from: string; to: string };
  templateId: string;
  facts: FactsByLanguage;
  approvals: Approval[];
  approvedSeq: number;
  /** Template version per language, fixed at approval. */
  templateVersions: Record<string, string>;
  affectedQuery: AffectedQuery | null;
  affectedCount: number | null;
  firstSentAt: string | null;
  lastSentAt: string | null;
  /** D8: awareness + noticeHours. */
  noticeDueAt: string;
  noticeDueProvisional: boolean;
  /** r.7(2): awareness + 72 hours, unless the Board allows longer on request. */
  boardReportDueAt: string;
}

export interface Delivery {
  incidentId: string;
  seq: number;
  /** Who received it: the person, or her parent or guardian. */
  recipientId: string;
  /** Whose data it is: the person the notice is about. Part of the key, with recipientId and channel. */
  subjectId: string;
  role: "subject" | "guardian";
  channel: string;
  status: DeliveryStatus;
  /** `r23-suppressed` for a notice held for a legal decision. */
  heldReason: string | null;
  language: string | null;
  languageFallback: boolean;
  templateVersion: string | null;
  ref: string | null;
  at: string;
}

/** Storage adapter. Every method takes the open transaction's `tx`. `Tx` is your driver's transaction type. */
export interface BreachAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  insertIncident(tx: Tx, row: Incident): Promise<void>;
  getIncident(tx: Tx, incidentId: string): Promise<Incident | null>;
  updateIncident(tx: Tx, row: Incident): Promise<void>;
  listIncidents(tx: Tx): Promise<Incident[]>;
  /** Replaces the stored set. */
  putAffected(tx: Tx, incidentId: string, subjectIds: string[]): Promise<void>;
  affected(tx: Tx, incidentId: string): Promise<string[]>;
  /** Upsert on (incidentId, seq, recipientId, subjectId, channel): a guardian told about herself and her ward has two rows. */
  putDelivery(tx: Tx, row: Delivery): Promise<void>;
  deliveries(tx: Tx, incidentId: string): Promise<Delivery[]>;
}

/** `auditContext.fromRequest(req)` or `.forJob(...)` output (13). */
export interface ActorContext {
  readonly actorId: string;
  readonly actorType: ActorType;
  readonly requestId?: string | null;
  readonly sourceAddress?: string | null;
}

/** The events this utility writes: every field is one auditRecorder (13) accepts. */
export interface BreachAuditEvent {
  eventType: "data.create" | "data.update" | "data.list" | "data.export" | "breach.notice.sent";
  outcome: "success" | "failure";
  actorId: string;
  actorType: ActorType;
  subjectId: string | null;
  resourceType: "incident";
  resourceId: string;
  purposeId: string;
  requestId?: string;
  sourceAddress?: string;
  changedFields?: readonly string[];
  failureCategory?: string;
  rowCount?: number;
  subjectIds?: readonly string[];
}
/** The `auditRecorder` binding, as `createAuditRecorder` (13) returns it. */
export interface AuditWriter<Tx = unknown> {
  write(event: BreachAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
  write(tx: Tx, event: BreachAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
}
/** `createAuthorizationGuard(...)` (07). */
export interface AuthorizationGuard {
  require(actor: { id: string; type?: ActorType }, permission: string, subjectId?: string | null,
    ctx?: { requestId?: string; sourceAddress?: string | null }): Promise<unknown>;
}
/** `loadRegisters(...).dataInventory` (27): the two lookups used. */
export interface DataInventory {
  classes(): readonly string[];
  byClass(classId: string): readonly { readonly store: { readonly name: string } }[];
}
/** One helper per store in dataInventory: the subjects with data of these classes changed or held in the window. */
export interface StoreScanner {
  subjectsWith(input: { classIds: string[]; from: string; to: string }): Promise<{ subjectIds: string[]; query: string }>;
}
export type StoreScanners = Record<string, StoreScanner>;
/** 13's evidence. Narrows only: ids it names outside the scanned set are ignored. A throw keeps everyone in (D3). */
export interface AuditLogReader {
  reach(input: { incidentId: string; classIds: string[]; stores: string[]; from: string; to: string; subjectIds: string[] }): Promise<{
    /** cannot-rule-out (D3 default): subjects the logs prove were not reached. */
    provenNotReached?: readonly string[];
    /** confirmed-only: subjects the logs prove were reached. */
    confirmedReached?: readonly string[];
    /** Why (recorded on the incident). Without it nobody is left out. */
    basis: string;
  }>;
}
/** subjectProfile (conventions) plus `registeredChannels`, ordered with the primary first. */
export interface SubjectProfileRow {
  preferredLanguage?: string | null;
  isChild?: boolean;
  guardedAdult?: boolean;
  guardianSubjectId?: string | null;
  registeredChannels?: readonly string[];
}
export interface SubjectProfile {
  get(subjectId: string): SubjectProfileRow | null | undefined | Promise<SubjectProfileRow | null | undefined>;
}
export interface BreachTemplate {
  templateId: string;
  language: string;
  version: string;
  approvedBy: string;
  /** ISO-8601; must be before now. */
  approvedAt: string;
  slots: readonly string[];
}
/**
 * Returns the stored template (the `BreachTemplate` shape), or null. Checked at run time (version, approval, all five
 * slots), so an entry from `JSON.parse(text)` goes in as it is, with no type assertion.
 */
export interface BreachTemplates {
  get(templateId: string, language: string): unknown;
}
/** 20's contact (conventions `contactSource.current()`). */
export interface Contact { role: string; name: string; email: string; phone?: string; address?: string; isDpo: boolean }
export interface ContactSource { current(): Contact | Promise<Contact> }
/** What the notifier receives: never an address, never breached values. */
export interface NoticeData extends Facts {
  incidentRef: string;
  language: string;
  templateVersion: string | null;
  occurredFrom: string;
  occurredTo: string;
  contact: Contact;
  forGuardian: boolean;
}
/** `notifier.send(subjectId, templateId, data, { channels })`. A throw, `ok: false` or `status: "failed"` is a failure. */
export interface Notifier {
  send(subjectId: string, templateId: string, data: NoticeData, options: { channels: string[] }): Promise<unknown>;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
/** `createRequestRegister(...)` (31): questions about the breach are grievances. */
export interface RequestRegisterOpen {
  open(input: { type: "grievance"; subjectId: string; channel: string; idempotencyKey: string }, ctx?: ActorContext): Promise<string>;
}

export interface BreachDeps<Tx = unknown> {
  adapter: BreachAdapter<Tx>;
  dataInventory: DataInventory;
  storeScanners: StoreScanners;
  auditLogReader?: AuditLogReader;
  subjectProfile: SubjectProfile;
  disclosureLog: DisclosureLog;
  breachTemplates: BreachTemplates;
  notifier: Notifier;
  contactSource: ContactSource;
  auditRecorder: AuditWriter<Tx>;
  alertSink: AlertSink;
  clockSource: ClockSource;
  authorizationGuard: AuthorizationGuard;
  requestRegister?: RequestRegisterOpen;
  /** `loadRegisters(...).purposeRegister`: checks `purposeId` at start. */
  purposeRegister?: { get(purposeId: string): unknown };
}
export interface BreachOptions {
  /** purposeRegister id for breach notification; every record carries it. */
  purposeId: string;
  /** D8: hours from awareness to the first notice, at most 72; TBD runs provisionally at 72 with an alert. */
  deadlines?: { noticeHours?: number | Tbd };
  scopeRule?: ScopeRule;
  channels?: ChannelMode;
  guardians?: GuardianMode;
  /** D1: 1 (one approver) or 2 (both: two different people). */
  approvals?: 1 | 2;
  /** D4: every language the privacy notice offers. */
  languages?: readonly string[];
  defaultLanguage?: string;
  /** The only https origins a notice may link to (the product's own). */
  allowedOrigins?: readonly string[];
  /** D7: the test accounts a dry run reaches. */
  testSubjectIds?: readonly string[];
  dryRunDays?: number;
  /** The approved template ids (checked by checkReadiness and at open). */
  templateIds?: readonly string[];
  idFactory?: () => string;
}

export interface ResolveResult { incidentId: string; affected: number; ruledOut: number; query: AffectedQuery }
export interface SendSummary { recipients: number; sent: number; failed: number; held: number; skipped: number }
export interface ReportRow {
  seq: number;
  recipientId: string;
  subjectId: string;
  role: "subject" | "guardian";
  status: DeliveryStatus | "not_sent";
  channels: Record<string, DeliveryStatus>;
  lastAt: string | null;
  heldReason: string | null;
}
export interface BreachReport {
  incidentId: string;
  awareAt: string;
  boardReportDueAt: string;
  noticeDueAt: string;
  firstSentAt: string | null;
  approvals: Approval[];
  affectedQuery: AffectedQuery | null;
  affectedCount: number;
  summary: Partial<Record<DeliveryStatus | "not_sent", number>>;
  rows: ReportRow[];
}
export interface Readiness { ok: boolean; problems: string[]; lastDryRun: string | null; provisional: readonly string[] }

export interface BreachNotices {
  open(ctx: ActorContext, input: OpenInput): Promise<Incident>;
  resolveAffected(ctx: ActorContext, incidentId: string): Promise<ResolveResult>;
  updateFacts(ctx: ActorContext, incidentId: string, facts: Record<string, Partial<Facts>>): Promise<Incident>;
  approve(ctx: ActorContext, incidentId: string): Promise<Incident>;
  preview(ctx: ActorContext, incidentId: string, language: string): Promise<NoticeData>;
  send(ctx: ActorContext, incidentId: string): Promise<SendSummary>;
  /** `subjectId` (whom the notice is about) is required when the recipient got more than one notice (409 `ambiguous_delivery`). */
  receipt(input: { incidentId: string; recipientId: string; subjectId?: string; channel: string; status: "delivered" | "failed"; ref?: string }): Promise<"delivered" | "failed">;
  report(ctx: ActorContext, incidentId: string): Promise<BreachReport>;
  checkDeadlines(): Promise<{ incidentId: string; alert: string }[]>;
  checkReadiness(): Promise<Readiness>;
  raiseQuestion(ctx: ActorContext, incidentId: string): Promise<{ requestId: string }>;
  /** `["noticeHours"]` while D8 is TBD. */
  readonly provisional: readonly string[];
  get(incidentId: string): Promise<Incident>;
}
export declare function createBreachNotices<Tx = unknown>(deps: BreachDeps<Tx>, options: BreachOptions): BreachNotices;
export declare function toCsv(report: BreachReport): string;

export interface MemoryAdapter extends BreachAdapter<object> {
  _deliveries(): Delivery[];
}
export declare function createMemoryAdapter(): MemoryAdapter;
