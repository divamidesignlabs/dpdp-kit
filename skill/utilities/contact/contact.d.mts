// Types for contact.mjs (control 20): the `contactSource` binding. No allowJs needed.

import type { Contact, ContactReader } from "../shared-bindings.mjs";
export type { Contact, ContactReader };

export type ContactField = "role" | "name" | "email" | "phone" | "address" | "isDpo";
export type TranslatableField = "role" | "name" | "address";

export declare const CONTACT_FIELDS: readonly ContactField[];
export declare const TRANSLATABLE_FIELDS: readonly TranslatableField[];
export declare const DEFAULT_FIELDS: readonly ContactField[];
export declare const ALWAYS_REQUIRED: readonly ("role" | "name" | "email")[];
export declare const MANAGE_PERMISSION: "contact:manage";
export declare const RESOURCE_TYPE: "contact";
export declare const ALERTS: Readonly<{ provisional: "contact-provisional" }>;
export declare const SAFE_SCHEMES: readonly ("mailto:" | "tel:" | "https:")[];
export declare const FREE_MAIL_DOMAINS: readonly string[];
/** Life of `current()`'s cached read when the adapter has no `readLatest`; a saved change clears it. */
export declare const DEFAULT_CACHE_SECONDS: 30;
export declare const LIMITS: Readonly<{ role: number; name: number; email: number; phone: number; address: number }>;

// Contact (what `current()` returns: exactly these fields, `email` always set) and the read side of ContactSource are
// declared once in ../shared-bindings.d.mts; 01, 18, 19, 30 and 31 take the object this factory returns.
/** D5: per language, the fields that are worded differently. Email and phone are the same in every language. */
export type ContactTranslation = Partial<Record<TranslatableField, string>>;
/** What `update` takes. Only these keys are read; anything else in the object is ignored. */
export interface ContactInput {
  role: string;
  name: string;
  email: string;
  phone?: string;
  address?: string;
  isDpo: boolean;
  /** R08: required `true` when `significantDataFiduciary` (s.10(2)(a)). Never returned by `current()`. */
  basedInIndia?: boolean;
  /** D5: one entry per language other than the default; `role` required in each. */
  translations?: Readonly<Record<string, ContactTranslation>>;
}

export declare class ContactError extends Error {
  constructor(status: number, code: string, message: string, problems?: string[]);
  readonly status: number;
  readonly code: string;
  readonly problems?: string[];
}
export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string; problems?: string[] } };

export interface ValidationRules {
  /** D3: fields that must be present on top of role, name, email. Default DEFAULT_FIELDS. */
  fields?: readonly ContactField[];
  significantDataFiduciary?: boolean;
  /** R07: the team's business domains; when set, the email must be at one (or a subdomain). */
  emailDomains?: readonly string[] | null;
  languages?: readonly string[];
  defaultLanguage?: string;
  /** The provisional fallback only: the address may be `TBD` / `TBD — owner` (left off, listed in `tbd`). */
  allowTbd?: boolean;
}
export interface StoredContact {
  contact: Readonly<Contact>;
  translations: Readonly<Record<string, ContactTranslation>>;
  basedInIndia: boolean | null;
}
export declare function validateContact(input: unknown, options?: ValidationRules): { record: StoredContact | null; problems: string[]; tbd: string[] };

export declare function escapeHtml(value: unknown): string;
/** The href when it is mailto:, tel:, a valid https: URL or a same-site path; otherwise null (render the text). */
export declare function safeHref(href: unknown): string | null;
export declare function contactLinks(contact: Partial<Contact> | null | undefined): { email?: string; phone?: string };
export interface ContactLabels { heading: string; dpo: string; email: string; phone: string; address: string; desk: string }
/** The contact block, values escaped, beside the 31 desk link. An unsafe `deskHref` renders as text. */
export declare function renderContactHtml(contact: Contact, options: { deskHref: string; labels?: Partial<ContactLabels> }): string;
export declare function renderContactText(contact: Contact, options?: { deskHref?: string; labels?: Partial<ContactLabels> }): string;

export interface ReplyCheck {
  ok: boolean;
  missing: { kind: string; outcome: string; why: "no contact" | "render failed" }[];
}
/** R05: render every kind x outcome with the contact; list each output without its email or role. */
export declare function checkReplies(
  render: (kind: string, outcome: string, data: { contact: Contact }) => unknown,
  cases: { kinds: readonly string[]; outcomes: readonly string[]; contact: Contact },
): Promise<ReplyCheck>;
/** R03: the paths (sorted) whose text holds one of `emails`, outside `allow`. */
export declare function findHardCoded(files: Readonly<Record<string, string>>, emails: readonly string[], options?: { allow?: readonly string[] }): string[];

/** One stored version (append-only). */
export interface ContactVersion extends StoredContact {
  version: number;
  /** ISO-8601 UTC, from clockSource. */
  changedAt: string;
  /** Opaque actor ID from the guard's decision. */
  changedBy: string;
  changedFields: string[];
}
/**
 * Storage: append only, no update or delete (R11). Every method but `transaction` takes the open transaction:
 * a single-connection adapter must read and write through it.
 */
export interface ContactAdapter<Tx = unknown> {
  transaction<T>(work: (tx: Tx) => Promise<T>): Promise<T>;
  latest(tx: Tx): Promise<ContactVersion | null>;
  /**
   * Optional: the latest version with a plain read, no write transaction (PostgreSQL: a pooled SELECT; SQLite: the
   * SELECT on the shared queue, without BEGIN IMMEDIATE). `current()` uses it on every call when present.
   */
  readLatest?(): Promise<ContactVersion | null>;
  /** Oldest first. */
  list(tx: Tx): Promise<readonly ContactVersion[]>;
  append(tx: Tx, row: ContactVersion): Promise<unknown>;
}
export interface MemoryAdapter extends ContactAdapter<object> {
  _tamper(change: (row: ContactVersion) => void): void;
  _setDown(value: boolean): void;
}
export declare function createMemoryAdapter(): MemoryAdapter;

export type ActorType = "user" | "staff" | "service" | "system";
export interface RequestContext { requestId?: string; sourceAddress?: string | null }
export interface ContactAuditEvent {
  eventType: "config.change";
  outcome: "success";
  actorId: string;
  actorType: ActorType;
  resourceType: "contact";
  resourceId: string;
  changedFields: string[];
  purposeId: string;
  requestId: string | null;
  sourceAddress: string | null;
}
/** The `auditRecorder` binding, as `createAuditRecorder` (13) returns it. */
export interface AuditWriter<Tx = unknown> {
  write(tx: Tx, event: ContactAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
}
export interface ContactDeps<Tx = unknown> {
  adapter: ContactAdapter<Tx>;
  /** 07's guard: `require` throws when refused; its decision's actorId and actorType label the record. */
  authorizationGuard: {
    require(actor: string | { id: string; type?: ActorType }, permission: string, subjectId?: string | null, ctx?: RequestContext):
      Promise<{ actorId: string; actorType: ActorType }>;
  };
  auditRecorder: AuditWriter<Tx>;
  alertSink: { raise(name: string, details?: Record<string, unknown>): unknown };
  clockSource: { now(): Date };
  /** R04: the warning when the fallback is served. Operational, no eventType. */
  eventLogger: { warn(message: string, fields?: Record<string, unknown>): unknown };
  /** Optional: `loadRegisters(...).purposeRegister`; refuses to start when `purposeId` is missing. */
  purposeRegister?: { get(purposeId: string): unknown };
}
export interface ContactOptions {
  /**
   * R04: the fiduciary-level contact from configuration, served while none is saved or the store fails. Must pass every
   * rule, except that its address may be `TBD` (published without it, provisional, alerted).
   */
  fallback: ContactInput;
  /** purposeRegister id for the config.change records (e.g. the privacy duties purpose). */
  purposeId: string;
  /** D3. Default DEFAULT_FIELDS. */
  fields?: readonly ContactField[];
  /** D5. Default ["en"]. */
  languages?: readonly string[];
  /** Default "en". */
  defaultLanguage?: string;
  /** R08: notified by the government (s.10); a boolean, never TBD. Default false. */
  significantDataFiduciary?: boolean;
  emailDomains?: readonly string[] | null;
  /** Without `adapter.readLatest`: how long `current()` reuses one read (0 to 3600). Default 30; a save clears it. */
  cacheSeconds?: number;
}
export interface UpdateResult {
  version: number;
  changedAt: string;
  changedFields: string[];
  /** false when nothing changed (no version, no record). */
  saved: boolean;
  /** R15: copies that embed the contact and must be republished: ["notice"] after a saved change. */
  republish: "notice"[];
}
export interface ContactStatus { provisional: boolean; version: number | null; changedAt: string | null }
export interface ContactHistoryEntry {
  version: number;
  changedAt: string;
  changedBy: string;
  changedFields: string[];
  contact: Readonly<Contact>;
  translations: Record<string, ContactTranslation>;
  basedInIndia: boolean | null;
}
/** 20's `contactSource`: the shared read side (`current`) plus the management calls. */
export interface ContactSource extends ContactReader {
  /** The published contact in `language` (D5; the default language when not offered). Never empty: the fallback otherwise. */
  current(language?: string | null): Promise<Readonly<Contact>>;
  update(actor: string | { id: string; type?: ActorType }, input: ContactInput, ctx?: RequestContext): Promise<UpdateResult>;
  history(actor: string | { id: string; type?: ActorType }, ctx?: RequestContext): Promise<ContactHistoryEntry[]>;
  status(): Promise<ContactStatus>;
  /** true until a decided contact is saved (D1 `TBD — owner`): the fallback is published. */
  readonly provisional: boolean;
}
export declare function createContactSource<Tx = unknown>(deps: ContactDeps<Tx>, options: ContactOptions): ContactSource;
