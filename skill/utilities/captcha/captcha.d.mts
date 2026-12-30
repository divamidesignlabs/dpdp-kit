// Types for captcha.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with captcha.mjs. captcha.test.mjs does not check this file: run the command in README.md,
// section "TypeScript", after changing either file.

// ---- Providers (D1) ----------------------------------------------------------------------------------------------

export type ProviderName = "turnstile" | "hcaptcha" | "recaptcha-v3" | "recaptcha-v2";
export interface ProviderAdapter {
  readonly verifyUrl: string;
  readonly scriptSrc: string | null;
  /** The provider returns the widget's action, so it is checked (R02). */
  readonly returnsAction: boolean;
  /** The provider returns a score where higher means more likely human (R02, D3). */
  readonly scores: boolean;
  /** The provider's documented starting threshold, used provisionally until D3 is answered. */
  readonly providerDefaultMinScore?: number;
  readonly sendSiteKey: boolean;
  readonly tokenLifetimeSeconds: number;
  readonly maxTokenBytes: number;
  /** 12's policy name to the action name the widget sets (reCAPTCHA: "-" becomes "_"). */
  actionName(action: string): string;
}
/** A self-hosted provider (D1) with a siteverify-compatible endpoint. */
interface CustomProviderBase {
  name: string;
  tokenLifetimeSeconds: number;
  returnsAction?: boolean;
  /** true needs options.minScore (D3). */
  scores?: boolean;
  sendSiteKey?: boolean;
  maxTokenBytes?: number;
  actionName?(action: string): string;
  scriptSrc?: string | null;
}
/**
 * A third-party provider (a recipientRegister entry is required, R12) or, with `selfHosted: true`, your own: no
 * register entry, but its `verifyUrl` must be on one of your `hostnames` or loopback (http allowed only there), or it
 * answers in process (`siteverify`, refused in production). In production a self-hosted provider needs a real host
 * and `software` naming what runs there.
 */
export type CustomProvider =
  | (CustomProviderBase & { verifyUrl: string; selfHosted?: boolean; software?: string; siteverify?: undefined })
  | (CustomProviderBase & {
    selfHosted: true;
    /** In process: gets the form verify would POST and answers like a siteverify endpoint. A stub: never in production. */
    siteverify(form: URLSearchParams): Promise<unknown>;
    verifyUrl?: string;
    software?: string;
  });
export declare const PROVIDERS: Readonly<Record<ProviderName, ProviderAdapter>>;
/** Error codes treated as an outage (503), never as a failed check. */
export declare const PROVIDER_FAULT_CODES: readonly string[];
export declare const ALERTS: Readonly<{
  unreachable: "captcha-provider-unreachable";
  storeDown: "captcha-store-unavailable";
  provisional: "captcha-provisional";
  disabled: "captcha-disabled";
}>;

// ---- Errors ----------------------------------------------------------------------------------------------------

export declare class CaptchaError extends Error {
  constructor(status: number, code: string, message: string);
  status: number;
  code: string;
}
export declare function toHttp(error: unknown): {
  status: number;
  headers: Record<string, string>;
  body: { error: string; message: string };
};

// ---- Token store (single use, R03) ----------------------------------------------------------------------------

/** One statement per call; never runs inside another utility's transaction. SQL in README.md. */
export interface CaptchaTokenAdapter {
  /** true only the first time this hash is claimed while its record is live. */
  claim(tokenHash: string, expiresAt: Date, now: Date): Promise<boolean> | boolean;
  /** Deletes expired records; returns how many. */
  purge(now: Date): Promise<number> | number;
}
export declare function createMemoryAdapter(): CaptchaTokenAdapter & { size(): number };

// ---- Bindings --------------------------------------------------------------------------------------------------

/** What verify passes to `fetch`. `globalThis.fetch` fits. */
export interface CaptchaFetchInit {
  method: "POST";
  headers: Record<string, string>;
  body: string;
  signal: AbortSignal;
  redirect: "error";
}
export interface CaptchaFetchResponse { ok: boolean; status: number; json(): Promise<unknown> }
export type CaptchaFetch = (url: string, init: CaptchaFetchInit) => Promise<CaptchaFetchResponse>;
/** Fits `createSecretStore(...)` (26) as it is. */
export interface SecretReader { read(name: string): Promise<unknown> }
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }
/** `eventLogger` (conventions.md): `warn` for provider errors, replays and hostname or action mismatches. */
export interface EventLogger { warn(message: string, fields?: Record<string, unknown>): unknown }
/** The one event this utility writes: the kill switch taking effect (R09). Every field is one 13 accepts. */
export interface CaptchaAuditEvent {
  eventType: "config.change";
  outcome: "success";
  actorId: string;
  actorType: "service";
  subjectId: null;
  resourceType: "config";
  resourceId: "captcha";
  purposeId: string;
  changedFields: string[];
}
/** 13's `createAuditRecorder(...)` fits. */
export interface AuditWriter<Tx = unknown> {
  write(event: CaptchaAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
  write(tx: Tx, event: CaptchaAuditEvent, options?: { onFailure?: "closed" }): Promise<unknown>;
}
/** 27's `loadRegisters(...).recipientRegister` fits. */
export interface RecipientLookup {
  get(recipientId: string): unknown;
  allowed(recipientId: string, purposeId: string): boolean;
}

export interface CaptchaVerifierDeps {
  /** Required unless the provider answers in process (`siteverify`). */
  fetch?: CaptchaFetch;
  secretStore: SecretReader;
  adapter: CaptchaTokenAdapter;
  clockSource: ClockSource;
  alertSink: AlertSink;
  eventLogger: EventLogger;
  auditRecorder: AuditWriter<any>;
  /** Required unless the provider is `selfHosted`. */
  recipientRegister?: RecipientLookup;
}
export interface CaptchaVerifierOptions {
  /** D1. */
  provider: ProviderName | CustomProvider;
  /** The public site key; the only key the frontend gets (R08). */
  siteKey: string;
  /** Hostnames your pages are served from; the provider's `hostname` must be one (R02). */
  hostnames: readonly string[];
  /** The provider's recipientRegister id; it must be a recipient of `securityPurposeId` (R12). */
  recipientId?: string;
  securityPurposeId: string;
  /** secretStore name of the secret key. Default "captcha-secret". */
  secretName?: string;
  /** D3, 0 to 1. Unset on a score provider: provisional on the provider's default, alerted. */
  minScore?: number;
  /** D4. Default false: the provider already sees the address through the widget. */
  sendRemoteIp?: boolean;
  /** Default 3000. */
  timeoutMs?: number;
  /** The kill switch (R09): needs `environment`, never production. Default false. */
  disabled?: boolean;
  environment?: string;
  /** actorId of the config.change record. Default "captcha-verifier". */
  serviceActorId?: string;
}
export interface WidgetConfig {
  readonly provider: string;
  readonly siteKey: string;
  readonly scriptSrc: string | null;
  /** The action the widget must set, or null when the provider has none. */
  readonly action: string | null;
}
/** The `captchaVerifier` 12's `createAuthThrottle` takes. */
export interface CaptchaVerifierService {
  /** true on a pass, false on a failed check; rejects with a CaptchaError (status 503) when the check cannot run. */
  verify(token: string | null | undefined, action: string, ip?: string | null): Promise<boolean>;
  widget(action: string): WidgetConfig;
  purgeExpired(): Promise<number>;
  /** Settles once the start-up alerts and the kill-switch record are written. */
  readonly ready: Promise<void>;
  /** A score provider running without a D3 answer. */
  readonly provisional: boolean;
  readonly disabled: boolean;
  readonly provider: string;
  /** The provider is your own (D1 self-hosted): no recipientRegister entry. */
  readonly selfHosted: boolean;
}
export declare function createCaptchaVerifier(deps: CaptchaVerifierDeps, options: CaptchaVerifierOptions): CaptchaVerifierService;
