// Reference utility for control 29 (Add CAPTCHA): the `captchaVerifier` that 12's `createAuthThrottle` calls.
// Plain JavaScript, Node 18+, no dependencies. Every external helper is passed in, named as in
// reference/conventions.md (fetch, secretStore, adapter, clockSource, alertSink, eventLogger, auditRecorder,
// recipientRegister). Which endpoints need CAPTCHA, when, the degraded mode and the reply are 12's; this file owns
// only the provider, the widget settings and the server check.
//
// verify(token, action, ip?) -> true on a pass, false on a failed check, and THROWS a CaptchaError with status 503
// when the provider (or the token store, or the secret) cannot be reached, so 12 can apply its D7 outage rule.
// A provider error is never a pass (R04).

import { createHash } from "node:crypto";
import { isIP } from "node:net";

// ---- 1. Providers (D1) ------------------------------------------------------------------------------------------

/**
 * Built-in provider adapters. Each verify endpoint takes a form POST (`secret`, `response`, optional `remoteip`) and
 * answers `{ success, hostname, challenge_ts, action?, score?, "error-codes"? }`. `tokenLifetimeSeconds` is the
 * provider's documented token validity; `actionName` maps 12's policy name to what the widget may set.
 * hCaptcha's Enterprise `score` is a risk score (higher = more likely a bot) and is not read here.
 */
export const PROVIDERS = Object.freeze({
  turnstile: Object.freeze({ verifyUrl: "https://challenges.cloudflare.com/turnstile/v0/siteverify", scriptSrc: "https://challenges.cloudflare.com/turnstile/v0/api.js",
    returnsAction: true, scores: false, sendSiteKey: false, tokenLifetimeSeconds: 300, maxTokenBytes: 2048, actionName: (a) => a }),
  hcaptcha: Object.freeze({ verifyUrl: "https://api.hcaptcha.com/siteverify", scriptSrc: "https://js.hcaptcha.com/1/api.js",
    returnsAction: false, scores: false, sendSiteKey: true, tokenLifetimeSeconds: 120, maxTokenBytes: 4096, actionName: (a) => a }),
  "recaptcha-v3": Object.freeze({ verifyUrl: "https://www.google.com/recaptcha/api/siteverify", scriptSrc: "https://www.google.com/recaptcha/api.js",
    returnsAction: true, scores: true, providerDefaultMinScore: 0.5, sendSiteKey: false, tokenLifetimeSeconds: 120, maxTokenBytes: 4096,
    actionName: (a) => a.replace(/-/g, "_") }),                     // reCAPTCHA actions: letters, digits, "/" and "_" only
  "recaptcha-v2": Object.freeze({ verifyUrl: "https://www.google.com/recaptcha/api/siteverify", scriptSrc: "https://www.google.com/recaptcha/api.js",
    returnsAction: false, scores: false, sendSiteKey: false, tokenLifetimeSeconds: 120, maxTokenBytes: 4096, actionName: (a) => a }),
});

/** Error codes that mean the server side is misconfigured or the provider failed: an outage, never a user failure. */
export const PROVIDER_FAULT_CODES = Object.freeze(["missing-input-secret", "invalid-input-secret", "bad-request", "internal-error",
  "sitekey-secret-mismatch", "invalid-sitekey", "missing-input-sitekey", "invalid-keys"]);

export const ALERTS = Object.freeze({ unreachable: "captcha-provider-unreachable", storeDown: "captcha-store-unavailable",
  provisional: "captcha-provisional", disabled: "captcha-disabled" });

const ACTION = /^[A-Za-z0-9_-]{1,32}$/;
const PRODUCTION = /^prod(uction)?$/i;

// ---- 2. Errors ----------------------------------------------------------------------------------------------------

export class CaptchaError extends Error {
  /** @param {number} status @param {string} code stable code @param {string} message no token, IP or secret */
  constructor(status, code, message) {
    super(message);
    this.name = "CaptchaError";
    this.status = status;
    this.code = code;
  }
}

/** Map an error to `{ status, headers, body }`. A 503 never says why (no provider name, no secret). */
export function toHttp(error) {
  if (error?.status === 503)
    return { status: 503, headers: { "Cache-Control": "no-store" }, body: { error: "captcha_unavailable", message: "The service is busy. Please try again shortly." } };
  if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, headers: {}, body: { error: error.code ?? "refused", message: error.message } };
  return { status: 500, headers: {}, body: { error: "internal_error", message: "Something went wrong. Please try again." } };
}

// ---- 3. Token store (single use, R03) ---------------------------------------------------------------------------

/**
 * In-memory reference for the token store. `claim(tokenHash, expiresAt, now)` records a token's SHA-256 and returns
 * true only the first time while the record is live (atomic: one INSERT ... ON CONFLICT in SQL, see README).
 * `purge(now)` drops expired records. No transaction: each call is one statement, never inside another utility's.
 */
export function createMemoryAdapter() {
  const seen = new Map();
  return Object.freeze({
    async claim(tokenHash, expiresAt, now) {
      const live = seen.get(tokenHash);
      if (live !== undefined && live > now.getTime()) return false;
      seen.set(tokenHash, expiresAt.getTime());
      return true;
    },
    async purge(now) {
      let n = 0;
      for (const [k, exp] of seen) if (exp <= now.getTime()) { seen.delete(k); n++; }
      return n;
    },
    size: () => seen.size,
  });
}

// ---- 4. The verifier --------------------------------------------------------------------------------------------

function providerOf(provider) {
  if (typeof provider === "string") {
    if (!Object.hasOwn(PROVIDERS, provider)) throw new Error(`provider must be one of ${Object.keys(PROVIDERS).join(", ")}, or an adapter object (D1)`);
    return { name: provider, ...PROVIDERS[provider] };
  }
  const p = provider ?? {};                                         // custom (D1): a siteverify-compatible endpoint
  if (typeof p.name !== "string" || !p.name) throw new Error("a custom provider needs a name");
  if (p.selfHosted !== undefined && typeof p.selfHosted !== "boolean") throw new Error("provider.selfHosted must be true or false");
  if (p.siteverify !== undefined && (typeof p.siteverify !== "function" || p.selfHosted !== true))
    throw new Error("provider.siteverify (an in-process provider) is only for selfHosted: true");
  if (typeof p.siteverify !== "function") {
    const loopbackHttp = p.selfHosted === true && typeof p.verifyUrl === "string" && p.verifyUrl.startsWith("http://") && isLoopback(hostOf(p.verifyUrl));
    if (typeof p.verifyUrl !== "string" || !(p.verifyUrl.startsWith("https://") || loopbackHttp) || hostOf(p.verifyUrl) === null)
      throw new Error("a custom provider needs an https verifyUrl (http only for a self-hosted provider on loopback)");
  }
  if (!Number.isInteger(p.tokenLifetimeSeconds) || p.tokenLifetimeSeconds <= 0) throw new Error("a custom provider needs tokenLifetimeSeconds");
  return { returnsAction: false, scores: false, sendSiteKey: false, maxTokenBytes: 4096, actionName: (a) => a, scriptSrc: null, selfHosted: false, ...p };
}

function hostOf(url) {
  try { return new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, ""); } catch { return null; }
}
function isLoopback(host) {
  return host === "localhost" || host === "::1" || (isIP(host) === 4 && host.startsWith("127."));
}
/** Names that never point at a real deployment (RFC 2606, RFC 6761). */
const RESERVED_HOST = /(^|\.)(invalid|test|example|localhost)$|(^|\.)example\.(com|net|org)$/;

/**
 * D1 self-hosted (R12): nothing leaves your infrastructure, so no recipientRegister entry is needed, but only if the
 * provider really is yours: its siteverify URL is one of your `hostnames` or loopback (a sidecar), or it answers in
 * process (`siteverify`). In production it must be a real deployment: a URL endpoint (an in-process function is a
 * stub), a host that is not a reserved test name, and `software` naming what runs there (for the review).
 */
function checkSelfHosted(p, hosts, environment) {
  if (typeof environment !== "string" || !environment) throw new Error("a selfHosted provider needs options.environment (production is checked, R12)");
  const production = PRODUCTION.test(environment);
  if (typeof p.siteverify === "function") {
    if (production) throw new Error("an in-process CAPTCHA provider is a stub and is refused in production (R12): bind a real self-hosted provider");
    return;
  }
  const host = hostOf(p.verifyUrl);
  if (!hosts.has(host) && !isLoopback(host))
    throw new Error("a selfHosted provider's verifyUrl must be on one of your hostnames or loopback; a third-party provider needs a recipientRegister entry (R12)");
  if (production && (RESERVED_HOST.test(host) || typeof p.software !== "string" || !p.software.trim()))
    throw new Error("in production a selfHosted provider needs a real host (not .invalid, .test, .example) and provider.software naming what runs there (R12)");
}

/**
 * @param {object} deps `fetch` (globalThis.fetch fits), `secretStore`, `adapter` (token store), `clockSource`,
 *   `alertSink`, `eventLogger`, `auditRecorder`, `recipientRegister`
 * @param {object} options `provider` (D1), `siteKey`, `hostnames`, `recipientId`, `securityPurposeId`; optional
 *   `secretName` ("captcha-secret"), `minScore` (D3), `sendRemoteIp` (D4, default false), `timeoutMs` (3000),
 *   `disabled` + `environment` (the kill switch, never in production), `serviceActorId` ("captcha-verifier")
 */
export function createCaptchaVerifier(deps, options = {}) {
  const { fetch, secretStore, adapter, clockSource, alertSink, eventLogger, auditRecorder, recipientRegister } = deps ?? {};
  const { siteKey, hostnames, recipientId, securityPurposeId, secretName = "captcha-secret", minScore, sendRemoteIp = false,
    timeoutMs = 3000, disabled = false, environment, serviceActorId = "captcha-verifier" } = options;
  const p = providerOf(options.provider);
  const inProcess = typeof p.siteverify === "function";
  for (const n of ["fetch", "secretStore", "adapter", "clockSource", "alertSink", "eventLogger", "auditRecorder", "recipientRegister"]) {
    if ((n === "fetch" && inProcess) || (n === "recipientRegister" && p.selfHosted)) continue;
    if (!deps?.[n]) throw new Error(`captchaVerifier needs ${n}`);
  }
  if (typeof siteKey !== "string" || !siteKey) throw new Error("options.siteKey is required (the public key the widget uses)");
  if (!Array.isArray(hostnames) || hostnames.length === 0 || !hostnames.every((h) => typeof h === "string" && h))
    throw new Error("options.hostnames must list the hostnames your pages are served from (R02)");
  const hosts = new Set(hostnames.map((h) => h.toLowerCase()));
  if (!securityPurposeId) throw new Error("options.securityPurposeId is required: the purposeRegister id for security monitoring");
  // R12: a third-party provider receives users' IP and device signals, so it must be a listed recipient for the security
  // purpose. A self-hosted one receives nothing outside your infrastructure, checked here.
  if (p.selfHosted) checkSelfHosted(p, hosts, environment);
  else {
    if (!recipientId || !recipientRegister.get(recipientId)) throw new Error(`CAPTCHA provider ${recipientId} is not in recipientRegister (see 27)`);
    if (!recipientRegister.allowed(recipientId, securityPurposeId))
      throw new Error(`CAPTCHA provider ${recipientId} is not a recipient of purpose ${securityPurposeId} (see 27)`);
  }
  if (minScore !== undefined && !(typeof minScore === "number" && minScore >= 0 && minScore <= 1)) throw new Error("minScore must be between 0 and 1 (D3)");
  if (typeof sendRemoteIp !== "boolean") throw new Error("sendRemoteIp must be true or false (D4)");
  if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) throw new Error("timeoutMs must be a positive integer");
  // R09: the kill switch is environment-level and never on in production.
  if (disabled !== false && disabled !== true) throw new Error("disabled must be true or false");
  if (disabled && (typeof environment !== "string" || !environment || PRODUCTION.test(environment)))
    throw new Error("the CAPTCHA kill switch needs a non-production environment name, and is never allowed in production (R09)");

  // R14 / D3: a score provider with no threshold runs on the provider's documented default, flagged provisional.
  const provisional = p.scores && minScore === undefined;
  const threshold = p.scores ? (minScore ?? p.providerDefaultMinScore) : undefined;
  if (p.scores && typeof threshold !== "number") throw new Error("a score-based custom provider needs minScore (D3)");

  const alert = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* never changes the answer */ } };
  const warn = (message, fields) => { try { eventLogger.warn(message, { provider: p.name, ...fields }); } catch { /* logging never decides */ } };

  async function start() {
    if (provisional) await alert(ALERTS.provisional, { provider: p.name, decision: "D3", minScore: threshold });
    if (!disabled) return;
    let audited = true;
    try {                                                           // R09: the switch is audited when it takes effect
      await auditRecorder.write({ eventType: "config.change", outcome: "success", actorId: serviceActorId, actorType: "service",
        subjectId: null, resourceType: "config", resourceId: "captcha", purposeId: securityPurposeId, changedFields: ["disabled"] });
    } catch { audited = false; }
    warn("captcha disabled by kill switch", { environment });
    await alert(ALERTS.disabled, { environment, audited });
  }
  const ready = start();

  /** R04: log, alert, then throw 503. Never a pass. No token, IP or secret in any field. */
  async function outage(reason, extra = {}) {
    warn("captcha provider error", { reason, ...extra });
    await alert(reason === "token_store" ? ALERTS.storeDown : ALERTS.unreachable, { provider: p.name, reason, ...extra });
    throw new CaptchaError(503, "captcha_unavailable", "CAPTCHA verification is unavailable");
  }

  async function verify(token, action, ip) {
    if (disabled) return true;                                      // R09: test environments only; 12's limits still apply (R07)
    if (typeof action !== "string" || !ACTION.test(action)) {
      warn("captcha action name invalid", { reason: "bad_action" });
      return false;                                                 // a coding error fails closed, never an outage
    }
    // R01, R03: missing, empty, oversized (bytes) or non-printable tokens fail without calling the provider.
    if (typeof token !== "string" || token === "" || Buffer.byteLength(token, "utf8") > p.maxTokenBytes || !/^[\x21-\x7e]+$/.test(token)) return false;
    const now = clockSource.now();
    const tokenHash = createHash("sha256").update(`${p.name}:${token}`).digest("hex");
    let first;
    try { first = await adapter.claim(tokenHash, new Date(now.getTime() + p.tokenLifetimeSeconds * 1000), now); }
    catch { return outage("token_store"); }
    if (first !== true) { warn("captcha token reused", { reason: "replay", action }); return false; }   // R03: single use

    let secret;
    try { secret = await secretStore.read(secretName); } catch { return outage("secret_unavailable"); }   // R08
    // R13: only these fields, built here; nothing from the request is spread in.
    const form = new URLSearchParams({ secret: String(secret), response: token });
    if (sendRemoteIp && typeof ip === "string" && isIP(ip)) form.set("remoteip", ip);          // D4
    if (p.sendSiteKey) form.set("sitekey", siteKey);
    let res, reply;
    if (inProcess) {
      try { reply = await p.siteverify(form); } catch { return outage("unreachable"); }   // self-hosted, in process
    } else {
      try {
        res = await fetch(p.verifyUrl, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
          body: form.toString(), signal: AbortSignal.timeout(timeoutMs), redirect: "error" });
      } catch { return outage("unreachable"); }                     // network error or timeout
      if (!res.ok) return outage("http_status", { status: res.status });
      try { reply = await res.json(); } catch { return outage("bad_response"); }
    }
    if (!reply || typeof reply !== "object" || typeof reply.success !== "boolean") return outage("bad_response");
    const codes = Array.isArray(reply["error-codes"]) ? reply["error-codes"].filter((c) => typeof c === "string") : [];
    const fault = codes.find((c) => PROVIDER_FAULT_CODES.includes(c));
    if (fault) return outage("provider_fault", { code: fault });

    if (reply.success !== true) return false;                       // includes timeout-or-duplicate (R03)
    const host = typeof reply.hostname === "string" ? reply.hostname.toLowerCase() : null;
    if (!host || !hosts.has(host)) { warn("captcha hostname mismatch", { reason: "hostname", action }); return false; }   // R02
    if (p.returnsAction && reply.action !== p.actionName(action)) { warn("captcha action mismatch", { reason: "action", action }); return false; }
    if (p.scores && !(typeof reply.score === "number" && reply.score >= threshold)) return false;      // R02, D3
    const issued = Date.parse(reply.challenge_ts);                  // R03: expired, even if the provider forgot
    if (!Number.isFinite(issued) || now.getTime() - issued > p.tokenLifetimeSeconds * 1000) return false;
    return true;
  }

  /** R08: what the frontend gets. The site key and the action name only; never the secret. */
  function widget(action) {
    if (typeof action !== "string" || !ACTION.test(action)) throw new CaptchaError(400, "bad_action", "Unknown CAPTCHA action");
    return Object.freeze({ provider: p.name, siteKey, scriptSrc: p.scriptSrc, action: p.returnsAction ? p.actionName(action) : null });
  }

  /** Drop expired single-use records; run on a schedule. */
  const purgeExpired = async () => adapter.purge(clockSource.now());

  return Object.freeze({ verify, widget, purgeExpired, ready, provisional, disabled, provider: p.name, selfHosted: p.selfHosted === true });
}
