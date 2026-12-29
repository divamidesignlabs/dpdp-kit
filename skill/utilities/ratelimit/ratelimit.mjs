// Reference utility for DPDP control 12 Enable Rate Limits (../../controls/12-enable-rate-limits.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions name
// (clockSource, alertSink, auditRecorder, authorizationGuard, identifierHasher, captchaVerifier, notifier,
// clientAddressResolver). Comments cite the control's R-IDs.

import { randomUUID } from "node:crypto";

// ---- 1. Policies (D1-D4) -------------------------------------------------------------------------------------

/** The named policies of conventions.md, "Rate-limit policy names" (R01). */
export const POLICY_NAMES = Object.freeze(["signin", "otp-send", "otp-verify", "signup", "password-reset", "rights-request",
  "public-form", "export", "api-user", "api-anon"]);
const TBD = "TBD — owner";
/**
 * Kit defaults (D1-D3; policy, not law). `key` documents what is counted (R01). A value starting with "TBD" has no
 * default in the control: the limiter starts provisional on the fallback policy's numbers and alerts (R01).
 */
export const POLICIES = Object.freeze({
  signin: { algorithm: "sliding-window", limit: 10, windowSeconds: 900, lockSeconds: 900, captchaAfter: 3, addressLimit: 100,
    stuffingIdentifiers: 50, captcha: "after", key: "identifier hash and address or /64; failures only" },
  "otp-send": { algorithm: "sliding-window", limit: 3, windowSeconds: 900, addressLimit: TBD, captcha: "always", key: "identifier hash and address or /64" },
  "otp-verify": { algorithm: "sliding-window", limit: 5, windowSeconds: 900, codeLifetimeSeconds: 300, captcha: "never", key: "identifier hash, across codes" },
  signup: { algorithm: "token-bucket", limit: TBD, windowSeconds: 60, captcha: "always", key: "address or /64" },
  "password-reset": { algorithm: "token-bucket", limit: TBD, windowSeconds: 60, captcha: "always", key: "address or /64" },
  "rights-request": { algorithm: "sliding-window", limit: 5, windowSeconds: 86400, captcha: "never", key: "subjectId, address or /64 when signed out" },
  "public-form": { algorithm: "token-bucket", limit: TBD, windowSeconds: 60, captcha: "always", key: "address or /64" },
  export: { algorithm: "token-bucket", limit: TBD, windowSeconds: 60, concurrent: 1, captcha: "never", key: "actorId" },
  "api-user": { algorithm: "token-bucket", limit: 300, windowSeconds: 60, captcha: "never", key: "subjectId or validated client id" },
  "api-anon": { algorithm: "token-bucket", limit: 60, windowSeconds: 60, captcha: "never", key: "address or /64" },
});
/** A route with no named policy, and a TBD number until it is documented, falls under these (R01). */
const FALLBACK = Object.freeze({ "otp-send": "api-anon", signup: "api-anon", "password-reset": "api-anon", "public-form": "api-anon", export: "api-user" });
/**
 * Policies counted inside their own flow (authThrottle here; 18, 19 and 31 call `consume("rights-request", ...)`), so
 * route middleware does not count them a second time under another key (R01).
 */
export const FLOW_POLICIES = Object.freeze(["signin", "otp-send", "otp-verify", "signup", "password-reset", "public-form", "rights-request", "export"]);
/** D4 default: these fail closed when the counter store fails; the rest fail open with an alert. */
export const GUARDED_POLICIES = Object.freeze(["signin", "otp-send", "otp-verify", "password-reset", "export"]);
const NUMBER_FIELDS = ["limit", "windowSeconds", "lockSeconds", "captchaAfter", "addressLimit", "stuffingIdentifiers", "codeLifetimeSeconds", "concurrent"];
/** R25: documented bounds. Counts: 1 to 10x the kit default; sign-in lock at most 100 failures (NIST SP 800-63B). */
export const BOUNDS = Object.freeze({ windowSeconds: [1, 86400], lockSeconds: [60, 86400], codeLifetimeSeconds: [30, 900], signinLimit: [3, 100], countFactor: 10 });
export const ALERTS = Object.freeze({ provisional: "rate-limit-provisional", storeDown: "rate-limit-store-down", captchaDegraded: "captcha-degraded",
  stuffing: "credential-stuffing", auditFailed: "rate-limit-audit-failed", noticeFailed: "account-notice-failed" });
const MAX_KEY_BYTES = 200;
const MAX_ENTRIES = 1000;

// ---- 2. Errors ------------------------------------------------------------------------------------------------

export class RateLimitError extends Error {
  /** @param {number} status @param {string} code @param {string} message safe to show @param {number} [retryAfterSeconds] */
  constructor(status, code, message, retryAfterSeconds) {
    super(message);
    this.name = "RateLimitError";
    this.status = status;
    this.code = code;
    if (retryAfterSeconds !== undefined) this.retryAfterSeconds = retryAfterSeconds;
  }
}

/** R17: the address-level refusal. `Retry-After` is the true remaining wait; never cached. */
export function tooManyRequests(retryAfterSeconds, now) {
  const s = Math.max(1, Math.ceil(retryAfterSeconds));
  return { status: 429, headers: { "Retry-After": String(s), "Cache-Control": "no-store" },
    body: { error: "too_many_requests", message: "Too many requests. Try again later.", retryAfterSeconds: s,
      ...(now ? { retryAt: new Date(now.getTime() + s * 1000).toISOString() } : {}) } };
}

/** Map any error to `{ status, headers, body }`. Unknown errors become 500 with no details. */
export function toHttp(error) {
  if (error instanceof RateLimitError && error.status === 429) return tooManyRequests(error.retryAfterSeconds ?? 1);
  if (error instanceof RateLimitError)
    return { status: error.status, headers: { "Cache-Control": "no-store", ...(error.status === 503 ? { "Retry-After": "30" } : {}) },
      body: { error: error.code, message: error.message } };
  if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, headers: {}, body: { error: error.code ?? "request_refused", message: error.message } };
  if (error?.status === 503)                // another utility's outage (e.g. 14 D4 "closed"): stays 503, generic text
    return { status: 503, headers: { "Cache-Control": "no-store", "Retry-After": "30" },
      body: { error: typeof error.code === "string" ? error.code : "service_unavailable", message: "The service is busy. Please try again shortly." } };
  return { status: 500, headers: {}, body: { error: "internal_error", message: "Something went wrong. Please try again." } };
}

// ---- 3. Addresses (R03, R04) ----------------------------------------------------------------------------------

function parseIPv4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  const p = m.slice(1).map(Number);
  return p.some((n) => n > 255) ? null : p;
}
function parseIPv6(input) {
  let s = String(input).split("%")[0].toLowerCase();
  if (!s.includes(":")) return null;
  const last = s.lastIndexOf(":");
  if (s.slice(last + 1).includes(".")) {                                   // embedded IPv4 tail
    const v4 = parseIPv4(s.slice(last + 1));
    if (!v4) return null;
    s = `${s.slice(0, last + 1)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (halves.length === 2 && head.length + tail.length > 7) return null;
  const groups = halves.length === 2 ? [...head, ...Array(8 - head.length - tail.length).fill("0"), ...tail] : head;
  if (groups.length !== 8 || !groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.map((g) => parseInt(g, 16));
}
/** Canonical text of an IPv4 or IPv6 address (IPv4-mapped IPv6 becomes IPv4), or null if it is not one. */
export function canonicalAddress(value) {
  if (typeof value !== "string" || value.length > 64) return null;
  const v = value.trim();
  const v4 = parseIPv4(v);
  if (v4) return v4.join(".");
  const g = parseIPv6(v);
  if (!g) return null;
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return [g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255].join(".");
  return g.map((x) => x.toString(16)).join(":");
}
/** R03: the counting bucket: an IPv4 address as it is, an IPv6 address as its /64. */
export function addressBucket(value) {
  const a = canonicalAddress(value);
  if (!a || !a.includes(":")) return a;
  return `${a.split(":").slice(0, 4).join(":")}::/64`;
}
function toBig(addr) {
  const v4 = parseIPv4(addr);
  if (v4) return { v: 4, n: v4.reduce((acc, x) => (acc << 8n) | BigInt(x), 0n) };
  return { v: 6, n: parseIPv6(addr).reduce((acc, x) => (acc << 16n) | BigInt(x), 0n) };
}
function parseCidr(cidr) {
  const [addr, len] = String(cidr).split("/");
  const a = canonicalAddress(addr);
  if (!a) throw new Error(`trustedProxies: ${cidr} is not an address or CIDR range`);
  const { v, n } = toBig(a);
  const bits = v === 4 ? 32 : 128;
  const prefix = len === undefined ? bits : Number(len);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > bits) throw new Error(`trustedProxies: bad prefix in ${cidr}`);
  return { v, shift: BigInt(bits - prefix), n };
}

/**
 * `clientAddressResolver` (R04): the socket peer, or the nearest X-Forwarded-For entry added by a trusted proxy hop,
 * walking from the right. The caller's own header entries are never believed. Returns null when no usable address
 * can be found: the caller refuses, it never pools such requests into one bucket.
 * @param {{ trustedProxies?: string[], header?: string, peerOf?: (req: any) => string | null | undefined }} [options]
 */
export function createClientAddressResolver({ trustedProxies = [], header = "x-forwarded-for", peerOf = (req) => req?.socket?.remoteAddress } = {}) {
  const nets = trustedProxies.map(parseCidr);
  const trusted = (a) => { const { v, n } = toBig(a); return nets.some((t) => t.v === v && (t.n >> t.shift) === (n >> t.shift)); };
  function resolve(req) {
    const peer = canonicalAddress(peerOf(req) ?? "");
    if (!peer || !trusted(peer)) return peer;                              // direct caller: its header is ignored
    const raw = req?.headers?.[header];
    const hops = (Array.isArray(raw) ? raw.join(",") : String(raw ?? "")).split(",").map((s) => s.trim()).filter(Boolean);
    for (let i = hops.length - 1; i >= 0; i--) {
      const a = canonicalAddress(hops[i]);
      if (!a) return null;                                                 // a trusted hop wrote something unusable
      if (!trusted(a)) return a;
    }
    return null;                                                           // only proxies: never pool under the proxy's address
  }
  return Object.freeze({ resolve, bucket: (req) => addressBucket(resolve(req)) });
}

// ---- 4. Routes (R01, R05, R06, R26) ---------------------------------------------------------------------------

/**
 * R06: one normal form for counting and routing: percent-decoded unreserved characters, dot segments resolved,
 * duplicate and trailing slashes removed, lowercased unless the service routes case-sensitively.
 */
export function normalisePath(path, { caseSensitive = false } = {}) {
  let p = String(path ?? "").split(/[?#]/)[0];
  p = p.replace(/%([0-9a-f]{2})/gi, (m, h) => { const c = String.fromCharCode(parseInt(h, 16)); return /[A-Za-z0-9\-._~]/.test(c) ? c : m.toUpperCase(); });
  const out = [];
  for (const seg of p.split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") out.pop(); else out.push(seg);
  }
  const n = `/${out.join("/")}`;
  return caseSensitive ? n : n.toLowerCase();
}

/**
 * The route inventory (R01). Each route names one policy; an unlisted route falls under api-user (signed in) or
 * api-anon. A non-standard policy is an exemption (R26): it names its caller and reason and keeps its own limit.
 * @param {{ method: string, path: string, policy: string }[]} routes
 * @param {{ clientAddressResolver: { bucket(req: any): string | null }, policies?: Record<string, object>, caseSensitive?: boolean }} options
 */
export function createRouteTable(routes, { clientAddressResolver, policies = POLICIES, caseSensitive = false } = {}) {
  if (!clientAddressResolver?.bucket) throw new Error("routeTable needs clientAddressResolver");
  const table = routes.map((r) => {
    if (!policies[r.policy]) throw new Error(`route ${r.method} ${r.path}: unknown policy ${r.policy}`);
    return { method: String(r.method).toUpperCase(), parts: normalisePath(r.path, { caseSensitive }).split("/"), policy: r.policy };
  });
  const fits = (r, method, parts) => (r.method === "*" || r.method === method) && r.parts.length === parts.length
    && r.parts.every((s, i) => s.startsWith(":") || s === parts[i]);
  /**
   * @param {{ subjectId?: string | null, clientId?: string | null }} [who] from the server session, or a client id the
   *        host has VALIDATED (R05). An unchecked API key is never passed here: such a caller is counted by address.
   */
  function match(req, { subjectId = null, clientId = null } = {}) {
    const parts = normalisePath(req?.path ?? req?.url, { caseSensitive }).split("/");
    const route = table.find((r) => fits(r, String(req?.method ?? "GET").toUpperCase(), parts));
    const policy = route?.policy ?? (subjectId ? "api-user" : "api-anon");
    const inFlow = FLOW_POLICIES.includes(policy);
    const exemption = policies[policy]?.exemption;
    if (exemption) return { policy, key: `exempt:${exemption.caller}`, inFlow };
    if (subjectId) return { policy, key: `subject:${subjectId}`, inFlow };
    if (clientId) return { policy, key: `client:${clientId}`, inFlow };
    const bucket = clientAddressResolver.bucket(req);
    if (!bucket) throw new RateLimitError(400, "client_address_unknown", "The request could not be processed.");
    return { policy, key: `addr:${bucket}`, inFlow };
  }
  return Object.freeze({ match, policies: () => [...new Set(table.map((r) => r.policy))] });
}

// ---- 5. Policy validation (R01, R25, R26) ---------------------------------------------------------------------

const isTbd = (v) => typeof v === "string" && /^TBD\b/.test(v);

/** The value a TBD field runs on until the owner decides: the fallback policy's rate (R01). */
function provisionalValue(name, f) {
  const fb = POLICIES[FALLBACK[name] ?? "api-anon"];
  return f === "limit" ? fb.limit : Math.round(fb.limit * (POLICIES[name].windowSeconds / fb.windowSeconds));
}

/** Resolve TBD values against the fallback policy; check every number against BOUNDS. Throws on a bad table. */
export function resolvePolicies(input = POLICIES) {
  const table = {};
  const provisional = [];
  for (const name of new Set([...POLICY_NAMES, ...Object.keys(input)])) {
    const named = POLICY_NAMES.includes(name);
    const p = { ...(named ? POLICIES[name] : { algorithm: "token-bucket", windowSeconds: 60, captcha: "never" }), ...(input[name] ?? {}) };
    if (!named) {                                                          // R26: an exemption
      if (!p.exemption?.caller || !p.exemption?.reason) throw new Error(`policy ${name} is not a named policy: an exemption needs exemption.caller and exemption.reason`);
      if (!Number.isInteger(p.limit)) throw new Error(`exemption ${name} keeps its own limit`);
    }
    for (const f of NUMBER_FIELDS) {
      if (!isTbd(p[f])) continue;
      if (f === "limit") { const fb = POLICIES[FALLBACK[name] ?? "api-anon"]; Object.assign(p, { windowSeconds: fb.windowSeconds, algorithm: fb.algorithm }); }
      p[f] = provisionalValue(name, f);
      provisional.push({ policy: name, field: f, value: p[f], from: FALLBACK[name] ?? "api-anon" });
    }
    checkPolicy(name, p);
    table[name] = Object.freeze(p);
  }
  return { table, provisional };
}

function checkPolicy(name, p) {
  const bad = (f, why) => new RateLimitError(400, "limit_out_of_bounds", `${name}.${f}: ${why}`);
  if (!["sliding-window", "token-bucket"].includes(p.algorithm)) throw bad("algorithm", "must be sliding-window or token-bucket (D2)");
  for (const f of NUMBER_FIELDS) {
    if (p[f] === undefined) continue;
    if (!Number.isInteger(p[f]) || p[f] < 1) throw bad(f, "must be a whole number of at least 1");
    const named = POLICY_NAMES.includes(name);
    const base = named ? (Number.isInteger(POLICIES[name][f]) ? POLICIES[name][f] : provisionalValue(name, f)) : Infinity;
    let [lo, hi] = BOUNDS[f] ?? [1, base * BOUNDS.countFactor];
    if (name === "signin" && f === "limit") [lo, hi] = BOUNDS.signinLimit;
    if (p[f] < lo || p[f] > hi) throw bad(f, `must be between ${lo} and ${hi}`);
  }
  if (name === "signin" && p.captchaAfter >= p.limit) throw bad("captchaAfter", "must be below the lock limit");
}

// ---- 6. rateLimiter (R01-R03, R11-R14, R23-R25) ---------------------------------------------------------------

/**
 * In-memory counter store: the readable reference for the adapter contract. Every read and write takes the `tx` of
 * an open `transaction`, which runs one at a time, like one SQLite connection with BEGIN IMMEDIATE. Not shared
 * between processes: production uses one shared store for all instances (R23, README "Adapter").
 */
export function createMemoryStore() {
  const rows = new Map();
  let queue = Promise.resolve();
  let open = null;
  let down = false;
  let delayMs = 0;
  const check = (tx) => { if (!tx || tx !== open) throw new Error("counter store used outside its open transaction"); };
  return {
    transaction(fn) {
      const run = queue.then(async () => {
        if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
        if (down) throw new Error("counter store unavailable");
        const tx = { id: randomUUID() };
        open = tx;
        try { return await fn(tx); } finally { open = null; }
      });
      queue = run.catch(() => {});
      return run;
    },
    get(tx, key) { check(tx); const r = rows.get(key); return r ? structuredClone(r.state) : null; },
    put(tx, key, state, expiresAtMs) { check(tx); rows.set(key, { state: structuredClone(state), expiresAtMs }); },
    delete(tx, key) { check(tx); rows.delete(key); },
    _setDown(v) { down = v; },
    _setDelay(ms) { delayMs = ms; },
  };
}

/**
 * The `rateLimiter` binding (owner 12). `consume(policyName, key)` keeps the conventions contract
 * `{ allowed, retryAfterSeconds? }` that 18, 19 and 31 already use; the other calls are for 12's own flows.
 * @param {object} deps `store`, `clockSource`, `alertSink`; for `configure`: `authorizationGuard`, `auditRecorder`
 * @param {object} [options] `policies`, `storeFailure` (D4), `storeTimeoutMs`, `securityPurposeId`, `configurePermission`
 */
export function createRateLimiter(deps, options = {}) {
  const { store, clockSource, alertSink, authorizationGuard, auditRecorder } = deps ?? {};
  for (const n of ["store", "clockSource", "alertSink"]) if (!deps?.[n]) throw new Error(`rateLimiter needs ${n}`);
  const { policies = POLICIES, storeFailure = "guarded-closed", storeTimeoutMs = 250, securityPurposeId,
    configurePermission = "rate-limit:configure" } = options;
  if (!["guarded-closed", "closed", "open"].includes(storeFailure)) throw new Error("storeFailure must be guarded-closed, closed or open (D4)");
  const resolved = resolvePolicies(policies);
  let table = resolved.table;
  const provisional = resolved.provisional;
  const alert = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* never hides the decision */ } };
  if (provisional.length) void alert(ALERTS.provisional, { provisional });
  let storeDown = false;

  const nowMs = () => clockSource.now().getTime();
  const policyOf = (name) => { const p = table[name]; if (!p) throw new RateLimitError(500, "unknown_policy", `no rate-limit policy ${name}`); return p; };
  function keyOf(policyName, key) {
    if (typeof key !== "string" || key.length === 0) throw new RateLimitError(400, "rate_key_missing", "The request could not be processed.");
    const m = /^(addr:)?(.+)$/.exec(key);
    const bucket = addressBucket(m[2]);                                     // R03: a bare address counts by its /64
    const k = `${policyName}|${bucket ? `addr:${bucket}` : key}`;
    if (Buffer.byteLength(k, "utf8") > MAX_KEY_BYTES) throw new RateLimitError(400, "rate_key_too_long", "The request could not be processed.");
    return k;
  }
  /** R23: one store, a bounded wait, and the D4 failure mode per policy. */
  async function run(policyName, fn, fallback) {
    let timer;
    try {
      const out = await Promise.race([store.transaction(fn),
        new Promise((_, rej) => { timer = setTimeout(() => rej(new Error("counter store timed out")), storeTimeoutMs); })]);
      storeDown = false;
      return out;
    } catch (e) {
      if (e instanceof RateLimitError) throw e;
      const closed = storeFailure === "closed" || (storeFailure === "guarded-closed" && GUARDED_POLICIES.includes(policyName));
      if (!storeDown) { storeDown = true; await alert(ALERTS.storeDown, { policy: policyName, mode: closed ? "closed" : "open" }); }
      if (closed) throw new RateLimitError(503, "limiter_unavailable", "The service is busy. Please try again shortly.");
      return fallback;
    } finally { clearTimeout(timer); }
  }
  const prune = (state, p, now) => (state?.e ?? []).filter(([t]) => t > now - p.windowSeconds * 1000);
  const waitUntilBelow = (entries, limit, p, now) =>
    (entries.length < limit ? 0 : Math.max(1, Math.ceil((entries[entries.length - limit][0] + p.windowSeconds * 1000 - now) / 1000)));

  /**
   * Count one request. Returns `{ allowed, retryAfterSeconds? }`. 12's own flows may pass `options.limit` (a
   * per-address limit, D7 halving) and `options.cost` (a GraphQL batch counted as several attempts, R07).
   */
  async function consume(policyName, key, { limit, cost = 1 } = {}) {
    const p = policyOf(policyName);
    const k = keyOf(policyName, key);
    const max = limit ?? p.limit;
    if (!Number.isInteger(max) || max < 1) throw new RateLimitError(500, "bad_limit", "limit must be a whole number");
    if (!Number.isInteger(cost) || cost < 1) throw new RateLimitError(400, "bad_cost", "cost must be a whole number");
    return run(policyName, async (tx) => {
      const now = nowMs();
      const state = await store.get(tx, k);
      if (p.algorithm === "token-bucket") {
        const rate = max / (p.windowSeconds * 1000);
        const tokens = Math.min(max, (state?.tokens ?? max) + (now - (state?.at ?? now)) * rate);
        const allowed = tokens >= cost;
        await store.put(tx, k, { tokens: allowed ? tokens - cost : tokens, at: now }, now + p.windowSeconds * 1000);
        return allowed ? { allowed: true } : { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((cost - tokens) / rate / 1000)) };
      }
      const e = prune(state, p, now);
      if (cost > max) return { allowed: false, retryAfterSeconds: p.windowSeconds };
      if (e.length + cost > max) return { allowed: false, retryAfterSeconds: waitUntilBelow(e, max - cost + 1, p, now) };
      for (let i = 0; i < cost; i++) e.push([now, null]);
      await store.put(tx, k, { e: e.slice(-MAX_ENTRIES) }, now + p.windowSeconds * 1000);
      return { allowed: true };
    }, { allowed: true });
  }

  /** Record one failure (R02: failures only), with `member` for distinct counts (R09). Always stored. */
  async function record(policyName, key, { member = null } = {}) {
    const p = policyOf(policyName);
    const k = keyOf(policyName, key);
    return run(policyName, async (tx) => {
      const now = nowMs();
      const e = [...prune(await store.get(tx, k), p, now), [now, member]].slice(-MAX_ENTRIES);
      await store.put(tx, k, { e }, now + p.windowSeconds * 1000);
      return { count: e.length, distinct: new Set(e.map((x) => x[1]).filter(Boolean)).size };
    }, { count: 0, distinct: 0 });
  }

  /** Counts, the wait until the count drops below `limit`, and any lock (R11, R12, R17). */
  async function peek(policyName, key, { limit } = {}) {
    const p = policyOf(policyName);
    const k = keyOf(policyName, key);
    return run(policyName, async (tx) => {
      const now = nowMs();
      const e = prune(await store.get(tx, k), p, now);
      const lock = await store.get(tx, `${k}|lock`);
      const lockedForSeconds = lock && lock.until > now ? Math.ceil((lock.until - now) / 1000) : 0;
      return { count: e.length, distinct: new Set(e.map((x) => x[1]).filter(Boolean)).size,
        retryAfterSeconds: waitUntilBelow(e, limit ?? p.limit, p, now), lockedForSeconds };
    }, { count: 0, distinct: 0, retryAfterSeconds: 0, lockedForSeconds: 0 });
  }

  async function reset(policyName, key) {
    const k = keyOf(policyName, key);
    return run(policyName, async (tx) => { await store.delete(tx, k); }, undefined);
  }
  /** R11: a lock that releases by itself after `seconds` (default the policy's lockSeconds). */
  async function lock(policyName, key, seconds) {
    const p = policyOf(policyName);
    const k = keyOf(policyName, key);
    return run(policyName, async (tx) => {
      const until = nowMs() + (seconds ?? p.lockSeconds) * 1000;
      await store.put(tx, `${k}|lock`, { until }, until);
      return { lockedUntil: new Date(until).toISOString() };
    }, undefined);
  }
  async function unlock(policyName, key) {
    const k = keyOf(policyName, key);
    return run(policyName, async (tx) => { await store.delete(tx, `${k}|lock`); await store.delete(tx, k); }, undefined);
  }

  /** R21: at most `concurrent` at once per key (export: 1). Returns `{ acquired, release }`; a lease ends by itself. */
  async function acquire(policyName, key, { leaseSeconds = 3600 } = {}) {
    const p = policyOf(policyName);
    const k = `${keyOf(policyName, key)}|lease`;
    const max = p.concurrent ?? 1;
    const id = randomUUID();
    const acquired = await run(policyName, async (tx) => {
      const now = nowMs();
      const leases = ((await store.get(tx, k))?.leases ?? []).filter(([, until]) => until > now);
      if (leases.length >= max) return false;
      leases.push([id, now + leaseSeconds * 1000]);
      await store.put(tx, k, { leases }, now + leaseSeconds * 1000);
      return true;
    }, false);
    const release = () => run(policyName, async (tx) => {
      const leases = ((await store.get(tx, k))?.leases ?? []).filter(([lid]) => lid !== id);
      await store.put(tx, k, { leases }, nowMs() + leaseSeconds * 1000);
    }, undefined);
    return { acquired, release };
  }

  /**
   * R25: authorised staff change a limit; the value is checked against BOUNDS and logged as config.change before it
   * applies. Persist the returned policy in your configuration so every instance loads it.
   */
  async function configure(actor, policyName, changes, ctx = {}) {
    if (!authorizationGuard || !auditRecorder || !securityPurposeId) throw new Error("configure needs authorizationGuard, auditRecorder and options.securityPurposeId");
    const decision = await authorizationGuard.require(actor, configurePermission, null, ctx);
    const current = policyOf(policyName);
    const changed = Object.keys(changes ?? {}).filter((f) => NUMBER_FIELDS.includes(f) && current[f] !== undefined);
    if (!changed.length || changed.length !== Object.keys(changes).length) throw new RateLimitError(400, "bad_change", "only existing limit values can be changed");
    const next = { ...current };
    for (const f of changed) next[f] = changes[f];                         // copied field by field, never spread from the body
    checkPolicy(policyName, next);
    await auditRecorder.write({ eventType: "config.change", outcome: "success", actorId: decision.actorId, actorType: decision.actorType,
      resourceType: "rate-limit", resourceId: policyName, changedFields: changed, purposeId: securityPurposeId,
      requestId: ctx.requestId ?? null, sourceAddress: ctx.sourceAddress ?? null });
    table = { ...table, [policyName]: Object.freeze(next) };
    for (let i = provisional.length - 1; i >= 0; i--)
      if (provisional[i].policy === policyName && changed.includes(provisional[i].field)) provisional.splice(i, 1);
    return { ...next };
  }

  return Object.freeze({
    consume, record, peek, reset, lock, unlock, acquire, configure,
    policy: (name) => ({ ...policyOf(name) }),
    policies: () => structuredClone(table),
    get provisional() { return provisional.map((x) => ({ ...x })); },
  });
}

// ---- 7. Sign-in, OTP and CAPTCHA flows (R02, R08-R13, R15-R20, R27) -------------------------------------------

const SIGNIN_FAILED = Object.freeze({ error: "sign_in_failed", message: "Sign-in failed. Check your details and try again." });

/**
 * The flows 12 owns: sign-in, OTP send and check, and the CAPTCHA gate for signup, reset and public forms.
 * @param {object} deps `rateLimiter` (this file's), `clientAddressResolver`, `identifierHasher`, `captchaVerifier`,
 *   `notifier`, `auditRecorder`, `alertSink`, `clockSource`; `authorizationGuard` for staff unlock
 * @param {object} options `securityPurposeId` (required), `serviceActorId`, `captchaDown` (D7), `unlockPermission`
 */
export function createAuthThrottle(deps, options = {}) {
  const { rateLimiter, clientAddressResolver, identifierHasher, captchaVerifier, notifier, auditRecorder, alertSink, clockSource,
    authorizationGuard } = deps ?? {};
  for (const n of ["rateLimiter", "clientAddressResolver", "identifierHasher", "captchaVerifier", "notifier", "auditRecorder", "alertSink", "clockSource"])
    if (!deps?.[n]) throw new Error(`authThrottle needs ${n}`);
  const { securityPurposeId, serviceActorId = "rate-limiter", captchaDown = "closed", unlockPermission = "account:unlock" } = options;
  if (!securityPurposeId) throw new Error("options.securityPurposeId is required: the purposeRegister id for security monitoring");
  if (!["closed", "degraded"].includes(captchaDown)) throw new Error("captchaDown must be closed or degraded (D7)");
  const alert = async (name, details) => { try { await alertSink.raise(name, details); } catch { /* never changes the answer */ } };
  const now = () => clockSource.now();
  const failed = (captchaRequired, failureCategory, accountId = null) => ({ status: 401, body: { ...SIGNIN_FAILED, captchaRequired },
    failureCategory, accountId });                                          // failureCategory and accountId: for 14 only
  const half = (n, degraded) => (degraded ? Math.max(1, Math.floor(n / 2)) : n);

  function addressOf(req) {
    const bucket = clientAddressResolver.bucket(req);
    if (!bucket) throw new RateLimitError(400, "client_address_unknown", "The request could not be processed.");   // R04: never pooled
    return `addr:${bucket}`;
  }
  /** R08, R10: "pass", "fail" or "degraded". A throw from captchaVerifier means the provider cannot be reached. */
  async function captcha(token, action, req) {
    try {
      return (await captchaVerifier.verify(String(token ?? ""), action, clientAddressResolver.resolve(req) ?? undefined)) === true ? "pass" : "fail";
    } catch {
      if (captchaDown === "closed") throw new RateLimitError(503, "captcha_unavailable", "The service is busy. Please try again shortly.");
      await alert(ALERTS.captchaDegraded, { action });
      return "degraded";
    }
  }
  async function audit(event) {                                             // R27: the lock stays even if the record fails
    try { await auditRecorder.write(event); } catch (e) { await alert(ALERTS.auditFailed, { eventType: event.eventType, code: e?.code ?? "write_failed" }); }
  }
  async function notify(subjectId, templateId, data) {                     // R19: out of band; the response never changes
    try { await notifier.send(subjectId, templateId, data); } catch { await alert(ALERTS.noticeFailed, { templateId }); }
  }

  /**
   * One sign-in attempt. `verify()` checks the credentials (same timing for unknown identifiers) and returns
   * `{ ok, accountId }`; accountId is null when no account has this identifier. Returns `{ status: 200, accountId,
   * priorFailures }`, the one failure answer (401, R15) or a 429 refusal for the address (R12, R17), plus
   * `failureCategory` and `accountId` for 14's record (never for the reply).
   */
  async function signin(req, { identifier, captchaToken } = {}, verify, ctx = {}) {
    const p = rateLimiter.policy("signin");
    const addrKey = addressOf(req);
    const idHash = await identifierHasher.hash(String(identifier ?? ""));   // R02: account or not, one normal form
    const idKey = `id:${idHash}`;
    const addr = await rateLimiter.peek("signin", addrKey, { limit: p.addressLimit });
    if (addr.count >= p.addressLimit) return { ...tooManyRequests(addr.retryAfterSeconds, now()), failureCategory: "rate_limited", accountId: null };   // R12
    const id = await rateLimiter.peek("signin", idKey);
    if (id.lockedForSeconds > 0) return failed(true, "account_locked");     // R15: looks like a wrong password
    const stuffing = addr.distinct >= p.stuffingIdentifiers;                // R09: CAPTCHA on every attempt from it
    let degraded = false;
    if (stuffing || id.count >= p.captchaAfter) {                           // R08
      const c = await captcha(captchaToken, "signin", req);
      if (c === "fail") return failed(true, "captcha_required");
      degraded = c === "degraded";
      if (degraded && addr.count >= half(p.addressLimit, true)) {           // R10: D7 halves the limits
        const again = await rateLimiter.peek("signin", addrKey, { limit: half(p.addressLimit, true) });
        return { ...tooManyRequests(again.retryAfterSeconds, now()), failureCategory: "rate_limited", accountId: null };
      }
    }
    const result = await verify();
    if (result?.ok === true) {
      await rateLimiter.reset("signin", idKey);                             // R02: a success resets the identifier counter
      return { status: 200, accountId: result.accountId, priorFailures: id.count };   // 14 R03: the count before the reset
    }
    const accountId = result?.accountId ?? null;
    const after = await rateLimiter.record("signin", idKey);                // R02: failures only
    const addrAfter = await rateLimiter.record("signin", addrKey, { member: idHash });
    if (!stuffing && addrAfter.distinct >= p.stuffingIdentifiers) await alert(ALERTS.stuffing, { bucket: addrKey.slice(5), identifiers: addrAfter.distinct });
    if (after.count >= half(p.limit, degraded)) {                           // R11: lock, released by time alone
      const lockedUntil = (await rateLimiter.lock("signin", idKey))?.lockedUntil ?? null;
      if (accountId) await notify(accountId, "account-locked", { lockedUntil });
      await audit({ eventType: "auth.lock", outcome: "success", actorId: serviceActorId, actorType: "service", subjectId: accountId,
        resourceType: "account", resourceId: accountId, purposeId: securityPurposeId, identifierHash: idHash, priorFailures: after.count,
        requestId: ctx.requestId ?? null, sourceAddress: ctx.sourceAddress ?? null });
    }
    return failed(addrAfter.distinct >= p.stuffingIdentifiers || after.count >= p.captchaAfter, accountId ? "bad_credential" : "unknown_account",
      accountId);
  }

  /** R19, R27: staff unlock. Needs `unlockPermission`; tells the owner and writes auth.unlock. */
  async function unlock(actor, identifier, accountId, ctx = {}) {
    if (!authorizationGuard) throw new Error("unlock needs authorizationGuard");
    const decision = await authorizationGuard.require(actor, unlockPermission, accountId, ctx);
    const idHash = await identifierHasher.hash(String(identifier ?? ""));
    await rateLimiter.unlock("signin", `id:${idHash}`);
    await notify(accountId, "account-unlocked", {});
    await audit({ eventType: "auth.unlock", outcome: "success", actorId: decision.actorId, actorType: decision.actorType, subjectId: accountId,
      resourceType: "account", resourceId: accountId, purposeId: securityPurposeId, identifierHash: idHash,
      requestId: ctx.requestId ?? null, sourceAddress: ctx.sourceAddress ?? null });
  }

  /**
   * R08, R16: the CAPTCHA gate and limit for signup, password-reset, public-form and otp-send. Returns
   * `{ allowed: true }`, the endpoint's normal failure status with `captchaRequired: true`, or a 429.
   * A password reset never touches the sign-in counters or locks (R18).
   */
  async function gate(req, policyName, { captchaToken, failureStatus = 400 } = {}) {
    const p = rateLimiter.policy(policyName);
    const addrKey = addressOf(req);
    let degraded = false;
    if (p.captcha === "always") {
      const c = await captcha(captchaToken, policyName, req);
      if (c === "fail") return { allowed: false, status: failureStatus, body: { error: "captcha_required", message: "Complete the check and try again.", captchaRequired: true } };
      degraded = c === "degraded";
    }
    const r = await rateLimiter.consume(policyName, addrKey, { limit: half(p.addressLimit ?? p.limit, degraded && policyName === "otp-send") });
    return r.allowed ? { allowed: true, degraded } : { allowed: false, ...tooManyRequests(r.retryAfterSeconds, now()) };
  }

  /** R13: at most `limit` sends per identifier and the per-address limit, after the CAPTCHA (R08). */
  async function otpSend(req, { identifier, captchaToken } = {}) {
    const g = await gate(req, "otp-send", { captchaToken });
    if (!g.allowed) return g;
    const idKey = `id:${await identifierHasher.hash(String(identifier ?? ""))}`;
    const r = await rateLimiter.consume("otp-send", idKey, { limit: half(rateLimiter.policy("otp-send").limit, g.degraded) });
    return r.allowed ? { allowed: true } : { allowed: false, ...tooManyRequests(r.retryAfterSeconds, now()) };
  }

  /**
   * R13: a code is void after `codeLifetimeSeconds` or after `limit` checks per identifier, counted across codes, so a
   * new code does not reset the count. No CAPTCHA here (R08). `check()` compares the code and returns a boolean.
   */
  async function otpVerify(req, { identifier, issuedAt } = {}, check) {
    const p = rateLimiter.policy("otp-verify");
    const idKey = `id:${await identifierHasher.hash(String(identifier ?? ""))}`;
    const fail = (failureCategory) => ({ ok: false, status: 401, body: { error: "code_invalid", message: "The code is wrong or has expired." }, failureCategory });
    const issued = new Date(issuedAt).getTime();
    if (!Number.isFinite(issued) || now().getTime() - issued > p.codeLifetimeSeconds * 1000) return fail("expired_otp");
    const r = await rateLimiter.consume("otp-verify", idKey);
    if (!r.allowed) return fail("bad_otp");                                 // void: even the right code is refused
    if ((await check()) !== true) return fail("bad_otp");
    await rateLimiter.reset("otp-verify", idKey);
    return { ok: true };
  }

  return Object.freeze({ signin, unlock, gate, otpSend, otpVerify });
}

// ---- 8. GraphQL and resource caps (R07, R21) ------------------------------------------------------------------

/**
 * R07: count each batched operation and each alias of a guarded field as one attempt, and cap depth and field count.
 * Takes parsed documents in the graphql-js AST shape (`parse(query)`), one or a batch. Throws 400 over a cap.
 * @param {object | object[]} documents
 * @param {{ guardedFields: Record<string, string>, maxDepth: number, maxFields: number }} options field name -> policy
 */
export function inspectGraphql(documents, { guardedFields, maxDepth, maxFields }) {
  if (!guardedFields || !Number.isInteger(maxDepth) || !Number.isInteger(maxFields)) throw new Error("inspectGraphql needs guardedFields, maxDepth and maxFields");
  const attempts = [];
  let fields = 0;
  let depth = 0;
  for (const doc of [documents].flat()) {
    const fragments = new Map((doc?.definitions ?? []).filter((d) => d.kind === "FragmentDefinition").map((d) => [d.name.value, d]));
    const walk = (set, level, seen) => {
      for (const s of set?.selections ?? []) {
        if (s.kind === "Field") {
          fields += 1;
          depth = Math.max(depth, level);
          if (level === 1 && guardedFields[s.name.value]) attempts.push({ policy: guardedFields[s.name.value], field: s.name.value, alias: s.alias?.value ?? null });
          if (s.selectionSet) walk(s.selectionSet, level + 1, seen);
        } else if (s.kind === "InlineFragment") walk(s.selectionSet, level, seen);
        else if (s.kind === "FragmentSpread" && !seen.has(s.name.value)) walk(fragments.get(s.name.value)?.selectionSet, level, new Set([...seen, s.name.value]));
        if (depth > maxDepth || fields > maxFields) throw new RateLimitError(400, "query_too_complex", "The query is too deep or too large.");
      }
    };
    for (const d of doc?.definitions ?? []) if (d.kind === "OperationDefinition") walk(d.selectionSet, 1, new Set());
  }
  return { attempts, depth, fields };
}

/** R21: a requested page size, clamped to the cap (default when absent or not a number). */
export function clampPageSize(requested, max) {
  if (!Number.isInteger(max) || max < 1) throw new Error("clampPageSize needs a positive max");
  const n = Number(requested);
  return Number.isInteger(n) && n >= 1 ? Math.min(n, max) : max;
}
