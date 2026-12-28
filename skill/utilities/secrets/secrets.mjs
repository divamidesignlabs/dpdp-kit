// Reference utility for DPDP control 26 Store Secrets Securely (../../controls/26-store-secrets-securely.md).
// Plain JavaScript, no dependencies, Node 18+. Every external helper is a binding passed in by its conventions
// name (alertSink, clockSource). Comments cite the control's R-IDs.
//
// Scope: the app-code part of the control. createSecretStore() returns the `secretStore` other controls call as
// `secretStore.read(name)`, with the `secretLoader` cache inside it. Vault policies, workload identity, CI secret
// stores and secret scanning are configuration: see the control file.

import { readFile, stat } from "node:fs/promises";
import { join } from "node:path";

/** How a secret's bytes are written in the store. Minimum lengths are counted after decoding (R16). */
export const SECRET_ENCODINGS = Object.freeze(["utf8", "hex", "base64"]);
/** Default cache lifetime: short enough that a rotated value is picked up without a restart (R17). */
export const DEFAULT_TTL_MS = 5 * 60_000;
export const REDACTED = "[REDACTED]";
/** Environments where the env-var provider may run without a D3 decision recording it (R13). */
export const LOCAL_ENVIRONMENTS = Object.freeze(["development", "local", "test"]);

// ---- 1. Errors ------------------------------------------------------------------------------------------------
// Messages name the secret at most, never its value (R14). A name that is not in the inventory is not echoed
// either: a common bug is passing the value where the name belongs, as in read(process.env.DB_PASSWORD).

export class SecretError extends Error {
  /** @param {number} status HTTP status @param {string} code stable code @param {string} message for logs, no values */
  constructor(status, code, message, secretName) {
    super(message);
    this.name = "SecretError";
    this.status = status;
    this.code = code;
    if (secretName !== undefined) this.secretName = secretName;
  }
}

/** Map any error to `{ status, body }`. A SecretError never reaches the client with its name or details. */
export function toHttp(error) {
  if (error instanceof SecretError) {
    return error.status === 503
      ? { status: 503, body: { error: "service_unavailable", message: "The service is temporarily unavailable. Please try again." } }
      : { status: 500, body: { error: "internal_error", message: "Something went wrong. Please try again." } };
  }
  if (Number.isInteger(error?.status) && error.status >= 400 && error.status < 500)
    return { status: error.status, body: { error: error.code ?? "request_refused", message: error.message } };
  return { status: 500, body: { error: "internal_error", message: "Something went wrong. Please try again." } };
}

// ---- 2. Inventory (R18) ---------------------------------------------------------------------------------------

/**
 * Bytes a value holds once decoded: a Uint8Array's length, or the string decoded per `encoding`.
 * Returns null when the string is not valid in that encoding. A 64-character hex string is 32 bytes, not 64.
 */
export function secretBytes(value, encoding = "utf8") {
  if (value instanceof Uint8Array) return value.length;
  if (typeof value !== "string") return null;
  if (encoding === "hex") return /^(?:[0-9a-fA-F]{2})+$/.test(value) ? value.length / 2 : null;
  if (encoding === "base64") {
    const body = value.replace(/={1,2}$/, "");
    if (!/^[A-Za-z0-9+/_-]+$/.test(body) || body.length % 4 === 1) return null;
    if (value.length !== body.length && value.length % 4 !== 0) return null;
    return Math.floor((body.length * 3) / 4);
  }
  return Buffer.byteLength(value, "utf8");
}

const isPositiveInt = (n) => Number.isInteger(n) && n > 0;
const nonEmpty = (s) => typeof s === "string" && s.trim() !== "";

/** Check every entry and return a frozen copy. Throws at start-up on a bad register, naming the entry. */
export function validateInventory(inventory) {
  if (!Array.isArray(inventory) || inventory.length === 0)
    throw new SecretError(500, "inventory_invalid", "secretInventory must list at least one secret");
  const names = new Set();
  return Object.freeze(inventory.map((e, i) => {
    const where = nonEmpty(e?.name) ? `"${e.name}"` : `entry ${i}`;
    const bad = (why) => new SecretError(500, "inventory_invalid", `secretInventory ${where}: ${why}`);
    if (!nonEmpty(e?.name)) throw bad("needs a name");
    if (names.has(e.name)) throw bad("is listed twice");
    names.add(e.name);
    for (const f of ["purpose", "owner", "kind"]) if (!nonEmpty(e[f])) throw bad(`needs ${f}`);
    if (!isPositiveInt(e.minBytes)) throw bad("needs minBytes, a whole number of bytes");
    if (e.rotationDays === null) {                                                                        // D4 exception
      if (!nonEmpty(e.noRotationReason)) throw bad("rotationDays null needs noRotationReason (why it cannot be rotated)");
    } else if (!isPositiveInt(e.rotationDays)) throw bad("needs rotationDays, a whole number of days (or null with noRotationReason)");
    else if (e.noRotationReason !== undefined) throw bad("noRotationReason is only for rotationDays null");
    if (e.encoding !== undefined && !SECRET_ENCODINGS.includes(e.encoding)) throw bad(`encoding must be one of ${SECRET_ENCODINGS.join(", ")}`);
    if (e.consumers !== undefined && !(Array.isArray(e.consumers) && e.consumers.every(nonEmpty))) throw bad("consumers must be a list of service names");
    if (e.required !== undefined && typeof e.required !== "boolean") throw bad("required must be true or false");
    // Copy known fields only; anything else in the register is ignored.
    return Object.freeze({
      name: e.name, purpose: e.purpose, owner: e.owner, kind: e.kind, minBytes: e.minBytes, rotationDays: e.rotationDays,
      ...(e.rotationDays === null ? { noRotationReason: e.noRotationReason } : {}),
      encoding: e.encoding ?? "utf8", required: e.required ?? true,
      ...(e.consumers ? { consumers: Object.freeze([...e.consumers]) } : {}), ...(e.store ? { store: e.store } : {}),
    });
  }));
}

/** The entries one service may read (R09). Entries without `consumers` are refused: say who reads every secret. */
export function inventoryFor(inventory, service) {
  return inventory.filter((e) => Array.isArray(e.consumers) && e.consumers.includes(service));
}

// ---- 3. Rotation (D4, R19, R20) -------------------------------------------------------------------------------

const DAY_MS = 86_400_000;

/**
 * Secrets past their rotation period at `now`. `lastRotated` maps name to a Date or ISO string, taken from the
 * secret manager's metadata. A secret with no valid date is reported as `no_rotation_record`. An entry with
 * `rotationDays: null` (D4 exception, with its `noRotationReason`) is never due.
 */
export function rotationDue(inventory, lastRotated, now) {
  const nowMs = now instanceof Date ? now.getTime() : NaN;
  if (Number.isNaN(nowMs)) throw new TypeError("rotationDue needs now as a Date (from clockSource)");
  const due = [];
  for (const e of inventory) {
    if (e.rotationDays === null) continue;
    const raw = lastRotated?.[e.name];
    const last = raw instanceof Date ? raw.getTime() : typeof raw === "string" ? Date.parse(raw) : NaN;
    if (Number.isNaN(last)) { due.push({ name: e.name, owner: e.owner, reason: "no_rotation_record", dueAt: null }); continue; }
    const dueAt = last + e.rotationDays * DAY_MS;
    if (nowMs >= dueAt) due.push({ name: e.name, owner: e.owner, reason: "overdue", dueAt: new Date(dueAt).toISOString() });
  }
  return due;
}

// ---- 4. Redaction (R14) ---------------------------------------------------------------------------------------

function variants(value) {
  if (value instanceof Uint8Array) {
    const b = Buffer.from(value);
    return [b.toString("hex"), b.toString("base64"), b.toString("base64url")];
  }
  if (typeof value !== "string") return [];
  return [value, JSON.stringify(value).slice(1, -1), encodeURIComponent(value)];
}

/**
 * Replace every known secret value in `text` with [REDACTED]: the raw value, its JSON-escaped and URL-encoded
 * forms, and hex and base64 for binary values. Empty values are skipped. Non-strings are returned unchanged.
 */
export function redactSecrets(text, knownValues) {
  if (typeof text !== "string") return text;
  const all = [...new Set([...(knownValues ?? [])].flatMap(variants))].filter((v) => v.length > 0);
  all.sort((a, b) => b.length - a.length);
  let out = text;
  for (const v of all) if (out.includes(v)) out = out.split(v).join(REDACTED);
  return out;
}

// ---- 5. secretStore with the loader cache (R09, R13–R17, R20) ------------------------------------------------

/** Default auth-failure test for useSecret: HTTP 401/403, PostgreSQL 28P01, MySQL ER_ACCESS_DENIED_ERROR. */
export function isAuthFailure(error) {
  return error?.status === 401 || error?.status === 403 || error?.statusCode === 401 || error?.statusCode === 403 ||
    error?.code === "28P01" || error?.code === "ER_ACCESS_DENIED_ERROR";
}

/**
 * @param {{ provider: { get(name: string): any, kind?: string }, inventory: object[],
 *           alertSink: { raise(name: string, details?: object): any }, clockSource?: { now(): Date }, ttlMs?: number }} deps
 */
export function createSecretStore({ provider, inventory, alertSink, clockSource, ttlMs = DEFAULT_TTL_MS }) {
  if (typeof provider?.get !== "function") throw new Error("secretStore needs a provider with get(name)");
  if (typeof alertSink?.raise !== "function") throw new Error("secretStore needs alertSink");
  if (typeof clockSource?.now !== "function") throw new Error("secretStore needs clockSource");
  if (!(Number.isFinite(ttlMs) && ttlMs >= 0)) throw new Error("ttlMs must be a number of milliseconds");
  const entries = new Map(validateInventory(inventory).map((e) => [e.name, e]));
  const cache = new Map();     // name -> { value, at }
  const pending = new Map();   // name -> Promise, so concurrent reads make one provider call
  const loaded = new Map();    // name -> [current, previous]: values to redact, including the one just rotated out
  const nowMs = () => clockSource.now().getTime();

  async function alert(name, details) {
    try { await alertSink.raise(name, details); } catch { /* an alert failure must not hide the original error */ }
  }

  async function fetchAndCheck(entry) {
    let value;
    try {
      value = await provider.get(entry.name);
    } catch (e) {
      if (e instanceof SecretError) throw e;
      // The provider's own message is not copied: SDK errors can carry paths, ARNs or request bodies.
      throw new SecretError(503, "secret_provider_failed", `could not read secret "${entry.name}" from the provider (${e?.code ?? e?.name ?? "error"})`, entry.name);
    }
    let reason = null;
    if (value === null || value === undefined || value === "" || (value instanceof Uint8Array && value.length === 0)) reason = "secret_missing";
    else {
      const bytes = secretBytes(value, entry.encoding);
      if (bytes === null) reason = "secret_malformed";
      else if (bytes < entry.minBytes) reason = "secret_too_short";
    }
    if (reason) {                                                                                         // R15, R16
      await alert("secret-invalid", { name: entry.name, reason, at: clockSource.now().toISOString() });
      const why = { secret_missing: "is missing", secret_malformed: `is not valid ${entry.encoding}`,
        secret_too_short: `is shorter than ${entry.minBytes} bytes` }[reason];
      throw new SecretError(500, reason, `secret "${entry.name}" ${why}`, entry.name);
    }
    const prev = loaded.get(entry.name)?.[0];
    loaded.set(entry.name, prev !== undefined && prev !== value ? [value, prev] : [value]);
    cache.set(entry.name, { value, at: nowMs() });
    return value;
  }

  /** The standard call: `secretStore.read(name)`. Name from code or config, never from a request (R09). */
  async function read(name) {
    const entry = typeof name === "string" ? entries.get(name) : undefined;
    if (!entry) throw new SecretError(500, "secret_not_in_inventory", "a secret name that is not in secretInventory was requested");
    const hit = cache.get(name);
    if (hit && nowMs() - hit.at < ttlMs) return hit.value;                                                 // R17
    if (pending.has(name)) return pending.get(name);
    const run = fetchAndCheck(entry).finally(() => pending.delete(name));
    pending.set(name, run);
    return run;
  }

  /** Drop the cached value so the next read fetches again. Call it when the secret is refused (R17). */
  function invalidate(name) { cache.delete(name); }

  /** Run `use(value)`; on an auth failure, refetch once and retry with the fresh value (R17). */
  async function useSecret(name, use, authFailure = isAuthFailure) {
    const value = await read(name);
    try {
      return await use(value);
    } catch (e) {
      if (!authFailure(e)) throw e;
      invalidate(name);
      return use(await read(name));
    }
  }

  return {
    read,
    invalidate,
    useSecret,
    /** A `redactionFilter` for log lines: strips every value this store has loaded, current and previous (R14). */
    redact: (text) => redactSecrets(text, [...loaded.values()].flat()),
    /** Raise `secret-rotation-due` for secrets past their period (D4, R20). Names and owners only. */
    async checkRotation(lastRotated) {
      const due = rotationDue([...entries.values()], lastRotated, clockSource.now());
      if (due.length) await alert("secret-rotation-due", { secrets: due, at: clockSource.now().toISOString() });
      return due;
    },
  };
}

/**
 * Fail fast at start-up (R15): read every required secret and throw one error that names each missing or invalid
 * secret and why. No values, no defaults.
 */
export async function assertRequiredSecrets(secretStore, inventory) {
  const problems = [];
  let checked = 0;
  for (const e of inventory) {
    if (e.required === false) continue;
    checked += 1;
    try { await secretStore.read(e.name); } catch (err) {
      problems.push({ name: e.name, reason: err instanceof SecretError ? err.code : "unreadable" });
    }
  }
  if (problems.length) {
    const err = new SecretError(500, "required_secrets_missing",
      `refusing to start: required secrets missing or invalid: ${problems.map((p) => `${p.name} (${p.reason})`).join(", ")}`);
    err.problems = problems;
    throw err;
  }
  return { checked };
}

// ---- 6. Providers: get(name) returns the value, or null when it does not exist --------------------------------

/** In-memory provider: for tests and demos, and the readable reference for a real one. */
export function createMemoryProvider(initial = {}) {
  const values = new Map(Object.entries(initial));
  return {
    kind: "memory",
    calls: 0,
    async get(name) { this.calls += 1; return values.has(name) ? values.get(name) : null; },
    /** Test-only: simulate a rotation in the store. */
    set(name, value) { values.set(name, value); },
    delete(name) { values.delete(name); },
  };
}

/**
 * Mounted-file provider (D3): one file per secret in `dir`, as Kubernetes secret volumes and Docker secrets mount
 * them. Refuses a file that group or others can read beyond `maxMode` (default 0600). One trailing newline is
 * removed. Set `checkMode: false` only on filesystems without POSIX modes.
 */
export function createFileProvider({ dir, maxMode = 0o600, checkMode = true }) {
  if (!nonEmpty(dir)) throw new Error("createFileProvider needs dir");
  return {
    kind: "file",
    async get(name) {
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name))
        throw new SecretError(500, "secret_name_invalid", `secret "${name}" cannot be used as a file name`, name);
      const path = join(dir, name);
      let info;
      try { info = await stat(path); } catch (e) { if (e?.code === "ENOENT") return null; throw e; }
      if (!info.isFile()) throw new SecretError(500, "secret_file_invalid", `secret "${name}" is not a regular file`, name);
      const extra = info.mode & 0o777 & ~maxMode;
      if (checkMode && extra)
        throw new SecretError(500, "secret_file_mode",
          `secret file "${name}" has mode ${(info.mode & 0o777).toString(8)}; allowed at most ${maxMode.toString(8)} (mount it 0400)`, name);
      return (await readFile(path, "utf8")).replace(/\r?\n$/, "");
    },
  };
}

/** `consent-ledger-hmac-key` -> `CONSENT_LEDGER_HMAC_KEY`, with an optional prefix. */
export const envName = (name, prefix = "") => prefix + name.toUpperCase().replace(/[^A-Z0-9]/g, "_");

/**
 * Environment-variable provider, for local development (D3). Refused unless `environment` is one of
 * LOCAL_ENVIRONMENTS, or `allowInProduction` is set because D3 records that the platform offers nothing else.
 * An unset or unknown environment is refused: the guard fails closed. Pass `env` in (usually process.env).
 */
export function createEnvProvider({ env, environment, prefix = "", allowInProduction = false }) {
  if (!env || typeof env !== "object") throw new Error("createEnvProvider needs env (for example process.env)");
  if (!LOCAL_ENVIRONMENTS.includes(environment) && allowInProduction !== true)
    throw new SecretError(500, "env_provider_refused",
      `environment-variable secrets are for ${LOCAL_ENVIRONMENTS.join(", ")} only; got "${environment ?? "unset"}". ` +
      "Use a mounted file or the secret manager, or record the D3 exception and pass allowInProduction");
  return { kind: "env", async get(name) { const v = env[envName(name, prefix)]; return v === undefined ? null : v; } };
}
