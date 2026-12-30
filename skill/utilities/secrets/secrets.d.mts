// Types for secrets.mjs, so TypeScript projects can import it without allowJs or hand-written types.
// Keep in step with secrets.mjs. secrets.test.mjs does not check this file: run the command in README.md,
// section "TypeScript", after changing either file.

export type SecretEncoding = "utf8" | "hex" | "base64";
/** What a provider may return. Most secrets are strings; a provider may return bytes. */
export type SecretValue = string | Uint8Array;

export declare const SECRET_ENCODINGS: readonly SecretEncoding[];
export declare const DEFAULT_TTL_MS: number;
export declare const REDACTED: "[REDACTED]";
export declare const LOCAL_ENVIRONMENTS: readonly ("development" | "local" | "test")[];

export type SecretErrorCode =
  | "secret_not_in_inventory" | "secret_missing" | "secret_malformed" | "secret_too_short" | "secret_provider_failed"
  | "required_secrets_missing" | "inventory_invalid" | "secret_name_invalid" | "secret_file_invalid"
  | "secret_file_mode" | "env_provider_refused";

export declare class SecretError extends Error {
  constructor(status: number, code: SecretErrorCode | string, message: string, secretName?: string);
  status: number;
  code: SecretErrorCode | string;
  /** The inventory name, when known. Never the value. */
  secretName?: string;
  /** Set on `required_secrets_missing`. */
  problems?: { name: string; reason: string }[];
}

export declare function toHttp(error: unknown): { status: number; body: { error: string; message: string } };

/** One row of `secretInventory` (control 26, section 6). */
export interface SecretInventoryEntry {
  name: string;
  purpose: string;
  /** A role, never a person's name. */
  owner: string;
  /** For example "db-password", "api-key", "signing-key", "encryption-key", "hmac-key". */
  kind: string;
  /** Minimum length in bytes after decoding per `encoding`. */
  minBytes: number;
  /**
   * D4 rotation period in days. `null` only for a secret that cannot be rotated (for example the consent ledger key,
   * whose rows carry no key id), with `noRotationReason`; rotation checks skip it.
   */
  rotationDays: number | null;
  /** Required when rotationDays is null; refused otherwise. */
  noRotationReason?: string;
  /** Default "utf8". */
  encoding?: SecretEncoding;
  /** Services allowed to read it; used by inventoryFor(). */
  consumers?: readonly string[];
  /** Default true: assertRequiredSecrets refuses to start without it. */
  required?: boolean;
  /** Where it lives (D2), for the register. */
  store?: string;
}

export interface ValidatedInventoryEntry extends SecretInventoryEntry {
  encoding: SecretEncoding;
  required: boolean;
}

export declare function secretBytes(value: unknown, encoding?: SecretEncoding): number | null;
export declare function validateInventory(inventory: readonly SecretInventoryEntry[]): readonly ValidatedInventoryEntry[];
export declare function inventoryFor<E extends SecretInventoryEntry>(inventory: readonly E[], service: string): E[];

export interface RotationDue {
  name: string;
  owner: string;
  reason: "overdue" | "no_rotation_record";
  /** ISO-8601 UTC, or null when there is no rotation record. */
  dueAt: string | null;
}
/** Last rotation per secret name, from the secret manager's metadata. */
export type LastRotated = Readonly<Record<string, Date | string | null | undefined>>;
export declare function rotationDue(inventory: readonly SecretInventoryEntry[], lastRotated: LastRotated, now: Date): RotationDue[];

export declare function redactSecrets<T>(text: T, knownValues: Iterable<SecretValue>): T;
export declare function isAuthFailure(error: unknown): boolean;

/** The one method a backing store needs: the value, or null/undefined when it does not exist. */
export interface SecretProvider<V extends SecretValue = string> {
  get(name: string): Promise<V | null | undefined> | V | null | undefined;
  kind?: string;
}
export interface AlertSink { raise(name: string, details?: Record<string, unknown>): unknown }
export interface ClockSource { now(): Date }

/** The `secretStore` binding. Assignable to the `SecretStore` other kit utilities take (for example consent). */
export interface SecretStore<V extends SecretValue = string> {
  read(name: string): Promise<V>;
  invalidate(name: string): void;
  useSecret<T>(name: string, use: (value: V) => T | Promise<T>, authFailure?: (error: unknown) => boolean): Promise<T>;
  /** A `redactionFilter` for log lines. */
  redact<T>(text: T): T;
  checkRotation(lastRotated: LastRotated): Promise<RotationDue[]>;
}

export declare function createSecretStore<V extends SecretValue = string>(deps: {
  provider: SecretProvider<V>;
  inventory: readonly SecretInventoryEntry[];
  alertSink: AlertSink;
  clockSource: ClockSource;
  ttlMs?: number;
}): SecretStore<V>;

export declare function assertRequiredSecrets(
  secretStore: { read(name: string): Promise<unknown> },
  inventory: readonly SecretInventoryEntry[],
): Promise<{ checked: number }>;

export interface MemoryProvider<V extends SecretValue = string> extends SecretProvider<V> {
  kind: "memory";
  get(name: string): Promise<V | null>;
  /** Number of get() calls, for tests. */
  calls: number;
  set(name: string, value: V): void;
  delete(name: string): void;
}
/** String values unless told otherwise: `createMemoryProvider({})` and string seeds give a `MemoryProvider<string>`. */
export declare function createMemoryProvider(initial?: Readonly<Record<string, string>>): MemoryProvider<string>;
export declare function createMemoryProvider<V extends SecretValue>(initial?: Readonly<Record<string, V>>): MemoryProvider<V extends string ? string : V>;

export declare function createFileProvider(options: { dir: string; maxMode?: number; checkMode?: boolean }): SecretProvider<string> & { kind: "file"; get(name: string): Promise<string | null> };
export declare function envName(name: string, prefix?: string): string;
export declare function createEnvProvider(options: {
  env: Readonly<Record<string, string | undefined>>;
  environment: string | undefined;
  prefix?: string;
  allowInProduction?: boolean;
}): SecretProvider<string> & { kind: "env"; get(name: string): Promise<string | null> };
