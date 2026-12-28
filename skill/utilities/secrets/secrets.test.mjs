// Control 26 verification cases (section 9) that a unit test can prove. Each name starts with its T-ID.
// Run: node --test skill/utilities/secrets/secrets.test.mjs
// host-tested: T01-T06 (secret scanner in CI, git history scan, .gitignore and image layers, frontend bundle, CI
// OIDC and CI secret store), T07 (workload identity review), T08 (secret-manager access policy per service),
// T10 (field-encryption key ids), T11 (signing keys, with 11), T12 (non-production vs production values),
// T15 (running app: logs, API errors and CI output), T17 (process exits at start-up), T20 (live rotation),
// T21 (inventory completeness and rotation dates). They are about the repository, CI, the store or the running app.

import assert from "node:assert/strict";
import { test } from "node:test";
import { chmod, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  REDACTED, SecretError, assertRequiredSecrets, createEnvProvider, createFileProvider, createMemoryProvider,
  createSecretStore, inventoryFor, redactSecrets, rotationDue, secretBytes, toHttp,
} from "./secrets.mjs";

const HEX32 = "a1".repeat(32);                       // 64 hex characters = 32 bytes
const DB_PASSWORD = "db-pass-0123456789-\"quoted\"&x";
const INVENTORY = [
  { name: "consent-ledger-hmac-key", purpose: "consent chain", owner: "security-lead", kind: "hmac-key",
    minBytes: 32, encoding: "hex", rotationDays: 365, consumers: ["api"] },
  { name: "db-password", purpose: "app database", owner: "platform-lead", kind: "db-password",
    minBytes: 16, rotationDays: 90, consumers: ["api", "worker"] },
  { name: "mail-api-key", purpose: "transactional mail", owner: "platform-lead", kind: "api-key",
    minBytes: 20, encoding: "base64", rotationDays: 90, consumers: ["worker"], required: false },
];

const FIXED_CLOCK = { now: () => new Date("2026-12-28T10:00:00.000Z") };

function setup({ values = { "consent-ledger-hmac-key": HEX32, "db-password": DB_PASSWORD }, inventory = INVENTORY, ttlMs } = {}) {
  const alerts = [];
  const clock = { t: Date.parse("2026-12-28T10:00:00.000Z"), now() { return new Date(this.t); } };
  const provider = createMemoryProvider(values);
  const alertSink = { raise: async (name, details) => { alerts.push({ alert: name, details }); } };
  const secretStore = createSecretStore({ provider, inventory, alertSink, clockSource: clock, ttlMs });
  return { alerts, clock, provider, secretStore };
}
const rejectsWith = (p, status, code) => assert.rejects(p, (e) => e instanceof SecretError && e.status === status && e.code === code);
// Every string inside `thing` (an Error's own message included), checked raw: JSON escaping could hide a match.
const strings = (x) => (typeof x === "string" ? [x] : x && typeof x === "object"
  ? Object.getOwnPropertyNames(x).flatMap((k) => strings(x[k])) : []);
const noValueIn = (thing, ...values) => {
  for (const s of strings(thing)) for (const v of values) assert.ok(!s.includes(v), `found a secret value in: ${s.slice(0, 120)}`);
};

test("T09 a name outside this service's inventory is refused before the provider is called", async () => {
  const worker = inventoryFor(INVENTORY, "worker");
  assert.deepEqual(worker.map((e) => e.name), ["db-password", "mail-api-key"]);
  const d = setup({ inventory: worker });
  await rejectsWith(d.secretStore.read("consent-ledger-hmac-key"), 500, "secret_not_in_inventory");
  await rejectsWith(d.secretStore.read("anything-else"), 500, "secret_not_in_inventory");
  assert.equal(d.provider.calls, 0);
  assert.equal(await d.secretStore.read("db-password"), DB_PASSWORD);
  assert.deepEqual(inventoryFor([{ ...INVENTORY[0], consumers: undefined }], "api"), [], "no consumers listed: nobody may read it");
});

test("T13 the env-var provider is refused outside local environments unless D3 records it", async () => {
  const env = { DB_PASSWORD: DB_PASSWORD };
  for (const environment of ["production", "staging", "prod", undefined])
    assert.throws(() => createEnvProvider({ env, environment }), (e) => e.code === "env_provider_refused");
  const local = createEnvProvider({ env, environment: "development" });
  assert.equal(await local.get("db-password"), DB_PASSWORD);
  assert.equal(await local.get("mail-api-key"), null);
  assert.equal(await createEnvProvider({ env, environment: "production", allowInProduction: true }).get("db-password"), DB_PASSWORD);
});

test("T13 a mounted secret file readable by group or others is refused; 0400 and 0600 work", async () => {
  const dir = await mkdtemp(join(tmpdir(), "secrets-test-"));
  try {
    const file = join(dir, "db-password");
    await writeFile(file, `${DB_PASSWORD}\n`);
    const provider = createFileProvider({ dir });
    for (const mode of [0o644, 0o640, 0o604]) {
      await chmod(file, mode);
      await assert.rejects(provider.get("db-password"), (e) => e.code === "secret_file_mode" && !e.message.includes(DB_PASSWORD));
    }
    for (const mode of [0o400, 0o600]) {
      await chmod(file, mode);
      assert.equal(await provider.get("db-password"), DB_PASSWORD, "one trailing newline removed");
    }
    assert.equal(await provider.get("mail-api-key"), null, "missing file is a missing secret");
    await assert.rejects(provider.get("../etc/passwd"), (e) => e.code === "secret_name_invalid");
    await chmod(file, 0o640);
    assert.equal(await createFileProvider({ dir, maxMode: 0o640 }).get("db-password"), DB_PASSWORD, "fsGroup mounts can allow 0640");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("T14 errors, toHttp bodies and alerts never contain a secret value", async () => {
  const shortValue = "short-secret-x";                // 14 bytes, under the 16 required
  const d = setup({ values: { "consent-ledger-hmac-key": "zz-not-hex-but-long-enough-zz-not-hex-but-long-enough-zz-not-hex", "db-password": shortValue } });
  const errors = [];
  for (const name of ["consent-ledger-hmac-key", "db-password", DB_PASSWORD]) // the last passes a value as the name
    await d.secretStore.read(name).catch((e) => errors.push(e));
  const failing = createSecretStore({
    provider: { get: async () => { throw Object.assign(new Error(`bad request body ${DB_PASSWORD}`), { code: "AccessDenied" }); } },
    inventory: INVENTORY, alertSink: { raise() {} }, clockSource: FIXED_CLOCK,
  });
  await failing.read("db-password").catch((e) => errors.push(e));
  assert.deepEqual(errors.map((e) => e.code), ["secret_malformed", "secret_too_short", "secret_not_in_inventory", "secret_provider_failed"]);
  assert.equal(errors[3].status, 503);
  for (const e of errors) {
    noValueIn(e, shortValue, DB_PASSWORD, "zz-not-hex");
    noValueIn(toHttp(e), shortValue, DB_PASSWORD, "zz-not-hex", "db-password", "consent-ledger");
  }
  noValueIn(d.alerts, shortValue, "zz-not-hex");
});

test("T14 the redaction filter strips loaded values, raw, JSON-escaped and URL-encoded, including the rotated-out one", async () => {
  const d = setup();
  await d.secretStore.read("db-password");
  const line = JSON.stringify({ msg: "connect failed", dsn: `postgres://app:${DB_PASSWORD}@db/app` }) +
    ` url=https://x/?p=${encodeURIComponent(DB_PASSWORD)} raw=${DB_PASSWORD}`;
  const out = d.secretStore.redact(line);
  noValueIn(out, DB_PASSWORD, JSON.stringify(DB_PASSWORD).slice(1, -1), encodeURIComponent(DB_PASSWORD));
  assert.equal(out.split(REDACTED).length - 1, 3);

  d.provider.set("db-password", "rotated-password-value-1234");
  d.secretStore.invalidate("db-password");
  await d.secretStore.read("db-password");
  noValueIn(d.secretStore.redact(`old=${DB_PASSWORD} new=rotated-password-value-1234`), DB_PASSWORD, "rotated-password-value-1234");

  assert.equal(redactSecrets("token=abc", ["", "abc"]), `token=${REDACTED}`, "empty values are skipped");
  const bytes = Buffer.from("binary-key-material-0123456789");
  noValueIn(redactSecrets(`k=${bytes.toString("hex")} b=${bytes.toString("base64")}`, [bytes]), bytes.toString("hex"), bytes.toString("base64"));
});

test("T16 assertRequiredSecrets names each missing or invalid secret, never a value", async () => {
  const d = setup({ values: { "db-password": "too-short" } });
  await assert.rejects(assertRequiredSecrets(d.secretStore, INVENTORY), (e) => {
    assert.equal(e.code, "required_secrets_missing");
    assert.deepEqual(e.problems, [
      { name: "consent-ledger-hmac-key", reason: "secret_missing" },
      { name: "db-password", reason: "secret_too_short" },
    ]);
    assert.match(e.message, /consent-ledger-hmac-key \(secret_missing\).*db-password \(secret_too_short\)/);
    noValueIn(e, "too-short");
    return true;
  });
  assert.deepEqual(await setup().secretStore.read("db-password"), DB_PASSWORD);
  assert.deepEqual(await assertRequiredSecrets(setup().secretStore, INVENTORY), { checked: 2 }, "optional mail-api-key skipped");
});

test("T18 a value under its minimum in bytes, or not in its declared encoding, is refused and alerted", async () => {
  const cases = [
    ["db-password", "x".repeat(15), "secret_too_short"],              // 15 bytes, 16 required
    ["db-password", "é".repeat(8), null],                              // 8 characters but 16 bytes: accepted
    ["consent-ledger-hmac-key", "a1".repeat(16) + "0".repeat(32), null],  // 64 hex chars = 32 bytes: accepted
    ["consent-ledger-hmac-key", "a1".repeat(31), "secret_too_short"],  // 62 hex chars = 31 bytes
    ["consent-ledger-hmac-key", "k".repeat(64), "secret_malformed"],   // 64 characters, not hex
    ["mail-api-key", Buffer.alloc(14).toString("base64"), "secret_too_short"],  // 20 characters, 14 bytes
    ["mail-api-key", Buffer.alloc(20).toString("base64"), null],
    ["mail-api-key", "not base64 at all!!!!!!!!!!!!", "secret_malformed"],
  ];
  for (const [name, value, code] of cases) {
    const d = setup({ values: { [name]: value } });
    if (code === null) { assert.equal(await d.secretStore.read(name), value); continue; }
    await rejectsWith(d.secretStore.read(name), 500, code);
    assert.deepEqual(d.alerts.map((a) => [a.alert, a.details.name, a.details.reason]), [["secret-invalid", name, code]]);
  }
  assert.equal(secretBytes("a1".repeat(32), "hex"), 32);
  assert.equal(secretBytes("abc", "hex"), null);
  assert.equal(secretBytes("€", "utf8"), 3);
});

test("T19 a rotated value is picked up after the TTL, and an auth failure refetches once and retries", async () => {
  const d = setup({ ttlMs: 60_000 });
  assert.equal(await d.secretStore.read("db-password"), DB_PASSWORD);
  d.provider.set("db-password", "rotated-password-value-1234");
  d.clock.t += 59_999;
  assert.equal(await d.secretStore.read("db-password"), DB_PASSWORD, "cached within the TTL");
  d.clock.t += 1;
  assert.equal(await d.secretStore.read("db-password"), "rotated-password-value-1234", "refetched after the TTL");

  d.provider.set("db-password", "second-rotation-value-5678");
  const used = [];
  const result = await d.secretStore.useSecret("db-password", async (pw) => {
    used.push(pw);
    if (pw !== "second-rotation-value-5678") throw Object.assign(new Error("password authentication failed"), { code: "28P01" });
    return "connected";
  });
  assert.equal(result, "connected");
  assert.deepEqual(used, ["rotated-password-value-1234", "second-rotation-value-5678"]);

  const other = [];
  await assert.rejects(d.secretStore.useSecret("db-password", async (pw) => { other.push(pw); throw new Error("timeout"); }), /timeout/);
  assert.equal(other.length, 1, "other errors are not retried");
});

test("T22 an inventory entry without owner, purpose, minBytes or rotation period, or listed twice, is refused at start-up", () => {
  const base = INVENTORY[1];
  const bad = [
    { ...base, owner: "" }, { ...base, purpose: undefined }, { ...base, kind: " " }, { ...base, minBytes: 0 },
    { ...base, minBytes: "32" }, { ...base, rotationDays: undefined }, { ...base, encoding: "rot13" },
  ];
  for (const entry of bad)
    assert.throws(() => setup({ inventory: [entry] }), (e) => e.code === "inventory_invalid" && e.message.includes("db-password"));
  assert.throws(() => setup({ inventory: [base, base] }), (e) => e.code === "inventory_invalid" && /twice/.test(e.message));
  assert.throws(() => setup({ inventory: [] }), (e) => e.code === "inventory_invalid");
});

test("T23 a secret past its rotation period, or with no rotation record, raises secret-rotation-due with names and owners only", async () => {
  const d = setup();
  const day = 86_400_000;
  const now = d.clock.now().getTime();
  const due = await d.secretStore.checkRotation({
    "consent-ledger-hmac-key": new Date(now - 364 * day),            // within 365 days
    "db-password": new Date(now - 90 * day).toISOString(),          // exactly 90 days: due
  });
  assert.deepEqual(due.map((x) => [x.name, x.owner, x.reason]), [
    ["db-password", "platform-lead", "overdue"],
    ["mail-api-key", "platform-lead", "no_rotation_record"],
  ]);
  assert.equal(d.alerts.length, 1);
  assert.equal(d.alerts[0].alert, "secret-rotation-due");
  assert.deepEqual(d.alerts[0].details.secrets.map((x) => x.name), ["db-password", "mail-api-key"]);
  noValueIn(d.alerts, DB_PASSWORD, HEX32);
  assert.deepEqual(rotationDue(INVENTORY, { "db-password": "not a date" }, new Date(now)).map((x) => x.reason),
    ["no_rotation_record", "no_rotation_record", "no_rotation_record"]);
  assert.throws(() => rotationDue(INVENTORY, {}, undefined), /clockSource/);
});

test("T22 rotationDays null (a key that cannot be rotated) needs a reason; checkRotation skips it", async () => {
  const ledger = { ...INVENTORY[0], rotationDays: null, noRotationReason: "consent rows carry no key id; see the consent README" };
  const d = setup({ inventory: [ledger, INVENTORY[1]] });
  assert.deepEqual((await d.secretStore.checkRotation({})).map((x) => x.name), ["db-password"]);   // the ledger key is not due
  assert.deepEqual(rotationDue([ledger], {}, new Date()), []);
  for (const entry of [{ ...ledger, noRotationReason: undefined }, { ...ledger, noRotationReason: " " },
    { ...INVENTORY[1], noRotationReason: "no reason needed" }, { ...ledger, rotationDays: 0 }])
    assert.throws(() => setup({ inventory: [entry] }), (e) => e.code === "inventory_invalid");
});

test("concurrent reads of one name make a single provider call", async () => {
  const d = setup();
  const values = await Promise.all(Array.from({ length: 10 }, () => d.secretStore.read("db-password")));
  assert.ok(values.every((v) => v === DB_PASSWORD));
  assert.equal(d.provider.calls, 1);
});

test("invalid values are not cached: a fixed value is read on the next call", async () => {
  const d = setup({ values: { "db-password": "short" } });
  await rejectsWith(d.secretStore.read("db-password"), 500, "secret_too_short");
  d.provider.set("db-password", DB_PASSWORD);
  assert.equal(await d.secretStore.read("db-password"), DB_PASSWORD);
});

test("toHttp maps SecretError to 500 or 503 without details and passes other 4xx errors through", () => {
  assert.deepEqual(toHttp(new SecretError(503, "secret_provider_failed", "x")).status, 503);
  assert.equal(toHttp(new SecretError(500, "secret_missing", 'secret "db-password" is missing')).body.error, "internal_error");
  assert.equal(toHttp(Object.assign(new Error("not found"), { status: 404, code: "not_found" })).status, 404);
  assert.equal(toHttp(new Error("boom /var/run/secrets/db-password")).status, 500);
});

test("an alert sink failure does not hide the original error", async () => {
  const store = createSecretStore({
    provider: createMemoryProvider({}), inventory: INVENTORY, alertSink: { raise: async () => { throw new Error("pager down"); } }, clockSource: FIXED_CLOCK,
  });
  await rejectsWith(store.read("db-password"), 500, "secret_missing");
});
