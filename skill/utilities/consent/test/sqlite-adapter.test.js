// Runs the adapter contract and the append-only triggers against real SQLite (node:sqlite, Node 22.5+).
import assert from "node:assert/strict";
import { test } from "node:test";
import { createSqliteAdapter } from "../adapters/sqlite-adapter.js";
import { runAdapterContract } from "./adapter-contract.js";
import { fakeDeps, userSession } from "./fakes.js";
import { createConsentCapture } from "../src/index.js";

let sqlite = null;
try { sqlite = await import("node:sqlite"); } catch { /* older Node: skip */ }

if (!sqlite) {
  test("sqlite adapter (skipped: node:sqlite needs Node 22.5 or later)", { skip: true }, () => {});
} else {
  const fresh = () => createSqliteAdapter(new sqlite.DatabaseSync(":memory:"), { applySchema: true });
  runAdapterContract("sqlite adapter", fresh);

  test("T11 sqlite: UPDATE and DELETE on consent_records are rejected", async () => {
    const db = new sqlite.DatabaseSync(":memory:");
    const deps = fakeDeps({ adapter: createSqliteAdapter(db, { applySchema: true }) });
    await createConsentCapture(deps).capture(userSession(), { choices: [{ purposeId: "course-offers", channel: "email", state: "granted" }] });
    assert.throws(() => db.exec("UPDATE consent_records SET state = 'denied'"), /append-only/);
    assert.throws(() => db.exec("DELETE FROM consent_records"), /append-only/);
    assert.equal(db.prepare("SELECT count(*) AS n FROM consent_records").get().n, 1);
  });

  test("T12 sqlite: an edit made after dropping the trigger is detected, even with the chain recomputed without the key", async () => {
    const db = new sqlite.DatabaseSync(":memory:");
    const deps = fakeDeps({ adapter: createSqliteAdapter(db, { applySchema: true }) });
    const capture = createConsentCapture(deps);
    await capture.capture(userSession(), { choices: [{ purposeId: "course-offers", channel: "email", state: "denied" }] });
    db.exec("DROP TRIGGER consent_records_no_update");
    db.exec("UPDATE consent_records SET state = 'granted'");
    const { createHash } = await import("node:crypto");     // attacker's best effort: plain SHA-256, no key
    const row = db.prepare("SELECT * FROM consent_records").get();
    db.prepare("UPDATE consent_records SET row_hash = ? WHERE id = ?").run(createHash("sha256").update(row.prev_hash + JSON.stringify(row)).digest("hex"), row.id);
    const result = await deps.consentStore.verifyChain();
    assert.equal(result.ok, false);
    assert.equal(deps.alerts[0].name, "consent-ledger-tampered");
  });
}
