// Reusable contract test for any ConsentAdapter. A project that writes its own adapter (Postgres, MySQL, ...)
// imports runAdapterContract and calls it with a factory that returns a fresh, empty adapter.

import assert from "node:assert/strict";
import { test } from "node:test";
import { createConsentStore } from "../src/index.js";
import { KEY } from "./fakes.js";

const base = (over = {}) => ({
  subjectId: "s1", purposeId: "p1", channel: "email", state: "granted", noticeVersion: "1", noticeHash: "h",
  language: "en", source: "direct", proxy: false, actorId: "s1", actorType: "user", at: "2026-12-24T10:00:00.000Z", ...over,
});

export function runAdapterContract(name, makeAdapter) {
  const storeFor = (adapter, alerts = []) => createConsentStore({
    adapter,
    secretStore: { read: () => KEY },
    alertSink: { raise: (n, d) => alerts.push({ n, ...d }) },
    clockSource: { now: () => new Date() },
  });

  test(`${name}: appended rows come back in order with every field`, async () => {
    const store = storeFor(await makeAdapter());
    await store.append(base());
    await store.append(base({ state: "denied" }));
    const rows = await store.history("s1");
    assert.equal(rows.length, 2);
    assert.deepEqual(rows.map((r) => r.state), ["granted", "denied"]);
    assert.equal(rows[0].proxy, false);
    assert.equal(rows[1].prevHash, rows[0].rowHash);
  });

  test(`${name}: latest is the newest row for the item`, async () => {
    const store = storeFor(await makeAdapter());
    await store.append(base());
    await store.append(base({ channel: "sms", state: "denied" }));
    await store.append(base({ state: "withdrawn" }));
    assert.equal((await store.latest("s1", "p1", "email")).state, "withdrawn");
    assert.equal((await store.latest("s1", "p1", "sms")).state, "denied");
    assert.equal(await store.hasConsent("s1", "p1", "email"), false);
  });

  test(`${name}: a failure inside the transaction stores nothing`, async () => {
    const store = storeFor(await makeAdapter());
    await assert.rejects(store.appendAll([base(), base({ purposeId: "p2" })], {
      onAppended: () => { throw new Error("audit failed"); },
    }));
    assert.equal((await store.history("s1")).length, 0);
  });

  test(`${name}: verifyChain passes on clean data`, async () => {
    const store = storeFor(await makeAdapter());
    await store.appendAll([base(), base({ purposeId: "p2" }), base({ state: "denied" })]);
    const result = await store.verifyChain();
    assert.equal(result.ok, true);
    assert.equal(result.checked, 3);
  });

  test(`${name}: concurrent appends keep one unbroken chain`, async () => {
    const store = storeFor(await makeAdapter());
    await Promise.all(Array.from({ length: 10 }, (_, i) => store.append(base({ purposeId: `p${i}` }))));
    assert.equal((await store.verifyChain()).ok, true);
  });
}
