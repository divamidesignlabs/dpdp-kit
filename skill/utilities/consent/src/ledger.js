// Tamper evidence for consent records (control 02, D2 and R14).
//
// Each row stores prevHash and rowHash = HMAC-SHA256(key, prevHash + "\n" + canonical(record)).
// The key comes from secretStore and never sits in the database, so someone who can edit rows
// cannot recompute a valid chain. A plain SHA-256 chain does not give this: it can be rebuilt after tampering.

import { createHmac, timingSafeEqual } from "node:crypto";
import { HASHED_FIELDS } from "./record-spec.js";

export const GENESIS = "genesis";

/** Stable serialisation of the hashed fields: fixed order, missing values as null. */
export function canonicalize(record) {
  return JSON.stringify(HASHED_FIELDS.map((f) => (record[f] === undefined ? null : record[f])));
}

/** @param {string|Buffer} key @param {string} prevHash @param {object} record */
export function computeRowHash(key, prevHash, record) {
  if (!key || key.length < 32) throw new Error("consent ledger key must be at least 32 bytes");
  return createHmac("sha256", key).update(prevHash).update("\n").update(canonicalize(record)).digest("hex");
}

function sameHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

/**
 * Walk rows in insertion order and check every link.
 * @param {string|Buffer} key
 * @param {Array<{id:any, prevHash:string, rowHash:string}>} rows ordered by insertion
 * @returns {{ ok: true, checked: number, head: string } | { ok: false, checked: number, brokenAt: any, reason: string }}
 */
export function verifyChain(key, rows) {
  let prev = GENESIS;
  let checked = 0;
  for (const row of rows) {
    if (row.prevHash !== prev) return { ok: false, checked, brokenAt: row.id, reason: "link" };
    if (!sameHex(row.rowHash, computeRowHash(key, prev, row))) return { ok: false, checked, brokenAt: row.id, reason: "hash" };
    prev = row.rowHash;
    checked += 1;
  }
  return { ok: true, checked, head: prev };
}
