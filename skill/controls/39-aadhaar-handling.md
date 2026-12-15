# Control 39: Aadhaar Handling (collect only where allowed, vault the number, show it masked)

**DPDP:** Act s.4, s.6(1), s.8(5); Rules r.6(1)(a)–(c). See `../reference/dpdp-law.md`
**Also:** Aadhaar Act 2016 (s.4(6), s.8, s.29) and the Aadhaar (Sharing of Information) Regulations 2016; UIDAI circulars on the Aadhaar Data Vault and masking
**Type:** Feature
**Applies when:** the product collects, stores, displays or verifies Aadhaar numbers or Aadhaar documents
**Bindings:** `aadhaarVault`, `purposeRegister`, `dataInventory`, `redactionFilter`, `authorizationGuard`, `auditRecorder`, `secretStore` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`)
**Related controls:** 05 Remove unnecessary fields, 07 Role-based access, 13 Audit logs, 26 Secrets, 27 Data-flow map, 28 No real data outside production

## Requirement

What the law asks: DPDP allows only data necessary for the purpose (s.6(1)) and reasonable safeguards such as
encryption or masking (s.8(5), r.6(1)(a)). The Aadhaar Act limits who may collect and use Aadhaar numbers, forbids
sharing core biometric information (s.29(1)), and forbids publishing or publicly displaying Aadhaar numbers and
demographic data (s.29(4)); the Sharing of Information Regulations forbid storing core biometrics (reg 4(1)). UIDAI
requires entities that keep Aadhaar numbers to hold them in a separate, encrypted Aadhaar Data Vault, with only a
reference key elsewhere. Aadhaar law applies beside DPDP.
What the control means in the app: by default, do not collect Aadhaar. If a law allows it, prefer offline
verification; if the number must be kept, it lives only in `aadhaarVault`, the UI shows at most the last 4 digits,
and the number never reaches logs, URLs, exports or test data.

## Decide before building

Ask the user; do not guess. Record the answers in `.dpdp-kit/project-bindings.md` under "Decisions".
- **D1 Need** — options: no Aadhaar / offline verification (masked e-KYC XML, QR or DigiLocker) / the full number under a law that allows it. Default: no Aadhaar; otherwise offline verification, because it proves identity without keeping the number. Legal basis: `TBD — legal owner`.
- **D2 Storage** — options: do not store / vault with reference key. Default: do not store; if a law requires it, `aadhaarVault`.
- **D3 Document images** — options: do not keep / keep a masked copy. Default: keep only a copy with the first 8 digits blacked out.
- **D4 Who may reveal the full number** — options: nobody in the UI / a named service role for the legal purpose. Default: no UI reveal; one service role, audited.

## Rules

- Aadhaar is collected only for a purpose in `purposeRegister` whose legal basis allows it; otherwise the product has no Aadhaar field. (Aadhaar Act; s.6(1))
- Aadhaar is not the only accepted proof of identity unless a law makes it mandatory; another document is offered. (Aadhaar Act)
- Biometric data (fingerprint, iris, face) from Aadhaar authentication is never stored. (Aadhaar Act)
- A stored Aadhaar number exists only in `aadhaarVault`, encrypted with a key held in an HSM (FIPS 140-2 Level 3, UIDAI Circular 14 of 2025), never a software key service; other tables hold only the reference key. (Aadhaar Act; r.6(1)(a))
- Screens, documents and API responses show at most the last 4 digits. (Aadhaar Act)
- The number never appears in logs, URLs, analytics, error messages or outbound payloads; `redactionFilter` masks 12-digit Aadhaar patterns. (Aadhaar Act; r.6(1)(a))
- Uploaded Aadhaar images are kept only in masked form, per D3. (Aadhaar Act; policy)
- Vault reads are allowed only for the D4 role by `authorizationGuard`, and each read is audited as `data.read` with its purpose. (r.6(1)(b), r.6(1)(c))
- `dataInventory` lists the vault as its own store with the Aadhaar data class. (see 27)
- Non-production data never holds a real Aadhaar number. (see 28)

## Implementation steps

1. Settle D1 with legal; if the answer is "no Aadhaar", remove any existing field and data (see 17).
2. Otherwise build `aadhaarVault`: a separate store, encrypted with a key held in an HSM (access to it through `secretStore`), returning a reference key.
3. Replace any stored numbers with reference keys and last-4 values; add the masking helper to every view.
4. Add the Aadhaar pattern to `redactionFilter`; restrict vault reads with `authorizationGuard`.
5. Register the vault and class in `dataInventory`.

## Correct pattern

```typescript
// Illustrative TypeScript: adapt to the host stack using the bindings.
declare const profiles: { update(subjectId: string, f: object): Promise<void> };
async function saveAadhaar(subjectId: string, raw: string, purposeId: string) {
  const purpose = purposeRegister.get(purposeId);
  if (!purpose.dataClasses.includes("aadhaar")) throw new Error("no purpose allows Aadhaar (D1)");
  const digits = raw.replace(/\s/g, "");
  if (!/^\d{12}$/.test(digits)) throw new Error("invalid Aadhaar number");
  const referenceKey = await aadhaarVault.store(digits);          // separate encrypted store (D2)
  await profiles.update(subjectId, { aadhaarRef: referenceKey, aadhaarLast4: digits.slice(-4) });
  await auditRecorder.write({ eventType: "data.create", outcome: "success", actorId: subjectId, actorType: "user",
    subjectId, resourceType: "aadhaar", resourceId: referenceKey, purposeId });
}
const maskedAadhaar = (last4: string) => `XXXX XXXX ${last4}`;    // the only form the UI shows
```

## Bad pattern

```typescript
// BAD: full number on the user row, written to the log and returned to the client
await db.users.update(id, { aadhaar: body.aadhaar });
logger.info(`KYC saved for ${body.aadhaar}`);
return { name: user.name, aadhaar: user.aadhaar };
```

## Verify

- [ ] Every Aadhaar field maps to a purpose whose legal basis is recorded; no other form has one.
- [ ] The identity step offers at least one alternative document where no law makes Aadhaar mandatory.
- [ ] Search the schema and storage: no biometric data.
- [ ] Query the main database for 12-digit values in Aadhaar columns: none; only reference keys.
- [ ] Every screen and API response with Aadhaar shows at most the last 4 digits.
- [ ] Send a test number through a request that errors: logs, traces and error responses show it masked.
- [ ] Uploaded test images are stored masked.
- [ ] A vault read by any other role is refused; an allowed read writes a `data.read` event with a purpose.
- [ ] `dataInventory` lists the vault and the Aadhaar class.
- [ ] Scan non-production databases for 12-digit Aadhaar-like values: none real.

## Evidence for audit

- The legal basis for collection and the D1–D4 decisions.
- The vault design, key location and access policy.
- Screenshots of masked display and a log sample showing masking.
