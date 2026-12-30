# Control 39: Aadhaar Handling (collect only where allowed, vault the number, show it masked)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 39 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Feature |
| Category | Sector identifier, security safeguards |
| DPDP | Act s.4, s.6(1), s.8(5); Rules r.6(1)(a)–(c). See `../reference/dpdp-law.md` |
| Also | Aadhaar Act 2016 (s.4(6), s.8, s.29) and the Aadhaar (Sharing of Information) Regulations 2016; UIDAI circulars on the Aadhaar Data Vault and masking |
| Commencement | Rules r.6: 13 May 2027. Act sections: per the MeitY commencement notification. Aadhaar law applies beside DPDP. Build to all of them now (`../reference/dpdp-law.md`) |
| Applies when | The product collects, stores, displays or verifies Aadhaar numbers or Aadhaar documents |
| Not applicable when | The product never touches Aadhaar numbers or documents (D1 "no Aadhaar", recorded in `.dpdp-kit/project-bindings.md`, and no Aadhaar field or data exists) |
| Owner (control) | DPO or the authorised privacy contact, with the legal owner for D1 |
| Owner (implementation) | Engineering lead of the product, with the security lead for the vault key |
| Bindings | `aadhaarVault`, `purposeRegister`, `dataInventory`, `fieldCipher`, `redactionFilter`, `piiScanner`, `authorizationGuard`, `auditRecorder`, `secretStore`, `alertSink`, `clockSource` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/aadhaar/` (`aadhaar.mjs`, types in `aadhaar.d.mts`, tests in `aadhaar.test.mjs` named by T-ID) |
| Related controls | 05 Remove unnecessary fields, 07 Role-based access, 13 Audit logs, 17 Delete pipeline, 26 Secrets, 27 Data-flow map, 28 No real data outside production |

## 1. Objective

By default the product does not collect Aadhaar. Where a law allows it, offline verification is preferred; a number
that must be kept lives only in `aadhaarVault`, the UI shows at most the last 4 digits, and the number never reaches
logs, URLs, exports or test data (s.6(1), s.8(5), r.6(1)(a); Aadhaar Act). Aadhaar law applies beside DPDP.

## 2. Scope

**In scope:** every form, API, import and integration that takes an Aadhaar number, an offline e-KYC result or an
Aadhaar document image; the vault and its key; every screen, document, response, log, trace, analytics event, error
and outbound payload that could carry the number; who may read the full number.

**Owned elsewhere:** field minimisation and the sealed `v1:` field encryption (see 05); roles and the guard (see 07);
audit record fields (see 13); erasing Aadhaar data that is no longer allowed (see 17); keys in `secretStore` (see 26);
the register format (see 27); non-production data and `piiScanner` (see 28).

## 3. Legal and standards basis

What the law asks: DPDP allows only data necessary for the purpose (s.6(1)) and reasonable safeguards such as
encryption or masking (s.8(5), r.6(1)(a)). The Aadhaar Act limits who may collect and use Aadhaar numbers, forbids
sharing core biometric information (s.29(1)), and forbids publishing or publicly displaying Aadhaar numbers and
demographic data (s.29(4)); the Sharing of Information Regulations forbid storing core biometrics (reg 4(1)). UIDAI
requires entities that keep Aadhaar numbers to hold them in a separate, encrypted Aadhaar Data Vault, with only a
reference key elsewhere.

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | s.6(1) | Only personal data necessary for the specified purpose | Law |
| L2 | s.4 | Personal data processed only for a lawful purpose | Law |
| L3 | s.8(5) | Reasonable security safeguards to prevent personal data breach | Law |
| L4 | r.6(1)(a) | Safeguards including encryption, obfuscation, masking or virtual tokens | Rule |
| L5 | r.6(1)(b) | Access control over the computer resources that process personal data | Rule |
| L6 | r.6(1)(c) | Visibility on the accessing of personal data, through appropriate logs | Rule |
| L7 | Aadhaar Act 2016 (s.4(6), s.8) | Limits who may collect and use Aadhaar numbers. Which entities and purposes qualify is not restated by the kit: `TBD — legal owner` per product (D1) | Law |
| L8 | Aadhaar Act 2016, s.29(1) | Core biometric information is not shared | Law |
| L9 | Aadhaar Act 2016, s.29(4) | Aadhaar numbers and demographic data are not published or publicly displayed | Law |
| L10 | Aadhaar (Sharing of Information) Regulations 2016, reg 4(1) | Core biometrics are not stored | Regulation |
| G1 | UIDAI circulars on the Aadhaar Data Vault | Entities that keep Aadhaar numbers hold them in a separate, encrypted Aadhaar Data Vault, with only a reference key elsewhere | Regulator circular |
| G2 | UIDAI Circular 14 of 2025 | The vault key is held in an HSM (FIPS 140-2 Level 3), never a software key service | Regulator circular |
| G3 | UIDAI circulars on masking | Aadhaar numbers are shown masked | Regulator circular |
| P1 | policy | Kit default or team decision; not law | Policy |

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | Need | No Aadhaar / offline verification (masked e-KYC XML, QR or DigiLocker) / the full number under a law that allows it | No Aadhaar; otherwise offline verification, because it proves identity without keeping the number. Legal basis per purpose: `TBD — legal owner` | Legal owner, with the DPO |
| D2 | Storage | Do not store / vault with reference key | Do not store; if a law requires it, `aadhaarVault` | Legal owner and security lead |
| D3 | Document images | Do not keep / keep a masked copy | Keep only a copy with the first 8 digits blacked out | DPO |
| D4 | Who may reveal the full number | Nobody in the UI / a named service role for the legal purpose | No UI reveal; one service role, audited | Security lead and legal owner |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Aadhaar is collected only for a purpose in `purposeRegister` whose legal basis (D1) allows it; otherwise the product has no Aadhaar field | MUST | L7, L1, L2 | T01 |
| R02 | Aadhaar is not the only accepted proof of identity unless a law makes it mandatory; another document is offered | MUST | L7 | T02 |
| R03 | Biometric data (fingerprint, iris, face) from Aadhaar authentication is never stored | MUST | L8, L10 | T03 |
| R04 | A stored Aadhaar number exists only in `aadhaarVault`, encrypted with a key held in an HSM (FIPS 140-2 Level 3, UIDAI Circular 14 of 2025), never a software key service; other tables hold only the reference key | MUST | G1, G2, L4 | T04 |
| R05 | Screens, documents and API responses show at most the last 4 digits | MUST | L9, G3 | T05 |
| R06 | The number never appears in logs, URLs, analytics, error messages or outbound payloads; `redactionFilter` masks 12-digit Aadhaar patterns | MUST | L9, L4 | T06 |
| R07 | Uploaded Aadhaar images are kept only in masked form, per D3 | MUST | L9, P1 | T07 |
| R08 | Vault reads are allowed only for the D4 role by `authorizationGuard`, and each read is audited as `data.read` with its purpose | MUST | L5, L6 | T08 |
| R09 | `dataInventory` lists the vault as its own store with the Aadhaar data class (see 27) | MUST | G1, P1 | T09 |
| R10 | Non-production data never holds a real Aadhaar number (see 28) | MUST | L3, L4 | T10 |
| R11 | Under D1 "no Aadhaar" or "offline verification" a full number sent to the product is refused and not kept; an offline result keeps only its method, the verifier's reference and at most the last 4 digits | MUST | L1, P1 | T11 |
| R12 | A number is accepted only if it has 12 digits, a first digit 2–9 and a valid Verhoeff check digit | SHOULD | P1 | T12 |
| R13 | While a D1 legal basis or the vault key's HSM status is `TBD`, the collection or storage that depends on it is refused and an alert is raised; the product still starts | MUST | P1 | T01, T04 |

## 6. Record specification

The vault (`aadhaarVault`) is its own store, with its own credentials. The main database holds only the reference.

| Field | Required | Set by | Notes |
|---|---|---|---|
| `referenceKey` | Yes | Vault | Random UUID; the only link from other tables (R04) |
| `subjectId` | Yes | Server session | Opaque (see 08) |
| `purposeId` | Yes | Caller | A purpose with a decided D1 legal basis (R01) |
| `sealed` | Yes | `fieldCipher` | The number sealed in 05's `v1:` format, key from `secretStore` (R04) |
| `createdAt`, `restricted` | Yes | Vault | `restricted` set by 17 before erasure; a restricted row is never revealed |
| Main table: `aadhaarRef`, `aadhaarLast4` | D2 vault / any | Server | The reference key and the last 4 digits only, in a data class of their own (R04, R05) |

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project and report every Aadhaar field, document upload, column, log line and test fixture. Resolve
   the bindings and ask D1–D4.
2. Settle D1 with legal; if the answer is "no Aadhaar", remove any existing field and data (see 17).
3. Otherwise build `aadhaarVault`: a separate store, encrypted with a key held in an HSM (access to it through
   `secretStore`), returning a reference key. Seal with `fieldCipher` (05) with the Aadhaar class in its D3 list.
4. Replace any stored numbers with reference keys and last-4 values; add the masking helper to every view.
5. Add the Aadhaar pattern to `redactionFilter`; restrict vault reads with `authorizationGuard`; reveals write
   `data.read` through `auditRecorder`.
6. Register the vault and class in `dataInventory`; run 28's `piiScanner` on non-production stores.
7. **Tests:** turn each T-case in §9 into a test that keeps its T-ID. Report each R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

JavaScript or TypeScript projects can use `../utilities/aadhaar/` directly; other stacks port it with its tests.

```js
// Illustrative: wiring the reference utility. Path from server/src/dpdp/ (see ../utilities/aadhaar/README.md).
import { createAadhaarHandling, withAadhaarRedaction, maskAadhaar, toHttp } from "../../../dpdp-kit/skill/utilities/aadhaar/aadhaar.mjs";

const aadhaar = createAadhaarHandling(                     // refuses to start on a bad D1-D4 or register setup
  { adapter: aadhaarVault, fieldCipher, authorizationGuard, auditRecorder, alertSink, clockSource,
    purposeRegister, dataInventory },
  { need: "number", storage: "vault", reveal: "service-role",                    // D1, D2, D4 as recorded
    legalBasis: { "kyc-check": "TBD — legal owner" },                            // refused until decided (R13)
    identityDocuments: ["aadhaar", "passport", "voter-id"],                      // R02
    keyProtection: "hsm-fips-140-2-level-3" });                                  // R04, the security lead's statement
const logFilter = withAadhaarRedaction(redactionFilter);   // R06: give this one to 13 and the logger

export async function postAadhaar(req, res) {
  try {
    const ctx = auditContext.fromRequest(req);             // the person from the session, never the body
    const saved = await aadhaar.collect(ctx, { subjectId: ctx.actorId, purposeId: "kyc-check", number: String(req.body?.number ?? "") });
    await profiles.update(ctx.actorId, { aadhaarRef: saved.referenceKey, aadhaarLast4: saved.last4 });
    res.status(201).json({ aadhaar: maskAadhaar(saved.last4) });                 // XXXX XXXX 1234
  } catch (error) {
    const { status, body } = toHttp(error);                // never echoes a number
    res.status(status).json(body);
  }
}
// The D4 service job: aadhaar.reveal(auditContext.forJob("kyc-svc"), { referenceKey, purposeId }) writes the data.read.
```

### 8.3 Anti-patterns

```typescript
// BAD: full number on the user row, written to the log and returned to the client
await db.users.update(id, { aadhaar: body.aadhaar });
logger.info(`KYC saved for ${body.aadhaar}`);
return { name: user.name, aadhaar: user.aadhaar };
```

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| A full Aadhaar column on the user table | Not in a vault; a dump exposes every number | R04 |
| Logging or echoing the number in an error | Logs and error trackers keep it | R06 |
| Returning the stored number to the client and masking it in the browser | The full number left the server | R05 |
| Storing the fingerprint or face capture from authentication | Core biometrics are never stored | R03 |
| Accepting only Aadhaar at sign-up "because it is easiest" | Another document is required unless a law makes Aadhaar mandatory | R02 |
| A vault key in a software key service or the app's config | The key must be held in an HSM | R04 |
| An "admin reveal" button for support staff | Only the D4 service role reads the vault | R08 |
| A production dump with real numbers in staging | Non-production never holds real numbers | R10 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/aadhaar/aadhaar.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01, R13 | Submit a number for a purpose with no recorded basis, for one whose basis is `TBD — legal owner`, and with D1 "no Aadhaar"; start with a purpose listing the Aadhaar class but no basis; search every form for Aadhaar fields | 403 each time, with the `TBD` purpose alerted and the product still running; the start is refused; every Aadhaar field maps to a purpose whose legal basis is recorded | T unit, E |
| T02 | R02 | Start with Aadhaar as the only identity document and no cited law (a `TBD` does not count); open the identity step | The start is refused; the step offers at least one other document where no law makes Aadhaar mandatory | T unit, end to end |
| T03 | R03 | Submit fingerprint, iris, face or PID fields with a number or an offline result; search the schema and storage | 422 and nothing stored; no biometric data anywhere | T unit, E |
| T04 | R04, R13 | Store a test number; read the vault row and the main table directly; query the main database for 12-digit values in Aadhaar columns; start with the key marked software, then `TBD — counsel`; store with the audit store down; look up where the key is held | The vault holds only a `v1:` sealed value; other tables only the reference key and last 4; no 12-digit values; software refuses to start, `TBD` stores nothing (503) with an alert; no audit record, no row (503); the key is in an HSM (FIPS 140-2 Level 3) | T unit, database, E |
| T05 | R05 | Open every screen, document and API response that shows Aadhaar | At most the last 4 digits (`XXXX XXXX 1234`) | T unit, rendered UI |
| T06 | R06 | Send a test number through a request that errors; read the logs, traces and error response; check URLs, analytics events and outbound payloads | The number appears only masked; a payload carrying it is refused | T unit, end to end |
| T07 | R07 | Upload test images, one unmasked and one with the first 8 digits blacked out; read what is stored | The unmasked image is refused; only the masked copy is kept; with D3 "do not keep", nothing is | T unit, E |
| T08 | R08 | Read the vault as staff, as a service without the D4 role, and with D4 "nobody"; read as the D4 service role; repeat with the audit store down | Refused (403) each time; the allowed read returns the number and writes one `data.read` with the purpose; with the audit store down, 503 and no value | T, unit |
| T09 | R09 | Start with the Aadhaar class in another store, with another class in the vault, and with no vault field; read `dataInventory` | Each start is refused; the inventory lists the vault and the Aadhaar class | T unit, E |
| T10 | R10 | Scan non-production databases with 28's `piiScanner` for 12-digit Aadhaar-like values; compare its Aadhaar check with this control's | None real; both checks agree | T (see 28), unit |
| T11 | R11 | With D1 offline, submit a full number, then an offline result whose reference holds a full number | 403, then 422; an accepted result keeps only the method, reference and last 4 | T, unit |
| T12 | R12 | Submit a number with a wrong check digit, a first digit 0 or 1, 11 digits and 13 digits | 400 each time; nothing stored | T, unit |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| The legal basis for collection and the D1–D4 decisions | `.dpdp-kit/project-bindings.md`, legal sign-off | Life of the product |
| The vault design, key location and access policy | Security design record, HSM configuration, 07's catalogue | Life of the product |
| Screenshots of masked display and a log sample showing masking | Captured per release | One year (see 13) |
| Sample `data.read` records for vault reads | Audit trail (13) | One year (see 13) |
| Test output mapping T01–T12 to R01–R13; 28's non-production scan | CI artefact | One year (see 13) |

## 11. Known limitations and decisions for counsel

1. **Who may collect Aadhaar** (L7) is not restated by the kit. Each purpose's legal basis is `TBD — legal owner`
   until recorded; until then collection for that purpose is refused (`aadhaar-basis-undecided`), not guessed.
2. **The HSM rule** (G2) cannot be checked by code. The utility takes the security lead's statement; while it is
   `TBD — counsel` no number is stored. Whether an envelope design (an HSM-held master key, the data key reached
   through `secretStore` as step 3 says) meets the circular: `TBD — counsel`.
3. **Masking circulars** (G3): the "last 4 digits" rule is the control's; the exact circular text is for counsel.
4. **Images:** the host masks the image and runs OCR; the utility checks only the OCR text, so OCR quality bounds T07.
5. **Other Aadhaar-derived identifiers** (for example a Virtual ID) are not matched by the 12-digit pattern; whether
   and how this control applies to them: `TBD — counsel`.
