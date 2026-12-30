# Notice utility (control 01 Show Privacy Notice)

Reference implementation of [`controls/01-show-privacy-notice.md`](../../controls/01-show-privacy-notice.md): the
`noticeRegistry` binding. Plain JavaScript, no dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `notice.mjs` | Notice built from the registers, immutable versions with a pinned hash, `markShown`, publish, re-notice, release check, in-memory adapter |
| `notice.d.mts` | TypeScript types for `notice.mjs`: no `allowJs` and no hand-written types needed |
| `notice.test.mjs` | One test per verification case a unit test can prove, named by T-ID, wired to the real audit, access, registers and consent utilities |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/notice/notice.test.mjs`

## The API

One `noticeRegistry` for the app, the public page and control 02:

| Call | Returns | Notes |
|---|---|---|
| `current(language)` | `{ version, hash, language, publishedAt, document, languages, provisional, fallbackFrom?, translationOwed? }` | 02 reads `version`, `hash`, `language`. 503 when no notice can be loaded, so no consent screen (R11). 500 and a `notice-tampered` alert when the pinned hash does not match (R18) |
| `get(version, language)` | the same | For an older version |
| `markShown(session, { version, hash })` | `{ shownNoticeVersion, shownNoticeHash, shownNoticeLanguage }` | Records `notice.shown`. Save the result in the **server** session; 02 compares it with `current()` (R23) |
| `publish(actorId, { [language]: content }, ctx?, { allowProvisional? }?)` | `{ version, publishedAt, material, provisional, hashes }` | Needs `notice:publish`. Writes `notice.published` in the same transaction (R18, R20). A TBD retention period is refused unless `allowProvisional: true` (below) |
| `importVersion(actorId, { version, publishedAt, documents }, ctx?)` | `{ version, seq, publishedAt, languages }` | A notice published before the kit, imported before the first publish, so old consent records keep their proof and its id is never reused (below) |
| `sendNotice(ctx, subjectId, reason)` | `{ version, sent: true }` | `reason`: `pre-commencement`, `older-version`, `material-change`, `third-party`. Records `notice.sent`, success or failure (R15, R16, R24) |
| `changesSince(version, language)` | `[{ version, publishedAt, language, changeSummary }]` | Material versions after the one the person last saw. Empty: do not re-prompt (R17) |
| `proofFor(consentRecord)` | the notice it cites | Refuses (500, alert) when the text no longer matches the record's `noticeHash` (s.6(10)) |
| `checkCoverage()` | `{ ok, version, problems, provisional }` | Release check: the current notice against the registers and `contactSource` now (R02, R08, R10) |
| `versions()` | `[{ version, publishedAt, material, languages, provisional, legacy }]` | Every published or imported version |

The v1 pattern's `render(lang, ...)` and `publish(draftId)` are replaced by these calls.

### What "shown" means

The law asks that the consent request be "accompanied or preceded by" the notice (s.5(1)), and that the fiduciary can
prove it (s.6(10)). A notice counts as **shown** only when all of these hold:

1. The person's screen displayed the **full** notice of that version, in that language, before or on the same screen
   as the consent items. A link alone, or a short layer alone, is not enough for a consent request.
2. The server called `markShown` for that person's signed-in session with the version and hash the screen was
   rendered with. D8 decides when: by default when the person presses "Continue" on the notice (not gated on
   scrolling); or, if the team chooses, in the server handler that serves the notice for display.
3. That version and hash are the current ones for the session's language, and the `notice.shown` audit record was
   written (`onFailure: "closed"`). If either fails, nothing is saved in the session and 02 refuses with 409.

Fetching the notice (prefetch, an API read) is never "shown". So a consent screen makes two calls: `POST
/api/privacy-notice/shown` when the person presses "Continue" (D8), then 02's consent `POST`. A host test that
expects one request will see two; that is the design, not a duplicate. Staff showing it on an assisted channel need
`consent:write` for that person, the permission 02 uses for assisted capture.

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/notice/notice.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/notice/notice.mjs`. If the deploy does not check out
submodules, copy the code files into the project and record that in `.dpdp-kit/project-bindings.md`.

```ts
// server/src/dpdp/notice.ts
import { createNoticeRegistry, toHttp } from "../../../dpdp-kit/skill/utilities/notice/notice.mjs";
// Bound helpers from .dpdp-kit/project-bindings.md:
import { purposeRegister, recipientRegister, contactSource, authorizationGuard, auditRecorder, auditContext,
         alertSink, clockSource, notifier } from "./bindings.js";
import { retentionSchedule } from "./erasure.js";               // 17's createRetentionSchedule: one source of periods
import { noticeAdapter } from "./notice-adapter.js";          // your database, see "Adapter" below

export const noticeRegistry = createNoticeRegistry(
  { adapter: noticeAdapter, purposeRegister, recipientRegister, retentionSchedule, contactSource, authorizationGuard,
    auditRecorder, alertSink, clockSource, notifier },
  {
    noticePurposeId: "privacy-compliance",          // a purposeRegister id; the notice events are written under it
    links: { notice: "/privacy", withdraw: "/privacy/consents", rights: "/privacy/requests",
             grievance: "/privacy/grievance", board: "/privacy#complain-to-board" },   // or the Board's own https page
    languages: ["en", "hi"],                        // D4: pre-translated, required in every publish
    recipients: "categories",                       // D3
    retention: "include",                           // D2
    materialChange: "facts",                        // D5
    channels: ["email", "inapp"],                   // D7
  },
);

// The app and the public page read the same call (R19).
app.get("/api/privacy-notice", async (req, res) => {
  try { res.json(await noticeRegistry.current(String(req.query.lang ?? req.session?.language ?? "en"))); }
  catch (error) { const { status, body } = toHttp(error); res.status(status).json(body); }
});

// The notice screen's "Continue" (D8). Body: { version, hash } the screen was rendered with.
app.post("/api/privacy-notice/shown", async (req, res) => {
  try {
    const { requestId, sourceAddress } = auditContext.fromRequest(req);
    const shown = await noticeRegistry.markShown({ ...req.session, requestId, sourceAddress }, req.body);
    Object.assign(req.session, shown);                // server session only; 02's capture reads it from there
    res.status(204).end();
  } catch (error) { const { status, body } = toHttp(error); res.status(status).json(body); }
});
```

`req.session` must hold `subjectId`, `actorId`, `actorType` and `language` (from `subjectProfile.preferredLanguage`,
R14). The `shownNotice*` fields must never come from the request body.

| Binding | Called as |
|---|---|
| `purposeRegister` | `get(noticePurposeId)` at start-up; `list()`: `id`, `ground`, `dataClasses` of each purpose. `loadRegisters(...).purposeRegister` (27) fits as it is |
| `recipientRegister` | `list({ purposeIds: purposeId })`: `id`, `name`, `role`, `country`. The 27 lookup fits as it is |
| `retentionSchedule` (D2 `include`) | `get(classId)` returns `{ retainDays, basis? }`: the same class-keyed schedule 17 erases by (`createRetentionSchedule` in `../erasure/` fits as it is). A class with no row refuses the publish. If 17 is not built yet, create the schedule with that function from your `retention-schedule.json` anyway |
| `contactSource` | 20's `createContactSource`: `current(language)` returns `{ role, name, email, phone?, address?, isDpo }` worded for that language (20 D5). `publish` asks once per language variant, before its transaction; only those fields are copied, and `email` is required. A source that ignores the language still fits |
| `authorizationGuard` | `require(actorId, "notice:publish", undefined, ctx)`; `require(actorId, "consent:write", subjectId, ctx)` for assisted `markShown`. The 07 guard fits as it is |
| `auditRecorder` | `write(tx, event)` for `notice.published`; `write(event, { onFailure: "closed" })` for `notice.shown` and `notice.sent`. The 13 recorder with its defaults fits as it is |
| `alertSink` | `raise("notice-tampered", { version, language, reason?, at })` |
| `clockSource` | `now()` returns a `Date` |
| `notifier` (for `sendNotice`) | `send(subjectId, "privacy-notice", { version, publishedAt, link, reason }, { channels })`. The registry has no `subjectProfile`: your notifier looks up the person's `preferredLanguage` and sends that variant (`get(version, language)`) |

**Permission catalogue (07).** The utility writes `notice.published` itself, with the version, so the catalogue
entry sets `event: null` (otherwise the guard would write a second record with no version):

```json
"notice:publish": { "event": null, "purposeId": "privacy-compliance" },
"roles": { "notice-editor": { "permissions": ["notice:publish"] } }
```

A refusal is the guard's 403 with an `authz.denied` record (T17).

## Notice content

Keep each language's text in the repo, reviewed like the registers, for example `docs/dpdp/notice/en.yaml`:

```yaml
title: Privacy notice
summary: We use your email to support you and, if you agree, to send course offers.   # short layer (D1)
purposes:
  learner-support: { purpose: Support your learning, uses: Course access and help desk replies }
  course-offers: { purpose: Course offers by email, uses: Emails about new courses }
dataClasses: { contact.email: Email address, learning.notes: Your notes }
retention:                                          # D2 frames; the periods come from retentionSchedule (17)
  days: "Kept for {days} days after we last use it ({basis})"
  none: Erased when no longer needed, after any minimum the law sets
  provisional: "How long we keep it is being decided by {decidedBy}"   # only with allowProvisional
recipients: { mail-provider: Email delivery service in India }       # D3 categories
routes:
  withdraw: Change or withdraw consent, or email dpo@example.in
  rights: Access, correct or erase your data
  grievance: Raise a grievance
  board: Complain to the Data Protection Board of India
changeSummary: We now use your phone number for course offers.       # required on a material change
```

Publish reads only these keys. Which purposes, data classes and recipients need text comes from the registers, so a
register entry with no text refuses the publish and lists every gap (`error.problems`). A data class still `TBD —
owner` cannot be published. Contact and links come from `contactSource` and the options, never from the content.

**Retention (D2) has one source.** Each data class's period is read from `retentionSchedule.get(classId)`, the
schedule 17 erases by, and written into the editor's frame for the language: `days` (with `{days}` and optionally
`{basis}`) for a number, `none` for `retainDays: null`. Change a period in the schedule and the release check fails
(`missing retention:<purpose>:<class>:<days>`) until you republish. A period still `TBD — owner` refuses the publish,
unless you pass `{ allowProvisional: true }`: then that class's line uses the `provisional` frame, filled with who is
deciding (the text after `TBD — `), and the version is stored and returned with `provisional: true`, and `current()`
says so. Use it to publish honestly while counsel decides; a host that must not run that way in production checks
`(await noticeRegistry.current("en")).provisional`.

```ts
const result = await noticeRegistry.publish(editorId, { en: parse(enYaml), hi: parse(hiYaml) }, auditContext.fromRequest(req));
```

## A notice published before the kit

Consent records captured before the kit cite the old notice's version id and a hash computed the old way. Import
that notice **before the first publish**, so `proofFor` still finds it and the kit's own numbering never reuses its id:

```ts
await noticeRegistry.importVersion(editorId, { version: "3", publishedAt: "2025-01-10T00:00:00Z",
  documents: { en: { text: oldNoticeText, hash: "<the hash old consent rows hold>" } } }, auditContext.fromRequest(req));
```

The kit stores the text as a `legacy` document with its own pinned hash, and keeps `hash` as `legacyHash`: `proofFor`
accepts a record citing either. A numeric id moves the kit's sequence past it (the next publish is "4"). The first
kit publish after it is a material change and needs a `changeSummary`. `changesSince` never lists a legacy version.

## Release check, re-notice and changes

```ts
// CI or start-up (step 8): fail when the registers or contactSource have changed and the notice has not.
const { ok, problems } = await noticeRegistry.checkCoverage();
if (!ok) { console.error(problems.join("\n")); process.exit(1); }   // "missing data:course-offers:contact.phone", "stale ..."

// Re-notice job (R15, R16, D7): people whose newest consent cites an older version, and pre-commencement consents.
const job = auditContext.forJob("renotice-job");
for (const subjectId of await olderVersionSubjects((await noticeRegistry.current("en")).version))
  await noticeRegistry.sendNotice(job, subjectId, "older-version");

// In-app at next sign-in (R17): show what changed since the version the person last saw. Empty: no prompt.
const changes = await noticeRegistry.changesSince(lastSeenVersion, session.language);
```

`olderVersionSubjects` is yours, for example `SELECT DISTINCT subject_id FROM consent_records c WHERE id = (SELECT
max(id) FROM consent_records WHERE subject_id = c.subject_id) AND notice_version <> $1`. A failed send is recorded
as `notice.sent` with `outcome: failure` and throws 502: retry it.

A `fallbackFrom` with `translationOwed: true` means the person asked for English or an Eighth Schedule language that
is not pre-translated: record the request and produce the translation within the D4 period (R13). The utility does
not track those requests.

## Adapter

`createMemoryAdapter()` is the readable reference. A database adapter implements five methods; there is no update
or delete (R18):

| Method | PostgreSQL |
|---|---|
| `transaction(work)` | `BEGIN`; `SELECT pg_advisory_xact_lock(hashtext('notice_versions'))`; run `work`; `COMMIT`, or `ROLLBACK` if it throws |
| `latest(tx?)` | `SELECT ... FROM notice_versions ORDER BY seq DESC LIMIT 1`, with its variants |
| `list(tx?)` | All versions oldest first. `importVersion` calls it inside `transaction` with the transaction: read through it (a single-connection queue adapter that ignores it waits forever) |
| `get(version)` | `... WHERE version = $1`, with its variants |
| `list()` | `... ORDER BY seq`, with variants |
| `insert(tx, stored)` | One `notice_versions` row and one `notice_variants` row per language, in `tx` |

Pass the transaction to `auditRecorder.write(tx, event)` too: the version and its `notice.published` record commit
together or not at all. The hash covers `canonicalJson(document)` (keys sorted), so `jsonb` reordering keys is safe;
store strings exactly as given.

**SQLite with better-sqlite3 or `node:sqlite`:** these drivers are synchronous and `db.transaction()` cannot take an
async function. Open the transaction yourself (`BEGIN IMMEDIATE` ... `COMMIT` / `ROLLBACK`) and put **every** call on
the shared connection, reads included, through one promise queue, as in `../consent/README.md` "Adapter". `latest(tx)`
and `insert` run inside `transaction` and must not queue again. Store `document` as JSON text.

```sql
CREATE TABLE notice_versions (
  version TEXT PRIMARY KEY, seq INTEGER NOT NULL UNIQUE, published_at TEXT NOT NULL,
  material BOOLEAN NOT NULL, published_by TEXT NOT NULL,
  provisional BOOLEAN NOT NULL DEFAULT false, legacy BOOLEAN NOT NULL DEFAULT false
);
CREATE TABLE notice_variants (
  version TEXT NOT NULL REFERENCES notice_versions (version), language TEXT NOT NULL,
  document JSONB NOT NULL, hash TEXT NOT NULL, legacy_hash TEXT, PRIMARY KEY (version, language)
);
REVOKE ALL ON notice_versions, notice_variants FROM PUBLIC;
GRANT SELECT, INSERT ON notice_versions, notice_variants TO app_rw;

CREATE FUNCTION notice_append_only() RETURNS trigger LANGUAGE plpgsql AS
  $$ BEGIN RAISE EXCEPTION 'published notices are immutable'; END $$;
CREATE TRIGGER notice_versions_frozen BEFORE UPDATE OR DELETE ON notice_versions FOR EACH ROW EXECUTE FUNCTION notice_append_only();
CREATE TRIGGER notice_variants_frozen BEFORE UPDATE OR DELETE ON notice_variants FOR EACH ROW EXECUTE FUNCTION notice_append_only();
CREATE TRIGGER notice_versions_no_truncate BEFORE TRUNCATE ON notice_versions FOR EACH STATEMENT EXECUTE FUNCTION notice_append_only();
CREATE TRIGGER notice_variants_no_truncate BEFORE TRUNCATE ON notice_variants FOR EACH STATEMENT EXECUTE FUNCTION notice_append_only();
```

SQLite (better-sqlite3 or `node:sqlite`):

```sql
CREATE TABLE IF NOT EXISTS notice_versions (
  version TEXT PRIMARY KEY, seq INTEGER NOT NULL UNIQUE, published_at TEXT NOT NULL,
  material INTEGER NOT NULL CHECK (material IN (0, 1)), published_by TEXT NOT NULL,
  provisional INTEGER NOT NULL DEFAULT 0 CHECK (provisional IN (0, 1)), legacy INTEGER NOT NULL DEFAULT 0 CHECK (legacy IN (0, 1))
);
CREATE TABLE IF NOT EXISTS notice_variants (
  version TEXT NOT NULL REFERENCES notice_versions (version), language TEXT NOT NULL,
  document TEXT NOT NULL, hash TEXT NOT NULL, legacy_hash TEXT, PRIMARY KEY (version, language)   -- document: JSON text
);
CREATE TRIGGER IF NOT EXISTS notice_versions_frozen BEFORE UPDATE ON notice_versions
  BEGIN SELECT RAISE(ABORT, 'published notices are immutable'); END;
CREATE TRIGGER IF NOT EXISTS notice_versions_kept BEFORE DELETE ON notice_versions
  BEGIN SELECT RAISE(ABORT, 'published notices are immutable'); END;
CREATE TRIGGER IF NOT EXISTS notice_variants_frozen BEFORE UPDATE ON notice_variants
  BEGIN SELECT RAISE(ABORT, 'published notices are immutable'); END;
CREATE TRIGGER IF NOT EXISTS notice_variants_kept BEFORE DELETE ON notice_variants
  BEGIN SELECT RAISE(ABORT, 'published notices are immutable'); END;
```

Map `0`/`1` back to booleans and leave `provisional`, `legacy` and `legacyHash` off the stored object when false or
`NULL`, as the memory adapter does.

Keep every version for as long as any consent record cites it (R18): nothing here deletes one.

**What the hash proves.** The hash is fixed at publish and checked on every load, so an edit to a stored document
(or a file) is refused with a `notice-tampered` alert. It is a plain SHA-256: someone who edits the document **and**
recomputes the hash passes that check. `proofFor(record)` catches it, because the consent record's `noticeHash` sits
in 02's keyed chain, which they cannot recompute (T15).

## TypeScript

`notice.d.mts` gives full types; no `allowJs` is needed. Requires `"moduleResolution": "node16"`, `"nodenext"` or
`"bundler"`. The results of `loadRegisters(...)` (27), `createRetentionSchedule(...)` (17),
`createAuthorizationGuard(...)` (07) and `createAuditRecorder(...)` (13) fit `createNoticeRegistry` with no cast, and the registry fits 02's
`createConsentCapture({ noticeRegistry })`.

After changing `notice.mjs` or `notice.d.mts`, check that the types are valid and cover every export (run from the
kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/notice/notice.d.mts
node -e 'import("./skill/utilities/notice/notice.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/notice/notice.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

To check the wiring, compile a scratch `.mts` that passes the real `loadRegisters(...)` lookups,
`createAuthorizationGuard(...)` and `createAuditRecorder(...)` into `createNoticeRegistry`, and the registry into
`createConsentCapture`, with the same `tsc --strict` flags.

## Other stacks

Port `notice.mjs` and every test in `notice.test.mjs`, keeping each T-ID in the test name. Keep `canonicalJson`
(keys sorted at every level, `JSON.stringify` for values) so hashes stay verifiable across languages.

Not included: rendering (the host's templates render every string as text, R21, and set `lang` per variant, R22),
tracking translation requests (D4), writing `subjectProfile.preferredLanguage` (R14), and the crawl for the
full-notice link (R12).
