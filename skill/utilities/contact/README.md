# Contact utility (control 20 Show DPO Details)

Reference implementation of [`controls/20-show-dpo-details.md`](../../controls/20-show-dpo-details.md): the
`contactSource` binding that 01, 18, 19, 30 and 31 already call. Plain JavaScript, no dependencies, Node 18 or later.

| File | What it is |
|---|---|
| `contact.mjs` | `contactSource` (current, update, history, status), validation, the fallback, safe rendering, the template and grep checks, in-memory adapter |
| `contact.d.mts` | TypeScript types for `contact.mjs`: no `allowJs` and no hand-written types needed |
| `contact.test.mjs` | One test per verification case a unit test can prove, named by T-ID, wired to the real audit, access and registers utilities and to the real 01, 19, 30 and 31 utilities |
| `README.md` | This page |

Run the tests: `node --test skill/utilities/contact/contact.test.mjs`

## The API

| Call | Returns | Notes |
|---|---|---|
| `current(language?)` | `{ role, name, email, phone?, address?, isDpo }` | Exactly the conventions shape, frozen, optional fields left off when absent (R16). In a D5 language the role, name and address are that language's; a language not offered gets the default (R13). Never empty: the fallback, with an `eventLogger.warn`, when the store is empty, unreadable or holds an invalid row (R04) |
| `update(actor, input, ctx?)` | `{ version, changedAt, changedFields, saved, republish }` | Needs `contact:manage` (07). Validates and copies only the allowed keys (R12); 400 `invalid_contact` with `problems` naming fields. Stores a new version and one `config.change` record in one transaction (R11); 503 and nothing saved when the store or the audit trail fails. No change: `saved: false`, no version, no record. `republish: ["notice"]` after a saved change (R15) |
| `history(actor, ctx?)` | every version, oldest first | Needs `contact:manage`. The audit evidence: who changed what and when |
| `status()` | `{ provisional, version, changedAt }` | |
| `provisional` | boolean | `true` until a decided contact is saved (D1 `TBD`, R14) |

Helpers: `validateContact(input, rules)`, `safeHref(href)`, `contactLinks(contact)`, `escapeHtml(value)`,
`renderContactHtml(contact, { deskHref, labels? })`, `renderContactText(contact, { deskHref?, labels? })`,
`checkReplies(render, { kinds, outcomes, contact })` (R05) and `findHardCoded(files, emails, { allow })` (R03).

### Rules it enforces

- **Business contact (R07):** a consumer mailbox (`FREE_MAIL_DOMAINS`: gmail.com, yahoo.co.in, outlook.com, ...) is
  refused. Set `emailDomains` to the domains the organisation owns to accept only those. Whether the address is a
  role mailbox and not a person's is a reviewer's check (T07).
- **Significant Data Fiduciary (R08):** with `significantDataFiduciary: true` the contact (and the fallback) must have
  `isDpo: true` and `basedInIndia: true` (s.10(2)(a)). `basedInIndia` is stored, shown in `history`, and never
  returned by `current()`. The option is a boolean: SDF status is notified by the government, not a team decision.
- **Fields (R12, D3):** `role`, `name`, `email` and `isDpo` always; `fields` adds `address` (default) and `phone`.
  Text is trimmed; control characters are refused (a line feed is allowed in `address` only); limits are UTF-8 bytes
  (`LIMITS`: 120 for role and name, 254 for email, 32 for phone, 400 for address). The email is lower-cased.
- **Languages (R13, D5):** `languages` (default `["en"]`) and `defaultLanguage` (default `"en"`). Each other language
  needs `translations[lang].role`; `name` and `address` are optional and fall back to the default text.
- **Fallback (R04, R14):** `options.fallback` is the fiduciary-level contact from configuration. It must pass every
  rule above, or `createContactSource` throws: the app does not start without a contact to show. One exception: its
  postal `address` may still be `"TBD"` (or `"TBD — owner"`) while the company address is being decided; it is then
  published without an address (never "Address: TBD"), and the alert names it (`tbdFields: ["address"]`). While nothing
  is saved, the fallback is published, `provisional` is `true` and `contact-provisional` is raised once at start. A
  contact saved with `update` is a decided one: a TBD address there is refused (400).
- **Reads (R04):** `current()` takes no write lock per call. With an adapter `readLatest()` (a plain read) it uses that
  on every call; otherwise it reads once through `transaction` and reuses that row for `cacheSeconds` (default 30,
  0 to 3600), and a saved `update` clears it at once, so this process shows a change immediately and other processes
  within the cache life. Writes still go through one transaction with their record (Rule 9).
- **Safe output (R09, R10):** `renderContactHtml` escapes every value and makes links only through `contactLinks`
  (`mailto:`, `tel:` from validated values) and `safeHref` (`mailto:`, `tel:`, a valid `https:` URL or a same-site
  path such as `/privacy/requests`). An unsafe `deskHref` renders as text; no `deskHref` at all is a programming
  error (the block must sit beside the desk link).

## Wire it up

**Import path:** relative from *your* file to `dpdp-kit/skill/utilities/contact/contact.mjs`. From a file in
`server/src/dpdp/` that is `../../../dpdp-kit/skill/utilities/contact/contact.mjs`; sibling bindings come from
`./bindings.js`.

Build it after the guard (07) and the recorder (13), and before 01, 18, 19, 30 and 31, then pass the **same object**
as their `contactSource`. Add `contact:manage` to 07's catalogue with `event: null` (this utility writes its own
`config.change` record) and give it to the contact admin role only.

```ts
// server/src/dpdp/contact.ts
import { createContactSource, createMemoryAdapter, renderContactHtml, toHttp, type ContactInput } from "../../../dpdp-kit/skill/utilities/contact/contact.mjs";
import { alertSink, auditContext, auditRecorder, authorizationGuard, clockSource, eventLogger, registers } from "./bindings.js";

export const contactSource = createContactSource({
  adapter: createMemoryAdapter(),               // production: the SQL adapter below
  authorizationGuard, auditRecorder, alertSink, clockSource, eventLogger,
  purposeRegister: registers.purposeRegister,
}, {
  fallback: { role: "Privacy Team", name: "Privacy Team", email: "privacy@example.in",
    address: "Example Pvt Ltd, 1 MG Road, Bengaluru 560001", isDpo: false,
    translations: { hi: { role: "गोपनीयता टीम" } } },
  purposeId: "privacy-duties",                  // in purposeRegister
  languages: ["en", "hi"],                       // D5 = 01's notice languages
});

// Footer on every page in contactDisplayPages, signed in or not (R01, R02, R10).
export async function contactFooter(language: string): Promise<string> {
  return renderContactHtml(await contactSource.current(language), { deskHref: "/privacy/requests" });
}

// Admin route. The actor comes from the server session (auditContext), never from the body.
export async function saveContact(req: { body: ContactInput }, res: { status(n: number): { json(b: unknown): void } }) {
  const ctx = auditContext.fromRequest(req);
  try {
    const result = await contactSource.update(ctx.actorId, req.body, ctx);
    // R15: 01's published notice embeds the contact; its checkCoverage() reports "stale contact" until republished.
    res.status(200).json(result);
  } catch (error) {
    const { status, body } = toHttp(error);
    res.status(status).json(body);
  }
}
```

`req.body` is typed as `ContactInput` here; validate its shape with 10's `validateInput` first if the route has a
schema. `update` copies only the allowed keys whatever the body holds.

**Templates (R05):** 19, 30 and 31 put `current()` into their data (`contact`) each time they build a reply, so a
changed contact reaches the next reply without a deploy. Your `rightsResponseTemplates` render that `contact`
(`renderContactText` for email and SMS); test them with `checkReplies(render, { kinds, outcomes, contact })` over every
kind and outcome. **Hard-coded copies (R03):** in CI, read your pages and templates into `{ path: text }` and fail if
`findHardCoded(files, [contact.email, fallback.email], { allow: ["config/contact.json"] })` is not empty.

## Adapter

`createMemoryAdapter()` is the readable reference. It runs one transaction at a time, like one database connection,
and refuses every read or write outside the open transaction. A database adapter implements four methods; there is no
update or delete (R11):

| Method | SQL |
|---|---|
| `transaction(work)` | PostgreSQL: `BEGIN`; `SELECT pg_advisory_xact_lock(hashtext('contact_versions'))`; run `work`; `COMMIT`, or `ROLLBACK` if it throws. SQLite: `BEGIN IMMEDIATE` ... `COMMIT` / `ROLLBACK` |
| `latest(tx)` | `SELECT * FROM contact_versions ORDER BY version DESC LIMIT 1` |
| `readLatest()` (optional) | The same SELECT with no transaction: PostgreSQL a pooled query; SQLite the statement on the shared queue, without `BEGIN IMMEDIATE` |
| `list(tx)` | `SELECT * FROM contact_versions ORDER BY version` |
| `append(tx, row)` | `INSERT INTO contact_versions (...) VALUES (...)` |

`history()` reads through `transaction`, and so does `current()` when there is no `readLatest` (cached, above). Pass the
transaction to `auditRecorder.write(tx, event)`: the version and its `config.change` record commit together or not
at all. Inside the transaction the utility calls only the adapter and the recorder (Rule 9): the guard runs before
`BEGIN`, the alert and the warning outside it.

**SQLite with better-sqlite3 or `node:sqlite`:** these drivers are synchronous and `db.transaction()` cannot take an
async function. Open the transaction yourself (`BEGIN IMMEDIATE` ... `COMMIT` / `ROLLBACK`) and put **every**
statement on the shared connection, reads included, through one promise queue, as in `../consent/README.md`
"Adapter". `latest(tx)`, `list(tx)` and `append(tx, ...)` run inside `transaction` and must not queue again.

```sql
-- PostgreSQL
CREATE TABLE contact_versions (
  version INTEGER PRIMARY KEY CHECK (version > 0),
  contact JSONB NOT NULL,                   -- { role, name, email, phone?, address?, isDpo }
  translations JSONB NOT NULL DEFAULT '{}',
  based_in_india BOOLEAN,
  changed_at TIMESTAMPTZ NOT NULL, changed_by TEXT NOT NULL, changed_fields JSONB NOT NULL
);
REVOKE ALL ON contact_versions FROM PUBLIC;
GRANT SELECT, INSERT ON contact_versions TO app_rw;
CREATE FUNCTION contact_append_only() RETURNS trigger LANGUAGE plpgsql AS
  $$ BEGIN RAISE EXCEPTION 'contact versions are append-only'; END $$;
CREATE TRIGGER contact_versions_frozen BEFORE UPDATE OR DELETE ON contact_versions FOR EACH ROW EXECUTE FUNCTION contact_append_only();
CREATE TRIGGER contact_versions_no_truncate BEFORE TRUNCATE ON contact_versions FOR EACH STATEMENT EXECUTE FUNCTION contact_append_only();
```

```sql
-- SQLite
CREATE TABLE IF NOT EXISTS contact_versions (
  version INTEGER PRIMARY KEY CHECK (version > 0),
  contact TEXT NOT NULL,                    -- JSON text
  translations TEXT NOT NULL DEFAULT '{}',
  based_in_india INTEGER CHECK (based_in_india IN (0, 1)),
  changed_at TEXT NOT NULL, changed_by TEXT NOT NULL, changed_fields TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS contact_versions_frozen BEFORE UPDATE ON contact_versions
  BEGIN SELECT RAISE(ABORT, 'contact versions are append-only'); END;
CREATE TRIGGER IF NOT EXISTS contact_versions_kept BEFORE DELETE ON contact_versions
  BEGIN SELECT RAISE(ABORT, 'contact versions are append-only'); END;
```

Map rows back to `{ version, contact, translations, basedInIndia, changedAt, changedBy, changedFields }` (JSON
parsed, `0`/`1`/`NULL` to `false`/`true`/`null`, `changed_at` as an ISO-8601 UTC string). A row that fails validation
when read (someone edited the table) is not served: the fallback is, with an `invalid` warning (T04).

## TypeScript

`contact.d.mts` gives full types; no `allowJs` is needed. Requires `"moduleResolution": "node16"`, `"nodenext"` or
`"bundler"`. The results of `createAuthorizationGuard(...)` (07), `createAuditRecorder(...)` (13) and
`loadRegisters(...).purposeRegister` (27) fit `createContactSource` with no cast, and the source fits the
`contactSource` of `createNoticeRegistry` (01), `createAccessExport` (19), `createBreachNotices` (30) and
`createRequestRegister` (31): `current(language?)` is assignable to their `current()`. Those take the read side,
`ContactReader` (`shared-bindings.d.mts`); `ContactSource` is this utility's full object (`ContactReader` plus `update`,
`history`, `status`, `provisional`). One name per shape.

After changing `contact.mjs` or `contact.d.mts`, check that the types are valid and cover every export (run from the
kit root):

```bash
npx -p typescript tsc --noEmit --strict --module nodenext --moduleResolution nodenext --target es2022 \
  skill/utilities/contact/contact.d.mts
node -e 'import("./skill/utilities/contact/contact.mjs").then(m => { const d = require("fs").readFileSync("skill/utilities/contact/contact.d.mts", "utf8"); const missing = Object.keys(m).filter(k => !new RegExp(`(const|function|class) ${k}\\b`).test(d)); if (missing.length) { console.error("undeclared:", missing); process.exit(1); } console.log("all exports declared"); })'
```

To check the wiring, compile a scratch `.mts` that passes the real guard, recorder and `purposeRegister` into
`createContactSource`, and the source into `createNoticeRegistry`, `createAccessExport`, `createBreachNotices` and
`createRequestRegister`, with the same `tsc --strict` flags.

## Other stacks

Port `contact.mjs` and every test in `contact.test.mjs`, keeping each T-ID in the test name. Keep the output shape
exactly `{ role, name, email, phone?, address?, isDpo }`: other controls copy those fields and nothing else.

Not included: the pages themselves (T01, T02: the footer and privacy page are the host's), the host's template set
(T05: `checkReplies` is the check), the list of files the grep runs over (T03), and the reviewer's role-mailbox check
(T07). One source per tenant (D2) is the host's wiring.
