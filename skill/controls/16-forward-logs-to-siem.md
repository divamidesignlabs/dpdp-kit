# Control 16: Forward Logs to a SIEM (ship security and audit logs to a separate store that raises alerts)

## 0. Control card

| Field | Value |
|---|---|
| Control ID | 16 |
| Format | v2 (see `_TEMPLATE-v2.md`) |
| Type | Infra |
| Category | Security safeguards, monitoring and detection |
| DPDP | Act s.8(5); Rules r.6(1)(c), r.6(1)(f), r.8(3) (Illustration Case 2). See `../reference/dpdp-law.md` |
| Also | CERT-In Directions 2022 (location and 180 days, owned by 15); RFC 5425; NIST SP 800-92; OWASP Logging Cheat Sheet |
| Commencement | r.6 and r.8: 13 May 2027. s.8(5): from its notified date. Build to both now (`../reference/dpdp-law.md`) |
| Applies when | Always |
| Not applicable when | Never: every product that processes personal data has security and audit records that must leave their source |
| Owner (control) | Security lead |
| Owner (implementation) | Platform or DevOps lead |
| Bindings | `eventLogger`, `auditRecorder`, `redactionFilter`, `logShipper`, `siemStore`, `alertSink`, `clockSource`, `recipientRegister` (resolved in `.dpdp-kit/project-bindings.md`; shared names in `../reference/conventions.md`) |
| Reference utility | `../utilities/siem/` (`siem.mjs`, types in `siem.d.mts`, tests in `siem.test.mjs` named by T-ID). Covers the app-code part: R03–R12, R17–R20 |
| Related controls | 13 Enable CRUD logs, 14 Track failed attempts, 15 Retain logs, 25 Enforce TLS, 27 Document data flows, 30 Notify users of a breach |

## 1. Objective

Every security and audit record that 13 and 14 define leaves its source promptly, over an authenticated encrypted
channel, into a separate store the source teams cannot change, giving the "logs, monitoring and review, for enabling
detection of unauthorised access" of r.6(1)(c). Outages lose nothing silently, a silent source raises an alert, and
named alert rules turn records into detections.

## 2. Scope

**In scope:** every component that writes the events of 13 and 14 or raises alerts through `alertSink`; the shipper,
the transport, the collector, the SIEM store's access, and the detection rules.

**Owned elsewhere:** the event list and canonical fields (see 13); failed-attempt events (see 14); retention, location,
integrity, clock sync and drift limits, and erasure of the forwarded copy (see 15); TLS settings (see 25); the
processor entry and contract in `recipientRegister` (see 27); breach notices (see 30).

## 3. Legal and standards basis

| Ref | Source | What it requires | Kind |
|---|---|---|---|
| L1 | r.6(1)(c) | "Visibility on the accessing of such personal data, through appropriate logs, monitoring and review, for enabling detection of unauthorised access, its investigation and remediation" | Rule |
| L2 | r.6(1)(f) | A processor is bound by contract to take reasonable security safeguards | Rule |
| L3 | r.8(3), Illustration Case 2 | Data and logs of the processing kept for at least one year, at processors too | Rule |
| L4 | s.8(5); Schedule item 1 | Reasonable security safeguards; failing s.8(5) can cost up to ₹250 crore | Law |
| S1 | NIST SP 800-92 | Central log management: logs copied off the source, buffered and delivered reliably | Standard |
| S2 | OWASP Logging Cheat Sheet | Injection-safe encoding, no secrets or personal data in logs, protection of logs | Standard |
| S3 | RFC 5425 | Syslog over TLS with the receiver authenticated | Standard |
| P1 | policy | Kit default or team decision; not law | Policy |

DPDP has no localisation duty (s.16): the region is a team decision (D3), or 15's where CERT-In applies.

## 4. Decisions required before building

Ask the user; do not guess. Record each answer in `.dpdp-kit/project-bindings.md` under "Decisions", with who decided
and the date.

| ID | Question | Options | Default and reason | Decided by |
|---|---|---|---|---|
| D1 | What is forwarded | Security events only / security events, audit trail and access logs / everything | Security events, audit trail and access logs, because r.6(1)(c) needs reads and changes, and "everything" adds cost and personal data. The event lists: see 13 and 14 | Security lead |
| D2 | Who runs the SIEM | Own team / separate security team / hosted provider | A separate security team where one exists, else own team, for separation of duties. A hosted provider is a processor: list it in `recipientRegister` with a contract (L2) and its own one-year minimum (L3) | Security lead |
| D3 | Where the SIEM stores data | India region / any region | India region when the CERT-In Directions apply to the organisation (see 15), otherwise the team's choice recorded in 27 | DPO and security lead |
| D4 | Shipping path | Node or sidecar agent / library in each service / both | Agent where the platform allows, because delivery then survives an application crash; library (the reference utility) for components with no agent | Platform lead |
| D5 | Transport | Syslog over TLS (RFC 5425) / HTTPS to a collector API / vendor agent protocol | Whichever the SIEM supports, with mutual TLS where the receiver supports it. TLS settings: see 25 | Platform lead |
| D6 | Outage behaviour | Buffer and retry / drop and count / fail closed for listed actions | Bounded disk buffer sized for one day of peak volume with an alert at 80%, and fail closed only for a short list of admin actions the team names, because stopping logging is the attacker's goal | Security lead |
| D7 | Alert rules and owners | Starter set below / team's own set | Repeated sign-in failures, access-control denials, privileged and bulk-export actions, rights-request spikes (threshold set by the rule owner), logging disabled, silent source, clock drift. Each rule has an owner and a response. Thresholds: the "Detection alerts" defaults in `../reference/conventions.md`, owned here | Security lead |
| D8 | Silent-source threshold | Per source | Alert when a source sends nothing for twice its normal maximum gap, or 5 minutes for always-busy sources (the conventions `log.pipeline.gap` default), because a stopped shipper looks exactly like a quiet night | Security lead |

## 5. Requirements

**Level:** MUST is required by law or by a safety-critical default; SHOULD is strong practice. **Method:** T test,
E examine, I interview (NIST SP 800-53A).

### 5.1 Scope and format

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R01 | Every component that writes the events of 13 and 14, and every `alertSink` alert, is forwarded to `siemStore`, or has a recorded exception with owner, end date and compensating control | MUST | L1 | T01, T02 |
| R02 | Local files, console output or one cloud log group are never the only copy of a security record | MUST | S1 | T01 |
| R03 | Records carry the canonical log fields (see 13) as JSON lines, and the collector maps them to the SIEM schema without dropping any | MUST | P1 | T02 |
| R04 | `at` comes from `clockSource` on every sender; clock sync and drift limits are owned by 15 (see 15) | MUST | P1 | T03, T19 |
| R05 | A caller-supplied `requestId` is checked against a fixed pattern and length and replaced if it fails | MUST | S2 | T04 |
| R06 | Values are encoded so that a line break or control character cannot create, split or hide a record | MUST | S2 | T04, T05 |

### 5.2 Content protection

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R07 | `redactionFilter` runs at the source before shipping and again at the collector; secrets, tokens, OTPs, names, emails, phone numbers and field values never reach the SIEM | MUST | S2 | T06 |

### 5.3 Transport and delivery

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R08 | Logs travel only over TLS with the receiver authenticated; plain TCP or UDP is not used outside an isolated management network | MUST | S3 | T07 |
| R09 | The collector accepts records only from listed senders | MUST | P1 | T08, T20 |
| R10 | When the SIEM is unreachable, `logShipper` buffers in a bounded durable queue, retries with back-off, and keeps each record until delivery is acknowledged | MUST | S1 | T09 |
| R11 | No record is dropped silently: every drop is counted and alerted through `alertSink` | MUST | L1 | T10 |
| R12 | While the buffer is full or the SIEM has been unreachable for the D8 time, the admin actions D6 lists are refused | SHOULD | P1 | T11 |

### 5.4 The SIEM store

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R13 | Source-team and application accounts cannot change or delete SIEM records, and every access to and admin action on the SIEM is itself logged | MUST | L1 | T12 |
| R14 | Retention, location, integrity and erasure of the forwarded copy at the end of the period follow 15 (see 15) | MUST | P1 | T13 |
| R15 | A hosted SIEM is listed in `recipientRegister` with a contract that carries security safeguards | MUST | L2 | T14 |
| R16 | A hosted SIEM keeps the forwarded logs for at least the one-year minimum before erasure | MUST | L3 | T14 |

### 5.5 Detection

| ID | Requirement | Level | Basis | Verified by |
|---|---|---|---|---|
| R17 | Each D7 alert rule has a named owner and response, and a confirmed personal data breach is handed to 30 | MUST | L1 | T15 |
| R18 | The conventions "Detection alerts" defaults are all loaded: ≥ 20 `authz.denied` per actor in 10 min, any `token.reuse`, any `auth.lock` on a staff account, an export or bulk read over 3× the actor's 30-day daily average, any logging `config.change`, and `log.pipeline.gap` over 5 min | MUST | P1 | T16 |
| R19 | Credential-stuffing signals that 12 sends here alert: one address failing on ≥ 50 distinct identifiers in 15 min, and one `identifierHash` failing from ≥ 10 distinct addresses in 15 min | MUST | P1, S2 | T16 |
| R20 | A silent source, repeated delivery failure, logging disabled, a buffer over its threshold and clock drift each raise an alert | MUST | L1 | T09, T17, T18, T19 |
| R21 | The forwarding path, including an outage and a forged record, is tested before release and at least every quarter | MUST | P1 | T20, T21 |

## 6. Configuration baseline

| Setting | Required value | Where |
|---|---|---|
| Record format | JSON, one record per line, canonical fields of 13 (`null` when empty), no other keys | Shipper (`toSiemRecord`) and collector |
| `requestId` pattern | `^[A-Za-z0-9-]{8,64}$`; a failing value is replaced and marked `requestIdReplaced` | Shipper |
| Transport | TLS 1.2+ (see 25), receiver certificate verified, mutual TLS where supported, no redirects | Shipper (`createHttpsSender` or agent `tls`) |
| Sender allow-list | Each sender's name and signing key; batches signed with HMAC-SHA256 | Collector (`senders`) |
| Buffer | Durable outbox sized for one day of peak volume (D6); alert at 80% and when full | Shipper (`capacity`) |
| Retry | Exponential back-off from 1 s to 300 s; entries deleted only after acknowledgement | Shipper |
| Silent source | 2 × the source's normal maximum gap, or 300 s (D8) | Collector (`maxGapSeconds`) |
| Clock drift | 15's limit; `"TBD — owner"` runs on 1000 ms, provisional, with an alert | Collector (`maxDriftMs`) |
| SIEM store access | Read for named roles; no write or delete for source teams or the app; admin actions logged | SIEM |

## 7. Flow

```mermaid
flowchart LR
    A[13 auditRecorder insert] -->|trigger, same transaction| O[(siem_outbox)]
    L[alertSink via createAlertForwarder] -->|queued, not awaited| O
    O --> S[logShipper: claim, redact, sign batch]
    S -->|TLS| C{collector: listed sender, digest, signature, redact again}
    C -- refused --> X[403 / 400 and alert]
    C -- accepted --> D[(siemStore, append only)]
    S -- not acknowledged --> R[retry with back-off; alert after 3; log.pipeline.gap after D8]
    D --> E[detection rules with owners] --> AL[alertSink]
```

## 8. Implementation guidance

### 8.1 Steps

1. **Inspect** the project: every log source and existing forwarder. Resolve `eventLogger`, `auditRecorder`,
   `logShipper`, `siemStore` and `alertSink`. Ask D1–D8.
2. **Format:** every service writes canonical-field JSON through `eventLogger` and `auditRecorder`, with `at` from
   `clockSource` and `redactionFilter` applied before output.
3. **Ship** per D4 with the buffer of D6 and the transport of D5. Library path: the outbox trigger and
   `createSiemShipper` from `../utilities/siem/` (table SQL in its README); agent path: the deliverable below.
4. **Collector:** restrict senders and check batches (`createCollector`), then write to `siemStore`.
5. **Store:** read for named roles, no write or delete for source teams, admin actions logged. If hosted, add it to
   `recipientRegister` with the contract (D2). Retention and location: apply 15.
6. **Detection:** load the rules of D7 and D8 (`createDetector`, or translated into the SIEM), each with an owner.
7. **Tests:** turn each T-case in §9 into a test that keeps its T-ID; schedule the quarterly path test. Report each
   R-ID as Met, Partly met or Not met.

### 8.2 Reference pattern

Agent path (map the keys to the shipper in use), in the repo under `ops/logging/`:

```yaml
# ops/logging/shipper.yaml
sources:  { app: { type: file, include: ["/var/log/app/*.jsonl"] } }  # canonical-field JSON lines
transforms:
  redact:   { type: redactionFilter, inputs: [app], drop_fields: [token, password, otp, email, phone] }
  validate: { type: remap, inputs: [redact], request_id_pattern: "^[A-Za-z0-9-]{8,64}$", on_fail: replace }
sinks:
  siem:
    type: syslog_tls            # or https; RFC 5425
    inputs: [validate]
    tls: { min_version: "1.2", ca_file: /etc/siem/ca.pem, crt_file: /etc/siem/client.pem, verify_peer: true }
    buffer: { type: disk, max_size_bytes: 10737418240, when_full: block }  # D6; never drop silently
    retry: { backoff: exponential, max_interval_secs: 300 }
health_alerts: { buffer_fill_pct: 80, drop_count_gt: 0 }
```

Library path and rules (rule ids and thresholds: `DEFAULT_RULES` in the utility; owners from D7):

```js
// Illustrative. From server/src/dpdp/ the kit is ../../../ (see ../utilities/siem/README.md).
import { createAlertForwarder, createHttpsSender, createSiemShipper, createDetector }
  from "../../../dpdp-kit/skill/utilities/siem/siem.mjs";

export const alertSink = createAlertForwarder({ alertSink: onCallAlertSink, outbox: alertOutbox, clockSource }, { source: "api" });
export const shipper = createSiemShipper(
  { outbox: siemOutbox, siemStore: createHttpsSender({ fetch }, { url: "https://siem-collector.internal/ingest" }),
    secretStore, redactionFilter, alertSink: onCallAlertSink, clockSource, auditRecorder },
  { source: "api", keyName: "siem-sender-key", capacity: 2_000_000, securityPurposeId: "security-monitoring",
    failClosedActions: ["role:assign"] });                                   // D6
await shipper.guard("role:assign");                                          // before the action's transaction
const detector = createDetector({ alertSink: onCallAlertSink }, { owners: ruleOwners });   // D7: every rule owned
// staff-lock matches `eventType == "auth.lock"` whose subjectId is a staff account (12 writes the lock as a service)
```

### 8.3 Anti-patterns

| BAD: anti-pattern | Why it fails | Breaks |
|---|---|---|
| `console.log(JSON.stringify(event))` and nothing ships it | The only copy sits on the host an attacker controls | R01, R02 |
| `log.info("login " + req.body.email + " req=" + req.headers["x-request-id"])` | Personal data in the SIEM, and a forged ID with a line break splits the record | R05, R06, R07 |
| `sink: { type: syslog, mode: udp }` across the network | Plain text, no receiver authentication, silent loss | R08, R11 |
| `buffer: { type: memory, when_full: drop_newest }` | An outage or a crash loses records with nobody told | R10, R11 |
| `await outbox.delete(ids); await siem.send(batch)` | Deleted before the SIEM acknowledged: a failed send loses them | R10 |
| Collector endpoint that accepts any JSON from any host | Anyone can inject or forge records | R09 |
| App role with `DELETE` on the SIEM index | The attacker removes their own traces | R13 |
| Alert rules with no owner | Alerts fire into a channel nobody reads | R17 |

## 9. Verification procedures

Each case states its procedure and expected result exactly, so a test cannot pass without proving the requirement.
Cases marked "unit" are implemented in `../utilities/siem/siem.test.mjs`.

| ID | Covers | Procedure | Expected result | Method |
|---|---|---|---|---|
| T01 | R01, R02 | List each source in the inventory of 15; query the SIEM for each source's records in the last 24 hours | Every source has records, or an exception entry with owner, end date and compensating control | E |
| T02 | R01, R03 | Produce a sign-in failure, an access denial, an audit-trail change and an alert in each service | Each appears in the SIEM within the agreed delay as one JSON line with every canonical field | T unit, end to end |
| T03 | R04 | Write a record, raise an alert and ship a batch at three set clock times | The record keeps 13's `at`; the alert and the batch carry `clockSource` times | T, unit |
| T04 | R05, R06 | Set `requestId` to a value with a line break, with quotes, 500 characters long, and one 13 accepts but the pattern does not | Each is replaced and marked; the SIEM holds exactly one record per event written | T, unit |
| T05 | R06 | Forward values holding line breaks, DEL, C1 controls, ANSI escapes and U+2028/U+2029 | Each record is one line with no raw control character and parses back to the same value | T, unit |
| T06 | R07 | Seed records and alerts with a test token, password, OTP, email, phone and secret; then send a signed batch that skipped source redaction | None of the values reaches the SIEM; `siem-redaction-hit` names the side (source, collector) | T unit, end to end |
| T07 | R08 | Configure the sender with `http:` and other schemes; answer with a redirect and a 5xx; on the network, connect without a valid certificate and over plain TCP or UDP | Each refused or treated as not delivered | T unit, end to end |
| T08 | R09 | Send a valid batch as an unlisted sender, as `__proto__`, and from an unlisted host | Refused with 403 and `siem-sender-refused`; nothing stored | T unit, end to end |
| T09 | R10, R20 | With the SIEM down for one hour, write records; fail an acknowledgement; stop a shipper after it claimed a batch; then recover | Records stay with back-off; the 80% alert fires; every record arrives once recovered, the abandoned batch after its lease | T unit, end to end |
| T10 | R11 | Fill the alert buffer; make the outbox unwritable; queue a record that cannot be forwarded safely; raise an alert inside an open transaction on the same connection | Each drop counted and alerted with `siem-record-dropped`; the bad record kept as a dead letter and alerted; no deadlock | T, unit |
| T11 | R12 | Call a D6-listed action with the buffer full, after the D8 outage time, and with the outbox unreadable; call an unlisted one | Listed action refused with 503 `logging_unavailable` each time; the unlisted one goes on | T, unit |
| T12 | R13 | With a source-team account and the app's account, change and delete a SIEM record; read the SIEM access log | Both refused; both attempts appear in the access log | T end to end, E |
| T13 | R14 | Compare the forwarded copy's retention and region with the register of 15 | They match | E |
| T14 | R15, R16 | Look up a hosted SIEM in `recipientRegister` and read its contract | Entry present; signed contract covers safeguards and a retention of at least one year | E |
| T15 | R17 | Load the rules with owners and without one; simulate 10 sign-in failures for one identifier and address; ask the owner how a confirmed breach reaches 30 | Every firing carries its owner; a rule with no owner is provisional with `siem-rule-owner-missing`; 9 failures do not fire; the hand-over is described | T unit, I |
| T16 | R18, R19 | In a test environment fire each default once: 20 denials in 10 min, one `token.reuse`, a staff lock, an export 3× over baseline, a logging `config.change`, a `log.pipeline.gap`, 50 identifiers failing from one address, one identifier failing from 10 addresses; also one below each threshold | Each default fires once; none below its threshold, and 50 failures on 5 identifiers is not stuffing | T, unit |
| T17 | R20 | Stop one source for twice its normal gap, and an always-busy source for 5 minutes; then send again | One `siem-source-silent` per silence, within the D8 time; it clears when the source sends | T unit, end to end |
| T18 | R20 | Fail delivery repeatedly past the D8 time; stop forwarding; try to stop it with the audit store down | `siem-delivery-failed` after 3 failures; one `log.pipeline.gap` record; `config.change` on `logging` and `siem-forwarding-disabled`; the stop is refused without its record | T, unit |
| T19 | R04, R20 | Send batches whose clock is inside and outside the drift limit; start with the limit `TBD — owner` | `siem-clock-drift` only for the outside one; provisional with `siem-drift-limit-provisional` | T, unit |
| T20 | R09, R21 | Change a record after signing; add a record; sign with another key; send under another sender's name; add a field to a record | Each refused with 400 `batch_forged` and alerted; the real batch still passes and its digest is 15's | T, unit |
| T21 | R21 | Read the record of the last quarterly path test (outage and forged record) | It has a date within the last quarter and a result | E |

## 10. Audit evidence

| Evidence | Where it comes from | Kept for |
|---|---|---|
| D1–D8 answers, with who decided and when | `.dpdp-kit/project-bindings.md` | Life of the product |
| Shipper and collector configuration, and the sender allow-list | Repo (`ops/logging/`), collector settings | Life of the product |
| Alert rule list with owners, samples of fired alerts and their responses | SIEM and `alertSink` history | Retention period in 15 |
| Results of the outage, forgery, redaction and tamper tests, with dates (T09, T10, T20, T21) | CI artefact, test record | Retention period in 15 |
| SIEM access roles and a sample of its access log | SIEM | Retention period in 15 |
| Processor contract and `recipientRegister` entry for a hosted SIEM | 27's register | Life of the contract plus one year |
| Pipeline-health report: volume, lag, drops, dead letters and silent sources | Shipper `health()`, collector | Retention period in 15 |

## 11. Known limitations and decisions for counsel

1. **The law does not name a SIEM.** r.6(1)(c) asks for logs, monitoring and review that enable detection; a separate
   store with alert rules is the kit's way of meeting it.
2. **`sourceAddress` is forwarded.** It is a canonical field of 13 and needed for stuffing detection; an IP address
   can be personal data, so the SIEM's access and retention follow 15.
3. **At least once.** A batch can arrive twice after a lost acknowledgement; the SIEM dedupes on `outboxId` or
   `eventId`.
4. **Staff lock rule needs a lookup.** 12 writes `auth.lock` as a service with the account as `subjectId`, so the rule
   needs the SIEM's list of staff accounts.
5. **Drift limit is 15's.** 15 gives no number yet; the collector runs on a provisional 1000 ms with an alert.
6. **Rights-request spikes (D7)** have no conventions threshold; the rule owner sets one.
